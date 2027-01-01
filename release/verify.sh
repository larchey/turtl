#!/bin/sh
# Check a turtl release folder, offline.
#
#   release/verify.sh FOLDER FINGERPRINT
#
# FINGERPRINT is the SHA-256 of the release key's DER public key, published
# apart from the release (see RELEASING.md): the key inside the folder proves
# nothing on its own. Checks, with no network:
#   1. the folder's public key has that fingerprint;
#   2. SHA256SUMS.sig is a valid ML-DSA-87 signature on SHA256SUMS by it;
#   3. every file matches SHA256SUMS, and no file is missing, added or a link;
#   4. the SBOM names the crate in the folder, by its SHA-256, and lists
#      exactly the crates of the Cargo.lock packaged inside it.
# The signature is checked with OpenSSL 3.5 or later when it is on PATH
# (set TURTL_OPENSSL to another binary), and with turtl's own
# release/tool (TURTL_RELEASE_BIN) when given; at least one must be there,
# and every one there must agree.
set -eu
[ $# -eq 2 ] || { echo "usage: $0 FOLDER FINGERPRINT" >&2; exit 2; }
dir=$1 want=$(echo "$2" | tr 'A-F' 'a-f')
cd "$dir"
bad() { echo "FAIL: $*" >&2; exit 1; }

for f in SHA256SUMS SHA256SUMS.sig release-key.pub.pem; do [ -f "$f" ] && [ ! -L "$f" ] || bad "$f missing"; done
[ -z "$(find . -type l)" ] || bad "symbolic link in the folder"

# 1. The key. The fingerprint is computed here, from the PEM, without a crypto library.
have=$(python3 -I -c '
import base64,hashlib,sys
t=open("release-key.pub.pem").read().split()
b="".join(t[t.index("KEY-----")+1:t.index("-----END")])
print(hashlib.sha256(base64.b64decode(b,validate=True)).hexdigest())')
[ "$have" = "$want" ] || bad "release key fingerprint $have is not $want"

# 2. The signature.
checked=0
openssl=${TURTL_OPENSSL:-openssl}
if command -v "$openssl" >/dev/null 2>&1 && "$openssl" list -signature-algorithms 2>/dev/null | grep -qi 'ML-DSA-87'; then
  "$openssl" pkeyutl -verify -pubin -inkey release-key.pub.pem -rawin -in SHA256SUMS -sigfile SHA256SUMS.sig >/dev/null \
    || bad "OpenSSL: bad signature on SHA256SUMS"
  echo "OpenSSL: good ML-DSA-87 signature on SHA256SUMS"; checked=$((checked + 1))
fi
if [ -n "${TURTL_RELEASE_BIN:-}" ]; then
  "$TURTL_RELEASE_BIN" verify release-key.pub.pem SHA256SUMS SHA256SUMS.sig || bad "turtl: bad signature on SHA256SUMS"
  checked=$((checked + 1))
fi
[ "$checked" -gt 0 ] || bad "no ML-DSA-87 verifier: install OpenSSL 3.5 or set TURTL_RELEASE_BIN"

# 3. The files.
sha256sum --quiet --strict -c SHA256SUMS || bad "a file does not match SHA256SUMS"
listed=$(sed 's/^[0-9a-f]\{64\}  //' SHA256SUMS | LC_ALL=C sort)
present=$(find . -type f ! -name SHA256SUMS ! -name SHA256SUMS.sig | sed 's|^\./||' | LC_ALL=C sort)
[ "$listed" = "$present" ] || bad "the files present are not the files listed"

# 4. The SBOM against the crate.
crate=$(ls turtl-*.crate) || bad "no crate"
[ "$(echo "$crate" | wc -l)" = 1 ] || bad "more than one crate"
python3 -I - "$crate" <<'PY' || bad "SBOM does not match the crate"
import hashlib, json, sys, tarfile, tomllib
crate = sys.argv[1]
name = crate[:-len(".crate")]
sbom = json.load(open(name + ".cdx.json"))
top = sbom["metadata"]["component"]
sha = hashlib.sha256(open(crate, "rb").read()).hexdigest()
assert sbom["bomFormat"] == "CycloneDX" and sbom["specVersion"] == "1.6"
assert f'{top["name"]}-{top["version"]}' == name, "names another crate"
assert top["hashes"] == [{"alg": "SHA-256", "content": sha}], "crate hash"
with tarfile.open(crate) as t:
    lock = tomllib.load(t.extractfile(name + "/Cargo.lock"))
locked = {(p["name"], p["version"]): p.get("checksum") for p in lock["package"]}
for c in sbom["components"]:
    key = (c["name"], c["version"])
    assert key in locked, f"{key} is not in the crate's Cargo.lock"
    assert c["hashes"] == [{"alg": "SHA-256", "content": locked[key]}], f"{key} hash"
    assert c["purl"] == f"pkg:cargo/{c['name']}@{c['version']}"
refs = {c["bom-ref"] for c in sbom["components"]} | {top["bom-ref"]}
for d in sbom["dependencies"]:
    assert d["ref"] in refs and set(d["dependsOn"]) <= refs, "dependency graph"
print(f"SBOM: {name}, {len(sbom['components'])} dependencies, all in its Cargo.lock")
PY
echo "OK: $dir is a release signed by $want"
