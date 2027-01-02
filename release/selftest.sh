#!/bin/sh
# Test the release process end to end with a throwaway key. Publishes nothing.
#
#   release/selftest.sh
#
# Makes an ML-DSA-87 key in memory (/dev/shm when there is one), packs the
# commit checked out with it (tests skipped), checks the folder with
# release/verify.sh with the network cut off where `unshare` allows it, then
# damages copies of the folder in each way below and checks that verify.sh
# refuses every one. The key is deleted at the end.
set -eu
repo=$(git rev-parse --show-toplevel)
(cd "$repo/release/tool" && cargo build --release --locked --quiet)
TURTL_RELEASE_BIN=$(cd "$repo/release/tool" && cargo metadata --format-version 1 --no-deps | python3 -c 'import json,sys; print(json.load(sys.stdin)["target_directory"])')/release/turtl-release
export TURTL_RELEASE_BIN
tool=$TURTL_RELEASE_BIN

base=/dev/shm; [ -d "$base" ] && [ -w "$base" ] || base=${TMPDIR:-/tmp}
keys=$(mktemp -d "$base/turtl-release-key.XXXXXX")
work=$(mktemp -d)
trap 'rm -rf "$keys" "$work"' EXIT
fp=$("$tool" keygen "$keys/key.pem" "$keys/key.pub.pem")
"$tool" keygen "$keys/other.pem" "$keys/other.pub.pem" >/dev/null
echo "throwaway key $fp"

TURTL_RELEASE_SKIP_TESTS=1 "$repo/release/pack.sh" "$work/good" "$keys/key.pem"
ls "$work/good" "$work/good/evidence"

# Offline: no network at all when the kernel lets us make a namespace.
if unshare -rn true 2>/dev/null; then
  offline() { unshare -rn "$@"; }
  echo "verify.sh runs with no network (unshare -rn)"
else
  offline() { "$@"; }
  echo "note: unshare is refused here, so verify.sh runs with the network up (it uses none)"
fi
echo "== the release as packed"
offline "$repo/release/verify.sh" "$work/good" "$fp"

pass=0 fail=0
refuse() {
  what=$1; shift
  rm -rf "$work/t"; cp -a "$work/good" "$work/t"
  (cd "$work/t" && "$@")
  if offline "$repo/release/verify.sh" "$work/t" "$fp" >"$work/log" 2>&1; then
    echo "FAIL (accepted): $what"; fail=$((fail + 1))
  else
    echo "PASS (refused: $(grep -m1 -o 'FAIL: .*' "$work/log" || tail -1 "$work/log")): $what"; pass=$((pass + 1))
  fi
}
crate=$(cd "$work/good" && ls turtl-*.crate)
name=${crate%.crate}
refuse "a changed crate" sh -c "printf x >> $crate"
refuse "a changed source archive" sh -c "printf x >> $name-src.tar.gz"
refuse "an edited test log" sh -c "echo 'test result: ok' >> evidence/test.log"
refuse "an added file" sh -c "echo extra > extra.txt"
refuse "a removed file" rm evidence/versions.txt
refuse "a symbolic link" sh -c "rm evidence/versions.txt && ln -s ../SHA256SUMS evidence/versions.txt"
# After each change below, the sums are rewritten and, where said, signed again
# with the right key: what an insider with the key, or a mistake, would ship.
cat > "$work/rehash" <<R
#!/bin/sh
find . -type f ! -name 'SHA256SUMS*' | sed 's|^./||' | LC_ALL=C sort | xargs sha256sum > SHA256SUMS
R
cat > "$work/resign" <<R
#!/bin/sh
"$work/rehash" && "$tool" sign "\$1" SHA256SUMS SHA256SUMS.sig
R
chmod +x "$work/rehash" "$work/resign"
refuse "a changed crate, SHA256SUMS rewritten to match" sh -c "printf x >> $crate && $work/rehash"
refuse "a damaged signature" python3 -c "
b = bytearray(open('SHA256SUMS.sig', 'rb').read()); b[100] ^= 1; open('SHA256SUMS.sig', 'wb').write(b)"
refuse "everything signed by another key" sh -c "'$tool' public '$keys/other.pem' release-key.pub.pem && $work/resign '$keys/other.pem'"
# The pinned key in a block of another type, then a PUBLIC KEY block with
# another key, which signs: a parser that fingerprints one block while the
# verifier reads the other would accept it.
refuse "the pinned key in a decoy block before another key's, signed by that key" sh -c "{ echo '-----BEGIN DECOY KEY-----'; sed '1d;\$d' '$keys/key.pub.pem'; echo '-----END DECOY KEY-----'; cat '$keys/other.pub.pem'; } > release-key.pub.pem && $work/resign '$keys/other.pem'"
refuse "an SBOM naming another crate hash, signed" sh -c "python3 -c \"
import json; f='$name.cdx.json'; b=json.load(open(f)); b['metadata']['component']['hashes'][0]['content']='0'*64; json.dump(b, open(f,'w'))\" && $work/resign '$keys/key.pem'"
refuse "an SBOM with a dependency not in Cargo.lock, signed" sh -c "python3 -c \"
import json; f='$name.cdx.json'; b=json.load(open(f)); b['components'][0]['version']='0.0.0'; json.dump(b, open(f,'w'))\" && $work/resign '$keys/key.pem'"
echo "== the release with the wrong fingerprint"
if offline "$repo/release/verify.sh" "$work/good" "$("$tool" fingerprint "$keys/other.pub.pem")" >/dev/null 2>&1; then
  echo "FAIL (accepted): another fingerprint"; fail=$((fail + 1))
else
  echo "PASS (refused): another fingerprint"; pass=$((pass + 1))
fi
echo "passed $pass, failed $fail"
[ "$fail" = 0 ]
