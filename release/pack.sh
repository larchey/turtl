#!/bin/sh
# Build a signed turtl release folder from the commit checked out. Publishes nothing.
#
#   release/pack.sh OUT KEY.pem
#
# OUT must not exist. KEY.pem is the ML-DSA-87 release key (PKCS #8 PEM). The
# commit is packaged from a clean checkout of its own, so uncommitted changes
# never reach a release. Set TURTL_RELEASE_SKIP_TESTS=1 to skip the test run
# (the self-test does; a real release must not).
#
# OUT gets: turtl-V.crate (what `cargo package` makes), turtl-V-src.tar.gz (the
# tree at the commit), turtl-V.cdx.json (CycloneDX SBOM), release-key.pub.pem,
# evidence/ (versions and the test log), SHA256SUMS over all of them, and
# SHA256SUMS.sig, an ML-DSA-87 signature made with turtl itself.
set -eu
[ $# -eq 2 ] || { echo "usage: $0 OUT KEY.pem" >&2; exit 2; }
out=$1 key=$2
repo=$(git rev-parse --show-toplevel)
commit=$(git -C "$repo" rev-parse HEAD)
[ ! -e "$out" ] || { echo "$out exists" >&2; exit 2; }
[ -z "$(git -C "$repo" status --porcelain --untracked-files=no)" ] || echo "note: uncommitted changes are left out; packaging $commit" >&2

tool=${TURTL_RELEASE_BIN:-}
if [ -z "$tool" ]; then
  (cd "$repo/release/tool" && cargo build --release --locked --quiet)
  tool=$(cd "$repo/release/tool" && cargo metadata --format-version 1 --no-deps | python3 -c 'import json,sys; print(json.load(sys.stdin)["target_directory"])')/release/turtl-release
fi

work=$(mktemp -d)
trap 'git -C "$repo" worktree remove --force "$work/src" 2>/dev/null; rm -rf "$work"' EXIT
git -C "$repo" worktree add --quiet --detach "$work/src" "$commit"
cd "$work/src"
version=$(cargo metadata --format-version 1 --no-deps --locked | python3 -c 'import json,sys; print([p for p in json.load(sys.stdin)["packages"] if p["name"]=="turtl"][0]["version"])')
name=turtl-$version
time=$(git show -s --format=%cI "$commit")

mkdir -p "$out/evidence"
out=$(cd "$out" && pwd)
{
  echo "commit: $commit"
  echo "commit time: $time"
  echo "version: $version"
  rustc -V; cargo -V
  echo "Cargo.lock sha256: $(sha256sum Cargo.lock | cut -d' ' -f1)"
  echo "packed: $(date -u +%Y-%m-%dT%H:%M:%SZ) on $(uname -srm)"
} > "$out/evidence/versions.txt"

if [ "${TURTL_RELEASE_SKIP_TESTS:-0}" = 1 ]; then
  echo "tests skipped (TURTL_RELEASE_SKIP_TESTS=1): not a real release" > "$out/evidence/test.log"
else
  { echo "\$ cargo test --release --locked --all-features  (commit $commit)"; cargo test --release --locked --all-features 2>&1; } > "$out/evidence/test.log"
fi

# `cargo package` builds the packaged crate from its own contents as a check.
cargo package --locked --quiet
target=$(cargo metadata --format-version 1 --no-deps | python3 -c 'import json,sys; print(json.load(sys.stdin)["target_directory"])')
cp "$target/package/$name.crate" "$out/"
git archive --format=tar --prefix="$name/" "$commit" | gzip -n -9 > "$out/$name-src.tar.gz"
# The SBOM reads every locked package, test-only ones included, with no
# network; fetch them first, as a fresh machine or CI cache may lack some.
cargo fetch --locked --quiet
python3 release/sbom.py "$out/$name.crate" "$time" > "$out/$name.cdx.json"

cd "$out"
# The public key comes from the private key, so the two cannot disagree.
"$tool" public "$key" release-key.pub.pem
find . -type f ! -name SHA256SUMS ! -name SHA256SUMS.sig | sed 's|^\./||' | LC_ALL=C sort | xargs sha256sum > SHA256SUMS
"$tool" sign "$key" SHA256SUMS SHA256SUMS.sig
echo "$out: $name, commit $commit, key $("$tool" fingerprint release-key.pub.pem)"
