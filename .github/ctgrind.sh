#!/usr/bin/env bash
# Run tests/ctgrind.rs under Valgrind at each given optimization level.
set -euo pipefail
command -v valgrind >/dev/null || { sudo apt-get update && sudo apt-get install -y valgrind; }
export RUSTFLAGS="--cfg turtl_ctgrind"
FEATURES=${FEATURES:---all-features}
for opt in "$@"; do
  echo "== opt-level $opt"
  export CARGO_PROFILE_RELEASE_OPT_LEVEL=$opt
  bin=$(cargo test --release $FEATURES --test ctgrind --no-run --message-format=json \
    | jq -r 'select(.target.name? == "ctgrind") | .executable // empty')
  # Fail if the tests were compiled out.
  "$bin" --ignored --list | grep -q xwing_has_no_secret_dependent_branch_or_index
  # Exact definedness tracking: the default approximation flags rustc's
  # `Option<bool>` None check (is the byte 2?) on a secret bit in
  # curve25519-dalek's ladder, a branch that goes the same way for 0 and 1.
  valgrind --expensive-definedness-checks=yes "$bin" --ignored --test-threads=1
done
