#!/usr/bin/env bash
# Run tests/ctgrind.rs under Valgrind at each given optimization level.
set -euo pipefail
command -v valgrind >/dev/null || { sudo apt-get update && sudo apt-get install -y valgrind; }
export RUSTFLAGS="--cfg turtl_ctgrind"
for opt in "$@"; do
  echo "== opt-level $opt"
  export CARGO_PROFILE_RELEASE_OPT_LEVEL=$opt
  bin=$(cargo test --release --test ctgrind --no-run --message-format=json \
    | jq -r 'select(.target.name? == "ctgrind") | .executable // empty')
  # Fail if the tests were compiled out.
  "$bin" --ignored --list | grep -q ml_dsa_has_no_secret_dependent_branch_or_index
  valgrind "$bin" --ignored --test-threads=1
done
