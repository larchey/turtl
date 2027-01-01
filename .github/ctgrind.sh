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
  # Fail if the feature-gated tests were compiled out.
  list=$("$bin" --ignored --list)
  for t in xwing_has_no_secret_dependent_branch_or_index p256_has_no_secret_dependent_branch_or_index \
      p384_has_no_secret_dependent_branch_or_index x25519_has_no_secret_dependent_branch_or_index \
      hybrid_has_no_secret_dependent_branch_or_index pkcs8_import_has_no_secret_dependent_branch_or_index \
      pkcs8_pem_has_no_secret_dependent_branch_or_index ecdsa_p384_has_no_secret_dependent_branch_or_index \
      composite_has_no_secret_dependent_branch_or_index composite_kem_has_no_secret_dependent_branch_or_index \
      aead_has_no_secret_dependent_branch_or_index kdf_has_no_secret_dependent_branch_or_index \
      aes_gcm_has_no_secret_dependent_branch_or_index \
      encrypted_pkcs8_has_no_secret_dependent_branch_or_index \
      hpke_has_no_secret_dependent_branch_or_index; do
    grep -q "$t" <<<"$list" || { echo "missing test $t"; exit 1; }
  done
  valgrind "$bin" --ignored --test-threads=1
done
