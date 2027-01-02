# Adversarial testing

`.github/workflows/adversarial.yml` attacks turtl nightly, on demand, and on PRs that touch
the library, its dependencies or the harness. Any finding fails the run.

| Job          | What it does                                                                                      | Code                       |
|--------------|---------------------------------------------------------------------------------------------------|----------------------------|
| differential | Seeded, structure-aware mutations of genuine keys/ciphertexts/signatures, checked against `fips203`/`fips204`/`fips205` | `tests/adversarial.rs`     |
| fuzz         | Coverage-guided libFuzzer on the same oracles, one job per target                                 | `fuzz/fuzz_targets/*`      |
| timing       | dudect-style Welch t-tests on decapsulation, ML-DSA signing and `ct_eq`, plus a known-leaky control, on x86-64 and 64-bit ARM | `tests/timing_leakage.rs`  |

## Oracles (`tests/support/oracles.rs`)

Each oracle reads its first input byte as the parameter-set selector and panics on a finding.

- `kem_decaps`: attacker ciphertexts under a fixed key. The shared secret must equal the
  reference's, including the implicit-rejection value.
- `kem_encaps`: attacker encapsulation keys. turtl must accept exactly the keys the reference
  accepts (FIPS 203 modulus check) and encapsulate identically.
- `kem_dk`: attacker decapsulation keys. The outcome must match the reference's, and a key turtl
  accepts must always be usable.
- `dsa_verify`: raw signature bytes, or sparse edits of a genuine signature. The verdict must
  match the reference, and a well-sized signature must never produce `Err`. `verify_mu` on the
  same message's external mu must reach the same verdict.
- `dsa_pk`, `dsa_sk`: attacker public/private keys. Behaviour must match the reference,
  which like turtl rejects private keys with s1/s2 out of range.
- `hash` (`fuzz/fuzz_targets/hash.rs`): arbitrary messages, fed in arbitrary pieces, through
  turtl's SHA-2, SHA-3, SHAKE and cSHAKE. Every digest and output must equal the RustCrypto
  `sha2`/`sha3` crates'.
- `slh_verify`: edits of the signature, public key, message or context of a genuine SLH-DSA
  signature, for every SHAKE set. The verdict must match the reference, and only the genuine input
  may verify.
- `xwing`: attacker ciphertexts under a fixed key, and attacker public keys, raw or as edits of
  genuine ones. The reference is put together from ML-KEM-768 (`fips203`), X25519
  (`x25519-dalek`) and SHA-3 (`sha3`) as the draft describes. Secrets, ciphertexts and the
  keys accepted must all match. `tests/adversarial.rs` runs the same oracle with the `xwing`
  feature.

`fuzz/fuzz_targets/ecdh.rs` checks P-256 and P-384 against RustCrypto's `p256` and `p384` crates
in the same way:
both must accept the same secret keys and SEC 1 encodings, raw or edited, decode them to the same
point and compute the same shared secret. It also checks X25519 against `x25519-dalek`: the same
public key and shared secret for any scalar and u-coordinate, with turtl refusing exactly the
all-zero results.

`fuzz/fuzz_targets/aead.rs` checks ChaCha20-Poly1305 and XChaCha20-Poly1305 against RustCrypto's
`chacha20poly1305` on an arbitrary key, nonce, additional data and message: both must encrypt alike,
agree on whether the message read as a sealed ciphertext opens and to what, and refuse the sealed
message with one bit flipped.

`fuzz/fuzz_targets/aes_gcm.rs` checks AES-256-GCM against RustCrypto's `aes-gcm` in the same way.
`fuzz/fuzz_targets/kdf.rs` checks HMAC and HKDF against RustCrypto's `hmac` and `hkdf` on an
arbitrary hash, key or salt, message or input keying material, label and output length, up to past
the 255-block limit: the tags and outputs must match, and both must refuse the same lengths.
`verify_hmac` must accept the tag and refuse it with one bit changed.

`fuzz/fuzz_targets/encrypted_pkcs8.rs` reads arbitrary bytes as a password-encrypted private key
and checks them against RustCrypto's `pkcs8`: nothing may panic, and whatever RustCrypto decrypts
under a scheme turtl supports, turtl must decrypt to the same bytes. It also encrypts arbitrary
keys under arbitrary passwords, salts and IVs, which turtl, and RustCrypto for valid DER, must read
back. Fuzzing builds (`cfg(fuzzing)`) cap the PBKDF2 count at 4096, so that a mutated count cannot
stall the fuzzer; the real limit is checked by `tests/pkcs8_encrypted.rs`.

`fuzz/fuzz_targets/hpke.rs` runs HPKE on an arbitrary suite, key material, encapsulation
randomness, `info` and message: the sealed message must open, and with one bit flipped must not;
the rest of the input, read as an `enc` and a ciphertext, must be refused without a panic.

`fuzz/fuzz_targets/lms.rs` feeds LMS and HSS verification raw signatures, and sparse edits of the
genuine signatures, keys and messages in `tests/data/lms.txt`. There is no Rust reference to
compare with, so the oracle is that nothing panics and only the genuine input verifies.

`fuzz/fuzz_targets/ecdsa.rs` checks ECDSA P-384 against RustCrypto's `p384`: both must accept the
same signing keys and make the same RFC 6979 signature, reach the same verdict on raw, DER and
bit-flipped signatures, and read any DER signature RustCrypto accepts to the same values.

`fuzz/fuzz_targets/ssh.rs` feeds the `ssh-mldsa87-p384` parsers attacker bytes: key blobs (which
must encode back to themselves), key lines, signature blobs, private key files, certificate lines
and armored SSH signatures. None may panic,
and a genuine signature with any one bit flipped must not verify.
`fuzz/fuzz_targets/ssh_keyfile.rs` reads attacker key files with and without a passphrase,
reads genuine encrypted files with bytes changed (each may read only to the original key), and
writes files with any comment and passphrase that must read back. Under `cfg(fuzzing)`
`ssh::MAX_ROUNDS` is 2, so a mutated round count cannot stall it.
`fuzz/fuzz_targets/composite.rs` feeds composite ML-DSA-87 / ECDSA P-384 raw and encoded keys
that must encode back to the same bytes, and signatures, hostile or the genuine one with a bit
flipped, on which turtl must reach the verdict of `fips204` and RustCrypto's `p384` together. The
corpus starts from the RFC 10073 vectors (`fuzz/seed_composite.py`).

`fuzz/fuzz_targets/composite_kem.rs` feeds composite ML-KEM-1024 / ECDH P-384 raw and encoded
keys that must encode back to the same bytes, and ciphertexts for the draft's vector key: turtl
must refuse exactly the points RustCrypto refuses, and otherwise give the secret `fips203`,
RustCrypto's `p384` and the `sha3` crate give together.

`fuzz/fuzz_targets/hybrid.rs` feeds the RFC 10024 hybrids attacker-controlled key shares, the
client's and the server's. turtl must accept exactly the shares that independent checks of each
half accept (`fips203` for the ML-KEM key, RustCrypto for the points, `x25519-dalek` for the
all-zero X25519 result), and never panic.

`interop/` runs full TLS 1.3 handshakes between rustls with turtl's hybrid key exchange and Go's
`crypto/tls` (Go 1.26 or later), in both roles, each side offering only the one group. CI runs it
on every change.

Raw fuzzer bytes rarely have the exact length an oracle needs, so the `fuzz_*` entry points reshape
them into correctly sized variations of genuine keys, ciphertexts and signatures. The
`fuzz_entry_points_reach_the_algorithms` test fails if a target stops reaching the code under test.

## Reproducing a finding

```sh
# differential: the failing run prints its seed
TURTL_ADV_SEED=<seed> TURTL_ADV_ITERS=<n> cargo test --release --test adversarial

# fuzz (needs nightly and a C++ compiler); download the crash artifact from the run
cd fuzz && cargo +nightly fuzz run <target> artifacts/<target>/<crash-file>

# timing
cargo test --release --test timing_leakage -- --ignored --test-threads=1 --nocapture
```

## Findings

Weaknesses this harness found (the first two were fixed before the first release):

1. **Secret-dependent timing in ML-KEM decapsulation** (timing job,
   `decaps_zero_vs_random_ciphertext`). Welch's t was about 94; dudect treats anything above 4.5
   as a leak. Causes: `%` by a run-time modulus (a hardware divide) on secret coefficients in the
   NTT and `Polynomial`, and a branch on every bit of the decrypted message m′. Fixed with a
   branch-free Barrett reduction (`src/common/reduce.rs`) and branch-free bit packing; t is now
   about 1–3.
2. **Malformed ML-DSA private keys were accepted** (differential job, `dsa_sk`). Keys with s1/s2
   coefficients outside [-η, η] were accepted by `dsa::PrivateKey::new`, and every `sign` then
   failed. The constructor now validates the encoding.
3. **Secret-dependent branch in ML-KEM decapsulation** (`tests/ctgrind.rs`, in 1.0.1). The optimizer
   had turned the masked choice between the shared secret and the implicit-rejection value back
   into a branch. The t-tests did not see it. The condition now passes through `black_box`.
4. **Secret-dependent branch in ML-DSA-44 signing at `opt-level = 1`** (`tests/ctgrind.rs`). LLVM had
   turned a sign mask in `decompose_coefficient` into a branch. Arithmetic replaced the mask, and CI
   now checks levels 1, 2, 3 and s.

In 1.0.0, four of the six fuzz targets (`kem_decaps`, `kem_dk`, `dsa_pk`, `dsa_sk`) never got past
the input-length check, so their passing results meant nothing. Once fixed, `kem_dk` immediately
found that out-of-range ML-KEM private keys were accepted and then failed on every use.
