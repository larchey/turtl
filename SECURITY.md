# Security Policy

## Reporting a vulnerability

Report security issues privately through GitHub's
[security advisory form](https://github.com/larchey/turtl/security/advisories/new), not in a
public issue. Include the affected version, a description, and a reproducer if you have one.

## Supported versions

| Version | Supported |
|---------|-----------|
| 3.x     | Yes       |
| < 3     | No        |

## Assurance

### Conformance

turtl is checked against the `fips203`, `fips204` and `fips205` reference implementations
(dev-dependencies) for every parameter set:

- **Known-answer tests** (`tests/keygen_kat.rs`, `tests/det_kat.rs`): key generation from seeds,
  deterministic encapsulation and deterministic signing reproduce the reference byte for byte.
- **NIST ACVP vectors** (`tests/acvp.rs`): key generation, encapsulation, decapsulation, key
  checks, signing and verification, including HashML-DSA and HashSLH-DSA with all four supported hash
  functions, and ML-DSA signing (deterministic and hedged) and verification with external mu.
  That file is a subset that runs offline with every `cargo test`. CI also runs every case of
  NIST's ACVP server files for ML-KEM, ML-DSA and SLH-DSA (`tests/acvp_server.rs`, both file
  revisions, at a pinned commit) on every change: of 4,926 cases, 3,042 give NIST's output or
  verdict, 315 are refused as they must be (a pre-hash weaker than the set), and the test names the
  1,569 that turtl's API cannot express: SLH-DSA's internal interface, 224-bit pre-hashes, and the
  SP 800-230 sets for at most 2^24 signatures. ML-DSA's internal interface runs through external mu.
- **SLH-DSA** (`tests/slh_dsa.rs`): the same signatures as the reference, each verifies the
  other's, both agree on damaged ones, and every hash value of a signature is checked.
- **Project Wycheproof vectors** (`tests/wycheproof.rs`): edge cases and known attack inputs, such as
  malformed hints, norm violations and long rejection loops. Cases with given signing randomness
  run through `dsa::sign_with_rng`, and the 69 cases that give only an external mu through
  `dsa::sign_mu`.
- **P-256 and P-384** (`tests/ecdh.rs`, `tests/wycheproof.rs`): NIST's CAVP ECC CDH vectors;
  Wycheproof's 2,804 secp256r1 and secp384r1 ECDH cases, among them invalid-curve points and edge
  cases of the doubling and addition formulas; and agreement with RustCrypto's independent `p256`
  and `p384` crates on public keys,
  shared secrets and which encodings are accepted, for random keys and some 800 edge-case scalars.
  The field arithmetic is checked against arbitrary-precision arithmetic on values at carry
  boundaries.
- **ECDSA P-384** (`tests/ecdsa.rs`, `src/ecc/ecdsa.rs`, `tests/wycheproof.rs`, `tests/openssl.rs`):
  RFC 6979's P-384 SHA-384 vectors, nonce included; NIST's CAVP FIPS 186-4 vectors for P-384 with
  SHA-384 (key pairs, public key validation, signing with the given nonce, and verification); all
  784 of Wycheproof's ECDSA P-384 SHA-384 cases, DER and r ‖ s; byte-for-byte agreement with
  RustCrypto's `p384` on deterministic signatures, and each accepting the other's hedged ones; and
  OpenSSL 3.5, which verifies turtl's signatures and whose signatures turtl verifies.
- **SSH `ssh-mldsa87-p384`** (`tests/ssh.rs`, `tests/data/ssh/`): stock OpenSSH 10.7p2 wrote the
  key and a signature and certificate that turtl verifies; it verified turtl's signatures and
  accepted an `sshd` login with a certificate turtl signed, and refused each of them damaged in
  either half. It also accepted a login with a certificate that forces a command, and trusted a
  server by its turtl host certificate. The tests check that turtl still makes those files byte for
  byte, and that they equal what the tests build by hand from PROTOCOL.certkeys and
  PROTOCOL.sshsig.
- **OpenSSH key files** (`tests/ssh_keyfile.rs`, `src/ssh/bcrypt.rs`): bcrypt_pbkdf agrees with
  OpenSSH 10.7p2's own `bcrypt_pbkdf.c` on nine vectors (the first also the published
  `bcrypt.kdf` one), and the Blowfish constants, computed from pi, with its `blowfish.c`. turtl
  reads the files `ssh-keygen` encrypted with `aes256-ctr` (its default, 32 rounds),
  `aes256-gcm@openssh.com` and `chacha20-poly1305@openssh.com`, and refuses a wrong passphrase;
  its unencrypted file is `ssh-keygen`'s byte for byte but for the random check value. Stock
  `ssh-keygen` reads turtl's unencrypted and encrypted files, refuses the encrypted one under a
  wrong passphrase, changes and removes its passphrase, and signs with it.
- **Composite ML-DSA** (`tests/composite.rs`, `composite` feature): the RFC 10073 test vectors
  for both P-384 algorithms (raw and PKCS #8 keys written back byte for byte, signatures with and
  without a context, and each self-signed certificate verified over its TBSCertificate), refused
  when changed; turtl's own signatures verify part by part in `fips204` and RustCrypto's `p384`,
  over an M' built from the RFC's text. The RFC authors' Python code also accepted turtl's keys
  and signatures when the feature was added.
- **Composite ML-KEM** (`tests/composite_kem.rs`, `composite-kem` feature): the
  draft-ietf-lamps-pq-composite-kem-24 test vectors for both P-384 algorithms (decapsulation to
  the draft's secret; raw and PKCS #8 keys written back byte for byte; the certificate's SPKI) and
  the authors' worked combiner example; turtl's ciphertexts decapsulate part by part in `fips203`
  and RustCrypto's `p384`, combined with the `sha3` crate, to turtl's secret. The draft authors'
  Python code and turtl also each decapsulated the other's ciphertexts when the feature was added.
- **X25519** (`tests/ecdh.rs`, `tests/wycheproof.rs`): RFC 7748's vectors, the iterated one to a
  million steps included; all 518 of Wycheproof's X25519 cases, checked exactly (the "acceptable"
  twist, low-order and non-canonical cases too); and agreement with `x25519-dalek` on random inputs
  and on edge-case scalars and u-coordinates (around p and 2^255, the points of small order). X-Wing
  also passes its draft's vectors on top of it.
- **ChaCha20-Poly1305 and XChaCha20-Poly1305** (`src/aead.rs`, `tests/aead.rs`,
  `tests/wycheproof.rs`): every vector of RFC 8439's Appendix A (block function, encryption,
  Poly1305 with its edge cases, key generation, AEAD) and the XChaCha draft's; Wycheproof's 622
  cases with 12- and 24-byte nonces, among them changed tags and edge-case Poly1305 keys and sums;
  and RustCrypto's `chacha20poly1305` on lengths around every block boundary.
- **AES-256-GCM** (`src/aead/`, `tests/aes_gcm.rs`, `tests/wycheproof.rs`): FIPS 197's AES-256
  vector and key expansion; the S-box circuit against the S-box's definition for all 256 bytes;
  GHASH against SP 800-38D's bit-by-bit multiplication; NIST's 750 CAVP GCM cases for AES-256 with
  a 96-bit IV and a 128-bit tag, 191 of which must be refused; Wycheproof's 66 such cases; and
  RustCrypto's `aes-gcm` on lengths around every block boundary.
- **HMAC and HKDF** (`tests/kdf.rs`, `tests/wycheproof.rs`): RFC 4231's seven cases and RFC
  5869's three SHA-256 cases (the SHA-1 ones are left out: turtl has no SHA-1); all 774 of
  Wycheproof's HMAC and HKDF cases for SHA-256, SHA-384 and SHA-512, changed and truncated tags and
  the largest outputs among them; and RustCrypto's `hmac` and `hkdf` on keys around both block
  sizes.
- **PBKDF2 and encrypted private keys** (`src/kdf.rs`, `src/pkcs8/encrypted.rs`,
  `tests/pkcs8_encrypted.rs`, `tests/wycheproof.rs`): RFC 7914's PBKDF2-HMAC-SHA256 vectors and
  Wycheproof's 176 PBKDF2 cases for SHA-256, SHA-384 and SHA-512; Wycheproof's 252 PBES2 cases with
  AES-256, each written as an EncryptedPrivateKeyInfo by the test, and its 72 AES-256-CBC cases,
  48 of them bad padding to be refused; the inverse S-box circuit for all 256 bytes and FIPS 197's
  decryption vector; OpenSSL 3.5's encrypted files, read with SHA-256, SHA-384 and SHA-512 and
  refused with SHA-1, AES-128, scrypt and PBES1, and a file turtl wrote that OpenSSL decrypts to
  the same key; and RustCrypto's `pkcs8`, which writes the same bytes for the same salt and IV.
  Every one-bit change to the header and last block, and every truncation, is refused.
- **HPKE** (`src/hpke.rs`, `tests/hpke.rs`): draft-ietf-hpke-pq-05's test vectors (DeriveKeyPair
  and `enc` for its six ML-KEM and X-Wing vectors; the contexts, all ten messages and the exports
  for its ML-KEM-1024/HKDF-SHA384/AES-256-GCM and X-Wing/HKDF-SHA256/ChaCha20-Poly1305 vectors);
  RFC 9180's 24 base-mode vectors for HKDF-SHA256 and -SHA512 with AES-256-GCM, ChaCha20-Poly1305
  and export only, from the shared secret on, message 256 included; round trips of every suite;
  and refusals (messages out of order, changed `info`, `enc` or key, wrong sizes, a public key
  that fails FIPS 203's modulus check).
- **RFC 10024 hybrids** (`tests/hybrid.rs`, `interop/`): in both roles against independent
  implementations (`fips203`, `x25519-dalek`, RustCrypto's `p256` and `p384`), with the wire layout
  written out from the RFC; every required check (ML-KEM key check, point validation, all-zero
  X25519, lengths); and full TLS 1.3 handshakes between rustls running turtl's key exchange and
  Go's `crypto/tls`, turtl as client and as server, for all three groups. A planted byte-order bug
  makes the handshake test fail.
- **LMS and HSS verification** (`tests/lms.rs`): RFC 8554's two test cases and the four of
  draft-fluhrer-lms-more-parm-sets (SHA-256, SHA-256/192, SHAKE256/256, SHAKE256/192), every NIST
  ACVP LMS verification case and valid signatures from its signing cases, and 86 keys and
  signatures made with hsslms, an independent Python implementation, covering every SHA-256 and
  SHA-256/192 one-time width, one to three levels, and damaged signatures. Each valid signature
  is also damaged throughout, lengthened and shortened, and must fail. The `lms` fuzz target
  edits genuine keys, messages and signatures. The SHAKE sets have only the draft's valid
  vectors as an outside check.
- **Interoperability** (`tests/fips_interop.rs`): each implementation encapsulates to and
  verifies signatures from the other, including SHAKE128 HashML-DSA.
- **OpenSSL 3.5** (`tests/openssl.rs`, data from `tests/data/openssl/make.sh`): turtl reads
  OpenSSL's PEM keys for ML-DSA-44/65/87, ML-KEM-512/768/1024 and three SLH-DSA sets, in the seed,
  expanded and combined forms, and writes the same PKCS #8 bytes; verifies OpenSSL's deterministic
  and hedged signatures, with and without a context; produces the same deterministic signatures
  byte for byte; and decapsulates OpenSSL's ML-KEM ciphertexts to the same secret. It reads
  OpenSSL's P-384 keys, with and without the public point, and writes the same bytes; refuses a
  P-256 key, explicit curve parameters and keys whose parts disagree; and OpenSSL checked a key
  turtl generated and derived the same public key.
- **Hashes** (`tests/hash_vectors.rs`): turtl's own SHA-256, SHA-384, SHA-512, SHA-512/256,
  SHA3-256/384/512 and SHAKE128/256 pass every NIST CAVP short-message, long-message, Monte Carlo
  and variable-output vector for them, and match the RustCrypto `sha2` and `sha3` crates
  (dev-dependencies) for every length up to 400 bytes fed in pieces of every awkward size, and
  for cSHAKE256 with assorted names and customizations.
- **Key encodings** (`tests/pkcs8.rs`, `pkcs8` feature): the RFC 9935, 9881 and 9909 example
  keys are read in every form and written back byte for byte. The RustCrypto `pkcs8` crate
  (dev-dependency) reads every document turtl writes as the same structure, and writes the same
  PEM byte for byte. The `pkcs8` fuzz target checks that it also reads whatever turtl accepts,
  and that RustCrypto's `p384` reads the same scalar and point from any P-384 key turtl accepts.
- **Adversarial differential testing** (`tests/adversarial.rs`, `fuzz/`): attacker-controlled
  ciphertexts, keys and signatures must get the same result from turtl as from the reference.
  See [ADVERSARIAL.md](ADVERSARIAL.md).

### Dependencies

Runtime dependencies are `rand_core` (generator traits), `getrandom` (the OS generator, with
the default `std` feature) and `zeroize`. The `pkcs8` feature's DER and PEM are turtl's own
code and add no dependency. CI runs `cargo audit` against the RustSec advisory database on
every change and daily, and checks packaging with `--locked`.

### Releases

The release process in [RELEASING.md](RELEASING.md) signs each release folder with ML-DSA-87 and
lists every dependency crate, with its Cargo.lock hash, in a CycloneDX SBOM. `release/verify.sh`
checks a folder offline against a key fingerprint published apart from it. CI tests the process on
every change with a throwaway key, including twelve kinds of tampering it must refuse. No release
has been signed with it yet.

### Input validation

- `kem::PublicKey::new`: length and the FIPS 203 §7.2 modulus check.
- `kem::PrivateKey::new`: length, coefficient range and the FIPS 203 §7.3 hash check.
- `dsa::PrivateKey::new`: length and s1/s2 coefficients within [-η, η].
- `slh_dsa::PrivateKey::new`: length only. `slh_dsa::sign` returns an error if the key is damaged.
- `KeyPair::from_keys`: the public key must belong to the private key, which must be consistent.
- PKCS #8 import (`pkcs8` feature): strict DER (definite, minimal lengths; nothing after the end;
  version 1 without a publicKey, or 2 with one) or strict PEM (RFC 7468 wrapping, canonical
  base64). Parameters must be absent and the algorithm must match. Each
  private key form must have the exact length. An expanded key goes through the checks of
  `PrivateKey::new` and `KeyPair::from_keys`. When the seed and the expanded key are both present,
  the expanded key must be the one the seed gives (a constant-time comparison). A publicKey field
  must match. SubjectPublicKeyInfo import runs the checks of `PublicKey::new`.
- `ecdh::p256::PublicKey::from_sec1_bytes` and the same for P-384: full public key validation (SP 800-56A §5.6.2.3.3): an
  uncompressed or compressed SEC 1 encoding, both coordinates below p, on the curve, and not the
  identity. With cofactor 1 this also rules out small-subgroup points.
- `ecdh::p256::SecretKey::from_bytes` and the same for P-384: exactly 32 or 48 bytes, with
  1 ≤ d < n.
- `ecdsa::p384::VerifyingKey::from_sec1_bytes`: the same validation as ECDH's.
  `VerifyingKey::verify` returns `false` for r or s outside [1, n − 1], and
  `Signature::from_der` accepts only strict DER (minimal lengths and integers, no trailing data).
- `ssh::mldsa87_p384`: public key blobs and lines must hold exactly a 2592-byte ML-DSA-87 key
  and a valid uncompressed P-384 point, with no trailing data; signature blobs exactly a 4627-byte
  ML-DSA-87 signature and r and s as minimal positive `mpint`s. Private key files must be
  `openssh-key-v1` with one key, correct padding and matching check words, and their public key
  must match the private key. `from_openssh` reads only unencrypted files and
  `from_openssh_encrypted` only encrypted ones. An encrypted file must use bcrypt_pbkdf with a
  salt of 1 to 1024 bytes and 1 to `ssh::MAX_ROUNDS` (1024) rounds, so that a file from elsewhere
  cannot stall the reader (OpenSSH allows 2^20), and `aes256-ctr`, `aes256-gcm@openssh.com` or
  `chacha20-poly1305@openssh.com`, with nothing after the tag; anything else gives
  `Error::InvalidParameterSet`. A wrong passphrase gives `Error::InvalidPrivateKey`: the AEAD
  ciphers' tag is checked before decrypting, and `aes256-ctr`'s check words after.
- `hybrid::PublicKey::new` (a client's key share): exact length, the ML-KEM check of FIPS 203
  §7.2, and full validation of a P-256 or P-384 point, which must be uncompressed.
  `hybrid::decapsulate` validates the server's point the same way (`Error::InvalidCiphertext`),
  and both sides refuse an all-zero X25519 result, as RFC 10024 §4 requires.
- `ecdh::x25519`: keys must be 32 bytes; every 32-byte string is a key, as RFC 7748 requires.
  `diffie_hellman` refuses an all-zero result (a peer key of small order) with
  `Error::InvalidPublicKey`, the check RFC 8446 §7.4.2 makes mandatory. X-Wing leaves this check
  out, as its draft says to.
- `dsa::verify` / `hash_verify` return `Ok(false)` for any malformed or invalid signature.
- A failing random number generator returns `Error::RandomnessError`, and so does hedged signing
  through `sign` or `hash_sign` without the `getrandom` feature: it never falls back to
  deterministic signing.
- Context strings longer than 255 bytes are rejected with `Error::ContextTooLong`.

### Side channels

- Modular reduction on secret data is a branch-free Barrett or Montgomery reduction
  (`common/reduce.rs`). There is no hardware divide on secrets.
- Branch-free on secret data: the NTT, polynomial arithmetic, ML-KEM Compress and message
  encoding, implicit-rejection selection, ML-DSA `Decompose`, `Power2Round`, `MakeHint` and
  infinity norms, and ChaCha20 and Poly1305 (additions, rotations, XORs and 32x32-bit
  multiplications; Poly1305's final reduction selects with a mask), and AES-256-GCM: AES is
  bitsliced (BearSSL's `aes_ct64` layout, the Boyar–Peralta S-box circuit, no tables), and GHASH
  multiplies with 64-bit integer products on operands with every fourth bit kept, masking the
  carries away. AES decryption for encrypted keys uses the same circuit for the inverse S-box, and
  the CBC padding is checked with masks, only whether it is valid being made public. This relies
  on 64-bit multiplication taking constant time, as it does on the x86-64 and 64-bit ARM cores CI
  runs on.
- P-256, P-384 and X25519 share one field implementation (`src/ecc/`), generic over the field
  size. X25519 is the RFC 7748 Montgomery ladder, with masked swaps. Field arithmetic is branch-free Montgomery arithmetic on 64-bit limbs; carries and
  borrows become masks. Scalar multiplication is a fixed 4-bit window with the complete
  Renes–Costello–Batina formulas, so there are no special cases, and each table entry is read by
  scanning all sixteen under a mask. Inversion and square roots use fixed public exponents.
- **bcrypt_pbkdf is not constant time in the passphrase.** OpenSSH's key files derive their key
  with it, and Blowfish indexes its S-boxes with key bytes, here from a SHA-512 of the
  passphrase, so cache timing can reveal something about the passphrase to code on the same
  machine while a key file is read or written. This is so in every implementation of the format;
  use an unencrypted file on trusted storage, or PKCS #8 (`pkcs8-encryption`, constant time),
  where that matters. The AES and ChaCha20-Poly1305 that decrypt the file, and the key once read,
  are constant time as above; the SSH key file code is not yet in the Valgrind check.
- `tests/timing_leakage.rs` runs dudect-style Welch t-tests on ML-KEM decapsulation (valid vs.
  invalid ciphertext, fixed vs. random ciphertext, different secrets under one public key) and on
  `ct_eq`, with a deliberately leaky
  control that the harness must detect. The nightly adversarial workflow runs them on x86-64 and
  on 64-bit ARM. They also cover ML-DSA-65 and ML-DSA-87: loading a private key, and signing with
  different secrets.
- `tests/ctgrind.rs` runs key generation, key loading, encapsulation and decapsulation under Valgrind with the secrets
  marked as undefined, and the same for ML-DSA (signing a message and signing external mu) and SLH-DSA, X-Wing, the three RFC 10024 hybrids (with every secret drawn from a generator whose output is
  marked), P-256, P-384 and X25519 public keys and ECDH, PKCS #8 key
  import, ChaCha20-Poly1305, XChaCha20-Poly1305 and AES-256-GCM with the key and the plaintext
  marked (encrypting, decrypting, and refusing a changed message), HMAC and HKDF with the keys
  and the input keying material marked (short and long keys, `verify_hmac`, and outputs of several
  blocks), encrypted private keys with the password, the key, the salt and the IV marked (writing,
  reading, and refusing a wrong password), and a whole HPKE exchange for each KEM with the key
  material, the encapsulation randomness and the plaintext marked. CI fails if the compiled code
  has a branch or a
  memory index that depends on them, on x86-64 at four optimization levels and on 64-bit ARM at two.
  Values that the algorithms reveal are marked in the source with `declassify`.

### Memory hygiene

- Private keys, shared secrets, keygen seeds, expanded seeds (`σ`, `K`, `ρ'`), the decrypted
  message, sampling buffers and every `Polynomial` are zeroized on drop.
- `tests/heap_hygiene.rs` scans every heap block as it is freed and fails if it still holds a
  private key, seed, message or shared secret.
- Secret types print `<redacted>` under `Debug`; `SharedSecret` equality is constant-time.
- `#![forbid(unsafe_code)]`.

## Limitations

- **No independent audit yet.** turtl has been cross-checked against reference implementations
  and adversarially tested, but not reviewed by a third-party cryptographer. Systems with a
  formal assurance requirement should wait for, or commission, an audit.
- **Timing evidence, not proof.** Wall-clock t-tests and code review show no secret-dependent
  timing in the paths above. There is no formal verification and no power/EM countermeasures
  (masking, shuffling); turtl is not intended for devices exposed to physical attackers.
- **The Valgrind check covers x86-64 and 64-bit ARM.** Other compilers, flags and targets may
  generate different code. It sees branches and memory indices, not instructions whose duration
  depends on their operands.
- **ML-DSA signing leaks its iteration count**, as the FIPS 204 algorithm and its reference
  implementation do. Rejection sampling (`ExpandS`, `SampleInBall`) runs a data-dependent number
  of times on hash outputs.
- **Zeroization covers the heap, not everything.** Values moved by the compiler can leave copies on
  the stack or in registers. The Keccak and SHA-2 states are wiped, but the SHA-3 library's input
  and output buffers are not.
- **Pre-hash strength is enforced, not chosen.** FIPS 204 and FIPS 205 ask for a pre-hash with at
  least the parameter set's λ bits of collision strength. turtl refuses a weaker one, signing and
  verifying, with `Error::HashTooWeak`, and leaves out the 112-bit SHA-224, SHA-512/224 and
  SHA3-224 altogether. A signature another implementation made with SHA3-256 under ML-DSA-65, for
  example, does not verify in turtl. `HashFunction`'s documentation has the table.
- **LMS and HSS are verify-only.** turtl does not sign with them: an LMS key must never sign
  twice with one one-time key, which needs state that survives crashes, restores and copies.
  That belongs in the signer, typically an HSM.
- **Self-tests are not validation.** `self_test::run` and `pairwise_check` do what a FIPS
  140-3 module's self-tests do, for applications that need them, but turtl has no CMVP
  certificate and these are not evidence of one. `generate` does not run `pairwise_check`
  itself; call it where a computation fault must not go unnoticed.
- **Needs `alloc`.** The crate is `no_std` but allocates; without the `std` feature there is no OS
  generator, and the `*_with_rng` functions take one.
- Byte buffers returned to the caller (for example the copies the caller makes of
  `PrivateKey::as_bytes`) are the caller's responsibility to zeroize. `SharedSecret::derive_key` returns
  its key in a `Zeroizing` wrapper.
