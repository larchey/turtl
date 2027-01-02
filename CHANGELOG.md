# Changelog

All notable changes to this project are documented in this file. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/).

## [Unreleased]

### Added

- `composite_kem`: composite ML-KEM with ECDH P-384 (draft-ietf-lamps-pq-composite-kem-24),
  `id-MLKEM768-ECDH-P384-SHA3-256` and `id-MLKEM1024-ECDH-P384-SHA3-256`, behind the new
  off-by-default `composite-kem` feature (which turns on `ecdh` and `pkcs8`), off by default until
  the draft is published. Keys and ciphertexts in the draft's raw forms, and keys in PKCS #8 and
  SubjectPublicKeyInfo. Checked against the draft's test vectors and its worked combiner example,
  against `fips203`, RustCrypto's `p384` and `sha3` part by part, and by a new fuzz target,
  `composite_kem`, and under Valgrind (reading the key and decapsulating good and tampered
  ciphertexts, with the seed and scalar secret).
- `composite`: composite ML-DSA with ECDSA P-384 (RFC 10073), `id-MLDSA65-ECDSA-P384-SHA512` and
  `id-MLDSA87-ECDSA-P384-SHA512`, behind the new off-by-default `composite` feature (which turns
  on `ecdsa` and `pkcs8`). Keys and signatures in the RFC's raw forms, and keys in PKCS #8 and
  SubjectPublicKeyInfo. Checked against the RFC's test vectors (keys, signatures with and without
  a context, and the self-signed certificates), against `fips204` and RustCrypto's `p384` part by
  part, by a new fuzz target, `composite`, and under Valgrind (reading the key, signing and
  writing PKCS #8, with the seed and scalar secret).
- `ecdsa::p384`: ECDSA on P-384 with SHA-384 (FIPS 186-5), behind the new off-by-default `ecdsa`
  feature, for signing beside ML-DSA-87. Written in turtl on its own P-384 and SHA-384, with no new
  dependency. Deterministic signing (RFC 6979) or signing with extra randomness, constant-time in
  the key and the nonce (checked under Valgrind), DER and r ‖ s encodings, and signing or
  verifying a precomputed digest. Checked against RFC 6979's vectors, NIST's CAVP vectors,
  Wycheproof's 784 cases, RustCrypto's `p384` and OpenSSL 3.5. Not post-quantum safe on its own.
- With `pkcs8` and `ecdsa`, `ecdsa::p384::SigningKey` and `VerifyingKey` read and write PKCS #8
  and SubjectPublicKeyInfo (RFC 5480 and RFC 5915, named curve secp384r1), DER and PEM. turtl
  writes the same bytes as OpenSSL 3.5 for the same key and reads OpenSSL's keys with and without
  the public point. A public point given with a private key must match it; another curve or
  explicit curve parameters give `Error::InvalidParameterSet`.
- `ssh::mldsa87_p384`: OpenSSH's composite ML-DSA-87 and ECDSA P-384 signature
  (`ssh-mldsa87-p384`, OpenSSH 10.7), behind the new off-by-default `ssh` feature: public key
  blobs and `authorized_keys` lines, signing and verifying SSH signature blobs, and reading
  unencrypted OpenSSH private key files. Stock OpenSSH 10.7p2 accepts turtl's signatures and a user
  certificate turtl signed, and turtl verifies OpenSSH's.
- `ssh::certificate`: OpenSSH user and host certificates signed by an `ssh-mldsa87-p384` CA, for a
  key of any type OpenSSH certifies, with principals, validity, critical options and extensions;
  and reading certificates to check their signature. `ssh::sshsig`: `ssh-keygen -Y` signatures,
  signed and verified. Stock OpenSSH 10.7p2 accepts a login with turtl's user certificate, runs
  the command one forces, and trusts a server by turtl's host certificate.
- A signed release process ([RELEASING.md](RELEASING.md)): `release/pack.sh` makes a folder with
  the crate, the source, a CycloneDX 1.6 SBOM, the test log and an ML-DSA-87 signature over their
  SHA-256 sums, made with turtl itself (`release/tool`, outside the published crate); and
  `release/verify.sh` checks one offline, with OpenSSL 3.5 or turtl. `release/selftest.sh` tests it
  on every change with a throwaway key. No release has been signed and no real key exists yet.
- `tests/acvp_server.rs`: every case of NIST's ACVP server files for ML-KEM, ML-DSA and SLH-DSA
  that turtl's API can express, 3,357 of 4,926, now runs in CI on every change (3,042 give NIST's
  output or verdict; 315 are weak pre-hashes that turtl must refuse). The rest are named and
  counted: SLH-DSA's internal interface, 224-bit pre-hashes, and the SP 800-230 sets.
- `aead`: ChaCha20-Poly1305 (RFC 8439) and XChaCha20-Poly1305 (draft-irtf-cfrg-xchacha-03)
  authenticated encryption, behind the new off-by-default `aead` feature, for the data a KEM's
  shared secret protects. Written in turtl with no new dependency: no table lookups and no
  branches on the key, the plaintext or the Poly1305 key, the tag compared in constant time, and
  nothing decrypted unless the tag matches. Checked against RFC 8439's and the draft's vectors,
  Wycheproof's 622 cases for the two (the 18 with other nonce sizes cannot be expressed), and
  RustCrypto's `chacha20poly1305`; under Valgrind; and by a new fuzz target, `aead`. A new error,
  `Error::MessageTooLong`, is returned for a plaintext longer than the cipher's
  `MAX_PLAINTEXT_SIZE`.
- `aead`: AES-256-GCM (NIST SP 800-38D), `aead::Aes256Gcm`, with 12-byte nonces and 16-byte tags,
  for protocols and file formats that call for it. Written in turtl with no new dependency: AES is
  bitsliced, its S-box the Boyar–Peralta circuit rather than a table, and GHASH multiplies with
  masked integer products rather than tables, so neither branches nor indexes memory on the key or
  the data. Only AES-256: a 128-bit key keeps 64 bits against Grover's algorithm. Checked against
  FIPS 197's AES-256 vector, every S-box value, a bit-by-bit GHASH, NIST's 750 CAVP cases for
  AES-256 with a 96-bit IV and a 128-bit tag (191 of which must be refused), Wycheproof's 66 such
  cases and RustCrypto's `aes-gcm`; under Valgrind; and by a new fuzz target, `aes_gcm`.
- `kdf`: HMAC (RFC 2104, FIPS 198-1) and HKDF (RFC 5869, SP 800-56C) with SHA-256, SHA-384 and
  SHA-512, behind the new off-by-default `kdf` feature, to derive keys from a KEM's shared
  secret. `hmac`, `verify_hmac` (constant-time), `hkdf_extract`, `hkdf_expand` and `hkdf`, on
  turtl's own SHA-2, with no new dependency. Checked against RFC 4231's and RFC 5869's vectors,
  all 774 of Wycheproof's HMAC and HKDF cases for the three hashes, and RustCrypto's `hmac` and
  `hkdf`; under Valgrind; and by a new fuzz target, `kdf`. The internal HMAC now hashes a key
  longer than the block, as RFC 2104 says, instead of refusing it.
- `kdf`: PBKDF2 (RFC 8018, SP 800-132) with HMAC-SHA256, -SHA384 and -SHA512, `kdf::pbkdf2`, and
  `kdf::PBKDF2_DEFAULT_ITERATIONS` (600,000, OWASP's figure for SHA-256). Checked against RFC
  7914's vectors, Wycheproof's 176 cases for the three hashes, and a direct reading of the
  definition. A key longer than RFC 8018 allows (2^32 - 1 blocks) gives
  `Error::InvalidParameterSet`.
- `pkcs8-encryption`: password-encrypted private keys, behind the new off-by-default
  `pkcs8-encryption` feature: `EncodePrivateKey::to_encrypted_pkcs8_der` and `_pem`,
  `DecodePrivateKey::from_encrypted_pkcs8_der` and `_pem`, and `pkcs8::encrypt_private_key_der`,
  `decrypt_private_key_der`, `encrypted_private_key_pem` and `encrypted_private_key_der`. The
  format is RFC 5958's EncryptedPrivateKeyInfo under PBES2 (RFC 8018) with PBKDF2-HMAC-SHA-2 and
  AES-256-CBC, as `openssl pkcs8 -topk8 -v2 aes-256-cbc` writes it. turtl writes PBKDF2-HMAC-SHA256
  with a 16-byte random salt, and reads SHA-256, SHA-384 and SHA-512 with a salt of at least 8
  bytes and at most `pkcs8::MAX_ITERATIONS` (10 million) iterations; HMAC-SHA1 is refused with
  `Error::HashTooWeak`, and other ciphers, scrypt and PBES1 with `Error::InvalidParameterSet`.
  AES decryption is added to the bitsliced AES for CBC, with the inverse S-box as a circuit, and
  the padding is checked without branches. Checked against OpenSSL 3.5's files both ways
  (`tests/data/openssl/encrypted/`), RustCrypto's `pkcs8` byte for byte, Wycheproof's 252 PBES2
  cases for AES-256 and 72 AES-256-CBC cases; under Valgrind; and by a new fuzz target,
  `encrypted_pkcs8`.
- `hpke`: HPKE (RFC 9180) base mode with the post-quantum KEMs of draft-ietf-hpke-pq-05
  (ML-KEM-512, ML-KEM-768, ML-KEM-1024, and MLKEM768-X25519 with `xwing`), HKDF-SHA256/384/512 and
  AES-256-GCM, ChaCha20-Poly1305 or export only, behind the new off-by-default `hpke` feature
  (which turns on `aead` and `kdf`). `hpke::Suite` derives and generates key pairs, sets up sender
  and receiver contexts that seal, open and export, and seals or opens a single message. The
  private key is the KEM's seed. `derive_key_pair` refuses an `ikm` shorter than 32 bytes
  (`hpke::MIN_IKM_SIZE`), which would give a key pair anyone can derive. Checked against the
  draft's test vectors (the key pairs and `enc` of all six of its ML-KEM and X-Wing vectors, and
  everything for the two whose suite turtl has), RFC 9180's 24 base-mode vectors for the key
  schedule, round trips of all 36 suites, and refusals; under Valgrind; and by a new fuzz target,
  `hpke`.
- `ssh::mldsa87_p384::SigningKey` writes OpenSSH private key files (`to_openssh`), and with the
  new off-by-default `ssh-encryption` feature (which turns on `ssh` and `aead`) reads and writes
  them encrypted under a passphrase: `from_openssh_encrypted` and `to_openssh_encrypted`.
  bcrypt_pbkdf is written in turtl on its own Blowfish and SHA-512; the file is written with
  `aes256-ctr` and 32 rounds, as `ssh-keygen` does, and read with `aes256-ctr`,
  `aes256-gcm@openssh.com` or `chacha20-poly1305@openssh.com`, at most `ssh::MAX_ROUNDS` (1024)
  rounds. bcrypt_pbkdf is not constant time in the passphrase (SECURITY.md). Checked against
  OpenSSH 10.7p2's own `bcrypt_pbkdf.c`; turtl reads the files `ssh-keygen` encrypted with each
  of the three ciphers, its unencrypted file is byte for byte `ssh-keygen`'s but for the random
  check value, and stock `ssh-keygen` reads turtl's files, refuses a wrong passphrase, changes the
  passphrase and signs with the key (`tests/data/ssh/make.sh check`). A new fuzz target,
  `ssh_keyfile`.
- `lms`: LMS and HSS signature verification (RFC 8554, NIST SP 800-208), for every parameter set:
  SHA-256, SHA-256/192, SHAKE256/256 and SHAKE256/192, tree heights 5 to 25 and one-time widths
  1 to 8, in the HSS format and as single LMS keys. Verify only. Written in turtl on its own
  SHA-256 and SHAKE256, with no new dependency. Checked against RFC 8554's test cases, those of
  draft-fluhrer-lms-more-parm-sets, NIST's ACVP vectors and signatures from hsslms, an independent
  implementation, and by a new fuzz target, `lms`.
- `self_test::run`: known-answer self-tests of SHA-256, SHA-512, SHA3-256, SHAKE256, ML-KEM-1024,
  ML-DSA-87 and SLH-DSA-SHAKE-128f, each through key generation, its main operation and a damaged
  input, and of LMS verification, which must accept a fixed HSS signature and refuse it damaged,
  of the kind FIPS 140-3 asks a module to run at start-up. The expected values come from NIST's
  examples, the `fips203`, `fips204` and `fips205` references, and draft-fluhrer-lms-more-parm-sets
  test case 1 for LMS, and a unit test recomputes or compares them. turtl is not a validated
  module.
- `KeyPair::pairwise_check` in `kem`, `dsa` and `slh_dsa`: the pairwise consistency test FIPS
  140-3 asks for after key generation (encapsulate and decapsulate; sign and verify). ML-KEM's
  `KeyPair::from_keys` runs the same check as before.
- `dsa`: external mu (FIPS 204 Section 6.2). `MuHasher` computes the message representative mu
  over a message fed in pieces, so a large file or stream never has to be in memory, and
  `sign_mu`, `sign_mu_with_rng` and `verify_mu` sign and verify it. The signatures are the ones
  `sign` makes for the whole message. Checked against NIST's ACVP vectors for the internal
  interface with external mu (deterministic and hedged signing, and verification), against the
  `fips204` reference for the whole message, under Valgrind and in the `dsa_verify` fuzz oracle.
- `tests/openssl.rs`: interoperability with OpenSSL 3.5, which hatch uses to sign its bundles.
  turtl reads OpenSSL's ML-DSA, ML-KEM and SLH-DSA keys in every form and writes the same bytes,
  verifies its signatures, matches its deterministic signatures byte for byte, and decapsulates its
  ML-KEM ciphertexts to the same secret.
- README examples for signing a large file with external mu, verifying LMS and HSS signatures,
  and the self-tests, compiled and run as doctests. `docs/IMPLEMENTATION.md` maps LMS, HSS,
  external mu and the self-tests to the code, and `ADVERSARIAL.md` describes the `lms` fuzz target.

### Fixed

- Reading an unencrypted OpenSSH private key file no longer leaves copies of its base64 text, the
  key in the clear, in memory it frees: the buffer is sized before it is filled. The heap hygiene
  test now covers SSH key files.
- The `aead` feature on its own no longer builds AES decryption, which only encrypted PKCS #8
  uses, so it builds without dead-code warnings.

## [3.0.0] - 2026-12-25

### Added

- `ecdh`: classical P-256 and P-384 (secp256r1, secp384r1) key generation, SEC 1 public key
  encoding with full validation, and ECDH, behind the new off-by-default `ecdh` feature. Written in
  turtl, constant-time, with no new dependency. Not post-quantum safe on its own: it is for hybrids
  with ML-KEM and for peers that offer nothing else. Checked against NIST's CAVP vectors,
  Wycheproof's ECDH vectors and RustCrypto's `p256` and `p384`, under Valgrind, and by a new fuzz
  target, `ecdh`.
- `ecdh::x25519`: X25519 (RFC 7748), written in turtl on the same constant-time field arithmetic.
  `diffie_hellman` refuses the all-zero result of a small-order peer key. Checked against RFC
  7748's vectors, all of Wycheproof's X25519 cases and `x25519-dalek`, under Valgrind, by dudect and
  by the `ecdh` fuzz target.
- `hybrid`: the TLS 1.3 hybrid key exchanges of RFC 10024, `X25519MLKEM768`,
  `SecP256r1MLKEM768` and `SecP384r1MLKEM1024`, as a KEM: the client's key share is a
  `PublicKey`, the server's a `Ciphertext`. Every check the RFC requires is an error. Built on
  turtl's own ML-KEM, X25519, P-256 and P-384, with no new dependency, and always available.
  Checked in both roles against `fips203`, `x25519-dalek` and RustCrypto, by real TLS 1.3
  handshakes with Go's `crypto/tls` (the new `interop/` crate, run in CI), under Valgrind, by
  dudect and by a new fuzz target, `hybrid`.

- `tests/hash_vectors.rs`: every NIST CAVP short-message, Monte Carlo and variable-output vector
  for the hashes turtl implements, and differential tests against `sha2` and `sha3`. CI also
  runs the long-message vectors, downloaded at pinned SHA-256 hashes.
- A `hash` fuzz target, and a Valgrind test that hashes secret data with every hash.
- A Valgrind test of writing and reading private keys as PEM, and cross-checks against the
  RustCrypto `pkcs8` crate (now a dev-dependency) in `tests/pkcs8.rs` and the `pkcs8` fuzz
  target.
- An `xwing` fuzz target and adversarial test, which check X-Wing against a reference put
  together from ML-KEM-768 (`fips203`), X25519 (`x25519-dalek`) and SHA-3 (`sha3`).
- README examples for SLH-DSA and X-Wing, compiled and run as doctests.

### Changed

- X-Wing uses turtl's own X25519. `x25519-dalek` is no longer a dependency (only a dev-dependency,
  to check against), so the `xwing` feature adds none. The Valgrind check no longer needs
  `--expensive-definedness-checks`, which was there only for a branch in `curve25519-dalek`; it
  now runs with Valgrind's defaults, clean at every optimization level.
- SHA-2, SHA-3, SHAKE and cSHAKE are turtl's own code: Keccak-f[1600] and the sponge of FIPS 202,
  cSHAKE256 of SP 800-185 (for KMAC), and SHA-256 and the SHA-512 family of FIPS 180-4, with HMAC
  and MGF1 for SLH-DSA. `sha2` and `sha3` are no longer dependencies; they stay as
  dev-dependencies to check against. Every state is wiped on drop. SHAKE is about twice as fast as
  the `sha3` crate here, so the SLH-DSA SHAKE sets and ML-DSA signing take about half the time.
  The SLH-DSA SHA-2 sets are slower than with the `sha2` crate: about 10–25% on a processor without
  SHA instructions, and more on one with them, which the crate used. turtl's SHA-2 is portable
  code, as SHA instructions and SIMD need `unsafe`, which turtl forbids. The SHA-2 sets are still
  about 1.5 times faster than the SHAKE sets.
- Debug builds optimize turtl at level 1 (debug assertions and overflow checks stay on), as
  SLH-DSA's hashing is now part of the crate.
- PKCS #8 and SubjectPublicKeyInfo use turtl's own DER and PEM, so the `pkcs8` feature no longer
  pulls in the `pkcs8`, `der`, `spki`, `const-oid`, `pem-rfc7468` and `base64ct` crates. The API is
  turtl's own, in `turtl::pkcs8`:
  - The traits `EncodePublicKey`, `DecodePublicKey`, `EncodePrivateKey` and `DecodePrivateKey`
    keep their method names. Encoding cannot fail, so it returns the bytes (`Vec<u8>`, or
    `Zeroizing<Vec<u8>>` for private keys) instead of a `Result`, and PEM always has LF line
    endings, without a `LineEnding` argument.
  - `kem::encode_seed_pkcs8` and `dsa::encode_seed_pkcs8` return the DER directly;
    `pkcs8::private_key_pem` turns it into PEM.
  - `ParameterSet::oid` returns the dotted OID as a `&'static str`, and `from_oid` takes one.
  - Errors are turtl's: `Error::InvalidEncoding` (new) for malformed DER or PEM,
    `Error::InvalidParameterSet` for another algorithm, and `Error::InvalidPrivateKey` or
    `Error::InvalidPublicKey` for a key that fails its checks.
  - The `pkcs8` crate is no longer re-exported.
  - PEM must start with its `-----BEGIN` line: a blank or text line before it, which 2.0.3
    accepted, is now refused with `Error::InvalidEncoding`.
- `Error::RandomnessError` documents that it is also what a bounded rejection-sampling loop
  returns if it runs out of attempts.
- `kem::SharedSecret::derive_key` is the SP 800-108r1 KMAC256 key derivation that was
  `kem::shell::Shell::derive_key`.
- `dsa::KeyPair::from_seed` takes the seed as `&[u8; 32]`.
- `Error::InvalidEncoding` covers the internal encoding consistency checks too, and reads
  "malformed encoding". `slh_dsa::KeyPair::from_seeds` returns `Error::InvalidPrivateKey` for a
  seed of the wrong length.

### Removed

- `kem::key_gen` and `dsa::key_gen`, and the free functions `generate` and `generate_with_rng` in
  `kem::keypair` and `dsa::keypair`. `KeyPair::generate` and `KeyPair::generate_with_rng` do the
  same.
- The public modules `kem::encapsulate`, `kem::decapsulate`, `kem::keypair`, `kem::params`,
  `kem::shell`, `dsa::keypair`, `dsa::params`, `dsa::sign`, `dsa::verify` and `dsa::stamp`. Their
  items are in `kem` and `dsa`.
- The FIPS-internal constants on `ParameterSet`: `n`, `q`, `k`, `eta1`, `eta2`, `du` and `dv` for
  ML-KEM; `dimensions`, `q`, `d`, `tau`, `gamma1`, `gamma2`, `eta`, `beta` and `omega` for ML-DSA.
- `kem::PrivateKey::extract_public_key_bytes`; `extract_public_key` gives the public key.
- `dsa::stamp::Stamp` and `kem::shell::Shell`.
- The hidden `security` module and the 19 constant-time helpers the library did not use.
- `Error::EncodingError` and `Error::InvalidParameter`.

## [2.0.3] - 2026-12-21

### Changed

- The crate's author is Charlock LLC.

## [2.0.2] - 2026-12-21

### Changed

- Ready for crates.io: a description that covers SLH-DSA and X-Wing, the `no-std` category, and
  installation instructions that use the crates.io version.
- `authors` lists a name only, with no email address.
- The README now states up front that turtl has not had an independent audit.
- `turtl::security` is hidden from the documentation like `turtl::common`: it is public only for
  the timing and Valgrind tests, and is not a supported API.
- The packaged crate now includes the PKCS #8 and X-Wing tests and their data, so every test that
  ships passes from the package.
- Dependency floors that actually build: `zeroize` 1.8 (1.5 no longer resolved with the other
  dependencies). A new CI job tests with every direct dependency at its lowest allowed version.

## [2.0.1] - 2026-12-21

### Removed

- The deprecated APIs:
  - `kem::KeyPair::from_seed`, which used one seed as both `d` and `z`: use `from_seeds`.
  - `kem::ParameterSet::d`: ML-KEM has no such parameter.
  - The fixed-purpose `kem::shell::Shell` methods (`derive_encryption_key`,
    `derive_authentication_key`, `derive_key_pair` and `derive_key_for_context`): use
    `Shell::derive_key`.

## [2.0.0] - 2026-12-20

### Security

- `dsa::KeyPair::from_keys` compared t0 with an early-exit loop, so how long it took to reject a
  key showed where its t0 first differed from the one derived from s1 and s2. The comparison is
  now constant-time.

### Added

- The six SLH-DSA SHA-2 parameter sets (FIPS 205 §11.2), `SlhDsaSha2_128s` to `SlhDsaSha2_256f`.
  They have the sizes of the matching SHAKE sets and sign about four times faster on processors
  with SHA instructions. This adds `sha2` as a runtime dependency.
- X-Wing, the ML-KEM-768 + X25519 hybrid KEM of draft-connolly-cfrg-xwing-kem-11, in the module
  `xwing` behind the new `xwing` feature, which adds `x25519-dalek`. It passes the draft's test
  vectors and matches X-Wing assembled from the `fips203` reference crate.
- PKCS #8 private keys and SubjectPublicKeyInfo public keys, DER and PEM, for ML-KEM (RFC 9935),
  ML-DSA (RFC 9881) and SLH-DSA (RFC 9909), behind the new `pkcs8` feature, which adds the
  RustCrypto `pkcs8` crate and re-exports it as `turtl::pkcs8`. Keys implement its
  `EncodePrivateKey`, `DecodePrivateKey`, `EncodePublicKey` and `DecodePublicKey` traits. Decoding
  takes all three private key forms (seed, expanded key, both) and checks every one: the seed and
  the expanded key must agree, an expanded key must pass the same checks as `KeyPair::from_keys`,
  and a publicKey field must match. Encoding writes the expanded key; `kem::encode_seed_pkcs8` and
  `dsa::encode_seed_pkcs8` write the seed form. The encodings match the RFCs' examples byte for
  byte, and the RFCs' inconsistent example keys are rejected.
- `no_std` support. The library needs only `alloc`. A new default `std` feature turns on
  `getrandom`, the operating system's random number generator, which `generate`, `key_gen`,
  `encapsulate` and hedged signing use. Without it, these functions take a generator instead:
  `kem::encapsulate_with_rng`, `dsa::sign_with_rng`, `dsa::hash_sign_with_rng`,
  `slh_dsa::sign_with_rng`, `slh_dsa::hash_sign_with_rng`, `xwing::encapsulate_with_rng`, and
  `generate_with_rng` on every `KeyPair`. With the same generator, each gives exactly what the
  `fips203`/`fips204`/`fips205` reference crates give. CI builds turtl for `thumbv7em-none-eabihf`.
- The Wycheproof ML-DSA signing cases with given signing randomness now run, through
  `dsa::sign_with_rng`.
- A fuzz target for PKCS #8 and SubjectPublicKeyInfo decoding (`fuzz/fuzz_targets/pkcs8.rs`), seeded
  with the RFCs' example keys: no panic, and every accepted key must encode and decode unchanged.
- HashML-DSA and HashSLH-DSA are checked byte for byte against the `fips204` and `fips205`
  reference crates for every pre-hash function, which covers each OID and digest length.
- SHA-2 pre-hashes for HashML-DSA and HashSLH-DSA: `HashFunction::SHA2_256`, `SHA2_384`,
  `SHA2_512` and `SHA2_512_256`, and `SHA3_384`. Each matches the `fips204` and `fips205`
  reference crates byte for byte. The 224-bit hashes the standards also name are left out: at 112
  bits of collision strength they suit no parameter set.
- `HashFunction::collision_strength` and `slh_dsa::ParameterSet::lambda`.
- `kem::shell::Shell::derive_key`, the KMAC256 key derivation function of NIST SP 800-108r1
  (§4.4): KMAC256 keyed with the shared secret, over a caller's context, with a caller's label
  as customization string. It returns any length of key, wiped on drop. KMAC256 matches NIST's
  SP 800-185 samples and pycryptodome at every padding boundary.

### Changed

- **Breaking:** the `*_with_rng` functions take a `rand_core` 0.10 `TryCryptoRng` (any `CryptoRng`
  qualifies) in place of a `rand` 0.8 `RngCore + CryptoRng`, matching current RustCrypto crates
  such as `x25519-dalek` 3 and `signature` 3. turtl re-exports the crate as `turtl::rand_core`.
  The `rand` dependency is replaced by `rand_core` 0.10, and the operating system's generator is
  `getrandom` 0.4's `SysRng`.
- **Breaking:** pre-hash signing and verification refuse a hash with less collision strength than
  the parameter set's λ (FIPS 204 §5.4, FIPS 205 §10.2.2), with the new `Error::HashTooWeak`.
  SHA3-256 and SHAKE128 no longer work with ML-DSA-65, ML-DSA-87 or the 192- and 256-bit SLH-DSA
  sets; use SHA-512, SHA3-512 or SHAKE256 there.
- **Breaking:** `HashFunction` is `#[non_exhaustive]`, so more pre-hashes can follow without
  another breaking change. A `match` on it needs a wildcard arm.
- **Breaking:** a build with `default-features = false` now leaves out `generate`, `key_gen` and
  `encapsulate`, and hedged signing in it returns `Error::RandomnessError`: add the `std` or
  `getrandom` feature to keep them, or use the `*_with_rng` functions. `sha3` is used without its
  default features.
- `fuzz/Cargo.lock` was out of date (missing `sha2`), so `cargo audit` checked a stale lockfile. It
  is updated, and CI now fails if it falls behind again.
- The Valgrind check runs with `--expensive-definedness-checks=yes`, which tracks single bits
  exactly. The default approximation reports a branch in `x25519-dalek` that goes the same way for
  every secret.

### Deprecated

- `Shell::derive_encryption_key`, `derive_authentication_key`, `derive_key_pair` and
  `derive_key_for_context` are deprecated. They use an ad hoc SHAKE256(label || secret)
  construction and return keys that are not wiped; their outputs are unchanged.

### Fixed

- The Valgrind check now covers `kem::KeyPair::from_keys` and `dsa::KeyPair::from_keys`, through
  key import. The ML-KEM pairwise check, already a constant-time comparison, marks its outcome as
  public.

## [1.2.0] - 2026-12-20

### Security

- Loading an ML-KEM private key no longer branches on each secret coefficient. The branch went the
  same way for every valid key. The same holds for message decompression in unoptimized builds.
- ML-DSA-44 signing compiled at `opt-level = 1` no longer branches on secret coefficients. Other
  optimization levels were not affected.
- The Keccak state is wiped after use, through the `zeroize` feature of `sha3`.
- ML-DSA signing and verification no longer leave copies of the message in freed memory. They also
  need no extra memory for large messages.

### Changed

- `KeyPair::from_keys` returns an error if the two keys do not belong together, or if the private
  key is damaged, for ML-KEM and ML-DSA.

### Added

- SLH-DSA (FIPS 205) in the new module `slh_dsa`, with the six SHAKE parameter sets, pure and
  pre-hash signing. The SHA-2 sets are not included.
- Adversarial tests and a fuzz target for SLH-DSA: forged signatures, keys, messages and contexts.
- Tests that hedged signing, key generation and encapsulation use fresh randomness, and that
  polynomials and shared secrets are wiped from the heap.
- The Valgrind check now covers ML-DSA, key generation and key loading, at four optimization
  levels and on 64-bit ARM.

### Deprecated

- `kem::ParameterSet::d`: ML-KEM has no such parameter.

### Fixed

- Documentation: verification is not constant-time, there is no protection against fault attacks,
  hedged signing does not hide timing, and SHA3-256 and SHAKE128 are too weak for HashML-DSA with
  ML-DSA-65 and ML-DSA-87. The examples now use SHA3-512.
- The timing tests compared keys stored at different addresses, so cache placement could look like a
  leak. Both classes now use the same memory.

## [1.1.0] - 2026-12-20

### Changed

- Faster: ML-KEM takes about half the time, and ML-DSA about a third. Modular reductions use
  constants known at compile time, sums of products are reduced once, random bytes are read in
  whole blocks, and coefficients are packed by the word instead of by the bit.

### Deprecated

- `kem::KeyPair::from_seed`, which uses one seed as both `d` and `z`. FIPS 203 generates them
  separately, so use `KeyPair::from_seeds` with two independent seeds. To recreate an existing key
  pair, pass its seed to `from_seeds` twice. `dsa::KeyPair::from_seed` is not affected.

### Removed

- The undocumented `qinv` field and `from_montgomery` method of the internal NTT context.

## [1.0.2] - 2026-12-19

### Security

- ML-KEM decapsulation no longer branches on whether the ciphertext was rejected. The optimizer had
  turned the constant-time selection back into a branch. The `security::constant_time` helpers now
  prevent that.
- Range checks on secret coefficients no longer branch on each one, in ML-KEM and ML-DSA.
- ML-DSA key generation no longer uses `%` on secret values, which size-optimized builds could
  compile to a variable-time divide.
- The encoded commitment of rejected ML-DSA signing attempts is wiped.

### Added

- Project Wycheproof vectors, a Valgrind check that ML-KEM has no secret-dependent branches or
  memory accesses, and timing tests for ML-DSA key loading and signing.
- CI on 64-bit ARM, 32-bit x86 and big-endian s390x.

### Fixed

- Dev-dependency advisory RUSTSEC-2026-0682 in `fips204` (tests and fuzzing only): updated to 0.5.1.

## [1.0.1] - 2026-12-10

### Fixed

- Secrets left in freed memory: the ML-KEM private key after key generation, the ML-DSA signing
  key `K` after key generation, loading and signing, and rejected private keys.
- A failing random number generator now returns `Error::RandomnessError`, as documented, instead
  of panicking.
- `kem::PrivateKey::new` rejects keys with out-of-range coefficients. They were accepted before,
  and every `decapsulate` then failed.
- Four of the six fuzz targets (`kem_decaps`, `kem_dk`, `dsa_pk`, `dsa_sk`) never got past the
  input-length check. The 1.0.0 release notes wrongly cited them as verification.
- Dev-dependency advisories in `serde_json` (benchmarks only).

### Added

- NIST ACVP vectors, a scan of freed heap memory for secrets, a same-public-key timing test, and a
  check that every fuzz target reaches the code it is meant to test.
- Daily dependency audit in CI.

## [1.0.0] - 2026-11-25

First release.

### Algorithms

- **ML-KEM (FIPS 203)**: ML-KEM-512/768/1024 key generation, encapsulation and decapsulation,
  with deterministic entry points (`KeyPair::from_seeds`, `encapsulate_deterministic`) for
  known-answer testing, and the FIPS 203 key input checks.
- **ML-DSA (FIPS 204)**: ML-DSA-44/65/87 key generation, signing and verification; pure and
  pre-hash (HashML-DSA with SHA3-256, SHA3-512, SHAKE128, SHAKE256); hedged and deterministic
  signing; context strings up to 255 bytes. Private keys are range-checked on construction.
- Helpers: `kem::shell::Shell` (SHAKE256 key derivation from a shared secret) and
  `dsa::stamp::Stamp` (a signer bound to a key, mode and context).

### Conformance

- Byte-for-byte agreement with the `fips203` / `fips204` reference implementations for key
  generation, deterministic encapsulation and deterministic signing, plus two-way
  interoperability, for every parameter set.

### Security

- Private keys, shared secrets, seeds and intermediate secrets are zeroized on drop; secret
  types print `<redacted>` under `Debug`; shared-secret equality is constant-time.
- Secret-dependent arithmetic is branch-free and division-free (Barrett reduction). ML-KEM
  decapsulation passes dudect-style fixed-vs-random timing tests.
- `#![forbid(unsafe_code)]`.

### Testing

- Known-answer, interoperability, negative and NTT correctness tests.
- Adversarial testing: differential oracles against the reference implementations driven by
  seeded mutations (`tests/adversarial.rs`) and by libFuzzer (`fuzz/`), timing-leakage tests
  (`tests/timing_leakage.rs`), and a nightly workflow. See `ADVERSARIAL.md`.
