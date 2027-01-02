# TURTL Implementation Notes

Where each part of [FIPS 203](https://doi.org/10.6028/NIST.FIPS.203) (ML-KEM),
[FIPS 204](https://doi.org/10.6028/NIST.FIPS.204) (ML-DSA) and
[FIPS 205](https://doi.org/10.6028/NIST.FIPS.205) (SLH-DSA) lives in the code. For what is and isn't
verified, see [SECURITY.md](../SECURITY.md).

## ML-KEM (FIPS 203)

| Spec                                   | Code                                                   |
|----------------------------------------|--------------------------------------------------------|
| ML-KEM.KeyGen_internal (Alg. 16)       | `kem/internal/mod.rs::ml_kem_keygen_internal`          |
| ML-KEM.Encaps_internal (Alg. 17)       | `kem/internal/mod.rs::ml_kem_encaps_internal`          |
| ML-KEM.Decaps_internal (Alg. 18)       | `kem/internal/mod.rs::ml_kem_decaps_internal`          |
| K-PKE.KeyGen / Encrypt / Decrypt       | `kem/internal/k_pke.rs`                                |
| SampleNTT, SamplePolyCBD               | `k_pke.rs::reject_sample_ntt`, `sample_cbd`            |
| ByteEncode/Decode, Compress/Decompress | `k_pke.rs`                                             |
| Input checks (§7.2, §7.3)              | `kem::PublicKey::new`, `kem::PrivateKey::new`          |
| NTT, base-case multiply (q = 3329)     | `common/ntt.rs` (`NTTType::MLKEM`)                     |

Decapsulation selects between `K'` and the implicit-rejection key `K̄` with
`security::constant_time` (no branch on the re-encryption comparison).

`SharedSecret::derive_key` is the KMAC256 key derivation function of NIST
SP 800-108r1 (§4.4) with the shared secret as key; it is not part of FIPS 203.

## ML-DSA (FIPS 204)

| Spec                                   | Code                                                   |
|----------------------------------------|--------------------------------------------------------|
| ML-DSA.KeyGen_internal (Alg. 6)        | `dsa/internal/mod.rs::ml_dsa_keygen_internal`          |
| ML-DSA.Sign_internal (Alg. 7)          | `dsa/internal/mod.rs::ml_dsa_sign_internal`            |
| ML-DSA.Verify_internal (Alg. 8)        | `dsa/internal/mod.rs::ml_dsa_verify_internal`          |
| HashML-DSA message framing (Alg. 4/5)  | `dsa/internal/mod.rs::prehash_message`                 |
| ExpandA / ExpandS / ExpandMask         | `expand_a`, `expand_s`, `expand_mask`                  |
| SampleInBall (Alg. 29)                 | `sample_in_ball`                                       |
| Power2Round, Decompose, Make/UseHint   | same file                                              |
| NTT, pointwise multiply (q = 8380417)  | `common/ntt.rs` (`NTTType::MLDSA`)                     |

Pure signing builds `M' = 0 || |ctx| || ctx || M` in `dsa/sign.rs` / `dsa/verify.rs`.

External mu (Section 6.2): `dsa/mu.rs` computes `mu = SHAKE256(tr || M', 64)`, with
`tr = SHAKE256(pk, 64)`, over a message fed in pieces (`MuHasher`). `sign_mu` and `verify_mu` pass
it to the internal algorithms as `Message::Mu`, which then skip their own mu step; every other
caller passes `Message::Encoded`, the pieces of `M'`.

## SLH-DSA (FIPS 205)

| Spec                                   | Code                                                   |
|----------------------------------------|--------------------------------------------------------|
| Parameter sets (Table 2)               | `slh_dsa/params.rs`                                    |
| Addresses (§4.2)                       | `slh_dsa/internal.rs::Address`                         |
| KeyGen_internal (Alg. 18)              | `public_root`, `KeyPair::from_seeds`                   |
| Sign_internal (Alg. 19)                | `sign`                                                 |
| Verify_internal (Alg. 20)              | `verify`                                               |
| WOTS+ (Alg. 5 to 8)                    | `chain`, `wots_*`                                      |
| XMSS, hypertree (Alg. 9 to 13)         | `xmss_tree`, `hypertree_sign`, `hypertree_root`        |
| FORS (Alg. 14 to 17)                   | `fors_sign`, `fors_public_key_from_signature`          |
| SHAKE hash functions (§11.1)           | `Scheme::hash`, `Scheme::select`, `shake`              |
| SHA-2 hash functions (§11.2)           | `Scheme::hash`, `Scheme::select`, `common::sha2::{mgf1, hmac}` |
| Compressed address ADRSc (§11.2)       | `Address::compressed`                                  |

`tree` computes a tree's root and authentication path in one pass, where the specification computes
every node of the path separately. `sign` compares the root of the top tree with PK.root, which
FIPS 205 does not require: it catches damaged keys, not computation errors in lower layers.

For the SHA-2 sets, PK.seed padded to a full block is absorbed once into a SHA-256 and a SHA-512
state (`Sha2Prefix`), and every F, H and T call clones the state it needs. F and PRF always use
SHA-256; H, T, H_msg and PRF_msg use SHA-512 at security categories 3 and 5.

## X-Wing (draft-connolly-cfrg-xwing-kem-11)

| Draft                                  | Code                                                   |
|----------------------------------------|--------------------------------------------------------|
| expandDecapsulationKey                 | `xwing.rs::PrivateKey::expand`                         |
| GenerateKeyPairDerand                  | `KeyPair::from_seed`                                   |
| EncapsulateDerand                      | `encapsulate_deterministic`                            |
| Decapsulate                            | `decapsulate`                                          |
| Combiner                               | `combiner`                                             |

ML-KEM-768 and X25519 are both turtl's own; X25519 is `src/ecc/x25519.rs`. The private key keeps
the ML-KEM and X25519 keys it derives from the seed, so decapsulation does not run key generation
again. The ML-KEM public key check of FIPS 203 §7.2 runs in `PublicKey::new`.

## Hybrid key exchange for TLS 1.3 (RFC 10024)

| RFC 10024                              | Code                                                   |
|----------------------------------------|--------------------------------------------------------|
| §4.1 client share (key_exchange)       | `hybrid.rs::KeyPair`, `PublicKey::new` (validation)    |
| §4.1 server share                      | `encapsulate_with_rng`, `Ciphertext`                   |
| §4.2 validity checks                   | `EcdhPublic::parse`, `kem::PublicKey::new`             |
| §4.3 shared secret, all-zero check     | `EcdhSecret::agree`, `Group::join`                     |
| Share and secret order                 | `Group::ecdh_first`, `split`, `join`                   |

The three groups share one code path; `Group` holds each one's sizes and order. ML-KEM is
`kem`, and the curves are `ecc::{x25519, p256, p384}`. ML-KEM key generation draws from the
generator before the classical key, and encapsulation before the ephemeral classical key.

## Elliptic curves (`src/ecc/`)

| Specification                          | Code                                                   |
|----------------------------------------|--------------------------------------------------------|
| Field arithmetic, all three curves     | `field.rs::Fe` (Montgomery, CIOS), `Modulus`           |
| Square roots (p ≡ 3 mod 4)             | `field.rs::SqrtModulus`, `Fe::sqrt`                    |
| P-256/P-384 point arithmetic           | `point.rs` (Renes–Costello–Batina Alg. 4 and 6)        |
| Scalar multiplication                  | `point.rs::Point::mul` (fixed 4-bit window)            |
| SEC 1 encoding, SP 800-56A validation  | `mod.rs::nist_ecdh!`, `PublicKey::from_sec1_bytes`     |
| FIPS 186-5 A.4.2 key generation        | `SecretKey::generate_with_rng`                         |
| RFC 7748 §5 X25519                     | `x25519.rs::x25519` (Montgomery ladder)                |
| FIPS 186-5 §6.4 ECDSA sign and verify  | `ecdsa.rs::p384` (`SigningKey::sign_inner`, `try_sign`, `VerifyingKey::verify_digest`) |
| RFC 6979 §3.2 deterministic nonce      | `ecdsa.rs::p384::SigningKey::sign_inner` (HMAC-SHA-384) |
| Arithmetic modulo n                    | `ecdsa.rs::p384::Order`, the same `Fe` as the field    |

ECDSA reuses the field code for arithmetic modulo the group order n: `Order` is another `Modulus`,
so multiplication and Fermat inversion (exponent n − 2, public) are the same branch-free Montgomery
code. A 384-bit digest or x-coordinate is below 2n, and the Montgomery conversion reduces it modulo
n. Verification computes u1·G + u2·Q with two constant-time scalar multiplications; it handles
public data only, so speed was not the goal.

## SSH `ssh-mldsa87-p384` (OpenSSH 10.7)

`ssh.rs` follows OpenSSH's `ssh-mldsa-ecdsa.c` (draft-ietf-sshm-composite-sigs-01). Both halves
sign M' = "CompositeAlgorithmSignatures2025" ‖ "COMPSIG-MLDSA87-ECDSA-P384-SHA512" ‖ 0x00 ‖
SHA-512(M): ML-DSA-87 with the label as its context, ECDSA P-384 with SHA-384. The key blob holds
the ML-DSA-87 key and, as a string, the uncompressed point; the signature blob holds the ML-DSA-87
signature and r and s as `mpint`s; the private part of the key file is the 32-byte ML-DSA seed ξ
and the scalar as an `mpint`. ML-DSA signs hedged unless `sign_deterministic` is used; ECDSA is
RFC 6979, with extra randomness in `sign_with_rng`.

The private key file (`ssh/keyfile.rs`) follows `sshkey.c`: the magic, the cipher and KDF names
and options, one public key, then the private section — two equal check words, the key, the
comment, and padding 1, 2, 3, … to the cipher's block size (8 unencrypted, 16 for AES, 8 for
ChaCha20) — encrypted in place, with an AEAD cipher's 16-byte tag after it, outside its length.
bcrypt_pbkdf (`ssh/bcrypt.rs`) is OpenBSD's: SHA-512 of the passphrase, and for each 32-byte
block SHA-512 of the salt and a block counter, fed to bcrypt_hash, a Blowfish keyed in 64 rounds
of the expensive key schedule that encrypts "OxychromaticBlowfishSwatDynamite" 64 times; later
rounds hash the previous output, XOR-ed together, and the blocks are interleaved byte by byte
into the key. The Blowfish constants are the hexadecimal digits of pi, computed and checked
against OpenSSH's table. `aes256-ctr` counts on the whole 16-byte IV as one big-endian number;
`aes256-gcm@openssh.com` uses the 12 bytes after the key as the nonce, with no additional data;
`chacha20-poly1305@openssh.com` at sequence number 0 is ChaCha20 under the first 32 key bytes
with a zero nonce, Poly1305 keyed from block 0 over the ciphertext alone, and the data from
block 1. turtl writes the unencrypted check word from a hash of the public key, and the
encrypted one, like the salt, from the generator.

## PKCS #8 and SubjectPublicKeyInfo (RFC 9935, 9881, 9909)

`pkcs8.rs` holds what the three have in common, with turtl's own DER and PEM: the
SubjectPublicKeyInfo and the OneAsymmetricKey with absent parameters, and the private key CHOICE
of ML-KEM and ML-DSA, told apart by its tag (`[0]` seed, OCTET STRING expandedKey, SEQUENCE both).
Each algorithm's `der_keys.rs` maps its parameter sets to OIDs and turns the CHOICE into a
`KeyPair`.

- The DER reader takes single-byte tags and definite, minimal lengths, and every structure must
  end where its length says. A OneAsymmetricKey is version 1 without a publicKey, or version 2 with one;
  attributes are skipped. The writer computes every length first, so that each secret buffer is
  allocated once at its final size.
- PEM is RFC 7468's strict form: the expected label, lines of 64 characters, LF or CRLF, and
  nothing after the END line but one line break. Base64
  is encoded and decoded with arithmetic, not a table, and the line breaks are found by position,
  so no character of a private key decides a branch or an index. Only the validity of the whole
  document and its padding (which follows from the length) are declassified.

| Form     | ML-KEM                              | ML-DSA                                        |
|----------|-------------------------------------|-----------------------------------------------|
| seed     | `KeyPair::from_seeds(d, z)`         | `KeyPair::from_seed(ξ)`                       |
| expanded | `PrivateKey::new`, `from_keys`      | `PrivateKey::new`, `internal::public_key_of`  |
| both     | seed, then compare (constant time)  | seed, then compare (constant time)            |

`internal::public_key_of` derives t = As1 + s2 once, checks the key's tr and t0 against it, and
returns the public key: the checks of `from_keys` without deriving t twice. SLH-DSA private keys are the raw
SK.seed ‖ SK.prf ‖ PK.seed ‖ PK.root; importing one recomputes PK.root.

## LMS and HSS (RFC 8554, SP 800-208)

Verification only, in `lms.rs`, on turtl's own SHA-256 and SHAKE256.

| Spec                                      | Code                                         |
|-------------------------------------------|----------------------------------------------|
| LM-OTS public key candidate (Alg. 4b)     | `ots_candidate`                              |
| LMS verification (Alg. 6a)                | `LmsKey::verify`                             |
| HSS verification (Alg. 6b)                | `verify_hss`, `signed_key_parts`             |
| Parameter sets (RFC 8554 §4.1, §5.1; SP 800-208 §4) | `LmOtsType`, `LmsType`             |

All 16 LM-OTS and 20 LMS types are supported: SHA-256, SHA-256/192, SHAKE256/256 and
SHAKE256/192, tree heights 5 to 25. An LMS key and its one-time keys must share the hash and
output length, as SP 800-208 requires. Every input is public, so the code need not be constant
time; it fails rather than panics on any malformed input.

## ChaCha20-Poly1305 and XChaCha20-Poly1305 (RFC 8439, draft-irtf-cfrg-xchacha-03)

| Specification                          | Code                                                   |
|----------------------------------------|--------------------------------------------------------|
| RFC 8439 §2.3 block function           | `aead.rs::chacha20_block`, `rounds`                    |
| §2.4 encryption                        | `chacha20_xor` (counter from 1 in the AEAD)            |
| §2.5 Poly1305                          | `Poly1305` (five 26-bit limbs, as poly1305-donna)      |
| §2.6 one-time key                      | `one_time_key` (block 0)                               |
| §2.8 AEAD                              | `seal`, `open`, `aead_tag`                             |
| xchacha-03 §2.2 HChaCha20, §2.3        | `hchacha20`, `xchacha_subkey`                          |

`open` computes the tag over the ciphertext, compares it with `ct_eq` and decrypts only if it
matches, so a refused buffer is left unchanged. The length check keeps the 32-bit block counter
from wrapping: 2^32 - 1 blocks of 64 bytes at most.

## AES-256-GCM (FIPS 197, NIST SP 800-38D)

| Specification                          | Code                                                   |
|----------------------------------------|--------------------------------------------------------|
| FIPS 197 §5.1 Cipher                   | `aead/aes.rs::Aes256::encrypt4`                        |
| §5.1.1 SubBytes                        | `sbox` (Boyar–Peralta circuit, 64 bytes at once)       |
| §5.1.2 ShiftRows, §5.1.3 MixColumns    | `shift_rows`, `mix_columns` (bitsliced)                |
| §5.2 KeyExpansion                      | `Aes256::new`, `sub_word`                              |
| SP 800-38D §6.3 multiplication, §6.4   | `aead/ghash.rs::Ghash::block`, `bmul64`                |
| §6.5 GCTR                              | `aead.rs::Aes256Gcm::ctr` (counter from 2)             |
| §7.1 GCM-AE, §7.2 GCM-AD               | `Aes256Gcm::encrypt_in_place`, `decrypt_in_place`, `tag` |

The layout is BearSSL's `aes_ct64`: four blocks are spread over eight 64-bit words by `ortho`,
one bit of every byte per word, so the S-box is a fixed sequence of 32 ANDs and 83 XORs and the
round functions are shifts and rotations. The round keys are kept expanded in that layout. Only
96-bit nonces are taken, so `J0` is the nonce followed by the counter 1 and the plaintext starts
at counter 2; the length check keeps that 32-bit counter from wrapping (2^32 - 2 blocks).
`decrypt_in_place` computes the tag over the ciphertext, compares it with `ct_eq` and decrypts
only if it matches.

## HMAC and HKDF (RFC 2104, RFC 5869)

`kdf.rs` runs HMAC and HKDF over `common/sha2.rs`, the SHA-2 that ML-DSA's pre-hash and SLH-DSA's
SHA-2 sets use. `sha2::hmac` hashes a key longer than the block (RFC 2104 Section 2); HKDF-Extract
passes an empty salt as the HMAC key, which HMAC's zero padding makes the same as HashLen zeros,
and HKDF-Expand builds T(1), T(2), ... up to 255 blocks. `verify_hmac` compares with `ct_eq`.

## PBKDF2 and encrypted private keys (RFC 8018, RFC 5958)

| Specification                          | Code                                                   |
|----------------------------------------|--------------------------------------------------------|
| RFC 8018 §5.2 PBKDF2                   | `kdf.rs::pbkdf2`, `pbkdf2_with`                        |
| §6.2 PBES2, §A.4 PBES2-params          | `pkcs8/encrypted.rs::encrypt_with`, `Params::parse`    |
| §A.2 PBKDF2-params                     | `Params::parse` (salt, count, keyLength 32, prf)       |
| §B.2.5 AES-CBC-Pad, §6.1.1 padding     | `cbc_encrypt`, `cbc_decrypt`, `check_padding`          |
| FIPS 197 §5.3 InvCipher                | `aead/aes.rs::Aes256::decrypt4`                        |
| §5.3.2 InvSubBytes                     | `inv_sbox` (affine inverse around the S-box circuit)   |
| §5.3.1 InvShiftRows, §5.3.3 InvMixColumns | `inv_shift_rows`, `inv_mix_columns`                 |
| RFC 5958 §3 EncryptedPrivateKeyInfo    | `pkcs8.rs::encrypt_private_key_der`, `decrypt_private_key_der` |

PBKDF2 keys HMAC once: the inner and outer states after the padded password are computed once and
cloned for each of the count's iterations. The inverse S-box is the forward circuit between two
inverse affine maps, so decryption has no tables either; InvShiftRows and InvMixColumns are the
forward ones applied three times. `cbc_decrypt` decrypts four blocks at a time, then checks the
PKCS #7 padding with masks and makes public only whether it is valid, and its length.

## HPKE (RFC 9180, draft-ietf-hpke-pq-05)

| Specification                                  | Code                                          |
|------------------------------------------------|-----------------------------------------------|
| RFC 9180 §4 LabeledExtract, LabeledExpand       | `hpke.rs::Schedule::labeled_extract`, `labeled_expand` |
| §5.1 KeySchedule (mode_base)                    | `Schedule::key_schedule`                      |
| §5.1.1 SetupBaseS, SetupBaseR                   | `Suite::setup_sender_deterministic`, `setup_receiver` |
| §5.2 ComputeNonce, Seal, Open                   | `Context::nonce`, `seal`, `open`              |
| §5.3 Export                                     | `Context::export`                             |
| hpke-pq §3 DeriveKeyPair, Encap, Decap (ML-KEM) | `Suite::derive_key_pair`, `PrivateKey::expand`; `kem` |
| hpke-pq §4 MLKEM768-X25519                      | `xwing`                                       |
| hpke-hpke §4.4 LabeledDerive with SHAKE256      | `Kem::labeled_derive`                         |

The private key is stored as the seed (`d || z` for ML-KEM), and the key pair is expanded from it
with `kem::KeyPair::from_seeds` when it is used. The sequence number is a `u64`, far below
RFC 9180's limit of 2^96 - 1 for a 12-byte nonce, and the last one is refused rather than wrapped;
a message that fails to open does not advance it.

## Self-tests

`self_test.rs` runs known-answer tests of SHA-256, SHA-512, SHA3-256, SHAKE256, ML-KEM-1024,
ML-DSA-87 and SLH-DSA-SHAKE-128f from fixed seeds, comparing SHA3-256 digests of the outputs with
stored values. turtl does not sign LMS, so its test verifies a stored HSS signature
(SHA-256/192, H5, W8, test case 1 of draft-fluhrer-lms-more-parm-sets) and checks that a damaged
copy, and another message, fail. `KeyPair::pairwise_check` in `kem/keypair.rs`, `dsa/keypair.rs` and
`slh_dsa/mod.rs` encapsulates and decapsulates, or signs and verifies, with the new key.

## Shared

- `common/reduce.rs`: branch-free Barrett and Montgomery reduction, used for all arithmetic on
  secret data.
- `common/packing.rs`: packing and unpacking of fixed-width coefficients.
- `common/poly.rs`: `Polynomial` (256 `i32` coefficients, zeroized on drop).
- `common/keccak.rs`: Keccak-f[1600] and the sponge (FIPS 202): SHA3-256/384/512, SHAKE128/256,
  and cSHAKE256 (SP 800-185) for KMAC. No table lookups or branches depend on the data; the state
  is wiped on drop.
- `common/sha2.rs`: SHA-256, SHA-384, SHA-512 and SHA-512/256 (FIPS 180-4), HMAC (RFC 2104) and
  MGF1 (RFC 8017), for SLH-DSA's SHA-2 sets and the HashML-DSA/HashSLH-DSA pre-hashes. The state,
  the block buffer and the message schedule are wiped.
- `common/hash.rs`: the SHA-3 and SHAKE shapes ML-KEM and ML-DSA use, KMAC256, and incremental
  SHAKE contexts.
- `security/constant_time.rs`: branchless select/move/swap and slice equality.
- `security/declassify.rs`: marks secret-derived values that may be revealed, for `tests/ctgrind.rs`.
