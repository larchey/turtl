o/\.

# TURTL: Trusted Uniform Rust Toolkit for Lattice-cryptography

A pure-Rust implementation of NIST's post-quantum standards: **ML-KEM** (FIPS 203),
**ML-DSA** (FIPS 204) and **SLH-DSA** (FIPS 205), and verification of **LMS/HSS** (SP 800-208).

> **turtl has not had an independent security audit.** It is tested against NIST's vectors, the
> reference implementations and continuous fuzzing, but no outside party has reviewed it. Weigh
> that before you rely on it; see [SECURITY.md](SECURITY.md).

[![License: MIT OR Apache-2.0](https://img.shields.io/badge/License-MIT%20OR%20Apache--2.0-blue.svg)](#license)
[![CI](https://github.com/larchey/turtl/actions/workflows/ci.yml/badge.svg)](https://github.com/larchey/turtl/actions/workflows/ci.yml)
[![Adversarial](https://github.com/larchey/turtl/actions/workflows/adversarial.yml/badge.svg)](https://github.com/larchey/turtl/actions/workflows/adversarial.yml)

## Features

- ML-KEM-512 / 768 / 1024, ML-DSA-44 / 65 / 87 and all twelve SLH-DSA sets (SHAKE and SHA-2)
- LMS and HSS signature verification (RFC 8554, NIST SP 800-208), every parameter set: the
  stateful hash-based signatures CNSA 2.0 names for software and firmware signing. Verify only;
  signing needs state the signer must keep
- The TLS 1.3 hybrid key exchanges of RFC 10024, `X25519MLKEM768`, `SecP256r1MLKEM768` and
  `SecP384r1MLKEM1024`, with ML-KEM and all three curves written in turtl; tested with real
  handshakes against Go's `crypto/tls`
- Optional X-Wing hybrid KEM (ML-KEM-768 + X25519, draft-connolly-cfrg-xwing-kem-11) behind the
  `xwing` feature
- Optional classical ECDH on P-256, P-384 and X25519, constant-time and written in turtl, behind the
  `ecdh` feature. **Not post-quantum safe on its own**: it is for hybrids with ML-KEM and for peers
  that offer nothing else
- Optional PKCS #8 and SubjectPublicKeyInfo key encodings (RFC 9935, 9881, 9909), DER and PEM,
  behind the `pkcs8` feature
- Optional ChaCha20-Poly1305 (RFC 8439), XChaCha20-Poly1305 and AES-256-GCM (SP 800-38D)
  authenticated encryption, to encrypt under a KEM's shared secret, written in turtl, behind the
  `aead` feature
- Optional HMAC and HKDF (RFC 5869) with SHA-256, SHA-384 and SHA-512, to derive keys from a KEM's
  shared secret, on turtl's own SHA-2, behind the `kdf` feature
- Optional password-encrypted private key files (PKCS #8 with PBES2, PBKDF2-HMAC-SHA-2 and
  AES-256-CBC), as OpenSSL reads and writes them, behind the `pkcs8-encryption` feature
- Passes NIST's ACVP vectors; byte-for-byte agreement with the `fips203`/`fips204`/`fips205`
  reference crates (keygen, deterministic encapsulation and signing), plus two-way interoperability
  tests, and agreement with OpenSSL 3.5 on keys in every form and on signatures byte for byte
- Pure and pre-hash (HashML-DSA, HashSLH-DSA, with SHA-2, SHA-3 or SHAKE) signing, hedged or
  deterministic, with context strings
- ML-DSA with external mu (FIPS 204 Section 6.2): hash a message of any size as a stream, or on
  another machine, and sign or verify the 64-byte result. The signatures are ordinary ML-DSA ones
- FIPS 203 key input checks; ML-DSA private keys are range-checked
- Known-answer self-tests (`self_test::run`) and pairwise consistency checks after key generation
  (`KeyPair::pairwise_check`), of the kind FIPS 140-3 asks for. turtl is not a validated module
- Branch-free, division-free arithmetic on secret data, checked with Valgrind
  and timing-leakage tests
- Secrets (keys, shared secrets, seeds, intermediates) are zeroized on drop; secret types
  redact their `Debug` output
- Continuous adversarial testing: differential fuzzing against the reference implementations
  ([ADVERSARIAL.md](ADVERSARIAL.md))
- `#![no_std]` with `alloc`; the operating system's random number generator is an optional
  (default) feature
- Its own SHA-2 (SHA-256, SHA-384, SHA-512, SHA-512/256), SHA-3, SHAKE and cSHAKE, checked
  against every NIST CAVP vector for them
- `#![forbid(unsafe_code)]`

## Security

See [SECURITY.md](SECURITY.md) for the assurance evidence, the limitations (turtl has not yet had
an independent audit, and it has no power/EM countermeasures), and how to report a vulnerability.

## Installation

turtl is not on crates.io. Depend on a release tag from GitHub:

```toml
[dependencies]
turtl = { git = "https://github.com/larchey/turtl", tag = "v3.0.0" }
```

Optional features: `xwing` (the X-Wing hybrid KEM), `ecdh` (classical P-256, P-384 and X25519
ECDH), `pkcs8` (PKCS #8 and SPKI key encodings), `aead` (ChaCha20-Poly1305,
XChaCha20-Poly1305 and AES-256-GCM), `kdf` (HMAC, HKDF and PBKDF2) and `pkcs8-encryption`
(password-encrypted private keys).

### Without the standard library

turtl is `#![no_std]` and needs only `alloc`. By default its `std` feature uses the operating
system's random number generator, through `getrandom`, for `generate`, `encapsulate` and hedged
signing. On a target without one, turn the default features off and pass a generator:

```toml
turtl = { git = "https://github.com/larchey/turtl", tag = "v3.0.0", default-features = false }
```

```rust,ignore
let pair = turtl::kem::KeyPair::generate_with_rng(ParameterSet::MlKem768, &mut rng)?;
let (ciphertext, secret) = turtl::kem::encapsulate_with_rng(&pair.public_key(), &mut rng)?;
let signature = turtl::dsa::sign_with_rng(&private_key, message, context, &mut rng)?;
```

`rng` is any `rand_core` 0.10 `TryCryptoRng`, re-exported as `turtl::rand_core`; every `CryptoRng`
qualifies. Deterministic signing and the `*_deterministic` and `from_seed` functions work without
one. Hedged signing through `sign` returns `Error::RandomnessError` without the `getrandom` feature.

## Quick Examples

### Key Encapsulation (ML-KEM)

```rust
use turtl::kem::{decapsulate, encapsulate, KeyPair, ParameterSet};

fn main() -> turtl::Result<()> {
    // Receiver generates a keypair and publishes the public key.
    let keypair = KeyPair::generate(ParameterSet::MlKem768)?;

    // Sender encapsulates a fresh shared secret.
    let (ciphertext, sender_secret) = encapsulate(&keypair.public_key())?;

    // Receiver decapsulates it.
    let receiver_secret = decapsulate(&keypair.private_key(), &ciphertext)?;
    assert_eq!(sender_secret, receiver_secret);

    // Derive purpose-specific keys from the shared secret (the KMAC256 KDF of
    // NIST SP 800-108r1). They are wiped when dropped.
    let _encryption_key = receiver_secret.derive_key::<32>(b"MyApp v1 encryption key", b"");
    let _authentication_key = receiver_secret.derive_key::<32>(b"MyApp v1 authentication key", b"");
    Ok(())
}
```

### Digital Signatures (ML-DSA)

```rust
use turtl::dsa::{sign, verify, KeyPair, ParameterSet, SigningMode};

fn main() -> turtl::Result<()> {
    let keypair = KeyPair::generate(ParameterSet::MlDsa65)?;

    let message = b"This is a test message";
    let context = b""; // optional domain-separation string, at most 255 bytes
    let signature = sign(&keypair.private_key(), message, context, SigningMode::Hedged)?;
    assert!(verify(&keypair.public_key(), message, &signature, context)?);
    Ok(())
}
```

### Signing a large file (ML-DSA with external mu)

Feed the message in pieces and sign the 64-byte result; the signature is the one `sign` makes for
the whole message, so `verify` accepts it too.

```rust
use turtl::dsa::{sign_mu, verify, KeyPair, MuHasher, ParameterSet, SigningMode};

fn main() -> turtl::Result<()> {
    let keypair = KeyPair::generate(ParameterSet::MlDsa87)?;

    let mut hasher = MuHasher::new(&keypair.public_key(), b"bundle-v1")?;
    for chunk in [&b"first part, "[..], b"second part"] {
        hasher.update(chunk); // e.g. each block read from a file
    }
    let signature = sign_mu(&keypair.private_key(), &hasher.finalize(), SigningMode::Hedged)?;

    assert!(verify(&keypair.public_key(), b"first part, second part", &signature, b"bundle-v1")?);
    Ok(())
}
```

### Hash-based signatures (SLH-DSA)

```rust
use turtl::slh_dsa::{sign, verify, KeyPair, ParameterSet, SigningMode};

fn main() -> turtl::Result<()> {
    // The `f` sets sign faster; the `s` sets make smaller signatures.
    let keypair = KeyPair::generate(ParameterSet::SlhDsaShake128f)?;
    let message = b"This is a test message";
    let signature = sign(&keypair.private_key(), message, b"", SigningMode::Hedged)?;
    assert!(verify(&keypair.public_key(), message, &signature, b"")?);
    Ok(())
}
```

### Verifying LMS and HSS signatures

turtl verifies LMS and HSS signatures (RFC 8554, SP 800-208), for example on firmware signed by an
HSM. It does not sign with them.

```rust
use turtl::lms::{verify, PublicKey};

/// `public_key` is an HSS public key as RFC 8554 encodes it; for a single LMS key, use
/// `PublicKey::from_lms`.
fn firmware_is_genuine(public_key: Vec<u8>, image: &[u8], signature: &[u8]) -> bool {
    match PublicKey::new(public_key) {
        Ok(key) => verify(&key, image, signature),
        Err(_) => false,
    }
}
# fn main() { assert!(!firmware_is_genuine(vec![0; 60], b"image", b"")); }
```

### Self-tests

```rust
fn main() {
    // Known-answer tests of the hashes, ML-KEM, ML-DSA and SLH-DSA, about 0.1 s.
    turtl::self_test::run().expect("turtl self-test failed");

    // After generating a key, where a computation fault must not go unnoticed:
    let keypair = turtl::dsa::KeyPair::generate(turtl::dsa::ParameterSet::MlDsa87).unwrap();
    keypair.pairwise_check().unwrap();
}
```

### Hybrid key encapsulation (X-Wing, `xwing` feature)

```rust
# #[cfg(feature = "xwing")]
# fn main() -> turtl::Result<()> {
use turtl::xwing::{decapsulate, encapsulate, KeyPair};

let keypair = KeyPair::generate()?;
let (ciphertext, sender_secret) = encapsulate(&keypair.public_key())?;
let receiver_secret = decapsulate(&keypair.private_key(), &ciphertext)?;
assert_eq!(sender_secret, receiver_secret);
# Ok(())
# }
# #[cfg(not(feature = "xwing"))]
# fn main() {}
```

### Encrypting under a shared secret (`aead` feature)

```rust
# #[cfg(feature = "aead")]
# fn main() -> turtl::Result<()> {
use turtl::aead::XChaCha20Poly1305;
use turtl::kem::{decapsulate, encapsulate, KeyPair, ParameterSet};

let keypair = KeyPair::generate(ParameterSet::MlKem768)?;
let (kem_ciphertext, secret) = encapsulate(&keypair.public_key())?;
let nonce = XChaCha20Poly1305::generate_nonce()?; // random: safe with a 24-byte nonce
let cipher = XChaCha20Poly1305::new(secret.as_bytes().try_into().unwrap());
let sealed = cipher.encrypt(&nonce, b"header", b"attack at dawn")?;

// Send kem_ciphertext, nonce and sealed. The recipient:
let secret = decapsulate(&keypair.private_key(), &kem_ciphertext)?;
let cipher = XChaCha20Poly1305::new(secret.as_bytes().try_into().unwrap());
assert_eq!(&cipher.decrypt(&nonce, b"header", &sealed)?[..], b"attack at dawn");
# Ok(())
# }
# #[cfg(not(feature = "aead"))]
# fn main() {}
```

### Deriving keys from a shared secret (`kdf` feature)

```rust
# #[cfg(feature = "kdf")]
# fn main() -> turtl::Result<()> {
use turtl::kdf::{hkdf, Sha2};
use turtl::kem::{encapsulate, KeyPair, ParameterSet};

let keypair = KeyPair::generate(ParameterSet::MlKem1024)?;
let (_ciphertext, secret) = encapsulate(&keypair.public_key())?;
// One key per purpose, each bound to its own label.
let encryption_key = hkdf(Sha2::Sha384, b"salt", secret.as_bytes(), b"encryption", 32)?;
let mac_key = hkdf(Sha2::Sha384, b"salt", secret.as_bytes(), b"authentication", 48)?;
assert_ne!(encryption_key[..], mac_key[..32]);
# Ok(())
# }
# #[cfg(not(feature = "kdf"))]
# fn main() {}
```

More complete programs live in [`examples/`](examples/README.md).

## Parameter Sets

### ML-KEM

| Parameter Set | Security Category | Public Key | Private Key | Ciphertext | Shared Secret |
|---------------|-------------------|------------|-------------|------------|---------------|
| ML-KEM-512    | 1                 | 800 B      | 1632 B      | 768 B      | 32 B          |
| ML-KEM-768    | 3                 | 1184 B     | 2400 B      | 1088 B     | 32 B          |
| ML-KEM-1024   | 5                 | 1568 B     | 3168 B      | 1568 B     | 32 B          |

### ML-DSA

| Parameter Set | Security Category | Public Key | Private Key | Signature |
|---------------|-------------------|------------|-------------|-----------|
| ML-DSA-44     | 2                 | 1312 B     | 2560 B      | 2420 B    |
| ML-DSA-65     | 3                 | 1952 B     | 4032 B      | 3309 B    |
| ML-DSA-87     | 5                 | 2592 B     | 4896 B      | 4627 B    |

### SLH-DSA

| Parameter Set      | Security Category | Public Key | Private Key | Signature |
|--------------------|-------------------|------------|-------------|-----------|
| SLH-DSA-SHAKE-128s | 1                 | 32 B       | 64 B        | 7856 B    |
| SLH-DSA-SHAKE-128f | 1                 | 32 B       | 64 B        | 17088 B   |
| SLH-DSA-SHAKE-192s | 3                 | 48 B       | 96 B        | 16224 B   |
| SLH-DSA-SHAKE-192f | 3                 | 48 B       | 96 B        | 35664 B   |
| SLH-DSA-SHAKE-256s | 5                 | 64 B       | 128 B       | 29792 B   |
| SLH-DSA-SHAKE-256f | 5                 | 64 B       | 128 B       | 49856 B   |
| SLH-DSA-SHA2-128s  | 1                 | 32 B       | 64 B        | 7856 B    |
| SLH-DSA-SHA2-128f  | 1                 | 32 B       | 64 B        | 17088 B   |
| SLH-DSA-SHA2-192s  | 3                 | 48 B       | 96 B        | 16224 B   |
| SLH-DSA-SHA2-192f  | 3                 | 48 B       | 96 B        | 35664 B   |
| SLH-DSA-SHA2-256s  | 5                 | 64 B       | 128 B       | 29792 B   |
| SLH-DSA-SHA2-256f  | 5                 | 64 B       | 128 B       | 49856 B   |

SLH-DSA (`turtl::slh_dsa`) relies only on a hash function, not on lattices. Signing is much slower
than with ML-DSA, above all with the `s` sets. The SHA-2 sets sign and verify about 1.5 times faster
than the SHAKE sets; each SHA-2 set has the same sizes as the SHAKE set of the same name.

### Hybrid key exchange for TLS 1.3 (RFC 10024)

| Group                | Security Category | Client share | Server share | Shared Secret |
|----------------------|-------------------|--------------|--------------|---------------|
| `X25519MLKEM768`     | 3                 | 1216 B       | 1120 B       | 64 B          |
| `SecP256r1MLKEM768`  | 3                 | 1249 B       | 1153 B       | 64 B          |
| `SecP384r1MLKEM1024` | 5                 | 1665 B       | 1665 B       | 80 B          |

`turtl::hybrid` combines ML-KEM with classical ECDH, so the shared secret holds as long as either
does. It produces exactly the bytes TLS 1.3 sends: the client's key share is a `PublicKey`, the
server's a `Ciphertext`, and the `SharedSecret` goes into the key schedule as is. Every check the
RFC requires is made, as an error: the ML-KEM key check, full validation of P-256 and P-384
points, and the all-zero X25519 check. It needs no feature.

```rust
use turtl::hybrid::{decapsulate, encapsulate, Ciphertext, Group, KeyPair, PublicKey};

fn main() -> turtl::Result<()> {
    let group = Group::X25519MlKem768;

    // Client: a fresh key pair; its public key is the key share it sends.
    let client = KeyPair::generate(group)?;
    let client_share = client.public_key().as_bytes().to_vec();

    // Server: validate the client's share and answer with its own.
    let (server_share, server_secret) = encapsulate(&PublicKey::new(client_share, group)?)?;

    // Client: the same secret, from the server's share.
    let ciphertext = Ciphertext::new(server_share.as_bytes().to_vec(), group)?;
    assert_eq!(decapsulate(&client.private_key(), &ciphertext)?, server_secret);
    Ok(())
}
```

### X-Wing (`xwing` feature)

| Scheme | Security Category | Public Key | Private Key | Ciphertext | Shared Secret |
|--------|-------------------|------------|-------------|------------|---------------|
| X-Wing | 1                 | 1216 B     | 32 B        | 1120 B     | 32 B          |

X-Wing (`turtl::xwing`) is a hybrid: its shared secret holds as long as ML-KEM-768 or X25519 does.
The draft aims for category 1 (128 bits); it uses ML-KEM-768 rather than ML-KEM-512 for margin.
It follows draft-connolly-cfrg-xwing-kem-11, which is not yet an RFC, so it is off by default:

```toml
turtl = { git = "https://github.com/larchey/turtl", tag = "v3.0.0", features = ["xwing"] }
```

### Authenticated encryption (`aead` feature)

| Cipher             | Key  | Nonce | Tag  | Longest message   |
|--------------------|------|-------|------|-------------------|
| ChaCha20-Poly1305  | 32 B | 12 B  | 16 B | 2^38 - 64 B       |
| XChaCha20-Poly1305 | 32 B | 24 B  | 16 B | 2^38 - 64 B       |
| AES-256-GCM        | 32 B | 12 B  | 16 B | 2^36 - 32 B       |

`turtl::aead` is for the data a KEM's shared secret protects. ChaCha20-Poly1305 follows RFC 8439
and XChaCha20-Poly1305 draft-irtf-cfrg-xchacha-03; both are written in turtl, without table
lookups or branches on secrets, and checked under Valgrind, against RFC 8439's and the draft's
vectors, all of Wycheproof's cases for both, and RustCrypto's `chacha20poly1305`. A 256-bit key
keeps 128 bits of strength against a quantum computer. Never reuse a nonce under one key; use
XChaCha20-Poly1305 with random nonces unless a protocol names the other.

AES-256-GCM (`Aes256Gcm`) follows NIST SP 800-38D, for the protocols and file formats that call
for it. It is in turtl too: AES is bitsliced (its S-box is a Boolean circuit, not a table) and
GHASH multiplies without tables, so it is constant time without AES instructions, at the cost of
speed. It takes 12-byte nonces and full 16-byte tags only, and is checked under Valgrind, against
FIPS 197, NIST's CAVP GCM vectors, Wycheproof and RustCrypto's `aes-gcm`.

### Classical ECDH (`ecdh` feature)

| Curve  | Security       | Public Key           | Secret Key | Shared Secret |
|--------|----------------|----------------------|------------|---------------|
| P-256  | classical only | 65 B (33 compressed) | 32 B       | 32 B          |
| P-384  | classical only | 97 B (49 compressed) | 48 B       | 48 B          |
| X25519 | classical only | 32 B                 | 32 B       | 32 B          |

**Not post-quantum safe.** A quantum computer breaks all three. `turtl::ecdh::p256` and
`turtl::ecdh::p384` are elliptic-curve Diffie–Hellman (SP 800-56A) and `turtl::ecdh::x25519` is
X25519 (RFC 7748), all written in turtl with no outside dependency, for the classical half of a
hybrid with ML-KEM (X-Wing, and TLS 1.3's `X25519MLKEM768`, `SecP256r1MLKEM768` and
`SecP384r1MLKEM1024`) and for peers that offer nothing else. P-256 and P-384 public keys are fully
validated when parsed; X25519 refuses the all-zero result that a small-order peer key gives. There
is no ECDSA or EdDSA.

```rust,ignore
use turtl::ecdh::p384::{PublicKey, SecretKey};

let ours = SecretKey::generate()?;
let to_send = ours.public_key().to_uncompressed(); // 97 bytes, 0x04 || x || y
// ... send it, and receive the peer's key ...
let shared = ours.diffie_hellman(&PublicKey::from_sec1_bytes(&received)?)?;
```

## Key encodings (`pkcs8` feature)

With the `pkcs8` feature, ML-KEM, ML-DSA and SLH-DSA keys read and write PKCS #8 and
SubjectPublicKeyInfo, in DER or PEM, with the traits of `turtl::pkcs8`. The DER and PEM code is
turtl's own and adds no dependency. The formats are those of RFC 9935 (ML-KEM), RFC 9881 (ML-DSA) and RFC 9909
(SLH-DSA), so the keys work with other tools that follow those RFCs.

```rust,ignore
use turtl::dsa;
use turtl::pkcs8::{DecodePrivateKey, EncodePrivateKey};

let pair = dsa::KeyPair::generate(dsa::ParameterSet::MlDsa65)?;
let pem = pair.private_key().to_pkcs8_pem();
let again = dsa::KeyPair::from_pkcs8_pem(&pem)?;
```

A private key can hold the seed, the expanded key, or both. turtl reads all three and checks that
they agree. Keys do not keep their seed, so they write the expanded key; to write the seed form,
which is much smaller, keep the seed and call `kem::encode_seed_pkcs8` or `dsa::encode_seed_pkcs8`
(and `turtl::pkcs8::private_key_pem` for PEM).

### Encrypted key files (`pkcs8-encryption` feature)

With `pkcs8-encryption`, a private key can be stored under a password, in the format of
`openssl pkcs8 -topk8 -v2 aes-256-cbc -v2prf hmacWithSHA256` (RFC 5958 and RFC 8018): PBES2 with
600,000 iterations of PBKDF2-HMAC-SHA256, a random 16-byte salt, and AES-256-CBC. turtl reads
such files with HMAC-SHA256, -SHA384 or -SHA512, and refuses HMAC-SHA1 (PBKDF2's default), other
ciphers, scrypt and the older PBES1. OpenSSL 3.5 reads what turtl writes, and turtl reads what
OpenSSL writes.

```rust
# #[cfg(all(feature = "pkcs8-encryption", feature = "getrandom"))]
# fn main() -> turtl::Result<()> {
use turtl::dsa;
use turtl::pkcs8::{DecodePrivateKey, EncodePrivateKey};

let pair = dsa::KeyPair::generate(dsa::ParameterSet::MlDsa65)?;
let pem = pair.private_key().to_encrypted_pkcs8_pem(b"correct horse battery staple")?;
assert!(pem.starts_with("-----BEGIN ENCRYPTED PRIVATE KEY-----"));
let key = dsa::PrivateKey::from_encrypted_pkcs8_pem(&pem, b"correct horse battery staple")?;
assert!(dsa::PrivateKey::from_encrypted_pkcs8_pem(&pem, b"wrong").is_err());
# Ok(())
# }
# #[cfg(not(all(feature = "pkcs8-encryption", feature = "getrandom")))]
# fn main() {}
```

CBC has no tag, so a wrong password is found by the padding and by the key's own encoding: it
gives an error, almost always `Error::InvalidPrivateKey`. The file protects the key at rest; a
weak password can still be guessed offline, and the iteration count only slows that down.

## Project Layout

```text
src/
├── lib.rs
├── error.rs
├── kem/            ML-KEM (FIPS 203): keys, encaps/decaps, SP 800-108r1 KDF
│   └── internal/   K-PKE and the *_internal algorithms
├── dsa/            ML-DSA (FIPS 204): keys, sign/verify, external mu
│   └── internal/   KeyGen/Sign/Verify internals, encodings, sampling
├── slh_dsa/        SLH-DSA (FIPS 205): keys, sign/verify
├── lms.rs          LMS and HSS verification (RFC 8554, SP 800-208)
├── hybrid.rs       TLS 1.3 hybrid key exchange (RFC 10024)
├── xwing.rs        X-Wing hybrid KEM (`xwing` feature)
├── ecc/            P-256, P-384 and X25519
├── pkcs8.rs        PKCS #8 and SubjectPublicKeyInfo, DER and PEM (`pkcs8` feature)
├── pkcs8/          password-encrypted keys (`pkcs8-encryption` feature)
├── aead.rs         ChaCha20-Poly1305, XChaCha20-Poly1305, AES-256-GCM (`aead` feature)
├── aead/           bitsliced AES-256 and GHASH
├── kdf.rs          HMAC, HKDF and PBKDF2 with SHA-2 (`kdf` feature)
├── self_test.rs    known-answer self-tests
├── common/         NTT, polynomial arithmetic, constant-time reduction, SHA-2, SHA-3/SHAKE
└── security/       constant-time helpers
tests/              KAT, interop, negative, adversarial and timing tests
fuzz/               libFuzzer targets (differential, vs. the reference crates)
benches/            criterion benchmarks
examples/           runnable usage examples
docs/               where each FIPS algorithm lives in the code
```

## Development

```sh
cargo test --release      # full suite, including reference interop and KATs
cargo clippy --all-targets -- -D warnings
cargo bench
```

## License

Licensed under either of

- Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE))
- MIT license ([LICENSE-MIT](LICENSE-MIT))

at your option.
