//! # TURTL: Trusted Uniform Rust Toolkit for Lattice-cryptography
//!
//! A Rust implementation of NIST's post-quantum cryptographic standards,
//! focusing on ML-KEM (Module-Lattice-Based Key-Encapsulation Mechanism, FIPS 203), ML-DSA
//! (Module-Lattice-Based Digital Signature Algorithm, FIPS 204) and SLH-DSA (Stateless
//! Hash-Based Digital Signature Algorithm, FIPS 205).
//!
//! ## Features
//!
//! * ML-KEM with all parameter sets (512, 768, 1024)
//! * ML-DSA with all parameter sets (44, 65, 87)
//! * SLH-DSA with all twelve parameter sets, SHAKE and SHA-2
//! * LMS and HSS signature verification (RFC 8554, SP 800-208), every parameter set, in [`lms`]
//! * The TLS 1.3 hybrid key exchanges of RFC 10024 (`X25519MLKEM768`,
//!   `SecP256r1MLKEM768`, `SecP384r1MLKEM1024`) in [`hybrid`]
//! * X-Wing, the ML-KEM-768 + X25519 hybrid KEM (draft-connolly-cfrg-xwing-kem-11),
//!   behind the `xwing` feature
//! * P-256, P-384 and X25519 ECDH, constant-time and in turtl itself, behind the `ecdh`
//!   feature. They are not post-quantum safe on their own
//! * ECDSA on P-384 with SHA-384, behind the `ecdsa` feature, for signing beside ML-DSA-87. Not
//!   post-quantum safe on its own
//! * OpenSSH's composite `ssh-mldsa87-p384` keys and signatures, with certificates and
//!   `ssh-keygen -Y` signatures, behind the `ssh` feature
//! * Composite ML-DSA with ECDSA P-384 (RFC 10073) in `composite`, behind the
//!   `composite` feature
//! * Composite ML-KEM with ECDH P-384 (draft-ietf-lamps-pq-composite-kem-24) in
//!   `composite_kem`, behind the `composite-kem` feature
//! * PKCS #8 and SubjectPublicKeyInfo key encodings, DER and PEM (RFC 9935, 9881, 9909),
//!   behind the `pkcs8` feature
//! * ChaCha20-Poly1305 (RFC 8439), XChaCha20-Poly1305 and AES-256-GCM (SP 800-38D)
//!   authenticated encryption, to encrypt under a KEM's shared secret, behind the `aead` feature
//! * HMAC, HKDF (RFC 5869) and PBKDF2 (RFC 8018) with SHA-256, SHA-384 and SHA-512, to derive
//!   keys from a KEM's shared secret or a password, behind the `kdf` feature
//! * Password-encrypted private keys (PKCS #8 with PBES2 and AES-256-CBC, as OpenSSL writes them),
//!   behind the `pkcs8-encryption` feature
//! * HPKE (RFC 9180) base mode with ML-KEM and X-Wing (draft-ietf-hpke-pq), to encrypt to a
//!   public key, behind the `hpke` feature
//! * FIPS 203/204/205 conformance is cross-checked against reference implementations:
//!   interoperability and byte-for-byte keygen KATs pass for every parameter set
//! * ML-DSA with external mu (FIPS 204 Section 6.2): hash a large message as a stream with
//!   [`dsa::MuHasher`] and sign or verify the result
//! * Known-answer self-tests ([`self_test::run`]) and pairwise checks after key generation, of
//!   the kind FIPS 140-3 asks for (turtl is not a validated module)
//! * Private keys and shared secrets zeroize their buffers on drop
//! * Simple, developer-friendly API
//! * `#![no_std]` with `alloc`: without the default `std` feature, the
//!   `*_with_rng` functions take the random number generator, any
//!   [`rand_core::TryCryptoRng`] (rand_core 0.10)
//! * No `unsafe` code
//!
//! ## Security
//!
//! Secret-dependent arithmetic is branch-free and division-free, secrets are zeroized on drop,
//! and conformance is checked against reference implementations, including adversarial
//! differential fuzzing. See [SECURITY.md](https://github.com/larchey/turtl/blob/main/SECURITY.md)
//! for the evidence and the remaining limitations.
//!
//! **turtl has not had an independent security audit.** Weigh that before you rely on it.
//!
//! ## Examples
//!
//! ### Key Encapsulation (ML-KEM)
//!
//! ```
//! use turtl::kem::{decapsulate, encapsulate, KeyPair, ParameterSet};
//!
//! # fn main() -> turtl::Result<()> {
//! let keypair = KeyPair::generate(ParameterSet::MlKem768)?;
//! let (ciphertext, sender_secret) = encapsulate(&keypair.public_key())?;
//! let receiver_secret = decapsulate(&keypair.private_key(), &ciphertext)?;
//! assert_eq!(sender_secret, receiver_secret);
//! # Ok(())
//! # }
//! ```
//!
//! ### Digital Signatures (ML-DSA)
//!
//! ```
//! use turtl::dsa::{sign, verify, KeyPair, ParameterSet, SigningMode};
//!
//! # fn main() -> turtl::Result<()> {
//! let keypair = KeyPair::generate(ParameterSet::MlDsa65)?;
//! let signature = sign(&keypair.private_key(), b"hello", b"", SigningMode::Hedged)?;
//! assert!(verify(&keypair.public_key(), b"hello", &signature, b"")?);
//! # Ok(())
//! # }
//! ```

#![no_std]
#![forbid(unsafe_code)]
#![cfg_attr(docsrs, feature(doc_cfg))]
// Allow certain clippy lints that require extensive refactoring
#![allow(clippy::needless_range_loop)]
#![allow(clippy::type_complexity)]

extern crate alloc;
// The Valgrind hook and the unit tests need std; the library does not.
#[cfg(any(test, turtl_ctgrind))]
extern crate std;

// Public modules
#[cfg(feature = "aead")]
#[cfg_attr(docsrs, doc(cfg(feature = "aead")))]
pub mod aead;
pub mod dsa;
mod ecc;
pub mod error;
#[cfg(feature = "hpke")]
#[cfg_attr(docsrs, doc(cfg(feature = "hpke")))]
pub mod hpke;
pub mod hybrid;
#[cfg(feature = "kdf")]
#[cfg_attr(docsrs, doc(cfg(feature = "kdf")))]
pub mod kdf;
pub mod kem;
pub mod lms;
/// Classical elliptic-curve Diffie–Hellman: P-256, P-384 and X25519.
///
/// **Not post-quantum safe.** These curves fall to a quantum computer. They
/// are here for hybrid key exchange with ML-KEM and for peers that offer
/// nothing else, behind the off-by-default `ecdh` feature.
#[cfg(feature = "ecdh")]
#[cfg_attr(docsrs, doc(cfg(feature = "ecdh")))]
pub mod ecdh {
    pub use crate::ecc::{p256, p384, x25519};
}
/// Classical ECDSA signatures: P-384 with SHA-384.
///
/// **Not post-quantum safe.** For use beside ML-DSA-87, for example in a
/// composite or hybrid signature, and for verifiers that accept nothing else,
/// behind the off-by-default `ecdsa` feature.
#[cfg(feature = "ecdsa")]
#[cfg_attr(docsrs, doc(cfg(feature = "ecdsa")))]
pub mod ecdsa {
    pub use crate::ecc::ecdsa::p384;
}
#[cfg(feature = "composite")]
#[cfg_attr(docsrs, doc(cfg(feature = "composite")))]
pub mod composite;
#[cfg(feature = "composite-kem")]
#[cfg_attr(docsrs, doc(cfg(feature = "composite-kem")))]
pub mod composite_kem;
#[cfg(feature = "ssh")]
#[cfg_attr(docsrs, doc(cfg(feature = "ssh")))]
pub mod ssh;
// Constant-time helpers. The Valgrind check builds with `--cfg turtl_ctgrind`,
// which makes the declassification hook reachable from `tests/ctgrind.rs`.
#[cfg(not(turtl_ctgrind))]
mod security;
#[cfg(turtl_ctgrind)]
#[doc(hidden)]
pub mod security;
pub mod self_test;
pub mod slh_dsa;
#[cfg(feature = "xwing")]
#[cfg_attr(docsrs, doc(cfg(feature = "xwing")))]
pub mod xwing;

#[cfg(feature = "pkcs8")]
#[cfg_attr(docsrs, doc(cfg(feature = "pkcs8")))]
pub mod pkcs8;
/// The `rand_core` crate (0.10) whose [`TryCryptoRng`](rand_core::TryCryptoRng)
/// the `*_with_rng` functions take. Every
/// [`CryptoRng`](rand_core::CryptoRng) qualifies, as does
/// `getrandom::SysRng`.
pub use rand_core;

// Internal arithmetic, public only so the benchmarks can reach it. Not a
// supported API.
#[doc(hidden)]
pub mod common;

// Re-exports for convenience
pub use error::Error;
pub use error::Result;

// Compile and run the README examples as doctests.
#[cfg(doctest)]
#[doc = include_str!("../README.md")]
struct ReadmeDoctests;
