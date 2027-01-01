//! Composite ML-DSA-87 with ECDSA P-384 (RFC 10073) on hostile input.
//!
//! Input: a mode byte, then the material.
//! - Mode 0: a raw public key, and mode 1 a SubjectPublicKeyInfo. What turtl
//!   accepts must encode back to the same bytes.
//! - Mode 2: a raw private key, and mode 3 a PKCS #8 key. What turtl accepts
//!   must encode back and read the same.
//! - Mode 4: a signature of a fixed message under a fixed key, and mode 5 the
//!   genuine signature with a bit flipped (the next two bytes say which).
//!   turtl's verdict must be the references': `fips204` for the ML-DSA part
//!   and RustCrypto's `p384` for the ECDSA part, over M' built here.
#![no_main]

use libfuzzer_sys::fuzz_target;
use rustcrypto_p384::ecdsa::signature::Verifier as _;
use std::sync::OnceLock;
use turtl::composite::{Algorithm, PublicKey, SigningKey};
use turtl::pkcs8::{DecodePrivateKey, DecodePublicKey, EncodePrivateKey, EncodePublicKey};

const A: Algorithm = Algorithm::MlDsa87EcdsaP384;
const MESSAGE: &[u8] = b"composite fuzz message";

fn fixed() -> &'static (PublicKey, Vec<u8>) {
    static KEY: OnceLock<(PublicKey, Vec<u8>)> = OnceLock::new();
    KEY.get_or_init(|| {
        let ecdsa = turtl::ecdsa::p384::SigningKey::from_bytes(&[9; 48]).unwrap();
        let key = SigningKey::from_parts(A, &[8; 32], ecdsa).unwrap();
        let signature = key.sign_deterministic(MESSAGE, b"").unwrap();
        (key.public_key(), signature)
    })
}

/// The references' verdict on `signature`.
fn reference(public: &PublicKey, signature: &[u8]) -> bool {
    use fips204::traits::{SerDes as _, Verifier as _};
    let size = A.ml_dsa().signature_size();
    if signature.len() <= size {
        return false;
    }
    let mut m = b"CompositeAlgorithmSignatures2025".to_vec();
    m.extend_from_slice(A.label());
    m.push(0);
    m.extend_from_slice(&<sha2::Sha512 as sha2::Digest>::digest(MESSAGE));
    let (ml_dsa, ecdsa) = signature.split_at(size);
    let bytes = public.to_bytes();
    let (pk, point) = bytes.split_at(A.ml_dsa().public_key_size());
    let ml_dsa_ok = fips204::ml_dsa_87::PublicKey::try_from_bytes(pk.try_into().unwrap())
        .unwrap()
        .verify(&m, ml_dsa.try_into().unwrap(), A.label());
    let ecdsa_ok = match rustcrypto_p384::ecdsa::DerSignature::try_from(ecdsa) {
        Ok(der) => rustcrypto_p384::ecdsa::VerifyingKey::from_sec1_bytes(point)
            .unwrap()
            .verify(&m, &der)
            .is_ok(),
        Err(_) => false,
    };
    ml_dsa_ok && ecdsa_ok
}

fuzz_target!(|data: &[u8]| {
    let Some((&mode, rest)) = data.split_first() else {
        return;
    };
    match mode % 6 {
        0 => {
            if let Ok(key) = PublicKey::from_bytes(A, rest) {
                assert_eq!(key.to_bytes(), rest);
            }
        }
        1 => {
            if let Ok(key) = PublicKey::from_public_key_der(rest) {
                assert_eq!(key.to_public_key_der(), rest);
            }
        }
        2 => {
            if let Ok(key) = SigningKey::from_bytes(A, rest) {
                let again = SigningKey::from_bytes(A, &key.to_bytes()).unwrap();
                assert_eq!(again.public_key(), key.public_key());
            }
        }
        3 => {
            if let Ok(key) = SigningKey::from_pkcs8_der(rest) {
                let again = SigningKey::from_pkcs8_der(&key.to_pkcs8_der()).unwrap();
                assert_eq!(*again.to_bytes(), *key.to_bytes());
            }
        }
        4 => {
            let (public, _) = fixed();
            let ours = public.verify(MESSAGE, b"", rest).unwrap();
            assert_eq!(ours, reference(public, rest), "verdict");
        }
        _ => {
            let (public, genuine) = fixed();
            let [a, b, ..] = rest else {
                return;
            };
            let bit = usize::from(u16::from_le_bytes([*a, *b])) % (genuine.len() * 8);
            let mut signature = genuine.clone();
            signature[bit / 8] ^= 1 << (bit % 8);
            let ours = public.verify(MESSAGE, b"", &signature).unwrap();
            assert_eq!(ours, reference(public, &signature), "verdict, bit {bit}");
        }
    }
});
