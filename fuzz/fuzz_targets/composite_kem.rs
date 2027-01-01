//! Composite ML-KEM-1024 with ECDH P-384 (draft-ietf-lamps-pq-composite-kem-24)
//! on hostile input.
//!
//! Input: a mode byte, then the material.
//! - Mode 0: a raw public key, and mode 1 a SubjectPublicKeyInfo. What turtl
//!   accepts must encode back to the same bytes.
//! - Mode 2: a raw private key, and mode 3 a PKCS #8 key. What turtl accepts
//!   must encode back and read the same.
//! - Mode 4: a ciphertext for a fixed key. turtl must refuse exactly what
//!   RustCrypto refuses as a point, and otherwise give the secret that
//!   `fips203`, RustCrypto's `p384` and the `sha3` crate give together.
#![no_main]

use libfuzzer_sys::fuzz_target;
use sha3::Digest as _;
use std::sync::OnceLock;
use turtl::composite_kem::{Algorithm, PrivateKey, PublicKey};
use turtl::pkcs8::{DecodePrivateKey, DecodePublicKey, EncodePrivateKey, EncodePublicKey};

const A: Algorithm = Algorithm::MlKem1024EcdhP384;
// The key of the draft's id-MLKEM1024-ECDH-P384-SHA3-256 test vector, so that
// its ciphertext (fuzz/seed_composite.py) is a valid starting point.
const SEED: [u8; 64] = [
    0x89, 0x28, 0x4d, 0x57, 0xf9, 0xbf, 0xe3, 0x96, 0xc8, 0x8e, 0x4a, 0x69, 0xc4, 0xd2, 0x40, 0x6a,
    0x12, 0x8b, 0xba, 0x55, 0xa6, 0xa8, 0x0c, 0x58, 0x3b, 0x6b, 0x96, 0x4f, 0xa3, 0x09, 0xf1, 0x7d,
    0x83, 0x41, 0xb1, 0x67, 0x7f, 0x3c, 0x77, 0x2e, 0x24, 0xf6, 0x1b, 0x81, 0xcc, 0x58, 0x97, 0x96,
    0x44, 0xbc, 0xc6, 0x44, 0x18, 0x43, 0xed, 0xe7, 0x06, 0x9a, 0x78, 0xef, 0xb6, 0x29, 0xbf, 0x67,
];
const SCALAR: [u8; 48] = [
    0x0c, 0x52, 0xe9, 0xe8, 0xe9, 0xd3, 0x06, 0x8e, 0x24, 0xb2, 0x02, 0xe9, 0xe3, 0x8f, 0xbe, 0x31,
    0x08, 0xf3, 0xf8, 0x3f, 0x66, 0x8a, 0x58, 0x5d, 0x3f, 0x7b, 0xe7, 0xa3, 0x28, 0xc8, 0x03, 0x2f,
    0xed, 0x7e, 0xef, 0xe3, 0x30, 0x56, 0xcd, 0x38, 0xe8, 0xd5, 0x75, 0x5a, 0x4a, 0x7e, 0x4e, 0x02,
];

fn fixed() -> &'static PrivateKey {
    static KEY: OnceLock<PrivateKey> = OnceLock::new();
    KEY.get_or_init(|| {
        let ecdh = turtl::ecdh::p384::SecretKey::from_bytes(&SCALAR).unwrap();
        PrivateKey::from_parts(A, &SEED, ecdh).unwrap()
    })
}

/// The references' secret for `c`, or `None` if RustCrypto refuses the point.
fn reference(c: &[u8]) -> Option<[u8; 32]> {
    use fips203::ml_kem_1024 as r;
    use fips203::traits::{Decaps as _, KeyGen as _, SerDes as _};
    let split = A.ml_kem().ciphertext_size();
    let (ml_kem_ct, point) = c.split_at(split);
    if point[0] != 0x04 {
        return None;
    }
    let peer = rustcrypto_p384::PublicKey::from_sec1_bytes(point).ok()?;
    let (_, dk) = r::KG::keygen_from_seed(
        SEED[..32].try_into().unwrap(),
        SEED[32..].try_into().unwrap(),
    );
    let ct = r::CipherText::try_from_bytes(ml_kem_ct.try_into().unwrap()).unwrap();
    let ml_kem_ss = dk.try_decaps(&ct).unwrap().into_bytes();
    let secret = rustcrypto_p384::SecretKey::from_slice(&SCALAR).unwrap();
    let ecdh_ss =
        rustcrypto_p384::ecdh::diffie_hellman(secret.to_nonzero_scalar(), peer.as_affine());
    let recipient = fixed().public_key().to_bytes();
    let mut h = sha3::Sha3_256::new();
    h.update(ml_kem_ss);
    h.update(ecdh_ss.raw_secret_bytes());
    h.update(point);
    h.update(&recipient[A.ml_kem().public_key_size()..]);
    h.update(A.label());
    Some(h.finalize().into())
}

fuzz_target!(|data: &[u8]| {
    let Some((&mode, rest)) = data.split_first() else {
        return;
    };
    match mode % 5 {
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
            if let Ok(key) = PrivateKey::from_bytes(A, rest) {
                let again = PrivateKey::from_bytes(A, &key.to_bytes()).unwrap();
                assert_eq!(again.public_key(), key.public_key());
            }
        }
        3 => {
            if let Ok(key) = PrivateKey::from_pkcs8_der(rest) {
                let again = PrivateKey::from_pkcs8_der(&key.to_pkcs8_der()).unwrap();
                assert_eq!(*again.to_bytes(), *key.to_bytes());
            }
        }
        _ => {
            // Stretch or cut the input to a ciphertext, so that most inputs
            // reach decapsulation.
            let size = A.ciphertext_size();
            let mut c = rest.to_vec();
            c.resize(size, 0);
            let ours = fixed().decapsulate(&c).ok().map(|ss| *ss.as_bytes());
            assert_eq!(ours, reference(&c));
            if rest.len() != size {
                assert!(fixed().decapsulate(rest).is_err());
            }
        }
    }
});
