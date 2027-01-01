//! ECDSA P-384 with SHA-384 (`ecdsa` feature): NIST's CAVP vectors, agreement
//! with RustCrypto's independent `p384` crate, and damaged inputs. The RFC 6979
//! vectors and the CAVP signing vectors, which need a given nonce, are unit
//! tests in `src/ecc/ecdsa.rs`; Wycheproof's cases are in `tests/wycheproof.rs`
//! and OpenSSL's in `tests/openssl.rs`.
#![cfg(feature = "ecdsa")]

use rand::rngs::ChaCha20Rng;
use rand::{RngExt, SeedableRng};
use rustcrypto_p384::ecdsa::signature::{Signer, Verifier};
use sha2::Digest;
use turtl::ecdsa::p384::{Signature, SigningKey, VerifyingKey};
use turtl::Error;

/// A hex field of a CAVP vector as `len` big-endian bytes, or None if its
/// value does not fit.
fn field(hex_str: &str, len: usize) -> Option<Vec<u8>> {
    let padded = if hex_str.len() % 2 == 1 {
        format!("0{hex_str}")
    } else {
        hex_str.to_string()
    };
    let raw = hex::decode(padded).unwrap();
    let digits = &raw[raw.iter().take_while(|&&b| b == 0).count()..];
    (digits.len() <= len).then(|| {
        let mut out = vec![0; len - digits.len()];
        out.extend_from_slice(digits);
        out
    })
}

fn vectors(kind: &str) -> Vec<Vec<&'static str>> {
    include_str!("data/ecdsa_p384.txt")
        .lines()
        .map(|l| l.split(' ').collect::<Vec<_>>())
        .filter(|f| f[0] == kind)
        .collect()
}

fn uncompressed(x: &str, y: &str) -> Option<Vec<u8>> {
    let mut point = vec![0x04];
    point.extend(field(x, 48)?);
    point.extend(field(y, 48)?);
    Some(point)
}

#[test]
fn cavp_key_pairs() {
    let all = vectors("keygen");
    assert_eq!(all.len(), 10);
    for f in all {
        let key = SigningKey::from_bytes(&field(f[1], 48).unwrap()).unwrap();
        assert_eq!(
            key.verifying_key().to_uncompressed().to_vec(),
            uncompressed(f[2], f[3]).unwrap()
        );
    }
}

#[test]
fn cavp_public_key_validation() {
    let all = vectors("pkv");
    assert_eq!(all.len(), 12);
    for f in all {
        let accepted = uncompressed(f[1], f[2])
            .map(|p| VerifyingKey::from_sec1_bytes(&p).is_ok())
            .unwrap_or(false);
        assert_eq!(accepted, f[3] == "1", "{} {}", f[1], f[2]);
    }
}

#[test]
fn cavp_signature_verification() {
    let all = vectors("sigver");
    assert_eq!(all.len(), 15);
    for f in all {
        let msg = hex::decode(f[1]).unwrap();
        // A key off the curve fails here; the vector then expects failure.
        let Ok(key) = VerifyingKey::from_sec1_bytes(&uncompressed(f[2], f[3]).unwrap()) else {
            assert_eq!(f[6], "0");
            continue;
        };
        let sig = Signature::from_scalars(
            field(f[4], 48).unwrap().try_into().unwrap(),
            field(f[5], 48).unwrap().try_into().unwrap(),
        );
        assert_eq!(key.verify(&msg, &sig), f[6] == "1", "{}", f[1]);
    }
}

/// turtl and RustCrypto both sign deterministically with RFC 6979, so their
/// signatures must be identical; each must accept the other's hedged ones.
#[test]
fn agrees_with_rustcrypto() {
    let mut rng = ChaCha20Rng::seed_from_u64(384);
    for i in 0..64 {
        let key = SigningKey::generate_with_rng(&mut rng).unwrap();
        let theirs = rustcrypto_p384::ecdsa::SigningKey::from_slice(key.as_bytes()).unwrap();
        let their_public = theirs.verifying_key().to_sec1_point(false);
        assert_eq!(
            key.verifying_key().to_uncompressed()[..],
            their_public.as_bytes()[..]
        );

        let len = rng.random_range(0..300);
        let msg: Vec<u8> = (0..len).map(|_| rng.random()).collect();
        let ours = key.sign(&msg);
        let their_sig: rustcrypto_p384::ecdsa::Signature = theirs.sign(&msg);
        assert_eq!(ours.to_bytes()[..], their_sig.to_bytes()[..], "case {i}");
        assert_eq!(ours.to_der(), their_sig.to_der().as_bytes(), "case {i}");

        let hedged = key.sign_with_rng(&msg, &mut rng).unwrap();
        assert_ne!(hedged, ours);
        let as_theirs = rustcrypto_p384::ecdsa::Signature::from_slice(&hedged.to_bytes()).unwrap();
        assert!(theirs.verifying_key().verify(&msg, &as_theirs).is_ok());
        assert!(key.verifying_key().verify(&msg, &hedged));
    }
}

#[test]
fn damaged_signatures_fail() {
    let mut rng = ChaCha20Rng::seed_from_u64(7);
    let key = SigningKey::generate_with_rng(&mut rng).unwrap();
    let vk = key.verifying_key();
    let sig = key.sign(b"message").to_bytes();
    for i in 0..sig.len() {
        for bit in [0x01, 0x80] {
            let mut bad = sig;
            bad[i] ^= bit;
            assert!(
                !vk.verify(b"message", &Signature::from_bytes(&bad).unwrap()),
                "{i} {bit}"
            );
        }
    }
    let good = Signature::from_bytes(&sig).unwrap();
    assert!(vk.verify(b"message", &good));
    assert!(!vk.verify(b"messagf", &good));
    let other = SigningKey::generate_with_rng(&mut rng)
        .unwrap()
        .verifying_key();
    assert!(!other.verify(b"message", &good));
}

#[test]
fn encodings() {
    let key = SigningKey::from_bytes(&[3; 48]).unwrap();
    let vk = key.verifying_key();
    assert_eq!(
        VerifyingKey::from_sec1_bytes(&vk.to_compressed()).unwrap(),
        vk
    );
    assert_eq!(
        VerifyingKey::from_sec1_bytes(&vk.to_uncompressed()).unwrap(),
        vk
    );
    let sig = key.sign(b"m");
    assert_eq!(Signature::from_bytes(&sig.to_bytes()).unwrap(), sig);
    assert_eq!(Signature::from_der(&sig.to_der()).unwrap(), sig);
    assert_eq!(
        Signature::from_bytes(&[0; 95]),
        Err(Error::InvalidSignature)
    );
    assert_eq!(
        SigningKey::from_bytes(&[0; 48]).err(),
        Some(Error::InvalidPrivateKey)
    );
    assert_eq!(
        SigningKey::from_bytes(&[0xff; 48]).err(),
        Some(Error::InvalidPrivateKey)
    );
    assert_eq!(format!("{key:?}"), "p384::SigningKey([REDACTED])");
    // sign_digest of SHA-384(m) is sign(m).
    let digest: [u8; 48] = sha2::Sha384::digest(b"m").into();
    assert_eq!(key.sign_digest(&digest), sig);
    assert!(vk.verify_digest(&digest, &sig));
}
