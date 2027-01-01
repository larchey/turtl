//! HMAC and HKDF: the vectors of RFC 4231 and RFC 5869 (extracted by
//! `tests/data/kdf/extract.py`, which checks each against Python's `hmac`),
//! RustCrypto's `hmac` and `hkdf` on keys, messages and output lengths around
//! every block boundary, and the rules at the edges. Wycheproof's cases are in
//! `tests/wycheproof.rs`.
#![cfg(feature = "kdf")]

use hkdf::Hkdf;
use hmac::{Hmac, KeyInit, Mac};
use rand::{RngExt, SeedableRng};
use serde_json::Value;
use turtl::kdf::{hkdf, hkdf_expand, hkdf_extract, hmac, verify_hmac, Sha2};
use turtl::Error;

const HASHES: [Sha2; 3] = [Sha2::Sha256, Sha2::Sha384, Sha2::Sha512];

fn vectors() -> Value {
    serde_json::from_str(include_str!("data/kdf/vectors.json")).unwrap()
}

fn bytes(v: &Value, field: &str) -> Vec<u8> {
    hex::decode(v[field].as_str().unwrap()).unwrap()
}

#[test]
fn rfc4231_hmac() {
    let cases = vectors()["rfc4231"].as_array().unwrap().clone();
    assert_eq!(cases.len(), 7);
    for (n, v) in cases.iter().enumerate() {
        let (key, data) = (bytes(v, "key"), bytes(v, "data"));
        for (hash, name) in HASHES.iter().zip(["sha256", "sha384", "sha512"]) {
            let expected = bytes(v, name);
            let tag = hmac(*hash, &key, &data);
            // Test case 5 gives only the first 128 bits.
            assert_eq!(
                tag[..expected.len()],
                expected[..],
                "test case {} {name}",
                n + 1
            );
            assert!(verify_hmac(*hash, &key, &data, &tag));
        }
    }
}

#[test]
fn rfc5869_hkdf() {
    let cases = vectors()["rfc5869"].as_array().unwrap().clone();
    assert_eq!(
        cases.len(),
        3,
        "the three SHA-256 cases; turtl has no SHA-1"
    );
    for v in cases {
        let (ikm, salt, info) = (bytes(&v, "ikm"), bytes(&v, "salt"), bytes(&v, "info"));
        let length = v["length"].as_u64().unwrap() as usize;
        let prk = hkdf_extract(Sha2::Sha256, &salt, &ikm);
        assert_eq!(prk[..], bytes(&v, "prk")[..]);
        let okm = hkdf_expand(Sha2::Sha256, &prk, &info, length).unwrap();
        assert_eq!(okm[..], bytes(&v, "okm")[..]);
        assert_eq!(hkdf(Sha2::Sha256, &salt, &ikm, &info, length).unwrap(), okm);
    }
}

fn reference_hmac(hash: Sha2, key: &[u8], msg: &[u8]) -> Vec<u8> {
    macro_rules! run {
        ($d:ty) => {{
            let mut mac = <Hmac<$d> as KeyInit>::new_from_slice(key).unwrap();
            mac.update(msg);
            mac.finalize().into_bytes().to_vec()
        }};
    }
    match hash {
        Sha2::Sha256 => run!(sha2::Sha256),
        Sha2::Sha384 => run!(sha2::Sha384),
        _ => run!(sha2::Sha512),
    }
}

fn reference_hkdf(hash: Sha2, salt: &[u8], ikm: &[u8], info: &[u8], length: usize) -> Vec<u8> {
    let mut okm = vec![0u8; length];
    match hash {
        Sha2::Sha256 => Hkdf::<sha2::Sha256>::new(Some(salt), ikm).expand(info, &mut okm),
        Sha2::Sha384 => Hkdf::<sha2::Sha384>::new(Some(salt), ikm).expand(info, &mut okm),
        _ => Hkdf::<sha2::Sha512>::new(Some(salt), ikm).expand(info, &mut okm),
    }
    .unwrap();
    okm
}

/// Keys on both sides of the 64- and 128-byte blocks, where HMAC switches to
/// hashing the key; messages across block boundaries.
#[test]
fn hmac_matches_rustcrypto() {
    let mut rng = rand::rngs::ChaCha20Rng::seed_from_u64(2104);
    let lengths: Vec<usize> = (0..=140).chain([191, 192, 255, 256, 257, 1000]).collect();
    for hash in HASHES {
        for &key_len in &lengths {
            let key: Vec<u8> = (0..key_len).map(|_| rng.random()).collect();
            let msg: Vec<u8> = (0..(key_len * 7) % 300).map(|_| rng.random()).collect();
            let theirs = reference_hmac(hash, &key, &msg);
            assert_eq!(hmac(hash, &key, &msg), theirs, "{hash:?} key {key_len}");
            assert_eq!(theirs.len(), hash.output_size());
        }
    }
}

#[test]
fn hkdf_matches_rustcrypto() {
    let mut rng = rand::rngs::ChaCha20Rng::seed_from_u64(5869);
    for hash in HASHES {
        let size = hash.output_size();
        let lengths = [
            0,
            1,
            size - 1,
            size,
            size + 1,
            2 * size,
            3 * size + 5,
            hash.max_hkdf_output(),
        ];
        for (i, &length) in lengths.iter().enumerate() {
            let salt: Vec<u8> = (0..[0, 13, 64, 129, 200][i % 5])
                .map(|_| rng.random())
                .collect();
            let ikm: Vec<u8> = (0..32 + i * 11).map(|_| rng.random()).collect();
            let info: Vec<u8> = (0..i * 17).map(|_| rng.random()).collect();
            let okm = hkdf(hash, &salt, &ikm, &info, length).unwrap();
            assert_eq!(
                okm[..],
                reference_hkdf(hash, &salt, &ikm, &info, length)[..],
                "{hash:?} {length}"
            );
        }
    }
}

#[test]
fn edges() {
    for hash in HASHES {
        // At most 255 blocks.
        let max = hash.max_hkdf_output();
        assert_eq!(max, 255 * hash.output_size());
        assert!(hkdf(hash, b"", b"ikm", b"", max).is_ok());
        assert_eq!(
            hkdf(hash, b"", b"ikm", b"", max + 1),
            Err(Error::InvalidParameterSet)
        );
        // An empty salt is HashLen zeros (RFC 5869 Section 2.2).
        assert_eq!(
            hkdf_extract(hash, b"", b"ikm"),
            hkdf_extract(hash, &vec![0; hash.output_size()], b"ikm")
        );
        // A prefix of a longer output is the shorter output.
        let long = hkdf(hash, b"s", b"k", b"i", 100).unwrap();
        assert_eq!(hkdf(hash, b"s", b"k", b"i", 37).unwrap()[..], long[..37]);

        // verify_hmac wants the whole tag, unchanged.
        let tag = hmac(hash, b"key", b"message");
        assert!(verify_hmac(hash, b"key", b"message", &tag));
        assert!(!verify_hmac(hash, b"key", b"message", &tag[..16]));
        assert!(!verify_hmac(
            hash,
            b"key",
            b"message",
            &[tag.clone(), vec![0]].concat()
        ));
        assert!(!verify_hmac(hash, b"key", b"massage", &tag));
        assert!(!verify_hmac(hash, b"kez", b"message", &tag));
        for i in 0..tag.len() {
            let mut bad = tag.clone();
            bad[i] ^= 1;
            assert!(!verify_hmac(hash, b"key", b"message", &bad));
        }
    }
    assert_eq!(Sha2::Sha256.output_size(), 32);
    assert_eq!(Sha2::Sha384.output_size(), 48);
    assert_eq!(Sha2::Sha512.output_size(), 64);
}
