//! AES-256-GCM against NIST's CAVP vectors (every AES-256 case with a 96-bit
//! IV and a 128-bit tag, from `tests/data/aes_gcm/cavp.json`) and against
//! RustCrypto's `aes-gcm`, an independent implementation, over lengths around
//! every block boundary; tampering; and the in-place API. FIPS 197's AES-256
//! vector and the S-box and GHASH checks are unit tests in `src/aead/`, and
//! Wycheproof's vectors are in `tests/wycheproof.rs`.
#![cfg(feature = "aead")]

use aes_gcm::aead::{Aead, KeyInit, Payload};
use rand::{RngExt, SeedableRng};
use serde_json::Value;
use turtl::aead::{Aes256Gcm, TAG_SIZE};
use turtl::Error;

const CAVP: &str = include_str!("data/aes_gcm/cavp.json");

fn hex(v: &Value, field: &str) -> Vec<u8> {
    let s = v[field].as_str().unwrap();
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn rng() -> rand::rngs::ChaCha20Rng {
    rand::rngs::ChaCha20Rng::seed_from_u64(38)
}

#[test]
fn cavp_vectors() {
    let file: Value = serde_json::from_str(CAVP).unwrap();
    let (mut valid, mut invalid) = (0, 0);
    for (section, v) in ["encrypt", "decrypt"]
        .iter()
        .flat_map(|s| file[s].as_array().unwrap().iter().map(move |v| (s, v)))
    {
        let key: [u8; 32] = hex(v, "key").try_into().unwrap();
        let nonce: [u8; 12] = hex(v, "iv").try_into().unwrap();
        let aad = hex(v, "aad");
        let mut sealed = hex(v, "ct");
        sealed.extend(hex(v, "tag"));
        let cipher = Aes256Gcm::new(&key);
        let opened = cipher.decrypt(&nonce, &aad, &sealed);
        if v["result"] == "valid" {
            let pt = hex(v, "pt");
            assert_eq!(opened.unwrap()[..], pt[..], "{section} {v}");
            assert_eq!(cipher.encrypt(&nonce, &aad, &pt).unwrap(), sealed);
            valid += 1;
        } else {
            assert_eq!(opened, Err(Error::InvalidCiphertext), "{section} {v}");
            invalid += 1;
        }
    }
    assert_eq!((valid, invalid), (559, 191));
}

#[test]
fn matches_rustcrypto() {
    let mut rng = rng();
    let lengths = (0..=130).chain([191, 192, 193, 255, 256, 257, 1000, 4096, 4097]);
    for len in lengths {
        let key: [u8; 32] = rng.random();
        let nonce: [u8; 12] = rng.random();
        let aad: Vec<u8> = (0..len % 37).map(|_| rng.random()).collect();
        let msg: Vec<u8> = (0..len).map(|_| rng.random()).collect();
        let theirs = aes_gcm::Aes256Gcm::new(&key.into())
            .encrypt(
                &nonce.into(),
                Payload {
                    msg: &msg,
                    aad: &aad,
                },
            )
            .unwrap();
        let cipher = Aes256Gcm::new(&key);
        assert_eq!(
            cipher.encrypt(&nonce, &aad, &msg).unwrap(),
            theirs,
            "length {len}"
        );
        assert_eq!(cipher.decrypt(&nonce, &aad, &theirs).unwrap()[..], msg[..]);
    }
}

/// Any change to the ciphertext, the tag, the additional data, the nonce or
/// the key is refused.
#[test]
fn tampering_is_refused() {
    let (key, nonce, aad) = ([7u8; 32], [9u8; 12], b"header".to_vec());
    let cipher = Aes256Gcm::new(&key);
    let sealed = cipher
        .encrypt(&nonce, &aad, b"a message of some length")
        .unwrap();
    for i in 0..sealed.len() {
        for bit in 0..8 {
            let mut bad = sealed.clone();
            bad[i] ^= 1 << bit;
            assert_eq!(
                cipher.decrypt(&nonce, &aad, &bad),
                Err(Error::InvalidCiphertext)
            );
        }
    }
    for i in 0..aad.len() {
        let mut bad = aad.clone();
        bad[i] ^= 1;
        assert!(cipher.decrypt(&nonce, &bad, &sealed).is_err());
    }
    // Moving bytes between the additional data and the ciphertext changes
    // the lengths block.
    assert!(cipher.decrypt(&nonce, b"", &sealed).is_err());
    assert!(cipher.decrypt(&nonce, b"header\0", &sealed).is_err());
    for i in 0..nonce.len() {
        let mut bad = nonce;
        bad[i] ^= 1;
        assert!(cipher.decrypt(&bad, &aad, &sealed).is_err());
    }
    assert!(Aes256Gcm::new(&[8u8; 32])
        .decrypt(&nonce, &aad, &sealed)
        .is_err());
    for len in 0..sealed.len() {
        assert!(cipher.decrypt(&nonce, &aad, &sealed[..len]).is_err());
    }
    let mut longer = sealed.clone();
    longer.push(0);
    assert!(cipher.decrypt(&nonce, &aad, &longer).is_err());
    assert_eq!(
        cipher.decrypt(&nonce, &aad, &sealed).unwrap()[..],
        b"a message of some length"[..]
    );
}

#[test]
fn in_place_matches_combined() {
    let mut rng = rng();
    let cipher = Aes256Gcm::new(&rng.random());
    for len in [0, 1, 15, 16, 17, 63, 64, 65, 300] {
        let msg: Vec<u8> = (0..len).map(|_| rng.random()).collect();
        let nonce: [u8; 12] = rng.random();
        let mut buffer = msg.clone();
        let tag = cipher.encrypt_in_place(&nonce, b"ad", &mut buffer).unwrap();
        let combined = cipher.encrypt(&nonce, b"ad", &msg).unwrap();
        assert_eq!(combined[..len], buffer[..]);
        assert_eq!(combined[len..], tag[..]);
        let sealed = buffer.clone();
        let mut bad = tag;
        bad[TAG_SIZE - 1] ^= 1;
        assert_eq!(
            cipher.decrypt_in_place(&nonce, b"ad", &mut buffer, &bad),
            Err(Error::InvalidCiphertext)
        );
        assert_eq!(buffer, sealed, "a refused message is left as it was");
        cipher
            .decrypt_in_place(&nonce, b"ad", &mut buffer, &tag)
            .unwrap();
        assert_eq!(buffer, msg);
    }
}

#[test]
fn constants_and_debug() {
    assert_eq!(Aes256Gcm::NONCE_SIZE, 12);
    assert_eq!(Aes256Gcm::MAX_PLAINTEXT_SIZE, 68_719_476_704);
    let cipher = Aes256Gcm::new(&[0x5a; 32]);
    assert_eq!(format!("{cipher:?}"), "Aes256Gcm { .. }");
    // A clone is the same cipher.
    let sealed = cipher.clone().encrypt(&[1; 12], b"", b"x").unwrap();
    assert_eq!(&cipher.decrypt(&[1; 12], b"", &sealed).unwrap()[..], b"x");
}
