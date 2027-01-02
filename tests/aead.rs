//! ChaCha20-Poly1305 and XChaCha20-Poly1305 against RustCrypto's
//! `chacha20poly1305`, an independent implementation, over lengths around every
//! block boundary; tampering; and the in-place API. RFC 8439's and the XChaCha
//! draft's vectors are unit tests in `src/aead.rs`, and Wycheproof's are in
//! `tests/wycheproof.rs`.
#![cfg(feature = "aead")]

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use rand::{RngExt, SeedableRng};
use turtl::aead::{ChaCha20Poly1305, XChaCha20Poly1305, TAG_SIZE};
use turtl::Error;

fn rng() -> rand::rngs::ChaCha20Rng {
    rand::rngs::ChaCha20Rng::seed_from_u64(8439)
}

/// Lengths on both sides of the 16-byte Poly1305 and 64-byte ChaCha20 blocks.
fn lengths() -> impl Iterator<Item = usize> {
    (0..=130).chain([191, 192, 193, 255, 256, 257, 1000, 4096, 4097])
}

#[test]
fn chacha20_poly1305_matches_rustcrypto() {
    let mut rng = rng();
    for len in lengths() {
        let key: [u8; 32] = rng.random();
        let nonce: [u8; 12] = rng.random();
        let aad: Vec<u8> = (0..len % 37).map(|_| rng.random()).collect();
        let msg: Vec<u8> = (0..len).map(|_| rng.random()).collect();
        let theirs = chacha20poly1305::ChaCha20Poly1305::new(&key.into())
            .encrypt(
                &nonce.into(),
                Payload {
                    msg: &msg,
                    aad: &aad,
                },
            )
            .unwrap();
        let cipher = ChaCha20Poly1305::new(&key);
        assert_eq!(
            cipher.encrypt(&nonce, &aad, &msg).unwrap(),
            theirs,
            "length {len}"
        );
        assert_eq!(cipher.decrypt(&nonce, &aad, &theirs).unwrap()[..], msg[..]);
    }
}

#[test]
fn xchacha20_poly1305_matches_rustcrypto() {
    let mut rng = rng();
    for len in lengths() {
        let key: [u8; 32] = rng.random();
        let nonce: [u8; 24] = rng.random();
        let aad: Vec<u8> = (0..len % 41).map(|_| rng.random()).collect();
        let msg: Vec<u8> = (0..len).map(|_| rng.random()).collect();
        let theirs = chacha20poly1305::XChaCha20Poly1305::new(&key.into())
            .encrypt(
                &nonce.into(),
                Payload {
                    msg: &msg,
                    aad: &aad,
                },
            )
            .unwrap();
        let cipher = XChaCha20Poly1305::new(&key);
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
    let (key, nonce, aad) = ([7u8; 32], [9u8; 24], b"header".to_vec());
    let cipher = XChaCha20Poly1305::new(&key);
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
        assert_eq!(
            cipher.decrypt(&nonce, &bad, &sealed),
            Err(Error::InvalidCiphertext)
        );
    }
    assert_eq!(
        cipher.decrypt(&nonce, b"header!", &sealed),
        Err(Error::InvalidCiphertext)
    );
    assert_eq!(
        cipher.decrypt(&nonce, b"", &sealed),
        Err(Error::InvalidCiphertext)
    );
    for i in 0..nonce.len() {
        let mut bad = nonce;
        bad[i] ^= 1;
        assert_eq!(
            cipher.decrypt(&bad, &aad, &sealed),
            Err(Error::InvalidCiphertext)
        );
    }
    let other = XChaCha20Poly1305::new(&[8u8; 32]);
    assert_eq!(
        other.decrypt(&nonce, &aad, &sealed),
        Err(Error::InvalidCiphertext)
    );
    // Truncated or extended.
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
    let cipher = ChaCha20Poly1305::new(&rng.random());
    let xcipher = XChaCha20Poly1305::new(&rng.random());
    for len in [0, 1, 63, 64, 65, 300] {
        let msg: Vec<u8> = (0..len).map(|_| rng.random()).collect();
        let (nonce, xnonce): ([u8; 12], [u8; 24]) = (rng.random(), rng.random());

        let mut buffer = msg.clone();
        let tag = cipher.encrypt_in_place(&nonce, b"ad", &mut buffer).unwrap();
        let combined = cipher.encrypt(&nonce, b"ad", &msg).unwrap();
        assert_eq!(combined[..len], buffer[..]);
        assert_eq!(combined[len..], tag[..]);
        cipher
            .decrypt_in_place(&nonce, b"ad", &mut buffer, &tag)
            .unwrap();
        assert_eq!(buffer, msg);

        let mut buffer = msg.clone();
        let tag = xcipher
            .encrypt_in_place(&xnonce, b"ad", &mut buffer)
            .unwrap();
        let combined = xcipher.encrypt(&xnonce, b"ad", &msg).unwrap();
        assert_eq!(combined[..len], buffer[..]);
        assert_eq!(combined[len..], tag[..]);
        let sealed = buffer.clone();
        let mut bad = tag;
        bad[0] ^= 1;
        assert_eq!(
            xcipher.decrypt_in_place(&xnonce, b"ad", &mut buffer, &bad),
            Err(Error::InvalidCiphertext)
        );
        assert_eq!(buffer, sealed, "a refused message is left as it was");
        xcipher
            .decrypt_in_place(&xnonce, b"ad", &mut buffer, &tag)
            .unwrap();
        assert_eq!(buffer, msg);
    }
}

#[test]
fn nonces_and_constants() {
    assert_eq!(TAG_SIZE, 16);
    assert_eq!(ChaCha20Poly1305::NONCE_SIZE, 12);
    assert_eq!(XChaCha20Poly1305::NONCE_SIZE, 24);
    assert_eq!(ChaCha20Poly1305::MAX_PLAINTEXT_SIZE, 274_877_906_880);
    assert_eq!(XChaCha20Poly1305::MAX_PLAINTEXT_SIZE, 274_877_906_880);
    let a = XChaCha20Poly1305::generate_nonce().unwrap();
    let b = XChaCha20Poly1305::generate_nonce().unwrap();
    assert_ne!(a, b);
    let mut rng = rng();
    assert_ne!(
        XChaCha20Poly1305::generate_nonce_with_rng(&mut rng).unwrap(),
        XChaCha20Poly1305::generate_nonce_with_rng(&mut rng).unwrap()
    );
    // The key stays out of debug output.
    let debug = format!("{:?}", ChaCha20Poly1305::new(&[0x5a; 32]));
    assert_eq!(debug, "ChaCha20Poly1305 { .. }");
    assert_eq!(
        format!("{:?}", XChaCha20Poly1305::new(&[0x5a; 32])),
        "XChaCha20Poly1305 { .. }"
    );
}
