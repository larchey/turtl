#![no_main]
//! turtl's ChaCha20-Poly1305 and XChaCha20-Poly1305 against RustCrypto's
//! `chacha20poly1305`. The input gives the cipher, the key, the nonce, the
//! additional data and a message. Both must encrypt the message alike; both
//! must agree on whether the message, read as a sealed ciphertext, opens and
//! to what; and the ciphertext with one bit flipped must be refused.
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use turtl::aead::{ChaCha20Poly1305, XChaCha20Poly1305};

fn check(
    msg: &[u8],
    flip: usize,
    ours: (Vec<u8>, Option<Vec<u8>>, bool),
    theirs: (Vec<u8>, Option<Vec<u8>>),
) {
    let (sealed, opened, flipped_opens) = ours;
    assert_eq!(sealed, theirs.0, "encryption of {} bytes", msg.len());
    assert_eq!(opened, theirs.1, "decryption of {} bytes", msg.len());
    assert!(!flipped_opens, "bit {flip} flipped was accepted");
}

libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    let [which, aad_len, flip_at, rest @ ..] = data else {
        return;
    };
    let Some((key, rest)) = rest.split_first_chunk::<32>() else {
        return;
    };
    let Some((nonce, rest)) = rest.split_first_chunk::<24>() else {
        return;
    };
    let (aad, msg) = rest.split_at(usize::from(*aad_len).min(rest.len()));
    let flip = usize::from(*flip_at);
    let payload = |msg| Payload { msg, aad };
    if which % 2 == 0 {
        let nonce: &[u8; 12] = nonce[..12].try_into().unwrap();
        let ours = ChaCha20Poly1305::new(key);
        let reference = chacha20poly1305::ChaCha20Poly1305::new(key.into());
        let sealed = ours.encrypt(nonce, aad, msg).unwrap();
        let mut flipped = sealed.clone();
        flipped[flip % sealed.len()] ^= 1 << (flip % 8);
        check(
            msg,
            flip,
            (
                sealed,
                ours.decrypt(nonce, aad, msg).ok().map(|p| p.to_vec()),
                ours.decrypt(nonce, aad, &flipped).is_ok(),
            ),
            (
                reference.encrypt(nonce.into(), payload(msg)).unwrap(),
                reference.decrypt(nonce.into(), payload(msg)).ok(),
            ),
        );
    } else {
        let ours = XChaCha20Poly1305::new(key);
        let reference = chacha20poly1305::XChaCha20Poly1305::new(key.into());
        let sealed = ours.encrypt(nonce, aad, msg).unwrap();
        let mut flipped = sealed.clone();
        flipped[flip % sealed.len()] ^= 1 << (flip % 8);
        check(
            msg,
            flip,
            (
                sealed,
                ours.decrypt(nonce, aad, msg).ok().map(|p| p.to_vec()),
                ours.decrypt(nonce, aad, &flipped).is_ok(),
            ),
            (
                reference.encrypt(nonce.into(), payload(msg)).unwrap(),
                reference.decrypt(nonce.into(), payload(msg)).ok(),
            ),
        );
    }
});
