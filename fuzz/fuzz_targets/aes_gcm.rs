#![no_main]
//! turtl's AES-256-GCM against RustCrypto's `aes-gcm`. The input gives the
//! key, the nonce, the additional data and a message. Both must encrypt the
//! message alike; both must agree on whether the message, read as a sealed
//! ciphertext, opens and to what; and the ciphertext with one bit flipped
//! must be refused.
use aes_gcm::aead::{Aead, KeyInit, Payload};
use turtl::aead::Aes256Gcm;

libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    let [aad_len, flip_at, rest @ ..] = data else {
        return;
    };
    let Some((key, rest)) = rest.split_first_chunk::<32>() else {
        return;
    };
    let Some((nonce, rest)) = rest.split_first_chunk::<12>() else {
        return;
    };
    let (aad, msg) = rest.split_at(usize::from(*aad_len).min(rest.len()));
    let flip = usize::from(*flip_at);
    let payload = |msg| Payload { msg, aad };
    let ours = Aes256Gcm::new(key);
    let reference = aes_gcm::Aes256Gcm::new(key.into());

    let sealed = ours.encrypt(nonce, aad, msg).unwrap();
    let expected = reference.encrypt(nonce.into(), payload(msg)).unwrap();
    assert_eq!(sealed, expected, "encryption of {} bytes", msg.len());

    let opened = ours.decrypt(nonce, aad, msg).ok().map(|p| p.to_vec());
    let expected = reference.decrypt(nonce.into(), payload(msg)).ok();
    assert_eq!(opened, expected, "decryption of {} bytes", msg.len());

    let mut flipped = sealed;
    let at = flip % flipped.len();
    flipped[at] ^= 1 << (flip % 8);
    assert!(
        ours.decrypt(nonce, aad, &flipped).is_err(),
        "bit {flip} flipped was accepted"
    );
});
