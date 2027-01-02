#![no_main]
//! HPKE on arbitrary input. The input picks the suite and gives the key
//! material, the encapsulation randomness, `info` and a message. A message
//! sealed to the derived key must open, and with one bit flipped must not.
//! The rest of the input, read as an `enc` and a ciphertext, must be refused
//! (or, for an `enc` of the right length, fail to open) without a panic.
use turtl::hpke::{Aead, Kdf, Kem, Suite};

libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    let [which, info_len, flip_at, rest @ ..] = data else {
        return;
    };
    let Some((ikm, rest)) = rest.split_first_chunk::<32>() else {
        return;
    };
    let Some((randomness, rest)) = rest.split_first_chunk::<64>() else {
        return;
    };
    let kem = [Kem::MlKem512, Kem::MlKem768, Kem::MlKem1024, Kem::MlKem768X25519][usize::from(which % 4)];
    let kdf = [Kdf::HkdfSha256, Kdf::HkdfSha384, Kdf::HkdfSha512][usize::from(which / 4 % 3)];
    let aead = [Aead::Aes256Gcm, Aead::ChaCha20Poly1305][usize::from(which / 12 % 2)];
    let suite = Suite::new(kem, kdf, aead);
    let (info, message) = rest.split_at(usize::from(*info_len).min(rest.len()));

    let (private_key, public_key) = suite.derive_key_pair(ikm).unwrap();
    let randomness = &randomness[..if kem == Kem::MlKem768X25519 { 64 } else { 32 }];
    let (enc, mut sender) = suite
        .setup_sender_deterministic(&public_key, info, randomness)
        .unwrap();
    let sealed = sender.seal(b"aad", message).unwrap();
    let mut receiver = suite.setup_receiver(&enc, &private_key, info).unwrap();
    let mut flipped = sealed.clone();
    let flip = usize::from(*flip_at);
    let at = flip % flipped.len();
    flipped[at] ^= 1 << (flip % 8);
    assert!(receiver.open(b"aad", &flipped).is_err(), "bit {flip} flipped was accepted");
    assert_eq!(&receiver.open(b"aad", &sealed).unwrap()[..], message);

    // Arbitrary bytes as an enc and a ciphertext.
    let (enc, ciphertext) = message.split_at(kem.enc_size().min(message.len()));
    if let Ok(mut receiver) = suite.setup_receiver(enc, &private_key, info) {
        assert_eq!(enc.len(), kem.enc_size());
        assert!(receiver.open(b"aad", ciphertext).is_err());
    }
});
