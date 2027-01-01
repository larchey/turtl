//! OpenSSH's ssh-mldsa87-p384 parsers on attacker input: a public key blob,
//! a public key line, a signature blob, a private key file, a certificate
//! line and an armored SSH signature must never panic, and a parsed public
//! key must encode back to the same blob.
//! Signatures from one fixed key, edited at one bit, must not verify.
//!
//! Input: a mode byte, then the data.
#![no_main]

use libfuzzer_sys::fuzz_target;
use std::sync::OnceLock;
use turtl::ssh::certificate::Certificate;
use turtl::ssh::mldsa87_p384::{PublicKey, SigningKey};
use turtl::ssh::sshsig;

fn key() -> &'static (SigningKey, Vec<u8>) {
    static KEY: OnceLock<(SigningKey, Vec<u8>)> = OnceLock::new();
    KEY.get_or_init(|| {
        let ecdsa = turtl::ecdsa::p384::SigningKey::from_bytes(&[1; 48]).unwrap();
        let key = SigningKey::from_parts(&[2; 32], &ecdsa).unwrap();
        let signature = key.sign_deterministic(b"fuzz").unwrap();
        (key, signature)
    })
}

fuzz_target!(|data: &[u8]| {
    let Some((&mode, rest)) = data.split_first() else {
        return;
    };
    let (key, genuine) = key();
    match mode % 7 {
        0 => {
            if let Ok(public) = PublicKey::from_blob(rest) {
                assert_eq!(public.to_blob(), rest);
            }
        }
        1 => {
            if let Ok(line) = core::str::from_utf8(rest) {
                if let Ok(public) = PublicKey::from_openssh(line) {
                    let again = PublicKey::from_openssh(&public.to_openssh("")).unwrap();
                    assert_eq!(again, public);
                }
            }
        }
        2 => {
            let _ = key.public_key().verify(b"fuzz", rest);
        }
        3 => {
            if let Ok(text) = core::str::from_utf8(rest) {
                let _ = SigningKey::from_openssh(text);
            }
        }
        4 => {
            if let Ok(text) = core::str::from_utf8(rest) {
                if let Ok(certificate) = Certificate::from_openssh(text) {
                    let _ = certificate.verify(&key.public_key());
                }
            }
        }
        5 => {
            if let Ok(text) = core::str::from_utf8(rest) {
                let _ = sshsig::verify(&key.public_key(), "file", b"fuzz", text);
            }
        }
        _ => {
            // Flip one bit of the genuine signature; it must stop verifying.
            let bit = rest
                .iter()
                .fold(0usize, |a, &b| a.wrapping_mul(251).wrapping_add(b.into()));
            let mut bad = genuine.clone();
            let i = bit % (bad.len() * 8);
            bad[i / 8] ^= 1 << (i % 8);
            assert!(!key.public_key().verify(b"fuzz", &bad), "bit {i}");
        }
    }
});
