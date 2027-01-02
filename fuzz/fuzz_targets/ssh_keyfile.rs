//! OpenSSH private key files for ssh-mldsa87-p384, encrypted and not.
//!
//! The first byte picks the mode. Reading: the rest is a key file, read
//! with and without a fixed passphrase; it must never panic. Editing: the
//! rest changes bytes of a genuine encrypted file (one per cipher turtl
//! reads); reading it must never panic, and may succeed only with the
//! original key. Writing: the rest gives a comment and a passphrase; the
//! file turtl writes must read back to the same key.
//!
//! cargo-fuzz builds with `cfg(fuzzing)`, under which turtl's `MAX_ROUNDS`
//! is 2, so a mutated count cannot stall the fuzzer.
#![no_main]

use libfuzzer_sys::fuzz_target;
use std::sync::OnceLock;
use turtl::common::base64;
use turtl::ssh::mldsa87_p384::SigningKey;

const PASSPHRASE: &[u8] = b"turtl-fuzz";

/// Hands out the bytes it was made with, then zeros.
struct Bytes<'a>(&'a [u8]);

impl turtl::rand_core::TryRng for Bytes<'_> {
    type Error = core::convert::Infallible;
    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        unimplemented!()
    }
    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        unimplemented!()
    }
    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), Self::Error> {
        for b in dest {
            *b = self.0.split_off_first().copied().unwrap_or(0);
        }
        Ok(())
    }
}

impl turtl::rand_core::TryCryptoRng for Bytes<'_> {}

fn key() -> &'static SigningKey {
    static KEY: OnceLock<SigningKey> = OnceLock::new();
    KEY.get_or_init(|| {
        let ecdsa = turtl::ecdsa::p384::SigningKey::from_bytes(&[1; 48]).unwrap();
        SigningKey::from_parts(&[2; 32], &ecdsa).unwrap()
    })
}

fn unarmor(pem: &str) -> Vec<u8> {
    let body: String = pem.lines().filter(|l| !l.starts_with("-----")).collect();
    base64::decode(body.as_bytes()).unwrap().to_vec()
}

fn armor(raw: &[u8]) -> String {
    format!(
        "-----BEGIN OPENSSH PRIVATE KEY-----\n{}\n-----END OPENSSH PRIVATE KEY-----\n",
        base64::encode(raw)
    )
}

/// Genuine files: turtl's aes256-ctr, and the same with the name changed to
/// the AEAD ciphers (their tags then fail, but every check before runs).
fn files() -> &'static [Vec<u8>; 3] {
    static FILES: OnceLock<[Vec<u8>; 3]> = OnceLock::new();
    FILES.get_or_init(|| {
        let pem = key()
            .to_openssh_encrypted_with_rng("fuzz", PASSPHRASE, 1, &mut Bytes(&[7; 20]))
            .unwrap();
        let ctr = unarmor(&pem);
        let renamed = |name: &[u8], tag: usize| {
            let mut raw = ctr[..15].to_vec();
            raw.extend_from_slice(&(name.len() as u32).to_be_bytes());
            raw.extend_from_slice(name);
            raw.extend_from_slice(&ctr[15 + 4 + 10..]);
            raw.extend(std::iter::repeat_n(0, tag));
            raw
        };
        [
            ctr.clone(),
            renamed(b"aes256-gcm@openssh.com", 16),
            renamed(b"chacha20-poly1305@openssh.com", 16),
        ]
    })
}

fn same(a: &SigningKey, b: &SigningKey) -> bool {
    a.public_key() == b.public_key() && a.mldsa_seed() == b.mldsa_seed()
}

fuzz_target!(|data: &[u8]| {
    let Some((&mode, rest)) = data.split_first() else {
        return;
    };
    match mode % 3 {
        0 => {
            if let Ok(text) = core::str::from_utf8(rest) {
                let _ = SigningKey::from_openssh(text);
                let _ = SigningKey::from_openssh_encrypted(text, PASSPHRASE);
            }
        }
        1 => {
            // Pairs of (position, value) edit one of the genuine files.
            let Some((&which, edits)) = rest.split_first() else {
                return;
            };
            let mut raw = files()[usize::from(which) % 3].clone();
            for pair in edits.chunks_exact(3) {
                let at = usize::from(u16::from_be_bytes([pair[0], pair[1]])) % raw.len();
                raw[at] = pair[2];
            }
            if let Ok(read) = SigningKey::from_openssh_encrypted(&armor(&raw), PASSPHRASE) {
                assert!(same(&read, key()));
            }
        }
        _ => {
            let split = rest.first().map_or(0, |&n| usize::from(n)).min(rest.len());
            let (comment, passphrase) = rest.split_at(split);
            let comment = String::from_utf8_lossy(comment);
            let plain = key().to_openssh(&comment);
            assert!(same(&SigningKey::from_openssh(&plain).unwrap(), key()));
            match key().to_openssh_encrypted_with_rng(&comment, passphrase, 1, &mut Bytes(rest)) {
                Ok(pem) => assert!(same(
                    &SigningKey::from_openssh_encrypted(&pem, passphrase).unwrap(),
                    key()
                )),
                Err(e) => {
                    assert!(passphrase.is_empty(), "{e:?}");
                }
            }
        }
    }
});
