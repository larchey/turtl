//! OpenSSH private key files for `ssh-mldsa87-p384`, against stock OpenSSH
//! 10.7p2 (`tests/data/ssh/make.sh`; test keys only).
//!
//! - turtl's unencrypted file (`ca.turtl`) is byte for byte what
//!   `ssh-keygen` wrote for the same key, but for the random check value;
//!   `make.sh check` has `ssh-keygen` read it.
//! - With `ssh-encryption`, turtl reads the files `ssh-keygen -p` encrypted
//!   with each cipher it offers for them that turtl reads: `aes256-ctr` (the
//!   default, with the default 32 rounds), `aes256-gcm@openssh.com` and
//!   `chacha20-poly1305@openssh.com`; and it refuses a wrong passphrase.
//! - turtl's encrypted file (`ca.turtl-encrypted`, from a seeded generator)
//!   is what `make.sh check` has stock `ssh-keygen` decrypt, re-encrypt and
//!   sign with, and refuse under a wrong passphrase.
//!
//! Set `TURTL_SSH_WRITE=1` to write turtl's files again.
#![cfg(feature = "ssh")]

use turtl::common::base64;
use turtl::ssh::mldsa87_p384::SigningKey;
use turtl::Error;

const PASSPHRASE: &[u8] = b"turtl test passphrase";

fn path(name: &str) -> String {
    format!("{}/tests/data/ssh/{name}", env!("CARGO_MANIFEST_DIR"))
}

fn text(name: &str) -> String {
    std::fs::read_to_string(path(name)).unwrap_or_else(|e| panic!("{name}: {e}"))
}

fn ca() -> SigningKey {
    SigningKey::from_openssh(&text("ca")).unwrap()
}

/// The bytes inside an OpenSSH private key file.
fn unarmor(pem: &str) -> Vec<u8> {
    let body: String = pem.lines().filter(|l| !l.starts_with("-----")).collect();
    base64::decode(body.as_bytes()).unwrap().to_vec()
}

/// `raw` as an OpenSSH private key file, in 70-column lines.
fn armor(raw: &[u8]) -> String {
    let b64 = base64::encode(raw);
    let mut out = String::from("-----BEGIN OPENSSH PRIVATE KEY-----\n");
    for line in b64.as_bytes().chunks(70) {
        out.push_str(std::str::from_utf8(line).unwrap());
        out.push('\n');
    }
    out + "-----END OPENSSH PRIVATE KEY-----\n"
}

fn same_key(a: &SigningKey, b: &SigningKey) -> bool {
    a.public_key() == b.public_key()
        && a.mldsa_seed() == b.mldsa_seed()
        && a.ecdsa().as_bytes() == b.ecdsa().as_bytes()
}

/// Where the private section starts in an unencrypted file, after the
/// magic, "none", "none", "", the key count, the public key and the
/// section's length.
fn private_section_start(raw: &[u8]) -> usize {
    let mut at = 15;
    for _ in 0..3 {
        at += 4 + u32::from_be_bytes(raw[at..at + 4].try_into().unwrap()) as usize;
    }
    at += 4;
    at += 4 + u32::from_be_bytes(raw[at..at + 4].try_into().unwrap()) as usize;
    at + 4
}

#[test]
fn unencrypted_file_is_what_ssh_keygen_writes() {
    let key = ca();
    let ours = key.to_openssh("turtl test CA");
    if std::env::var_os("TURTL_SSH_WRITE").is_some() {
        std::fs::write(path("ca.turtl"), ours.as_bytes()).unwrap();
    }
    assert_eq!(*ours, text("ca.turtl"));
    let theirs = text("ca");
    // The same lines, of the same lengths.
    let widths = |s: &str| s.lines().map(str::len).collect::<Vec<_>>();
    assert_eq!(widths(&ours), widths(&theirs));
    // The same bytes, but for the two copies of the random check value.
    let (mut a, mut b) = (unarmor(&ours), unarmor(&theirs));
    let at = private_section_start(&b);
    assert_eq!(a[at..at + 4], a[at + 4..at + 8]);
    a[at..at + 8].fill(0);
    b[at..at + 8].fill(0);
    assert_eq!(a, b);
    assert!(same_key(&SigningKey::from_openssh(&ours).unwrap(), &key));
    // Any comment, the empty one included.
    for comment in ["", "a", "ab", "abc", "comment with spaces", "ünïcödé"] {
        let pem = key.to_openssh(comment);
        assert!(
            same_key(&SigningKey::from_openssh(&pem).unwrap(), &key),
            "{comment:?}"
        );
    }
}

#[cfg(feature = "ssh-encryption")]
mod encrypted {
    use super::*;
    use rand::SeedableRng;
    use turtl::ssh::{DEFAULT_ROUNDS, MAX_ROUNDS};

    const FILES: [&str; 3] = ["ca-aes256-ctr", "ca-aes256-gcm", "ca-chacha20-poly1305"];

    #[test]
    fn reads_what_ssh_keygen_encrypted() {
        let key = ca();
        for file in FILES {
            let read = SigningKey::from_openssh_encrypted(&text(file), PASSPHRASE)
                .unwrap_or_else(|e| panic!("{file}: {e:?}"));
            assert!(same_key(&read, &key), "{file}");
        }
        // ssh-keygen's default rounds, which turtl writes too.
        let raw = unarmor(&text("ca-aes256-ctr"));
        let rounds_at = 15 + 4 + 10 + 4 + 6 + 4 + 4 + 16;
        assert_eq!(
            u32::from_be_bytes(raw[rounds_at..rounds_at + 4].try_into().unwrap()),
            DEFAULT_ROUNDS
        );
    }

    #[test]
    fn wrong_passphrase_is_refused() {
        for file in FILES {
            let pem = text(file);
            for wrong in [&b"turtl test passphrasE"[..], b"x", b""] {
                assert_eq!(
                    SigningKey::from_openssh_encrypted(&pem, wrong).err(),
                    Some(Error::InvalidPrivateKey),
                    "{file}"
                );
            }
        }
    }

    #[test]
    fn encrypted_and_plain_files_are_not_mixed_up() {
        for file in FILES {
            assert_eq!(
                SigningKey::from_openssh(&text(file)).err(),
                Some(Error::InvalidEncoding)
            );
        }
        assert_eq!(
            SigningKey::from_openssh_encrypted(&text("ca"), PASSPHRASE).err(),
            Some(Error::InvalidEncoding)
        );
    }

    fn rng() -> rand::rngs::ChaCha20Rng {
        rand::rngs::ChaCha20Rng::seed_from_u64(0x55_4b)
    }

    #[test]
    fn turtl_file_is_what_openssh_accepted() {
        let key = ca();
        let pem = key
            .to_openssh_encrypted_with_rng("turtl test CA", PASSPHRASE, 4, &mut rng())
            .unwrap();
        if std::env::var_os("TURTL_SSH_WRITE").is_some() {
            std::fs::write(path("ca.turtl-encrypted"), &pem).unwrap();
        }
        assert_eq!(pem, text("ca.turtl-encrypted"));
        assert!(same_key(
            &SigningKey::from_openssh_encrypted(&pem, PASSPHRASE).unwrap(),
            &key
        ));
        // aes256-ctr and bcrypt, as ssh-keygen writes by default.
        let raw = unarmor(&pem);
        assert_eq!(&raw[15 + 4..15 + 4 + 10], b"aes256-ctr");
        assert_eq!(&raw[15 + 4 + 10 + 4..15 + 4 + 10 + 4 + 6], b"bcrypt");
    }

    #[test]
    fn fresh_files_differ_and_read_back() {
        let key = ca();
        let a = key.to_openssh_encrypted("a", PASSPHRASE).unwrap();
        let b = key.to_openssh_encrypted("a", PASSPHRASE).unwrap();
        assert_ne!(a, b);
        for pem in [a, b] {
            assert!(same_key(
                &SigningKey::from_openssh_encrypted(&pem, PASSPHRASE).unwrap(),
                &key
            ));
        }
    }

    #[test]
    fn writing_checks_its_parameters() {
        let key = ca();
        for (passphrase, rounds) in [(&b""[..], 4), (PASSPHRASE, 0), (PASSPHRASE, MAX_ROUNDS + 1)] {
            assert_eq!(
                key.to_openssh_encrypted_with_rng("", passphrase, rounds, &mut rng())
                    .err(),
                Some(Error::InvalidParameterSet)
            );
        }
    }

    /// `raw` with `from` replaced by `to` once, at the first place it occurs.
    fn patch(raw: &[u8], from: &[u8], to: &[u8]) -> Vec<u8> {
        let at = raw.windows(from.len()).position(|w| w == from).unwrap();
        [&raw[..at], to, &raw[at + from.len()..]].concat()
    }

    #[test]
    fn damaged_files_are_refused() {
        let ctr = unarmor(&text("ca-aes256-ctr"));
        let gcm = unarmor(&text("ca-aes256-gcm"));
        let chacha = unarmor(&text("ca-chacha20-poly1305"));
        let read = |raw: &[u8]| SigningKey::from_openssh_encrypted(&armor(raw), PASSPHRASE).err();

        // Ciphers turtl does not read, and another KDF.
        assert_eq!(
            read(&patch(&ctr, b"aes256-ctr", b"aes128-ctr")),
            Some(Error::InvalidParameterSet)
        );
        assert_eq!(
            read(&patch(&gcm, b"aes256-gcm", b"aes128-gcm")),
            Some(Error::InvalidParameterSet)
        );
        assert_eq!(
            read(&patch(&ctr, b"bcrypt", b"bcrypz")),
            Some(Error::InvalidParameterSet)
        );
        // Too many rounds, or none.
        let rounds_at = 15 + 4 + 10 + 4 + 6 + 4 + 4 + 16;
        for rounds in [0, MAX_ROUNDS + 1, u32::MAX] {
            let mut raw = ctr.clone();
            raw[rounds_at..rounds_at + 4].copy_from_slice(&rounds.to_be_bytes());
            assert_eq!(read(&raw), Some(Error::InvalidParameterSet), "{rounds}");
        }
        // A changed salt or ciphertext: the AEAD ciphers' tags fail, and
        // aes256-ctr's check values or the key inside do.
        for raw in [&ctr, &gcm, &chacha] {
            let salt_at = raw.windows(6).position(|w| w == b"bcrypt").unwrap() + 6 + 4 + 4;
            let mut salted = raw.clone();
            salted[salt_at] ^= 1;
            assert_eq!(read(&salted), Some(Error::InvalidPrivateKey));
            let tag = if raw == &ctr { 0 } else { 16 };
            for back in [tag + 1, tag + 100, raw.len() - 200] {
                let mut flipped = raw.clone();
                let at = raw.len() - back;
                flipped[at] ^= 0x80;
                assert!(read(&flipped).is_some(), "byte {at}");
            }
        }
        // A tag cut short, or data after it.
        assert_eq!(read(&gcm[..gcm.len() - 1]), Some(Error::InvalidEncoding));
        assert_eq!(
            read(&[&chacha[..], &[0]].concat()),
            Some(Error::InvalidEncoding)
        );
    }
}
