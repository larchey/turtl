//! Password-encrypted PKCS #8 keys, against OpenSSL 3.5 and RustCrypto.
//!
//! - turtl reads OpenSSL's encrypted ML-DSA key with PBKDF2 over HMAC-SHA256,
//!   -SHA384 and -SHA512, and refuses its SHA-1, AES-128, scrypt and PBES1
//!   files with the documented errors.
//! - `tests/data/openssl/encrypted/turtl.pem` was written by turtl and read
//!   by OpenSSL to the same key (`make.sh check` there); turtl still writes
//!   exactly those bytes.
//! - turtl writes the same bytes as RustCrypto's `pkcs8` for the same salt
//!   and IV, and each reads the other's.
//! - Wrong passwords, changed bytes and truncations are refused, and no
//!   input panics.
#![cfg(feature = "pkcs8-encryption")]

use pkcs8::der::SecretDocument;
use turtl::pkcs8::{
    decrypt_private_key_der, encrypt_private_key_der, encrypted_private_key_der,
    encrypted_private_key_pem, DecodePrivateKey, EncodePrivateKey, MAX_ITERATIONS,
};
use turtl::{dsa, kem, slh_dsa, Error};

const PASSWORD: &[u8] = b"turtl-test-password";
/// Few iterations, to keep the tests fast; OpenSSL's files use the same.
const ITERATIONS: u32 = 2048;

fn text(name: &str) -> String {
    let path = format!("{}/tests/data/openssl/{name}", env!("CARGO_MANIFEST_DIR"));
    std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{path}: {e}"))
}

/// The DER inside OpenSSL's unencrypted PEM key.
fn plain_der() -> Vec<u8> {
    let pem = text("ml-dsa-65.key");
    let (label, doc) = SecretDocument::from_pem(&pem).unwrap();
    assert_eq!(label, "PRIVATE KEY");
    doc.as_bytes().to_vec()
}

/// Gives out 0, 1, 2, ... so the salt and IV are fixed.
struct Counter(u8);

impl rand::TryRng for Counter {
    type Error = core::convert::Infallible;
    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        unimplemented!()
    }
    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        unimplemented!()
    }
    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), Self::Error> {
        for b in dest {
            *b = self.0;
            self.0 = self.0.wrapping_add(1);
        }
        Ok(())
    }
}

impl rand::TryCryptoRng for Counter {}

#[test]
fn reads_openssl_files() {
    let original = dsa::KeyPair::from_pkcs8_pem(&text("ml-dsa-65.key")).unwrap();
    for hash in ["sha256", "sha384", "sha512"] {
        let pem = text(&format!("encrypted/aes-256-cbc-{hash}.pem"));
        // The decrypted DER is OpenSSL's unencrypted key, byte for byte.
        let der = encrypted_private_key_der(&pem).unwrap();
        assert_eq!(
            decrypt_private_key_der(&der, PASSWORD).unwrap()[..],
            plain_der()[..],
            "{hash}"
        );
        let pair = dsa::KeyPair::from_encrypted_pkcs8_pem(&pem, PASSWORD).unwrap();
        assert_eq!(
            pair.private_key().as_bytes(),
            original.private_key().as_bytes(),
            "{hash}"
        );
        assert!(
            dsa::KeyPair::from_encrypted_pkcs8_pem(&pem, b"turtl-test-passwore").is_err(),
            "{hash}"
        );
    }
}

#[test]
fn refuses_other_openssl_schemes() {
    for (file, error) in [
        ("prf-sha1", Error::HashTooWeak),
        ("aes-128-cbc", Error::InvalidParameterSet),
        ("scrypt", Error::InvalidParameterSet),
        ("pbes1", Error::InvalidParameterSet),
    ] {
        let pem = text(&format!("encrypted/{file}.pem"));
        assert_eq!(
            dsa::KeyPair::from_encrypted_pkcs8_pem(&pem, PASSWORD).err(),
            Some(error),
            "{file}"
        );
    }
}

/// Writes the fixture that OpenSSL was shown to read, and checks turtl still
/// writes it. Set `TURTL_WRITE_FIXTURE=1` to write it afresh.
#[test]
fn turtl_writes_the_fixture() {
    let der = encrypt_private_key_der(&plain_der(), PASSWORD, ITERATIONS, &mut Counter(0)).unwrap();
    let pem = encrypted_private_key_pem(&der);
    let path = format!(
        "{}/tests/data/openssl/encrypted/turtl.pem",
        env!("CARGO_MANIFEST_DIR")
    );
    if std::env::var_os("TURTL_WRITE_FIXTURE").is_some() {
        std::fs::write(&path, &pem).unwrap();
    }
    assert_eq!(pem, std::fs::read_to_string(&path).unwrap());
    assert_eq!(encrypted_private_key_der(&pem).unwrap(), der);
}

/// turtl and RustCrypto's `pkcs8` write the same bytes for the same salt,
/// IV and iteration count, and each decrypts the other's.
#[test]
fn matches_rustcrypto() {
    use pkcs8::pkcs5::pbes2::Parameters;
    use pkcs8::{EncryptedPrivateKeyInfoRef, PrivateKeyInfoRef};
    let der = plain_der();
    for start in [0u8, 0x80] {
        let ours =
            encrypt_private_key_der(&der, PASSWORD, ITERATIONS, &mut Counter(start)).unwrap();
        let salt: Vec<u8> = (0..16).map(|i| start.wrapping_add(i)).collect();
        let iv: [u8; 16] = core::array::from_fn(|i| start.wrapping_add(16 + i as u8));
        let params = Parameters::generate_pbkdf2_sha256_aes256cbc(ITERATIONS, &salt, iv).unwrap();
        let theirs = PrivateKeyInfoRef::try_from(&der[..])
            .unwrap()
            .encrypt_with_params(params, PASSWORD)
            .unwrap();
        assert_eq!(ours, theirs.as_bytes());

        let opened = EncryptedPrivateKeyInfoRef::try_from(&ours[..])
            .unwrap()
            .decrypt(PASSWORD)
            .unwrap();
        assert_eq!(opened.as_bytes(), der);
        assert_eq!(
            decrypt_private_key_der(theirs.as_bytes(), PASSWORD).unwrap()[..],
            der[..]
        );
    }
}

#[test]
fn every_key_type_round_trips() {
    let mut rng = Counter(7);
    let dsa_pair = dsa::KeyPair::from_seed(&[1; 32], dsa::ParameterSet::MlDsa44).unwrap();
    let der = dsa_pair.private_key().to_pkcs8_der();
    let sealed = encrypt_private_key_der(&der, PASSWORD, ITERATIONS, &mut rng).unwrap();
    let opened = dsa::PrivateKey::from_encrypted_pkcs8_der(&sealed, PASSWORD).unwrap();
    assert_eq!(opened.as_bytes(), dsa_pair.private_key().as_bytes());

    let kem_pair =
        kem::KeyPair::generate_with_rng(kem::ParameterSet::MlKem768, &mut rand::rngs::SysRng)
            .unwrap();
    let der = kem_pair.private_key().to_pkcs8_der();
    let sealed = encrypt_private_key_der(&der, PASSWORD, ITERATIONS, &mut rng).unwrap();
    let opened = kem::PrivateKey::from_encrypted_pkcs8_der(&sealed, PASSWORD).unwrap();
    assert_eq!(opened.as_bytes(), kem_pair.private_key().as_bytes());

    let slh_pair = slh_dsa::KeyPair::generate_with_rng(
        slh_dsa::ParameterSet::SlhDsaSha2_128f,
        &mut rand::rngs::SysRng,
    )
    .unwrap();
    let der = slh_pair.private_key().to_pkcs8_der();
    let sealed = encrypt_private_key_der(&der, PASSWORD, ITERATIONS, &mut rng).unwrap();
    let pem = encrypted_private_key_pem(&sealed);
    assert!(pem.starts_with("-----BEGIN ENCRYPTED PRIVATE KEY-----\n"));
    let opened = slh_dsa::PrivateKey::from_encrypted_pkcs8_pem(&pem, PASSWORD).unwrap();
    assert_eq!(opened.as_bytes(), slh_pair.private_key().as_bytes());

    // An empty password works too.
    let sealed = encrypt_private_key_der(&der, b"", ITERATIONS, &mut rng).unwrap();
    assert!(slh_dsa::PrivateKey::from_encrypted_pkcs8_der(&sealed, b"").is_ok());
    assert!(slh_dsa::PrivateKey::from_encrypted_pkcs8_der(&sealed, b"x").is_err());
}

/// The default iteration count, with randomness from the operating system:
/// two encryptions of the same key differ, and both open.
#[cfg(feature = "getrandom")]
#[test]
fn default_iterations_with_system_randomness() {
    let key = dsa::KeyPair::from_seed(&[2; 32], dsa::ParameterSet::MlDsa44)
        .unwrap()
        .private_key();
    let a = key.to_encrypted_pkcs8_der(PASSWORD).unwrap();
    let b = key.to_encrypted_pkcs8_der(PASSWORD).unwrap();
    assert_ne!(a, b);
    // 600,000 is 0x0927c0, a three-byte INTEGER.
    assert!(a.windows(5).any(|w| w == [0x02, 0x03, 0x09, 0x27, 0xc0]));
    for der in [a, b] {
        let opened = dsa::PrivateKey::from_encrypted_pkcs8_der(&der, PASSWORD).unwrap();
        assert_eq!(opened.as_bytes(), key.as_bytes());
    }
    let pem = key.to_encrypted_pkcs8_pem(PASSWORD).unwrap();
    assert!(dsa::PrivateKey::from_encrypted_pkcs8_pem(&pem, PASSWORD).is_ok());
}

#[test]
fn iteration_limits() {
    let der = plain_der();
    for n in [0, MAX_ITERATIONS + 1, u32::MAX] {
        assert_eq!(
            encrypt_private_key_der(&der, PASSWORD, n, &mut Counter(0)),
            Err(Error::InvalidParameterSet),
            "{n}"
        );
    }
    // Files asking for more than MAX_ITERATIONS, or with a salt under 8
    // bytes, are refused before any work. RustCrypto writes them; its
    // encoder only lays out the fields, so nothing is derived here.
    use pkcs8::der::{asn1::OctetString, Encode};
    use pkcs8::pkcs5::pbes2::Parameters;
    use pkcs8::EncryptedPrivateKeyInfoOwned;
    let file = |iterations: u32, salt: &[u8]| {
        let params =
            Parameters::generate_pbkdf2_sha256_aes256cbc(iterations, salt, [0; 16]).unwrap();
        EncryptedPrivateKeyInfoOwned {
            encryption_algorithm: params.into(),
            encrypted_data: OctetString::new(vec![0; 32]).unwrap(),
        }
        .to_der()
        .unwrap()
    };
    for (iterations, salt) in [(MAX_ITERATIONS + 1, 16), (100_000_000, 16), (1, 7), (1, 0)] {
        assert_eq!(
            decrypt_private_key_der(&file(iterations, &vec![0; salt]), PASSWORD).err(),
            Some(Error::InvalidParameterSet),
            "{iterations} {salt}"
        );
    }
    // At the limits, the file is read and the (all-zero) ciphertext fails
    // to decrypt.
    assert_eq!(
        decrypt_private_key_der(&file(1, &[0; 8]), PASSWORD).err(),
        Some(Error::InvalidPrivateKey)
    );
}

#[test]
fn changes_are_refused() {
    let der = plain_der();
    let ours = encrypt_private_key_der(&der, PASSWORD, ITERATIONS, &mut Counter(0)).unwrap();
    // Changing the last ciphertext block breaks the padding (or, rarely, the
    // key's DER); changing the salt, IV or count changes the key. Every byte
    // of the header is tried; each must give an error or a different key,
    // and never panic.
    let header = ours.len() - der.len() - 16;
    for i in (0..header).chain(ours.len() - 16..ours.len()) {
        let mut changed = ours.clone();
        changed[i] ^= 0x01;
        match decrypt_private_key_der(&changed, PASSWORD) {
            Err(_) => {}
            Ok(opened) => assert_ne!(opened[..], der[..], "byte {i}"),
        }
        assert!(
            dsa::KeyPair::from_encrypted_pkcs8_der(&changed, PASSWORD).is_err(),
            "byte {i}"
        );
    }
    for len in 0..ours.len() {
        assert!(
            decrypt_private_key_der(&ours[..len], PASSWORD).is_err(),
            "{len}"
        );
    }
    let mut longer = ours.clone();
    longer.push(0);
    assert_eq!(
        decrypt_private_key_der(&longer, PASSWORD).err(),
        Some(Error::InvalidEncoding)
    );
}

#[test]
fn keys_stay_out_of_errors_and_pem_is_strict() {
    let der = plain_der();
    let ours = encrypt_private_key_der(&der, PASSWORD, ITERATIONS, &mut Counter(0)).unwrap();
    let pem = encrypted_private_key_pem(&ours);
    // Only the ENCRYPTED PRIVATE KEY label is read as an encrypted key.
    let relabelled = pem.replace("ENCRYPTED PRIVATE KEY", "PRIVATE KEY");
    assert!(encrypted_private_key_der(&relabelled).is_err());
    assert!(dsa::KeyPair::from_encrypted_pkcs8_pem(&relabelled, PASSWORD).is_err());
    assert!(dsa::KeyPair::from_encrypted_pkcs8_pem(&text("ml-dsa-65.key"), PASSWORD).is_err());
}
