#![no_main]
//! PKCS #8 and SubjectPublicKeyInfo decoding of hostile input: no panic, and
//! every key accepted must survive encoding and decoding unchanged.
use turtl::pkcs8::spki::{DecodePublicKey, EncodePublicKey};
use turtl::pkcs8::{DecodePrivateKey, EncodePrivateKey};
use turtl::{dsa, kem, slh_dsa};

libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    if let Ok(pair) = kem::KeyPair::from_pkcs8_der(data) {
        let der = pair.private_key().to_pkcs8_der().unwrap();
        let again = kem::KeyPair::from_pkcs8_der(der.as_bytes()).unwrap();
        assert_eq!(again.private_key().as_bytes(), pair.private_key().as_bytes());
        assert_eq!(again.public_key().as_bytes(), pair.public_key().as_bytes());
    }
    if let Ok(pk) = kem::PublicKey::from_public_key_der(data) {
        assert_eq!(pk.to_public_key_der().unwrap().as_bytes(), data);
    }
    if let Ok(pair) = dsa::KeyPair::from_pkcs8_der(data) {
        let der = pair.private_key().to_pkcs8_der().unwrap();
        let again = dsa::KeyPair::from_pkcs8_der(der.as_bytes()).unwrap();
        assert_eq!(again.private_key().as_bytes(), pair.private_key().as_bytes());
        assert_eq!(again.public_key().as_bytes(), pair.public_key().as_bytes());
    }
    if let Ok(pk) = dsa::PublicKey::from_public_key_der(data) {
        assert_eq!(pk.to_public_key_der().unwrap().as_bytes(), data);
    }
    if let Ok(pair) = slh_dsa::KeyPair::from_pkcs8_der(data) {
        // The raw key has one encoding, without a publicKey field.
        let der = pair.private_key().to_pkcs8_der().unwrap();
        let again = slh_dsa::KeyPair::from_pkcs8_der(der.as_bytes()).unwrap();
        assert_eq!(again.private_key().as_bytes(), pair.private_key().as_bytes());
    }
    if let Ok(pk) = slh_dsa::PublicKey::from_public_key_der(data) {
        assert_eq!(pk.to_public_key_der().unwrap().as_bytes(), data);
    }
});
