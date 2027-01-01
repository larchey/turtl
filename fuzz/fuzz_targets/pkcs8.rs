#![no_main]
//! PKCS #8 and SubjectPublicKeyInfo decoding of hostile input, in DER and PEM:
//! no panic, every key accepted must survive encoding and decoding unchanged,
//! and the RustCrypto `pkcs8` crate must read whatever turtl accepts as the
//! same structure. For P-384 keys the reference is the RustCrypto `p384`
//! crate, which must read the same scalar and point.
use pkcs8::der::Decode;
use rustcrypto_p384::elliptic_curve::sec1::ToSec1Point as _;
use rustcrypto_p384::pkcs8::{DecodePrivateKey as _, DecodePublicKey as _};
use turtl::ecdsa::p384 as ecdsa;
use turtl::pkcs8::{DecodePrivateKey, DecodePublicKey, EncodePrivateKey, EncodePublicKey};
use turtl::{dsa, kem, slh_dsa};

/// The reference's reading of a OneAsymmetricKey turtl accepted.
fn same_private(der: &[u8], oid: &str) {
    let info = pkcs8::PrivateKeyInfoRef::from_der(der).expect("the reference reads it");
    assert_eq!(info.algorithm.oid.to_string(), oid);
    assert!(info.algorithm.parameters.is_none());
}

/// The reference's reading of a SubjectPublicKeyInfo turtl accepted.
fn same_public(der: &[u8], oid: &str, key: &[u8]) {
    let spki = pkcs8::spki::SubjectPublicKeyInfoRef::from_der(der).expect("the reference reads it");
    assert_eq!(spki.algorithm.oid.to_string(), oid);
    assert!(spki.algorithm.parameters.is_none());
    assert_eq!(spki.subject_public_key.as_bytes(), Some(key));
}

fn check_der(data: &[u8]) {
    if let Ok(pair) = kem::KeyPair::from_pkcs8_der(data) {
        same_private(data, pair.public_key().parameter_set().oid());
        let der = pair.private_key().to_pkcs8_der();
        let again = kem::KeyPair::from_pkcs8_der(&der).unwrap();
        assert_eq!(
            again.private_key().as_bytes(),
            pair.private_key().as_bytes()
        );
        assert_eq!(again.public_key().as_bytes(), pair.public_key().as_bytes());
    }
    if let Ok(pk) = kem::PublicKey::from_public_key_der(data) {
        same_public(data, pk.parameter_set().oid(), pk.as_bytes());
        assert_eq!(pk.to_public_key_der(), data);
    }
    if let Ok(pair) = dsa::KeyPair::from_pkcs8_der(data) {
        same_private(data, pair.public_key().parameter_set().oid());
        let der = pair.private_key().to_pkcs8_der();
        let again = dsa::KeyPair::from_pkcs8_der(&der).unwrap();
        assert_eq!(
            again.private_key().as_bytes(),
            pair.private_key().as_bytes()
        );
        assert_eq!(again.public_key().as_bytes(), pair.public_key().as_bytes());
    }
    if let Ok(pk) = dsa::PublicKey::from_public_key_der(data) {
        same_public(data, pk.parameter_set().oid(), pk.as_bytes());
        assert_eq!(pk.to_public_key_der(), data);
    }
    if let Ok(pair) = slh_dsa::KeyPair::from_pkcs8_der(data) {
        same_private(data, pair.public_key().parameter_set().oid());
        // The raw key has one encoding, without a publicKey field.
        let der = pair.private_key().to_pkcs8_der();
        let again = slh_dsa::KeyPair::from_pkcs8_der(&der).unwrap();
        assert_eq!(
            again.private_key().as_bytes(),
            pair.private_key().as_bytes()
        );
    }
    if let Ok(pk) = slh_dsa::PublicKey::from_public_key_der(data) {
        same_public(data, pk.parameter_set().oid(), pk.as_bytes());
        assert_eq!(pk.to_public_key_der(), data);
    }
    if let Ok(key) = ecdsa::SigningKey::from_pkcs8_der(data) {
        let theirs =
            rustcrypto_p384::SecretKey::from_pkcs8_der(data).expect("the reference reads it");
        assert_eq!(theirs.to_bytes().as_slice(), key.as_bytes());
        let der = key.to_pkcs8_der();
        let again = ecdsa::SigningKey::from_pkcs8_der(&der).unwrap();
        assert_eq!(again.as_bytes(), key.as_bytes());
    }
    if let Ok(pk) = ecdsa::VerifyingKey::from_public_key_der(data) {
        let theirs =
            rustcrypto_p384::PublicKey::from_public_key_der(data).expect("the reference reads it");
        assert_eq!(
            theirs.to_sec1_point(false).as_bytes(),
            pk.to_uncompressed().as_slice()
        );
        let again = ecdsa::VerifyingKey::from_public_key_der(&pk.to_public_key_der()).unwrap();
        assert_eq!(again, pk);
    }
}

libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    check_der(data);
    // As PEM: what turtl accepts, the reference decodes to the same DER.
    if let Ok(text) = core::str::from_utf8(data) {
        let accepted = kem::PublicKey::from_public_key_pem(text).is_ok()
            || dsa::PublicKey::from_public_key_pem(text).is_ok()
            || kem::KeyPair::from_pkcs8_pem(text).is_ok()
            || dsa::KeyPair::from_pkcs8_pem(text).is_ok()
            || ecdsa::VerifyingKey::from_public_key_pem(text).is_ok()
            || ecdsa::SigningKey::from_pkcs8_pem(text).is_ok();
        if accepted {
            let (_, der) = pkcs8::Document::from_pem(text).expect("the reference reads it");
            check_der(der.as_bytes());
        }
    }
});
