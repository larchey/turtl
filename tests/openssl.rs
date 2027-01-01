//! Interoperability with OpenSSL 3.5, which hatch uses to sign and verify its
//! offline bundles. The keys, signatures and ciphertexts in
//! `tests/data/openssl/` were made by OpenSSL 3.5.10 (`make.sh` there); they
//! are test keys only.
//!
//! - turtl reads OpenSSL's PEM keys in all three private key forms and its
//!   public keys, and they agree with each other.
//! - turtl writes the same PKCS #8 bytes as OpenSSL for the same key.
//! - turtl verifies OpenSSL's signatures, deterministic and hedged, with and
//!   without a context.
//! - turtl's deterministic signatures equal OpenSSL's byte for byte, so
//!   OpenSSL accepts them as well.
//! - turtl decapsulates OpenSSL's ML-KEM ciphertexts to the same secret.
//! - ECDSA P-384 (`ecdsa` feature): turtl verifies OpenSSL's signatures, and
//!   OpenSSL verified turtl's, which the test checks byte for byte.
//! - P-384 keys (`ecdsa` feature): turtl reads OpenSSL's PKCS #8 and public
//!   keys and writes the same bytes back, and refuses a P-256 key, explicit
//!   curve parameters and keys whose parts do not agree.
#![cfg(feature = "pkcs8")]

use turtl::pkcs8::{DecodePrivateKey, DecodePublicKey, EncodePrivateKey};
use turtl::{dsa, kem, slh_dsa};

const MESSAGE: &[u8] = b"turtl and OpenSSL";
const CONTEXT: &[u8] = b"openssl";

fn bytes(name: &str) -> Vec<u8> {
    let path = format!("{}/tests/data/openssl/{name}", env!("CARGO_MANIFEST_DIR"));
    std::fs::read(&path).unwrap_or_else(|e| panic!("{path}: {e}"))
}

fn text(name: &str) -> String {
    String::from_utf8(bytes(name)).unwrap()
}

#[test]
fn ml_dsa() {
    for (name, set) in [
        ("ml-dsa-44", dsa::ParameterSet::MlDsa44),
        ("ml-dsa-65", dsa::ParameterSet::MlDsa65),
        ("ml-dsa-87", dsa::ParameterSet::MlDsa87),
    ] {
        // OpenSSL's default form holds both the seed and the expanded key.
        let pair = dsa::KeyPair::from_pkcs8_pem(&text(&format!("{name}.key"))).unwrap();
        assert_eq!(pair.parameter_set(), set, "{name}");
        let public = dsa::PublicKey::from_public_key_pem(&text(&format!("{name}.pub"))).unwrap();
        assert_eq!(pair.public_key().as_bytes(), public.as_bytes(), "{name}");

        // The seed-only and expanded-only forms give the same key, and turtl
        // writes them as OpenSSL does.
        let seed_der = bytes(&format!("{name}-seed-only.der"));
        let seed: [u8; 32] = seed_der[seed_der.len() - 32..].try_into().unwrap();
        assert_eq!(*dsa::encode_seed_pkcs8(&seed, set), seed_der, "{name}");
        let from_seed = dsa::KeyPair::from_pkcs8_der(&seed_der).unwrap();
        assert_eq!(
            from_seed.public_key().as_bytes(),
            public.as_bytes(),
            "{name}"
        );
        assert_eq!(
            dsa::KeyPair::from_seed(&seed, set)
                .unwrap()
                .public_key()
                .as_bytes(),
            public.as_bytes()
        );

        let expanded_der = bytes(&format!("{name}-priv-only.der"));
        let expanded = dsa::PrivateKey::from_pkcs8_der(&expanded_der).unwrap();
        assert_eq!(expanded.as_bytes(), pair.private_key().as_bytes(), "{name}");
        assert_eq!(*expanded.to_pkcs8_der(), expanded_der, "{name}");

        // OpenSSL's signatures verify, and turtl's deterministic signatures
        // are the same bytes.
        for (file, context) in [
            ("det", &b""[..]),
            ("det-ctx", CONTEXT),
            ("hedged", &b""[..]),
        ] {
            let sig = bytes(&format!("{name}-{file}.sig"));
            let sig = dsa::Signature::new(sig, set).unwrap();
            assert!(
                dsa::verify(&public, MESSAGE, &sig, context).unwrap(),
                "{name} {file}"
            );
            assert!(!dsa::verify(&public, b"turtl and OpenSSl", &sig, context).unwrap());
            if file != "hedged" {
                let ours = dsa::sign(
                    &pair.private_key(),
                    MESSAGE,
                    context,
                    dsa::SigningMode::Deterministic,
                )
                .unwrap();
                assert_eq!(ours.as_bytes(), sig.as_bytes(), "{name} {file}");
            }
        }
    }
}

#[test]
fn slh_dsa() {
    for (name, set) in [
        ("slh-dsa-shake-128f", slh_dsa::ParameterSet::SlhDsaShake128f),
        ("slh-dsa-sha2-128f", slh_dsa::ParameterSet::SlhDsaSha2_128f),
        ("slh-dsa-shake-256s", slh_dsa::ParameterSet::SlhDsaShake256s),
    ] {
        let key_pem = text(&format!("{name}.key"));
        let pair = slh_dsa::KeyPair::from_pkcs8_pem(&key_pem).unwrap();
        assert_eq!(pair.parameter_set(), set, "{name}");
        let public =
            slh_dsa::PublicKey::from_public_key_pem(&text(&format!("{name}.pub"))).unwrap();
        assert_eq!(pair.public_key().as_bytes(), public.as_bytes(), "{name}");
        assert_eq!(*pair.private_key().to_pkcs8_pem(), key_pem, "{name}");

        for (file, context) in [
            ("det", &b""[..]),
            ("det-ctx", CONTEXT),
            ("hedged", &b""[..]),
        ] {
            let sig = bytes(&format!("{name}-{file}.sig"));
            let sig = slh_dsa::Signature::new(sig, set).unwrap();
            assert!(
                slh_dsa::verify(&public, MESSAGE, &sig, context).unwrap(),
                "{name} {file}"
            );
            assert!(!slh_dsa::verify(&public, b"turtl and OpenSSl", &sig, context).unwrap());
            if file != "hedged" {
                let ours = slh_dsa::sign(
                    &pair.private_key(),
                    MESSAGE,
                    context,
                    slh_dsa::SigningMode::Deterministic,
                )
                .unwrap();
                assert_eq!(ours.as_bytes(), sig.as_bytes(), "{name} {file}");
            }
        }
    }
}

#[test]
fn ml_kem() {
    for (name, set) in [
        ("ml-kem-512", kem::ParameterSet::MlKem512),
        ("ml-kem-768", kem::ParameterSet::MlKem768),
        ("ml-kem-1024", kem::ParameterSet::MlKem1024),
    ] {
        let pair = kem::KeyPair::from_pkcs8_pem(&text(&format!("{name}.key"))).unwrap();
        assert_eq!(pair.parameter_set(), set, "{name}");
        let public = kem::PublicKey::from_public_key_pem(&text(&format!("{name}.pub"))).unwrap();
        assert_eq!(pair.public_key().as_bytes(), public.as_bytes(), "{name}");

        // The seed form holds d then z.
        let seed_der = bytes(&format!("{name}-seed-only.der"));
        let seed = &seed_der[seed_der.len() - 64..];
        let (d, z) = (
            seed[..32].try_into().unwrap(),
            seed[32..].try_into().unwrap(),
        );
        assert_eq!(*kem::encode_seed_pkcs8(d, z, set), seed_der, "{name}");
        let from_seed = kem::KeyPair::from_pkcs8_der(&seed_der).unwrap();
        assert_eq!(
            from_seed.public_key().as_bytes(),
            public.as_bytes(),
            "{name}"
        );

        let expanded_der = bytes(&format!("{name}-priv-only.der"));
        let expanded = kem::PrivateKey::from_pkcs8_der(&expanded_der).unwrap();
        assert_eq!(expanded.as_bytes(), pair.private_key().as_bytes(), "{name}");
        assert_eq!(*expanded.to_pkcs8_der(), expanded_der, "{name}");

        // OpenSSL's encapsulation decapsulates to OpenSSL's secret.
        let ct = kem::Ciphertext::new(bytes(&format!("{name}.ct")), set).unwrap();
        let secret: [u8; 32] = bytes(&format!("{name}.ss")).try_into().unwrap();
        let ours = kem::decapsulate(&pair.private_key(), &ct).unwrap();
        assert!(ours == kem::SharedSecret::new(secret), "{name}");
    }
}

/// ECDSA P-384 with SHA-384: OpenSSL's key is turtl's key, OpenSSL's
/// signatures (DER, random nonces) verify in turtl, and turtl's deterministic
/// signatures are the ones OpenSSL verified when the data was made.
#[cfg(feature = "ecdsa")]
#[test]
fn ecdsa_p384() {
    use turtl::ecdsa::p384::{Signature, SigningKey, VerifyingKey};
    let unhex = |name: &str| hex::decode(text(name).trim()).unwrap();
    let d = unhex("ecdsa-p384.d.hex");
    // OpenSSL prints a leading zero byte when the top bit is set.
    let key = SigningKey::from_bytes(&d[d.len() - 48..]).unwrap();
    let public = VerifyingKey::from_sec1_bytes(&unhex("ecdsa-p384.q.hex")).unwrap();
    assert_eq!(key.verifying_key(), public);
    for i in 1..=3 {
        let message = format!("turtl and OpenSSL, ECDSA message {i}");
        let theirs = Signature::from_der(&bytes(&format!("ecdsa-p384-openssl{i}.sig"))).unwrap();
        assert!(public.verify(message.as_bytes(), &theirs), "{i}");
        assert!(!public.verify(b"another message", &theirs));
        let ours = key.sign(message.as_bytes());
        assert_eq!(
            ours.to_der(),
            bytes(&format!("ecdsa-p384-turtl{i}.sig")),
            "{i}"
        );
    }
}

/// A DER TLV, for hand-made keys.
#[cfg(feature = "ecdsa")]
fn tlv(tag: u8, contents: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    match contents.len() {
        n @ 0..=0x7f => out.push(n as u8),
        n @ 0x80..=0xff => out.extend_from_slice(&[0x81, n as u8]),
        n => out.extend_from_slice(&[0x82, (n >> 8) as u8, n as u8]),
    }
    out.extend_from_slice(contents);
    out
}

/// A PKCS #8 P-384 key around the ECPrivateKey `{ version, d, [0] params, [1] point }`.
#[cfg(feature = "ecdsa")]
fn ec_pkcs8(version: u8, d: &[u8], params: Option<&[u8]>, point: Option<&[u8]>) -> Vec<u8> {
    const ID_EC_PUBLIC_KEY: &[u8] = &[0x06, 7, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01];
    const SECP384R1: &[u8] = &[0x06, 5, 0x2b, 0x81, 0x04, 0x00, 0x22];
    let mut key = tlv(0x02, &[version]);
    key.extend(tlv(0x04, d));
    if let Some(params) = params {
        key.extend(tlv(0xa0, params));
    }
    if let Some(point) = point {
        key.extend(tlv(0xa1, &tlv(0x03, &[&[0u8][..], point].concat())));
    }
    let mut info = tlv(0x02, &[0]);
    info.extend(tlv(0x30, &[ID_EC_PUBLIC_KEY, SECP384R1].concat()));
    info.extend(tlv(0x04, &tlv(0x30, &key)));
    tlv(0x30, &info)
}

/// P-384 keys in PKCS #8 and SubjectPublicKeyInfo, against OpenSSL's files.
#[cfg(feature = "ecdsa")]
#[test]
fn ecdsa_p384_keys() {
    use turtl::ecdsa::p384::{SigningKey, VerifyingKey};
    use turtl::pkcs8::EncodePublicKey;
    use turtl::Error;
    let unhex = |name: &str| hex::decode(text(name).trim()).unwrap();
    let d = unhex("ecdsa-p384.d.hex");
    let d = &d[d.len() - 48..];
    let q = unhex("ecdsa-p384.q.hex");

    // OpenSSL's key, with and without the public point, reads back the same,
    // and turtl writes OpenSSL's bytes.
    let key = SigningKey::from_pkcs8_pem(&text("ecdsa-p384.key")).unwrap();
    assert_eq!(key.as_bytes().as_slice(), d);
    assert_eq!(*key.to_pkcs8_pem(), text("ecdsa-p384.key"));
    let bare = SigningKey::from_pkcs8_pem(&text("ecdsa-p384-no-public.key")).unwrap();
    assert_eq!(bare.as_bytes(), key.as_bytes());
    let public = VerifyingKey::from_public_key_pem(&text("ecdsa-p384.pub")).unwrap();
    assert_eq!(public.to_uncompressed().as_slice(), q);
    assert_eq!(public, key.verifying_key());
    assert_eq!(public.to_public_key_pem(), text("ecdsa-p384.pub"));
    let round = VerifyingKey::from_public_key_der(&public.to_public_key_der()).unwrap();
    assert_eq!(round, public);

    // Not this algorithm: another curve, or the curve spelled out.
    assert_eq!(
        SigningKey::from_pkcs8_pem(&text("ecdsa-p256.key")).unwrap_err(),
        Error::InvalidParameterSet
    );
    assert_eq!(
        SigningKey::from_pkcs8_pem(&text("ecdsa-p384-explicit.key")).unwrap_err(),
        Error::InvalidParameterSet
    );
    assert_eq!(
        VerifyingKey::from_public_key_pem(&text("ecdsa-p384-explicit.pub")).unwrap_err(),
        Error::InvalidParameterSet
    );

    // The hand-made encoder agrees with OpenSSL, so the cases below differ
    // from a good key only where they say.
    assert_eq!(
        ec_pkcs8(1, d, None, Some(&q)),
        *key.to_pkcs8_der(),
        "hand-made key"
    );
    let secp384r1 = [0x06, 5, 0x2b, 0x81, 0x04, 0x00, 0x22];
    let prime256v1 = [0x06, 8, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07];
    let other = SigningKey::from_bytes(&[7; 48]).unwrap();
    let other_q = other.verifying_key().to_uncompressed();
    let compressed = key.verifying_key().to_compressed();
    let read = |der: Vec<u8>| SigningKey::from_pkcs8_der(&der).map(|k| *k.as_bytes());
    // Accepted: the curve named again inside, and a compressed point.
    assert_eq!(read(ec_pkcs8(1, d, Some(&secp384r1), Some(&q))).unwrap(), d);
    assert_eq!(read(ec_pkcs8(1, d, None, Some(&compressed))).unwrap(), d);
    // Refused.
    for (what, der, error) in [
        (
            "another key's point",
            ec_pkcs8(1, d, None, Some(&other_q)),
            Error::InvalidPrivateKey,
        ),
        (
            "a point not on the curve",
            ec_pkcs8(1, d, None, Some(&[4; 97])),
            Error::InvalidPrivateKey,
        ),
        (
            "another curve inside",
            ec_pkcs8(1, d, Some(&prime256v1), None),
            Error::InvalidParameterSet,
        ),
        (
            "version 2",
            ec_pkcs8(2, d, None, None),
            Error::InvalidEncoding,
        ),
        (
            "a zero scalar",
            ec_pkcs8(1, &[0; 48], None, None),
            Error::InvalidPrivateKey,
        ),
        (
            "a scalar above n",
            ec_pkcs8(1, &[0xff; 48], None, None),
            Error::InvalidPrivateKey,
        ),
        (
            "a short scalar",
            ec_pkcs8(1, &d[1..], None, None),
            Error::InvalidPrivateKey,
        ),
        (
            "a long scalar",
            ec_pkcs8(1, &[&[0u8][..], d].concat(), None, None),
            Error::InvalidPrivateKey,
        ),
        (
            "trailing data",
            [ec_pkcs8(1, d, None, None), vec![0]].concat(),
            Error::InvalidEncoding,
        ),
    ] {
        assert_eq!(read(der).unwrap_err(), error, "{what}");
    }
}
