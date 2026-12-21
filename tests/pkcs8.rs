//! PKCS #8 and SubjectPublicKeyInfo encodings, checked against the examples of
//! RFC 9935 (ML-KEM), RFC 9881 (ML-DSA) and RFC 9909 (SLH-DSA) in
//! `tests/data/pkcs8/`, and against malformed and inconsistent keys.
#![cfg(feature = "pkcs8")]

use rand::rngs::ChaCha20Rng;
use rand::{RngExt, SeedableRng};
use turtl::pkcs8::der::asn1::{AnyRef, BitStringRef, OctetStringRef};
use turtl::pkcs8::der::{Decode, Encode};
use turtl::pkcs8::spki::{DecodePublicKey, EncodePublicKey};
use turtl::pkcs8::{DecodePrivateKey, EncodePrivateKey, LineEnding, PrivateKeyInfoRef};
use turtl::{dsa, kem, slh_dsa};

fn data(name: &str) -> Vec<u8> {
    let path = format!("{}/tests/data/pkcs8/{name}.der", env!("CARGO_MANIFEST_DIR"));
    std::fs::read(&path).unwrap_or_else(|e| panic!("{path}: {e}"))
}

/// The seed 00 01 02 ... of the RFC examples.
fn counting<const N: usize>() -> [u8; N] {
    core::array::from_fn(|i| i as u8)
}

/// `der` with the publicKey field set (a version 2 OneAsymmetricKey).
fn with_public_key(der: &[u8], public_key: &[u8]) -> Vec<u8> {
    let mut info = PrivateKeyInfoRef::from_der(der).unwrap();
    info.public_key = Some(BitStringRef::from_bytes(public_key).unwrap());
    info.to_der().unwrap()
}

/// `der` with NULL algorithm parameters, which the RFCs forbid.
fn with_null_parameters(der: &[u8]) -> Vec<u8> {
    let mut info = PrivateKeyInfoRef::from_der(der).unwrap();
    info.algorithm.parameters = Some(AnyRef::NULL);
    info.to_der().unwrap()
}

/// `der` with the contents of the privateKey OCTET STRING replaced.
fn with_private_key(der: &[u8], private_key: &[u8]) -> Vec<u8> {
    let mut info = PrivateKeyInfoRef::from_der(der).unwrap();
    info.private_key = OctetStringRef::new(private_key).unwrap();
    info.to_der().unwrap()
}

#[test]
fn ml_kem_rfc9935_examples() {
    let seed: [u8; 64] = counting();
    let d: [u8; 32] = seed[..32].try_into().unwrap();
    let z: [u8; 32] = seed[32..].try_into().unwrap();
    for (ps, name) in [
        (kem::ParameterSet::MlKem512, "ml-kem-512"),
        (kem::ParameterSet::MlKem768, "ml-kem-768"),
        (kem::ParameterSet::MlKem1024, "ml-kem-1024"),
    ] {
        let expected = kem::KeyPair::from_seeds(&d, &z, ps).unwrap();
        for form in ["seed", "expanded", "both"] {
            let pair = kem::KeyPair::from_pkcs8_der(&data(&format!("{name}-{form}"))).unwrap();
            assert_eq!(
                pair.public_key().as_bytes(),
                expected.public_key().as_bytes(),
                "{name} {form}"
            );
            assert_eq!(
                pair.private_key().as_bytes(),
                expected.private_key().as_bytes(),
                "{name} {form}"
            );
            let private =
                kem::PrivateKey::from_pkcs8_der(&data(&format!("{name}-{form}"))).unwrap();
            assert_eq!(private.as_bytes(), expected.private_key().as_bytes());
        }
        let public = kem::PublicKey::from_public_key_der(&data(&format!("{name}-public"))).unwrap();
        assert_eq!(public.as_bytes(), expected.public_key().as_bytes());
        assert_eq!(public.parameter_set(), ps);

        // Byte-for-byte the RFC's encodings.
        let expanded = expected.private_key().to_pkcs8_der().unwrap();
        assert_eq!(expanded.as_bytes(), data(&format!("{name}-expanded")));
        let seed_form = kem::encode_seed_pkcs8(&d, &z, ps).unwrap();
        assert_eq!(seed_form.as_bytes(), data(&format!("{name}-seed")));
        let spki = expected.public_key().to_public_key_der().unwrap();
        assert_eq!(spki.as_bytes(), data(&format!("{name}-public")));
    }
}

#[test]
fn ml_dsa_rfc9881_examples() {
    let seed: [u8; 32] = counting();
    for (ps, name) in [
        (dsa::ParameterSet::MlDsa44, "ml-dsa-44"),
        (dsa::ParameterSet::MlDsa65, "ml-dsa-65"),
        (dsa::ParameterSet::MlDsa87, "ml-dsa-87"),
    ] {
        let expected = dsa::KeyPair::from_seed(&seed, ps).unwrap();
        for form in ["seed", "expanded", "both"] {
            let pair = dsa::KeyPair::from_pkcs8_der(&data(&format!("{name}-{form}"))).unwrap();
            assert_eq!(
                pair.public_key().as_bytes(),
                expected.public_key().as_bytes(),
                "{name} {form}"
            );
            assert_eq!(
                pair.private_key().as_bytes(),
                expected.private_key().as_bytes(),
                "{name} {form}"
            );
        }
        let public = dsa::PublicKey::from_public_key_der(&data(&format!("{name}-public"))).unwrap();
        assert_eq!(public.as_bytes(), expected.public_key().as_bytes());

        let expanded = expected.private_key().to_pkcs8_der().unwrap();
        assert_eq!(expanded.as_bytes(), data(&format!("{name}-expanded")));
        let seed_form = dsa::encode_seed_pkcs8(&seed, ps).unwrap();
        assert_eq!(seed_form.as_bytes(), data(&format!("{name}-seed")));
        let spki = expected.public_key().to_public_key_der().unwrap();
        assert_eq!(spki.as_bytes(), data(&format!("{name}-public")));
    }
}

#[test]
fn slh_dsa_rfc9909_examples() {
    let ps = slh_dsa::ParameterSet::SlhDsaSha2_128s;
    let pair = slh_dsa::KeyPair::from_pkcs8_der(&data("slh-dsa-sha2-128s-private")).unwrap();
    let public =
        slh_dsa::PublicKey::from_public_key_der(&data("slh-dsa-sha2-128s-public")).unwrap();
    assert_eq!(pair.public_key(), public);
    assert_eq!(public.parameter_set(), ps);
    let encoded = pair.private_key().to_pkcs8_der().unwrap();
    assert_eq!(encoded.as_bytes(), data("slh-dsa-sha2-128s-private"));
    let spki = public.to_public_key_der().unwrap();
    assert_eq!(spki.as_bytes(), data("slh-dsa-sha2-128s-public"));
    // The key signs, and the signature verifies under the RFC's public key.
    let sk = pair.private_key();
    let signature = slh_dsa::sign(&sk, b"m", b"", dsa::SigningMode::Deterministic).unwrap();
    assert!(slh_dsa::verify(&public, b"m", &signature, b"").unwrap());
}

/// RFC 9935 Appendix C.4 and RFC 9881 Appendix C.4: each must be rejected.
#[test]
fn rfc_bad_private_keys_are_rejected() {
    for n in 1..=4 {
        let der = data(&format!("ml-kem-512-bad-{n}"));
        assert!(
            kem::KeyPair::from_pkcs8_der(&der).is_err(),
            "ML-KEM bad key {n}"
        );
        assert!(
            kem::PrivateKey::from_pkcs8_der(&der).is_err(),
            "ML-KEM bad key {n}"
        );
    }
    for n in 1..=3 {
        let der = data(&format!("ml-dsa-44-bad-{n}"));
        assert!(
            dsa::KeyPair::from_pkcs8_der(&der).is_err(),
            "ML-DSA bad key {n}"
        );
        assert!(
            dsa::PrivateKey::from_pkcs8_der(&der).is_err(),
            "ML-DSA bad key {n}"
        );
    }
}

#[test]
fn public_key_field_must_match() {
    let kem_der = data("ml-kem-768-seed");
    let kem_pk = kem::PublicKey::from_public_key_der(&data("ml-kem-768-public")).unwrap();
    assert!(kem::KeyPair::from_pkcs8_der(&with_public_key(&kem_der, kem_pk.as_bytes())).is_ok());
    let mut wrong = kem_pk.as_bytes().to_vec();
    wrong[5] ^= 1;
    assert!(kem::KeyPair::from_pkcs8_der(&with_public_key(&kem_der, &wrong)).is_err());

    let dsa_der = data("ml-dsa-65-expanded");
    let dsa_pk = dsa::PublicKey::from_public_key_der(&data("ml-dsa-65-public")).unwrap();
    assert!(dsa::KeyPair::from_pkcs8_der(&with_public_key(&dsa_der, dsa_pk.as_bytes())).is_ok());
    let mut wrong = dsa_pk.as_bytes().to_vec();
    wrong[40] ^= 1;
    assert!(dsa::KeyPair::from_pkcs8_der(&with_public_key(&dsa_der, &wrong)).is_err());

    let slh_der = data("slh-dsa-sha2-128s-private");
    let slh_pk =
        slh_dsa::PublicKey::from_public_key_der(&data("slh-dsa-sha2-128s-public")).unwrap();
    assert!(
        slh_dsa::KeyPair::from_pkcs8_der(&with_public_key(&slh_der, slh_pk.as_bytes())).is_ok()
    );
    let mut wrong = slh_pk.as_bytes().to_vec();
    wrong[31] ^= 1;
    assert!(slh_dsa::KeyPair::from_pkcs8_der(&with_public_key(&slh_der, &wrong)).is_err());
}

#[test]
fn malformed_encodings_are_rejected() {
    // Parameters must be absent.
    assert!(kem::KeyPair::from_pkcs8_der(&with_null_parameters(&data("ml-kem-512-seed"))).is_err());
    assert!(dsa::KeyPair::from_pkcs8_der(&with_null_parameters(&data("ml-dsa-44-seed"))).is_err());
    let slh = with_null_parameters(&data("slh-dsa-sha2-128s-private"));
    assert!(slh_dsa::KeyPair::from_pkcs8_der(&slh).is_err());

    // A key of one algorithm is not one of another.
    let kem_der = data("ml-kem-512-seed");
    assert!(dsa::KeyPair::from_pkcs8_der(&kem_der).is_err());
    assert!(slh_dsa::KeyPair::from_pkcs8_der(&kem_der).is_err());
    assert!(dsa::PublicKey::from_public_key_der(&data("ml-kem-512-public")).is_err());
    assert!(kem::PublicKey::from_public_key_der(&data("ml-dsa-44-public")).is_err());

    // The CHOICE goes by tag, and each part must have its exact length.
    let seed: [u8; 64] = counting();
    let bad_choices: [&[u8]; 8] = [
        &[0x80, 0x3f],                         // seed one byte short (and truncated)
        &[0x81, 0x40],                         // [1] is no alternative
        &[0xa0, 0x02, 0x04, 0x00],             // constructed [0]
        &[0x05, 0x00],                         // NULL
        &[0x30, 0x00],                         // empty both
        &[0x30, 0x04, 0x04, 0x00, 0x04, 0x00], // both with empty parts
        &[0x04, 0x00],                         // empty expandedKey
        &[],                                   // nothing
    ];
    for choice in bad_choices {
        let der = with_private_key(&kem_der, choice);
        assert!(kem::KeyPair::from_pkcs8_der(&der).is_err(), "{choice:02x?}");
    }
    let mut long_seed = vec![0x80, 65];
    long_seed.extend_from_slice(&seed);
    long_seed.push(0);
    assert!(kem::KeyPair::from_pkcs8_der(&with_private_key(&kem_der, &long_seed)).is_err());
    // Trailing bytes after the CHOICE.
    let mut trailing = vec![0x80, 64];
    trailing.extend_from_slice(&seed);
    assert!(kem::KeyPair::from_pkcs8_der(&with_private_key(&kem_der, &trailing)).is_ok());
    trailing.push(0);
    assert!(kem::KeyPair::from_pkcs8_der(&with_private_key(&kem_der, &trailing)).is_err());
    // Trailing bytes after the whole document.
    let mut doc = kem_der.clone();
    doc.push(0);
    assert!(kem::KeyPair::from_pkcs8_der(&doc).is_err());

    // SLH-DSA keys are raw: wrong lengths fail.
    let slh_der = data("slh-dsa-sha2-128s-private");
    let raw = PrivateKeyInfoRef::from_der(&slh_der)
        .unwrap()
        .private_key
        .as_bytes()
        .to_vec();
    for len in [0, 63, 65] {
        let mut key = raw.clone();
        key.resize(len, 0);
        let der = with_private_key(&slh_der, &key);
        assert!(slh_dsa::KeyPair::from_pkcs8_der(&der).is_err(), "{len}");
    }
    // A damaged PK.root is caught.
    let mut key = raw.clone();
    key[63] ^= 1;
    assert!(slh_dsa::KeyPair::from_pkcs8_der(&with_private_key(&slh_der, &key)).is_err());
    // ... and so is a damaged SK.seed, which gives another root.
    let mut key = raw;
    key[0] ^= 1;
    assert!(slh_dsa::KeyPair::from_pkcs8_der(&with_private_key(&slh_der, &key)).is_err());
}

#[test]
fn every_parameter_set_round_trips() {
    for ps in [
        kem::ParameterSet::MlKem512,
        kem::ParameterSet::MlKem768,
        kem::ParameterSet::MlKem1024,
    ] {
        let pair = kem::KeyPair::generate(ps).unwrap();
        let der = pair.private_key().to_pkcs8_der().unwrap();
        let back = kem::KeyPair::from_pkcs8_der(der.as_bytes()).unwrap();
        assert_eq!(back.private_key().as_bytes(), pair.private_key().as_bytes());
        let pem = pair.public_key().to_public_key_pem(LineEnding::LF).unwrap();
        assert_eq!(
            kem::PublicKey::from_public_key_pem(&pem)
                .unwrap()
                .as_bytes(),
            pair.public_key().as_bytes()
        );
        assert_eq!(kem::ParameterSet::from_oid(ps.oid()), Some(ps));
    }
    for ps in [
        dsa::ParameterSet::MlDsa44,
        dsa::ParameterSet::MlDsa65,
        dsa::ParameterSet::MlDsa87,
    ] {
        let pair = dsa::KeyPair::generate(ps).unwrap();
        let pem = pair.private_key().to_pkcs8_pem(LineEnding::LF).unwrap();
        let back = dsa::KeyPair::from_pkcs8_pem(&pem).unwrap();
        assert_eq!(back.private_key().as_bytes(), pair.private_key().as_bytes());
        let der = pair.public_key().to_public_key_der().unwrap();
        let public = dsa::PublicKey::from_public_key_der(der.as_bytes()).unwrap();
        assert_eq!(public.as_bytes(), pair.public_key().as_bytes());
        assert_eq!(dsa::ParameterSet::from_oid(ps.oid()), Some(ps));
    }
    let slh_sets = [
        slh_dsa::ParameterSet::SlhDsaSha2_128s,
        slh_dsa::ParameterSet::SlhDsaSha2_128f,
        slh_dsa::ParameterSet::SlhDsaSha2_192s,
        slh_dsa::ParameterSet::SlhDsaSha2_192f,
        slh_dsa::ParameterSet::SlhDsaSha2_256s,
        slh_dsa::ParameterSet::SlhDsaSha2_256f,
        slh_dsa::ParameterSet::SlhDsaShake128s,
        slh_dsa::ParameterSet::SlhDsaShake128f,
        slh_dsa::ParameterSet::SlhDsaShake192s,
        slh_dsa::ParameterSet::SlhDsaShake192f,
        slh_dsa::ParameterSet::SlhDsaShake256s,
        slh_dsa::ParameterSet::SlhDsaShake256f,
    ];
    // RFC 9909: sigAlgs 20 to 31, SHA-2 first.
    for (i, ps) in slh_sets.into_iter().enumerate() {
        assert_eq!(
            ps.oid().to_string(),
            format!("2.16.840.1.101.3.4.3.{}", 20 + i)
        );
        assert_eq!(slh_dsa::ParameterSet::from_oid(ps.oid()), Some(ps));
        if cfg!(debug_assertions) && !format!("{ps:?}").ends_with('f') {
            continue; // `s` key generation is slow without optimization
        }
        let pair = slh_dsa::KeyPair::generate(ps).unwrap();
        let der = pair.private_key().to_pkcs8_der().unwrap();
        let back = slh_dsa::KeyPair::from_pkcs8_der(der.as_bytes()).unwrap();
        assert_eq!(back.public_key(), pair.public_key());
        let spki = pair.public_key().to_public_key_der().unwrap();
        assert_eq!(
            slh_dsa::PublicKey::from_public_key_der(spki.as_bytes()).unwrap(),
            pair.public_key()
        );
    }
}

/// Damaged encodings must give an error or a valid key, never a panic, and
/// never a key that differs from what the bytes say.
#[test]
fn damaged_encodings_never_panic() {
    let mut rng = ChaCha20Rng::seed_from_u64(0x9935);
    let files = [
        "ml-kem-512-seed",
        "ml-kem-512-expanded",
        "ml-kem-512-both",
        "ml-kem-512-public",
        "ml-dsa-44-seed",
        "ml-dsa-44-expanded",
        "ml-dsa-44-both",
        "ml-dsa-44-public",
        "slh-dsa-sha2-128s-private",
        "slh-dsa-sha2-128s-public",
    ];
    let rounds = if cfg!(debug_assertions) { 30 } else { 300 };
    for name in files {
        let original = data(name);
        for _ in 0..rounds {
            let mut der = original.clone();
            match rng.random_range(0..3) {
                0 => {
                    let i = rng.random_range(0..der.len());
                    der[i] ^= 1 << rng.random_range(0..8);
                }
                1 => der.truncate(rng.random_range(0..der.len())),
                _ => {
                    let i = rng.random_range(0..der.len().min(40));
                    der[i] = rng.random();
                }
            }
            let _ = kem::KeyPair::from_pkcs8_der(&der);
            let _ = kem::PublicKey::from_public_key_der(&der);
            let _ = dsa::KeyPair::from_pkcs8_der(&der);
            let _ = dsa::PublicKey::from_public_key_der(&der);
            let _ = slh_dsa::PublicKey::from_public_key_der(&der);
            // SLH-DSA private keys run key generation: only for their file.
            if name.starts_with("slh-dsa") && name.ends_with("private") {
                if let Ok(pair) = slh_dsa::KeyPair::from_pkcs8_der(&der) {
                    let encoded = pair.private_key().to_pkcs8_der().unwrap();
                    assert_eq!(encoded.as_bytes(), der.as_slice(), "accepted a changed key");
                }
            }
        }
    }
}
