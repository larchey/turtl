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
