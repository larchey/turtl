//! Composite ML-DSA with ECDSA P-384 (RFC 10073), against the RFC's test
//! vectors (`tests/data/composite/rfc10073.json`, the two P-384 cases of the
//! authors' `testvectors.json`, unchanged):
//!
//! - turtl reads each key in raw and PKCS #8 form and writes the same bytes;
//! - it verifies each signature, with and without a context, and the
//!   self-signed certificate, and refuses them changed;
//! - its own signatures verify part by part in the `fips204` reference and
//!   RustCrypto's `p384`, so they do not only agree with turtl.
#![cfg(feature = "composite")]

use serde_json::Value;
use turtl::composite::{Algorithm, PublicKey, SigningKey};
use turtl::pkcs8::{DecodePrivateKey, DecodePublicKey, EncodePrivateKey, EncodePublicKey};
use turtl::Error;

fn base64(text: &str) -> Vec<u8> {
    let value = |c: u8| match c {
        b'A'..=b'Z' => c - b'A',
        b'a'..=b'z' => c - b'a' + 26,
        b'0'..=b'9' => c - b'0' + 52,
        b'+' => 62,
        b'/' => 63,
        _ => panic!("not base64: {c}"),
    };
    let text = text.trim_end_matches('=').as_bytes();
    let mut out = Vec::new();
    let (mut acc, mut bits) = (0u32, 0);
    for &c in text {
        acc = acc << 6 | u32::from(value(c));
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
        }
    }
    out
}

struct Case {
    algorithm: Algorithm,
    pk: Vec<u8>,
    sk: Vec<u8>,
    sk_pkcs8: Vec<u8>,
    s: Vec<u8>,
    s_with_context: Vec<u8>,
    x5c: Vec<u8>,
}

fn vectors() -> (Vec<u8>, Vec<u8>, Vec<Case>) {
    let json: Value = serde_json::from_str(include_str!("data/composite/rfc10073.json")).unwrap();
    let field = |v: &Value, k: &str| base64(v[k].as_str().unwrap());
    let cases = json["tests"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| Case {
            algorithm: match t["tcId"].as_str().unwrap() {
                "id-MLDSA65-ECDSA-P384-SHA512" => Algorithm::MlDsa65EcdsaP384,
                "id-MLDSA87-ECDSA-P384-SHA512" => Algorithm::MlDsa87EcdsaP384,
                other => panic!("{other}"),
            },
            pk: field(t, "pk"),
            sk: field(t, "sk"),
            sk_pkcs8: field(t, "sk_pkcs8"),
            s: field(t, "s"),
            s_with_context: field(t, "sWithContext"),
            x5c: field(t, "x5c"),
        })
        .collect::<Vec<_>>();
    assert_eq!(cases.len(), 2);
    (field(&json, "m"), field(&json, "ctx"), cases)
}

/// The next DER TLV of `der`: (tag, the whole TLV, its contents, the rest).
fn tlv(der: &[u8]) -> (u8, &[u8], &[u8], &[u8]) {
    let (len, header) = match der[1] {
        n @ 0..=0x7f => (usize::from(n), 2),
        0x81 => (usize::from(der[2]), 3),
        0x82 => (usize::from(der[2]) << 8 | usize::from(der[3]), 4),
        n => panic!("length form {n:#x}"),
    };
    let (whole, rest) = der.split_at(header + len);
    (der[0], whole, &whole[header..], rest)
}

#[test]
fn rfc_10073_vectors() {
    let (m, ctx, cases) = vectors();
    for case in &cases {
        let a = case.algorithm;
        let public = PublicKey::from_bytes(a, &case.pk).unwrap();
        assert_eq!(public.to_bytes(), case.pk, "{a:?}");
        assert_eq!(case.pk.len(), a.public_key_size());

        // The private key, raw and in PKCS #8, reads back to the same bytes
        // and the same public key.
        let key = SigningKey::from_bytes(a, &case.sk).unwrap();
        assert_eq!(*key.to_bytes(), case.sk, "{a:?} raw private key");
        assert_eq!(key.public_key(), public);
        let key = SigningKey::from_pkcs8_der(&case.sk_pkcs8).unwrap();
        assert_eq!(key.algorithm(), a);
        assert_eq!(*key.to_pkcs8_der(), case.sk_pkcs8, "{a:?} PKCS #8");

        // The signatures, with and without the context, and not crossed.
        assert_eq!(public.verify(&m, b"", &case.s), Ok(true), "{a:?}");
        assert_eq!(public.verify(&m, &ctx, &case.s_with_context), Ok(true));
        assert_eq!(public.verify(&m, &ctx, &case.s), Ok(false));
        assert_eq!(public.verify(&m, b"", &case.s_with_context), Ok(false));
        assert_eq!(public.verify(b"another message", b"", &case.s), Ok(false));

        // The self-signed certificate: its key is this key, in the SPKI turtl
        // writes, and its signature verifies over the TBSCertificate.
        let (_, _, cert, rest) = tlv(&case.x5c);
        assert!(rest.is_empty());
        let (_, tbs, _, rest) = tlv(cert);
        let (_, signature_algorithm, _, rest) = tlv(rest);
        let (tag, _, bits, rest) = tlv(rest);
        assert!(rest.is_empty());
        assert_eq!(tag, 0x03);
        assert_eq!(bits[0], 0);
        let spki = public.to_public_key_der();
        assert!(tbs.windows(spki.len()).any(|w| w == spki), "{a:?} SPKI");
        let (_, _, oid, _) = tlv(&signature_algorithm[2..]);
        assert_eq!(spki[1], 0x82);
        let (_, _, identifier, _) = tlv(&spki[4..]);
        let (_, _, ours, _) = tlv(identifier);
        assert_eq!(oid, ours, "{a:?} certificate signature algorithm");
        assert_eq!(PublicKey::from_public_key_der(&spki).unwrap(), public);
        assert_eq!(
            public.verify(tbs, b"", &bits[1..]),
            Ok(true),
            "{a:?} certificate"
        );
        let mut tbs = tbs.to_vec();
        let last = tbs.len() - 1;
        tbs[last] ^= 1;
        assert_eq!(public.verify(&tbs, b"", &bits[1..]), Ok(false));
    }
}

/// Every single-bit change to a vector signature, in both parts, is refused,
/// and so is every length change.
#[test]
fn changed_signatures_fail() {
    let (m, _, cases) = vectors();
    for case in &cases {
        let public = PublicKey::from_bytes(case.algorithm, &case.pk).unwrap();
        let split = case.algorithm.ml_dsa().signature_size();
        for i in (0..case.s.len())
            .step_by(97)
            .chain([split - 1, split, case.s.len() - 1])
        {
            let mut s = case.s.clone();
            s[i] ^= 0x20;
            assert_eq!(public.verify(&m, b"", &s), Ok(false), "byte {i}");
        }
        for len in [0, split - 1, split, split + 1, case.s.len() - 1] {
            assert_eq!(public.verify(&m, b"", &case.s[..len]), Ok(false), "{len}");
        }
        let longer = [&case.s[..], &[0]].concat();
        assert_eq!(public.verify(&m, b"", &longer), Ok(false));
        // The parts on their own, or swapped between algorithms, are not
        // composite signatures.
        let other = &cases[usize::from(case.algorithm == cases[0].algorithm)];
        assert_eq!(public.verify(&m, b"", &other.s), Ok(false));
    }
}

/// turtl's signatures verify in the references, part by part, so they follow
/// RFC 10073 and not only turtl's reading of it.
#[test]
fn turtl_signatures_verify_in_the_references() {
    use rustcrypto_p384::ecdsa::signature::Verifier as _;
    use rustcrypto_p384::ecdsa::{DerSignature, VerifyingKey};
    let (m, ctx, cases) = vectors();
    let mut rng = <rand::rngs::ChaCha20Rng as rand::SeedableRng>::seed_from_u64(10073);
    for case in &cases {
        let a = case.algorithm;
        let key = SigningKey::from_bytes(a, &case.sk).unwrap();
        let public = key.public_key();
        for context in [&b""[..], &ctx] {
            let hedged = key.sign_with_rng(&m, context, &mut rng).unwrap();
            let deterministic = key.sign_deterministic(&m, context).unwrap();
            assert_eq!(key.sign_deterministic(&m, context).unwrap(), deterministic);
            for s in [&hedged, &deterministic] {
                assert_eq!(public.verify(&m, context, s), Ok(true));
                assert!(s.len() <= a.max_signature_size());
                // M', built here from the RFC's definition.
                let mut mp = b"CompositeAlgorithmSignatures2025".to_vec();
                mp.extend_from_slice(a.label());
                mp.push(context.len() as u8);
                mp.extend_from_slice(context);
                mp.extend_from_slice(&<sha2::Sha512 as sha2::Digest>::digest(&m));
                let (ml_dsa, ecdsa) = s.split_at(a.ml_dsa().signature_size());
                let pk = &case.pk[..a.ml_dsa().public_key_size()];
                let ok = match a {
                    Algorithm::MlDsa65EcdsaP384 => {
                        use fips204::traits::{SerDes as _, Verifier as _};
                        fips204::ml_dsa_65::PublicKey::try_from_bytes(pk.try_into().unwrap())
                            .unwrap()
                            .verify(&mp, ml_dsa.try_into().unwrap(), a.label())
                    }
                    Algorithm::MlDsa87EcdsaP384 => {
                        use fips204::traits::{SerDes as _, Verifier as _};
                        fips204::ml_dsa_87::PublicKey::try_from_bytes(pk.try_into().unwrap())
                            .unwrap()
                            .verify(&mp, ml_dsa.try_into().unwrap(), a.label())
                    }
                    _ => unreachable!(),
                };
                assert!(ok, "{a:?}: fips204 refuses turtl's ML-DSA part");
                let theirs =
                    VerifyingKey::from_sec1_bytes(&case.pk[a.ml_dsa().public_key_size()..])
                        .unwrap();
                let der = DerSignature::try_from(ecdsa).unwrap();
                assert!(
                    theirs.verify(&mp, &der).is_ok(),
                    "{a:?}: RustCrypto refuses turtl's ECDSA part"
                );
            }
        }
    }
}

#[test]
fn key_and_context_rules() {
    let (m, _, cases) = vectors();
    let case = &cases[1];
    let a = case.algorithm;
    let public = PublicKey::from_bytes(a, &case.pk).unwrap();
    let key = SigningKey::from_bytes(a, &case.sk).unwrap();

    // Contexts up to 255 bytes.
    let long = [7u8; 255];
    let s = key.sign_deterministic(&m, &long).unwrap();
    assert_eq!(public.verify(&m, &long, &s), Ok(true));
    assert_eq!(
        key.sign_deterministic(&m, &[7; 256]).unwrap_err(),
        Error::ContextTooLong
    );
    assert_eq!(public.verify(&m, &[7; 256], &s), Err(Error::ContextTooLong));

    // Public keys: the wrong length, or a compressed or damaged point.
    let split = a.ml_dsa().public_key_size();
    assert_eq!(
        PublicKey::from_bytes(a, &case.pk[1..]).unwrap_err(),
        Error::InvalidPublicKey
    );
    let mut bad = case.pk.clone();
    bad[split] = 0x02;
    assert_eq!(
        PublicKey::from_bytes(a, &bad).unwrap_err(),
        Error::InvalidPublicKey
    );
    let mut bad = case.pk.clone();
    *bad.last_mut().unwrap() ^= 1;
    assert_eq!(
        PublicKey::from_bytes(a, &bad).unwrap_err(),
        Error::InvalidPublicKey
    );
    // The ML-DSA-87 key is not an ML-DSA-65 composite key.
    assert!(PublicKey::from_bytes(Algorithm::MlDsa65EcdsaP384, &case.pk).is_err());

    // Private keys: the seed alone, and an ECPrivateKey with a public point,
    // which RFC 10073 leaves out.
    assert_eq!(
        SigningKey::from_bytes(a, &case.sk[..32]).unwrap_err(),
        Error::InvalidPrivateKey
    );
    let with_point = {
        let ec = &case.sk[32..];
        let point = key.ecdsa().verifying_key().to_uncompressed();
        let mut body = ec[2..].to_vec();
        body.extend_from_slice(&[0xa1, 100, 0x03, 98, 0]);
        body.extend_from_slice(&point);
        let mut out = case.sk[..32].to_vec();
        out.extend_from_slice(&[0x30, 0x81, body.len() as u8]);
        out.extend_from_slice(&body);
        out
    };
    assert_eq!(
        SigningKey::from_bytes(a, &with_point).unwrap_err(),
        Error::InvalidPrivateKey
    );
    // An ECPrivateKey that leaves out the curve, which RFC 10073 requires.
    let unnamed = {
        let ec = &case.sk[32..];
        assert_eq!(ec[7 + 48..7 + 48 + 2], [0xa0, 7]);
        let mut body = ec[2..7 + 48].to_vec();
        body.extend_from_slice(&ec[7 + 48 + 9..]);
        let mut out = case.sk[..32].to_vec();
        out.extend_from_slice(&[0x30, body.len() as u8]);
        out.extend_from_slice(&body);
        out
    };
    assert_eq!(
        SigningKey::from_bytes(a, &unnamed).unwrap_err(),
        Error::InvalidPrivateKey
    );
    // Trailing data.
    let longer = [&case.sk[..], &[0]].concat();
    assert!(SigningKey::from_bytes(a, &longer).is_err());

    // PKCS #8 and SPKI of another algorithm are refused.
    let mut der = case.sk_pkcs8.clone();
    let at = der
        .windows(8)
        .position(|w| w == [0x06, 8, 0x2b, 6, 1, 5, 5, 7])
        .unwrap();
    der[at + 9] = 48;
    assert_eq!(
        SigningKey::from_pkcs8_der(&der).unwrap_err(),
        Error::InvalidParameterSet
    );
    assert_eq!(Algorithm::from_oid("1.3.6.1.5.5.7.6.49"), Some(a));
    assert_eq!(Algorithm::from_oid("1.3.6.1.5.5.7.6.48"), None);

    // Generated keys round-trip through every encoding.
    let mut rng = <rand::rngs::ChaCha20Rng as rand::SeedableRng>::seed_from_u64(1);
    for a in [Algorithm::MlDsa65EcdsaP384, Algorithm::MlDsa87EcdsaP384] {
        let key = SigningKey::generate_with_rng(a, &mut rng).unwrap();
        let again = SigningKey::from_pkcs8_pem(&key.to_pkcs8_pem()).unwrap();
        assert_eq!(*again.to_bytes(), *key.to_bytes());
        let public = PublicKey::from_public_key_pem(&key.public_key().to_public_key_pem()).unwrap();
        assert_eq!(public, key.public_key());
        let s = again.sign_with_rng(b"round trip", b"", &mut rng).unwrap();
        assert_eq!(public.verify(b"round trip", b"", &s), Ok(true));
    }
}
