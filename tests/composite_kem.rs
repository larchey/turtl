//! Composite ML-KEM with ECDH P-384 (draft-ietf-lamps-pq-composite-kem-24),
//! against the draft's test vectors (`tests/data/composite/composite-kem-24.json`,
//! the two P-384 cases of the authors' `testvectors.json`, unchanged):
//!
//! - turtl decapsulates each ciphertext to the draft's secret, and reads each
//!   key in raw and PKCS #8 form and writes the same bytes;
//! - its own ciphertexts decapsulate, part by part, in the `fips203` reference
//!   and RustCrypto's `p384`, combined here with the `sha3` crate, to the
//!   secret turtl's sender got.
#![cfg(feature = "composite-kem")]

use serde_json::Value;
use turtl::composite_kem::{Algorithm, PrivateKey, PublicKey};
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
    let mut out = Vec::new();
    let (mut acc, mut bits) = (0u32, 0);
    for &c in text.trim_end_matches('=').as_bytes() {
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
    ek: Vec<u8>,
    dk: Vec<u8>,
    dk_pkcs8: Vec<u8>,
    c: Vec<u8>,
    k: Vec<u8>,
    x5c: Vec<u8>,
}

fn vectors() -> Vec<Case> {
    let json: Value =
        serde_json::from_str(include_str!("data/composite/composite-kem-24.json")).unwrap();
    let cases: Vec<Case> = json["tests"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| {
            let field = |k: &str| base64(t[k].as_str().unwrap());
            Case {
                algorithm: match t["tcId"].as_str().unwrap() {
                    "id-MLKEM768-ECDH-P384-SHA3-256" => Algorithm::MlKem768EcdhP384,
                    "id-MLKEM1024-ECDH-P384-SHA3-256" => Algorithm::MlKem1024EcdhP384,
                    other => panic!("{other}"),
                },
                ek: field("ek"),
                dk: field("dk"),
                dk_pkcs8: field("dk_pkcs8"),
                c: field("c"),
                k: field("k"),
                x5c: field("x5c"),
            }
        })
        .collect();
    assert_eq!(cases.len(), 2);
    cases
}

#[test]
fn draft_vectors() {
    for case in vectors() {
        let a = case.algorithm;
        let public = PublicKey::from_bytes(a, &case.ek).unwrap();
        assert_eq!(public.to_bytes(), case.ek, "{a:?}");
        assert_eq!(case.ek.len(), a.public_key_size());
        assert_eq!(case.c.len(), a.ciphertext_size());

        let key = PrivateKey::from_bytes(a, &case.dk).unwrap();
        assert_eq!(*key.to_bytes(), case.dk, "{a:?} raw private key");
        assert_eq!(key.public_key(), public);
        let key = PrivateKey::from_pkcs8_der(&case.dk_pkcs8).unwrap();
        assert_eq!(key.algorithm(), a);
        assert_eq!(*key.to_pkcs8_der(), case.dk_pkcs8, "{a:?} PKCS #8");

        // The draft's secret.
        assert_eq!(
            key.decapsulate(&case.c).unwrap().as_bytes()[..],
            case.k,
            "{a:?}"
        );

        // The certificate holds this key, in the SPKI turtl writes.
        let spki = public.to_public_key_der();
        assert!(
            case.x5c.windows(spki.len()).any(|w| w == spki),
            "{a:?} SPKI"
        );
        assert_eq!(PublicKey::from_public_key_der(&spki).unwrap(), public);

        // A changed ML-KEM ciphertext gives another secret (implicit
        // rejection); a changed point another secret or, off the curve, an
        // error; a wrong length an error.
        let split = a.ml_kem().ciphertext_size();
        for i in [0, split / 2, split - 1] {
            let mut c = case.c.clone();
            c[i] ^= 1;
            assert_ne!(
                key.decapsulate(&c).unwrap().as_bytes()[..],
                case.k,
                "byte {i}"
            );
        }
        let mut c = case.c.clone();
        *c.last_mut().unwrap() ^= 1;
        assert_eq!(key.decapsulate(&c).unwrap_err(), Error::InvalidCiphertext);
        let mut c = case.c.clone();
        c[split] = 0x02;
        assert_eq!(key.decapsulate(&c).unwrap_err(), Error::InvalidCiphertext);
        assert_eq!(
            key.decapsulate(&case.c[1..]).unwrap_err(),
            Error::InvalidCiphertext
        );
    }
}

/// turtl's ciphertexts decapsulate in the references, part by part, and the
/// combiner built here from the draft's text gives turtl's secret.
#[test]
fn turtl_ciphertexts_decapsulate_in_the_references() {
    use sha3::Digest as _;
    let mut rng = <rand::rngs::ChaCha20Rng as rand::SeedableRng>::seed_from_u64(0xc0de);
    for case in vectors() {
        let a = case.algorithm;
        let public = PublicKey::from_bytes(a, &case.ek).unwrap();
        let split = a.ml_kem().ciphertext_size();
        let ek_split = a.ml_kem().public_key_size();
        for _ in 0..4 {
            let (c, ss) = public.encapsulate_with_rng(&mut rng).unwrap();
            assert_eq!(c.len(), a.ciphertext_size());
            let (ml_kem_ct, ephemeral) = c.split_at(split);

            // ML-KEM from the 64-byte seed, in fips203.
            let (d, z) = (&case.dk[..32], &case.dk[32..64]);
            let ml_kem_ss: [u8; 32] = match a {
                Algorithm::MlKem768EcdhP384 => {
                    use fips203::ml_kem_768 as r;
                    use fips203::traits::{Decaps as _, KeyGen as _, SerDes as _};
                    let (_, dk) =
                        r::KG::keygen_from_seed(d.try_into().unwrap(), z.try_into().unwrap());
                    let ct = r::CipherText::try_from_bytes(ml_kem_ct.try_into().unwrap()).unwrap();
                    dk.try_decaps(&ct).unwrap().into_bytes()
                }
                Algorithm::MlKem1024EcdhP384 => {
                    use fips203::ml_kem_1024 as r;
                    use fips203::traits::{Decaps as _, KeyGen as _, SerDes as _};
                    let (_, dk) =
                        r::KG::keygen_from_seed(d.try_into().unwrap(), z.try_into().unwrap());
                    let ct = r::CipherText::try_from_bytes(ml_kem_ct.try_into().unwrap()).unwrap();
                    dk.try_decaps(&ct).unwrap().into_bytes()
                }
                _ => unreachable!(),
            };

            // ECDH in RustCrypto, with the scalar from the ECPrivateKey.
            let key = PrivateKey::from_bytes(a, &case.dk).unwrap();
            let scalar = &key.to_bytes()[SCALAR_AT..SCALAR_AT + 48];
            let theirs = rustcrypto_p384::SecretKey::from_slice(scalar).unwrap();
            let peer = rustcrypto_p384::PublicKey::from_sec1_bytes(ephemeral).unwrap();
            let ecdh_ss =
                rustcrypto_p384::ecdh::diffie_hellman(theirs.to_nonzero_scalar(), peer.as_affine());

            let mut h = sha3::Sha3_256::new();
            h.update(ml_kem_ss);
            h.update(ecdh_ss.raw_secret_bytes());
            h.update(ephemeral);
            h.update(&case.ek[ek_split..]);
            h.update(a.label());
            assert_eq!(h.finalize()[..], ss.as_bytes()[..], "{a:?}");
            assert_eq!(key.decapsulate(&c).unwrap().as_bytes(), ss.as_bytes());
        }
    }
}

/// Where the scalar sits in the raw private key: the 64-byte seed, then the
/// ECPrivateKey `30 3e 02 01 01 04 30 <d>`.
const SCALAR_AT: usize = 64 + 7;

#[test]
fn key_rules() {
    let cases = vectors();
    let case = &cases[1];
    let a = case.algorithm;
    let key = PrivateKey::from_bytes(a, &case.dk).unwrap();
    assert_eq!(
        &case.dk[64..SCALAR_AT],
        [0x30, 0x3e, 0x02, 0x01, 0x01, 0x04, 0x30]
    );

    // Public keys: the wrong length, or a compressed or damaged point.
    let split = a.ml_kem().public_key_size();
    assert_eq!(
        PublicKey::from_bytes(a, &case.ek[1..]).unwrap_err(),
        Error::InvalidPublicKey
    );
    let mut bad = case.ek.clone();
    bad[split] = 0x02;
    assert_eq!(
        PublicKey::from_bytes(a, &bad).unwrap_err(),
        Error::InvalidPublicKey
    );
    let mut bad = case.ek.clone();
    *bad.last_mut().unwrap() ^= 1;
    assert_eq!(
        PublicKey::from_bytes(a, &bad).unwrap_err(),
        Error::InvalidPublicKey
    );
    assert!(PublicKey::from_bytes(Algorithm::MlKem768EcdhP384, &case.ek).is_err());

    // Private keys: the seed alone, a key with a public point, trailing data.
    assert_eq!(
        PrivateKey::from_bytes(a, &case.dk[..64]).unwrap_err(),
        Error::InvalidPrivateKey
    );
    let with_point = {
        let point = key.public_key().to_bytes()[split..].to_vec();
        let mut body = case.dk[66..].to_vec();
        body.extend_from_slice(&[0xa1, 100, 0x03, 98, 0]);
        body.extend_from_slice(&point);
        let mut out = case.dk[..64].to_vec();
        out.extend_from_slice(&[0x30, 0x81, body.len() as u8]);
        out.extend_from_slice(&body);
        out
    };
    assert_eq!(
        PrivateKey::from_bytes(a, &with_point).unwrap_err(),
        Error::InvalidPrivateKey
    );
    assert!(PrivateKey::from_bytes(a, &[&case.dk[..], &[0]].concat()).is_err());
    // An ECPrivateKey that leaves out the curve, which the draft requires.
    let unnamed = {
        let ec = &case.dk[64..];
        assert_eq!(ec[7 + 48..7 + 48 + 2], [0xa0, 7]);
        let mut body = ec[2..7 + 48].to_vec();
        body.extend_from_slice(&ec[7 + 48 + 9..]);
        let mut out = case.dk[..64].to_vec();
        out.extend_from_slice(&[0x30, body.len() as u8]);
        out.extend_from_slice(&body);
        out
    };
    assert_eq!(
        PrivateKey::from_bytes(a, &unnamed).unwrap_err(),
        Error::InvalidPrivateKey
    );

    // Another OID.
    let mut der = case.dk_pkcs8.clone();
    let at = der
        .windows(8)
        .position(|w| w == [0x06, 8, 0x2b, 6, 1, 5, 5, 7])
        .unwrap();
    der[at + 9] = 61;
    assert_eq!(
        PrivateKey::from_pkcs8_der(&der).unwrap_err(),
        Error::InvalidParameterSet
    );
    assert_eq!(Algorithm::from_oid("1.3.6.1.5.5.7.6.63"), Some(a));
    assert_eq!(Algorithm::from_oid("1.3.6.1.5.5.7.6.64"), None);

    // Generated keys round-trip through every encoding, and agree.
    let mut rng = <rand::rngs::ChaCha20Rng as rand::SeedableRng>::seed_from_u64(2);
    for a in [Algorithm::MlKem768EcdhP384, Algorithm::MlKem1024EcdhP384] {
        let key = PrivateKey::generate_with_rng(a, &mut rng).unwrap();
        let again = PrivateKey::from_pkcs8_pem(&key.to_pkcs8_pem()).unwrap();
        assert_eq!(*again.to_bytes(), *key.to_bytes());
        let public = PublicKey::from_public_key_pem(&key.public_key().to_public_key_pem()).unwrap();
        assert_eq!(public, key.public_key());
        let (c, ss) = public.encapsulate_with_rng(&mut rng).unwrap();
        assert_eq!(again.decapsulate(&c).unwrap().as_bytes(), ss.as_bytes());
    }
}
