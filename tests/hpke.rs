//! HPKE against the test vectors of draft-ietf-hpke-pq (`tests/data/hpke/pq.json`),
//! round trips for every suite, and refusals.
#![cfg(feature = "hpke")]

use rand::SeedableRng;
use serde_json::Value;
use turtl::hpke::{Aead, Kdf, Kem, PrivateKey, Suite};
use turtl::Error;

const VECTORS: &str = include_str!("data/hpke/pq.json");

fn hex(v: &Value, field: &str) -> Vec<u8> {
    let s = v[field].as_str().unwrap();
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn id(v: &Value, field: &str) -> u16 {
    u16::try_from(v[field].as_u64().unwrap()).unwrap()
}

/// Every vector whose KEM turtl has: the derived key pair and `enc` match,
/// whatever the KDF and AEAD. Where turtl has the whole suite, the exports
/// and every message match too, both ways.
#[test]
fn draft_vectors() {
    let vectors: Vec<Value> = serde_json::from_str(VECTORS).unwrap();
    let (mut kem_checked, mut suites_checked) = (0, 0);
    for v in &vectors {
        assert_eq!(v["mode"], 0, "base mode only");
        let Some(kem) = Kem::from_id(id(v, "kem_id")) else {
            continue;
        };
        // The KEM alone: DeriveKeyPair and Encap do not depend on the KDF or AEAD.
        let any = Suite::new(kem, Kdf::HkdfSha256, Aead::ExportOnly);
        let (sk, pk) = any.derive_key_pair(&hex(v, "ikmR")).unwrap();
        assert_eq!(sk.as_bytes(), hex(v, "skRm"), "kem {kem:?}");
        assert_eq!(pk, hex(v, "pkRm"));
        assert_eq!(sk.public_key(), pk);
        let (enc, _) = any
            .setup_sender_deterministic(&pk, &hex(v, "info"), &hex(v, "ikmE"))
            .unwrap();
        assert_eq!(enc, hex(v, "enc"));
        kem_checked += 1;

        let (Some(kdf), Some(aead)) = (
            Kdf::from_id(id(v, "kdf_id")),
            Aead::from_id(id(v, "aead_id")),
        ) else {
            continue;
        };
        let suite = Suite::new(kem, kdf, aead);
        let info = hex(v, "info");
        let (enc, mut sender) = suite
            .setup_sender_deterministic(&pk, &info, &hex(v, "ikmE"))
            .unwrap();
        let sk = PrivateKey::new(kem, &hex(v, "skRm")).unwrap();
        let mut receiver = suite.setup_receiver(&enc, &sk, &info).unwrap();
        for e in v["encryptions"].as_array().unwrap() {
            let (aad, pt, ct) = (hex(e, "aad"), hex(e, "pt"), hex(e, "ct"));
            assert_eq!(sender.seal(&aad, &pt).unwrap(), ct);
            assert_eq!(receiver.open(&aad, &ct).unwrap()[..], pt[..]);
        }
        for x in v["exports"].as_array().unwrap() {
            let (context, length) = (
                hex(x, "exporter_context"),
                x["L"].as_u64().unwrap() as usize,
            );
            let expected = hex(x, "exported_value");
            assert_eq!(sender.export(&context, length).unwrap()[..], expected[..]);
            assert_eq!(receiver.export(&context, length).unwrap()[..], expected[..]);
        }
        suites_checked += 1;
    }
    let expected_kems = if cfg!(feature = "xwing") { 6 } else { 4 };
    let expected_suites = if cfg!(feature = "xwing") { 2 } else { 1 };
    assert_eq!(
        (kem_checked, suites_checked),
        (expected_kems, expected_suites)
    );
}

fn kems() -> Vec<Kem> {
    let mut kems = vec![Kem::MlKem512, Kem::MlKem768, Kem::MlKem1024];
    #[cfg(feature = "xwing")]
    kems.push(Kem::MlKem768X25519);
    kems
}

#[test]
fn every_suite_round_trips() {
    let mut rng = rand::rngs::ChaCha20Rng::seed_from_u64(9180);
    for kem in kems() {
        for kdf in [Kdf::HkdfSha256, Kdf::HkdfSha384, Kdf::HkdfSha512] {
            for aead in [Aead::Aes256Gcm, Aead::ChaCha20Poly1305, Aead::ExportOnly] {
                let suite = Suite::new(kem, kdf, aead);
                let (sk, pk) = suite.generate_key_pair_with_rng(&mut rng).unwrap();
                assert_eq!(pk.len(), kem.public_key_size());
                assert_eq!(sk.as_bytes().len(), kem.private_key_size());
                let (enc, mut sender) =
                    suite.setup_sender_with_rng(&pk, b"info", &mut rng).unwrap();
                assert_eq!(enc.len(), kem.enc_size());
                let mut receiver = suite.setup_receiver(&enc, &sk, b"info").unwrap();
                assert_eq!(
                    sender.export(b"ctx", 100).unwrap()[..],
                    receiver.export(b"ctx", 100).unwrap()[..]
                );
                if aead == Aead::ExportOnly {
                    assert_eq!(sender.seal(b"", b"x"), Err(Error::InvalidParameterSet));
                    assert!(receiver.open(b"", &[0; 17]).is_err());
                    continue;
                }
                for i in 0..3u8 {
                    let ct = sender.seal(&[i], &[i; 40]).unwrap();
                    assert_eq!(receiver.open(&[i], &ct).unwrap()[..], [i; 40]);
                }
            }
        }
    }
}

#[test]
fn single_shot() {
    let suite = Suite::new(Kem::MlKem1024, Kdf::HkdfSha384, Aead::Aes256Gcm);
    let (sk, pk) = suite.generate_key_pair().unwrap();
    let (enc, ct) = suite.seal(&pk, b"info", b"aad", b"message").unwrap();
    assert_eq!(
        &suite.open(&enc, &sk, b"info", b"aad", &ct).unwrap()[..],
        b"message"
    );
    assert!(suite.open(&enc, &sk, b"other", b"aad", &ct).is_err());
    assert!(suite.open(&enc, &sk, b"info", b"other", &ct).is_err());
}

/// Messages open only in order, a refused one does not advance the receiver,
/// and anything changed is refused.
#[test]
fn refusals() {
    let suite = Suite::new(Kem::MlKem768, Kdf::HkdfSha256, Aead::ChaCha20Poly1305);
    let (sk, pk) = suite.derive_key_pair(&[1; 32]).unwrap();
    let (enc, mut sender) = suite.setup_sender(&pk, b"info").unwrap();
    let first = sender.seal(b"", b"one").unwrap();
    let second = sender.seal(b"", b"two").unwrap();

    let mut receiver = suite.setup_receiver(&enc, &sk, b"info").unwrap();
    assert_eq!(receiver.open(b"", &second), Err(Error::InvalidCiphertext));
    let mut bad = first.clone();
    bad[0] ^= 1;
    assert_eq!(receiver.open(b"", &bad), Err(Error::InvalidCiphertext));
    assert_eq!(&receiver.open(b"", &first).unwrap()[..], b"one");
    assert_eq!(&receiver.open(b"", &second).unwrap()[..], b"two");

    // Another info, another key or a changed enc gives another context.
    for mut other in [
        suite.setup_receiver(&enc, &sk, b"inf0").unwrap(),
        suite
            .setup_receiver(&enc, &suite.derive_key_pair(&[2; 32]).unwrap().0, b"info")
            .unwrap(),
        {
            let mut enc = enc.clone();
            enc[5] ^= 1;
            suite.setup_receiver(&enc, &sk, b"info").unwrap()
        },
    ] {
        assert_eq!(other.open(b"", &first), Err(Error::InvalidCiphertext));
    }

    // A short ikm would give a key pair anyone can derive.
    for ikm in [&[][..], &[7; 31][..]] {
        assert_eq!(
            suite.derive_key_pair(ikm).unwrap_err(),
            Error::InvalidParameterSet
        );
    }

    // Wrong sizes and wrong KEMs.
    assert_eq!(
        suite.setup_receiver(&enc[1..], &sk, b"info").unwrap_err(),
        Error::InvalidCiphertext
    );
    let other_kem = Suite::new(Kem::MlKem512, Kdf::HkdfSha256, Aead::ChaCha20Poly1305);
    assert_eq!(
        other_kem.setup_receiver(&enc, &sk, b"info").unwrap_err(),
        Error::InvalidPrivateKey
    );
    assert_eq!(
        other_kem.setup_sender(&pk, b"info").unwrap_err(),
        Error::InvalidPublicKey
    );
    assert_eq!(
        PrivateKey::new(Kem::MlKem768, &[0; 32]).unwrap_err(),
        Error::InvalidPrivateKey
    );
    // A public key with a coefficient out of range (FIPS 203's modulus check).
    let mut bad_pk = pk.clone();
    bad_pk[0] = 0xff;
    bad_pk[1] = 0xff;
    assert_eq!(
        suite.setup_sender(&bad_pk, b"info").unwrap_err(),
        Error::InvalidPublicKey
    );
    assert_eq!(
        suite
            .setup_sender_deterministic(&pk, b"info", &[0; 31])
            .unwrap_err(),
        Error::InvalidParameterSet
    );
    // Exports are bounded by HKDF: 255 blocks of the hash.
    let (_, sender) = suite.setup_sender(&pk, b"info").unwrap();
    assert!(sender.export(b"", 255 * 32).is_ok());
    assert_eq!(
        sender.export(b"", 255 * 32 + 1).unwrap_err(),
        Error::InvalidParameterSet
    );
}

#[test]
fn keys_stay_out_of_debug_output() {
    let suite = Suite::new(Kem::MlKem512, Kdf::HkdfSha256, Aead::Aes256Gcm);
    let (sk, pk) = suite.derive_key_pair(&[3; 32]).unwrap();
    assert_eq!(format!("{sk:?}"), "PrivateKey { kem: MlKem512, .. }");
    let (_, sender) = suite.setup_sender(&pk, b"").unwrap();
    assert_eq!(
        format!("{sender:?}"),
        "Sender { kdf: HkdfSha256, aead: Aes256Gcm, .. }"
    );
}
