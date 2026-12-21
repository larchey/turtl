//! X-Wing (draft-connolly-cfrg-xwing-kem-11): the draft's test vectors, an
//! independent construction from `fips203` and X25519, and API checks.
#![cfg(feature = "xwing")]

use fips203::ml_kem_768 as r;
use fips203::traits::{Decaps as _, Encaps as _, KeyGen as _, SerDes as _};
use rand::rngs::ChaCha20Rng;
use rand::{Rng, RngExt, SeedableRng};
use sha3::digest::{ExtendableOutput, Update, XofReader};
use sha3::{Digest, Sha3_256, Shake256};
use turtl::xwing::{self, Ciphertext, KeyPair, PrivateKey, PublicKey};
use turtl::Error;
use x25519_dalek::{x25519, X25519_BASEPOINT_BYTES};

/// Appendix C of the draft: seed pk eseed ct ss, in hex.
#[test]
fn draft_test_vectors() {
    let vectors = include_str!("data/xwing.txt");
    for line in vectors.lines() {
        let f: Vec<Vec<u8>> = line.split(' ').map(|x| hex::decode(x).unwrap()).collect();
        let (seed, pk, eseed, ct, ss) = (&f[0], &f[1], &f[2], &f[3], &f[4]);
        let kp = KeyPair::from_seed(seed.as_slice().try_into().unwrap()).unwrap();
        assert_eq!(kp.public_key().as_bytes(), pk.as_slice());
        assert_eq!(kp.private_key().as_bytes(), seed.as_slice());

        let public = PublicKey::new(pk.clone()).unwrap();
        let eseed = eseed.as_slice().try_into().unwrap();
        let (ciphertext, shared) = xwing::encapsulate_deterministic(&public, eseed).unwrap();
        assert_eq!(ciphertext.as_bytes(), ct.as_slice());
        assert_eq!(shared.as_bytes(), ss.as_slice());

        let private = PrivateKey::new(seed).unwrap();
        let ciphertext = Ciphertext::new(ct.clone()).unwrap();
        let recovered = xwing::decapsulate(&private, &ciphertext).unwrap();
        assert_eq!(recovered.as_bytes(), ss.as_slice());
    }
    assert_eq!(vectors.lines().count(), 3);
}

/// X-Wing assembled from the `fips203` reference crate, as the draft's
/// pseudocode spells it out.
struct Reference {
    pk: Vec<u8>,
    dk: r::DecapsKey,
    sk_x: [u8; 32],
}

fn reference_keygen(seed: &[u8; 32]) -> Reference {
    let mut expanded = [0u8; 96];
    let mut shake = Shake256::default();
    shake.update(seed);
    shake.finalize_xof().read(&mut expanded);
    let d: [u8; 32] = expanded[..32].try_into().unwrap();
    let z: [u8; 32] = expanded[32..64].try_into().unwrap();
    let sk_x: [u8; 32] = expanded[64..].try_into().unwrap();
    let (ek, dk) = r::KG::keygen_from_seed(d, z);
    let mut pk = ek.into_bytes().to_vec();
    pk.extend_from_slice(&x25519(sk_x, X25519_BASEPOINT_BYTES));
    Reference { pk, dk, sk_x }
}

fn reference_combiner(ss_m: &[u8], ss_x: &[u8], ct_x: &[u8], pk_x: &[u8]) -> [u8; 32] {
    let mut h = Sha3_256::new();
    for part in [ss_m, ss_x, ct_x, pk_x, b"\\.//^\\"] {
        Digest::update(&mut h, part);
    }
    h.finalize().into()
}

fn reference_encapsulate(pk: &[u8], eseed: &[u8; 64]) -> (Vec<u8>, [u8; 32]) {
    let ek = r::EncapsKey::try_from_bytes(pk[..1184].try_into().unwrap()).unwrap();
    let (ss_m, ct_m) = ek.encaps_from_seed(&eseed[..32].try_into().unwrap());
    let ek_x: [u8; 32] = eseed[32..].try_into().unwrap();
    let pk_x: [u8; 32] = pk[1184..].try_into().unwrap();
    let ct_x = x25519(ek_x, X25519_BASEPOINT_BYTES);
    let ss_x = x25519(ek_x, pk_x);
    let ss = reference_combiner(&ss_m.into_bytes(), &ss_x, &ct_x, &pk_x);
    let mut ct = ct_m.into_bytes().to_vec();
    ct.extend_from_slice(&ct_x);
    (ct, ss)
}

fn reference_decapsulate(key: &Reference, ct: &[u8]) -> [u8; 32] {
    let ct_m = r::CipherText::try_from_bytes(ct[..1088].try_into().unwrap()).unwrap();
    let ss_m = key.dk.try_decaps(&ct_m).unwrap();
    let ss_x = x25519(key.sk_x, ct[1088..].try_into().unwrap());
    reference_combiner(&ss_m.into_bytes(), &ss_x, &ct[1088..], &key.pk[1184..])
}

#[test]
fn matches_a_construction_from_the_reference_crates() {
    let mut rng = ChaCha20Rng::seed_from_u64(0x7769);
    for _ in 0..if cfg!(debug_assertions) { 20 } else { 200 } {
        let seed: [u8; 32] = rng.random();
        let mut eseed = [0u8; 64];
        rng.fill_bytes(&mut eseed);
        let reference = reference_keygen(&seed);
        let kp = KeyPair::from_seed(&seed).unwrap();
        assert_eq!(kp.public_key().as_bytes(), reference.pk.as_slice());

        let (ct, ss) = xwing::encapsulate_deterministic(&kp.public_key(), &eseed).unwrap();
        let (ref_ct, ref_ss) = reference_encapsulate(&reference.pk, &eseed);
        assert_eq!(ct.as_bytes(), ref_ct.as_slice());
        assert_eq!(ss.as_bytes(), &ref_ss);

        // A random ciphertext: ML-KEM's implicit rejection and X25519 on an
        // arbitrary point must agree too.
        let mut junk = vec![0u8; xwing::CIPHERTEXT_SIZE];
        rng.fill_bytes(&mut junk);
        let ours = xwing::decapsulate(&kp.private_key(), &Ciphertext::new(junk.clone()).unwrap());
        assert_eq!(
            ours.unwrap().as_bytes(),
            &reference_decapsulate(&reference, &junk)
        );
    }
}

#[test]
fn round_trip_with_fresh_randomness() {
    let kp = KeyPair::generate().unwrap();
    let (ct, sender) = xwing::encapsulate(&kp.public_key()).unwrap();
    assert_eq!(xwing::decapsulate(&kp.private_key(), &ct).unwrap(), sender);
    let (ct2, sender2) = xwing::encapsulate(&kp.public_key()).unwrap();
    assert_ne!(ct, ct2);
    assert_ne!(sender, sender2);
    assert_ne!(KeyPair::generate().unwrap().public_key(), kp.public_key());
}

#[test]
fn tampering_changes_the_secret() {
    let kp = KeyPair::from_seed(&[9; 32]).unwrap();
    let (ct, ss) = xwing::encapsulate_deterministic(&kp.public_key(), &[3; 64]).unwrap();
    // One flipped bit in either half, including the X25519 half that ML-KEM
    // does not protect.
    for i in [0, 1087, 1088, 1119] {
        let mut bytes = ct.as_bytes().to_vec();
        bytes[i] ^= 1;
        let other = xwing::decapsulate(&kp.private_key(), &Ciphertext::new(bytes).unwrap());
        assert_ne!(other.unwrap(), ss, "byte {i}");
    }
    let wrong_key = KeyPair::from_seed(&[10; 32]).unwrap().private_key();
    assert_ne!(xwing::decapsulate(&wrong_key, &ct).unwrap(), ss);
}

#[test]
fn rejects_malformed_inputs() {
    let pk = KeyPair::from_seed(&[1; 32])
        .unwrap()
        .public_key()
        .as_bytes()
        .to_vec();
    for len in [0, xwing::PUBLIC_KEY_SIZE - 1, xwing::PUBLIC_KEY_SIZE + 1] {
        let bytes = vec![0; len];
        assert_eq!(PublicKey::new(bytes).unwrap_err(), Error::InvalidPublicKey);
    }
    // FIPS 203 §7.2: a coefficient of 4095 >= q in the ML-KEM half.
    let mut bad = pk.clone();
    bad[0] = 0xff;
    bad[1] |= 0x0f;
    assert_eq!(PublicKey::new(bad).unwrap_err(), Error::InvalidPublicKey);
    // The X25519 half has no invalid values.
    let mut x = pk;
    x[1184..].fill(0xff);
    assert!(PublicKey::new(x).is_ok());

    for len in [0, 31, 33] {
        let seed = vec![0; len];
        assert_eq!(
            PrivateKey::new(&seed).unwrap_err(),
            Error::InvalidPrivateKey
        );
    }
    for len in [0, xwing::CIPHERTEXT_SIZE - 1, xwing::CIPHERTEXT_SIZE + 1] {
        let bytes = vec![0; len];
        assert_eq!(
            Ciphertext::new(bytes).unwrap_err(),
            Error::InvalidCiphertext
        );
    }
}

#[test]
fn sizes_and_debug_output() {
    let kp = KeyPair::from_seed(&[0x5a; 32]).unwrap();
    assert_eq!(kp.public_key().as_bytes().len(), 1216);
    assert_eq!(xwing::CIPHERTEXT_SIZE, 1120);
    assert_eq!(xwing::PRIVATE_KEY_SIZE, 32);
    let shown = format!("{:?} {:?}", kp, kp.private_key());
    assert!(
        !shown.contains("5a, 5a") && !shown.contains("90, 90"),
        "{shown}"
    );
    assert!(shown.contains("REDACTED"));
}
