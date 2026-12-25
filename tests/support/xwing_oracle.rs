//! X-Wing differential oracle: turtl against a reference assembled from
//! independent parts, as draft-connolly-cfrg-xwing-kem-11 describes: ML-KEM-768
//! from `fips203`, X25519 from `x25519-dalek` and SHA-3 from `sha3`.
//!
//! Like `oracles.rs`, each function panics when turtl and the reference
//! disagree, and returns whether the input got past the length checks. Shared
//! by the `xwing` fuzz target and `tests/adversarial.rs`.

#![allow(dead_code)]

use fips203::ml_kem_768 as r;
use fips203::traits::{Decaps as _, Encaps as _, KeyGen as _, SerDes as _};
use sha3::digest::{ExtendableOutput, Update, XofReader};
use sha3::{Digest, Sha3_256, Shake256};
use std::sync::OnceLock;
use turtl::xwing;
use x25519_dalek::{x25519, X25519_BASEPOINT_BYTES};

const SEED: [u8; 32] = [0x77; 32];
const ENCAPSULATION_SEED: [u8; 64] = [0x44; 64];
const LABEL: &[u8] = b"\\.//^\\";

/// The reference's decapsulation key, built from `SEED` without turtl.
struct Reference {
    ml_kem: r::DecapsKey,
    x25519: [u8; 32],
    public_key: Vec<u8>,
}

fn reference() -> &'static Reference {
    static R: OnceLock<Reference> = OnceLock::new();
    R.get_or_init(|| {
        // expandDecapsulationKey: SHAKE256(seed, 96) = d || z || X25519 scalar.
        let mut expanded = [0u8; 96];
        let mut shake = Shake256::default();
        shake.update(&SEED);
        shake.finalize_xof().read(&mut expanded);
        let d = expanded[..32].try_into().unwrap();
        let z = expanded[32..64].try_into().unwrap();
        let (ek, dk) = r::KG::keygen_from_seed(d, z);
        let x25519_secret: [u8; 32] = expanded[64..].try_into().unwrap();
        let mut public_key = ek.into_bytes().to_vec();
        public_key.extend_from_slice(&x25519(x25519_secret, X25519_BASEPOINT_BYTES));
        Reference {
            ml_kem: dk,
            x25519: x25519_secret,
            public_key,
        }
    })
}

fn private_key() -> &'static xwing::PrivateKey {
    static K: OnceLock<xwing::PrivateKey> = OnceLock::new();
    K.get_or_init(|| xwing::PrivateKey::new(&SEED).unwrap())
}

fn combiner(ss_m: &[u8], ss_x: &[u8], ct_x: &[u8], pk_x: &[u8]) -> [u8; 32] {
    let mut hash = Sha3_256::new();
    for part in [ss_m, ss_x, ct_x, pk_x, LABEL] {
        Digest::update(&mut hash, part);
    }
    hash.finalize().into()
}

/// A genuine public key and ciphertext, to mutate.
pub fn genuine() -> &'static (Vec<u8>, Vec<u8>) {
    static G: OnceLock<(Vec<u8>, Vec<u8>)> = OnceLock::new();
    G.get_or_init(|| {
        let public_key = reference().public_key.clone();
        let pk = xwing::PublicKey::new(public_key.clone()).unwrap();
        let (ct, _) = xwing::encapsulate_deterministic(&pk, &ENCAPSULATION_SEED).unwrap();
        (public_key, ct.as_bytes().to_vec())
    })
}

/// Decapsulate an attacker ciphertext under the fixed key: turtl must return
/// the reference's secret, the implicit-rejection value included.
pub fn xwing_decaps(ct: &[u8]) -> bool {
    let ours = xwing::Ciphertext::new(ct.to_vec());
    if ct.len() != xwing::CIPHERTEXT_SIZE {
        assert!(
            ours.is_err(),
            "turtl accepted a {}-byte ciphertext",
            ct.len()
        );
        return false;
    }
    let ours = ours.expect("turtl rejected a correctly sized ciphertext");
    let ours = xwing::decapsulate(private_key(), &ours).expect("decapsulation errored");

    let reference = reference();
    let (ct_m, ct_x) = ct.split_at(r::CT_LEN);
    let ss_m = reference
        .ml_kem
        .try_decaps(&r::CipherText::try_from_bytes(ct_m.try_into().unwrap()).unwrap())
        .unwrap()
        .into_bytes();
    let ss_x = x25519(reference.x25519, ct_x.try_into().unwrap());
    let pk_x = &reference.public_key[r::EK_LEN..];
    assert_eq!(
        ours.as_bytes(),
        &combiner(&ss_m, &ss_x, ct_x, pk_x),
        "decapsulated secret differs from the reference"
    );
    true
}

/// Encapsulate to an attacker public key with a fixed seed. `data` is the
/// 64-byte seed, then the key. turtl must accept exactly the keys the
/// reference accepts, and produce the same ciphertext and secret.
pub fn xwing_encaps(data: &[u8]) -> bool {
    let Some((seed, pk)) = data.split_first_chunk::<64>() else {
        return false;
    };
    let ours = xwing::PublicKey::new(pk.to_vec())
        .and_then(|pk| xwing::encapsulate_deterministic(&pk, seed));
    if pk.len() != xwing::PUBLIC_KEY_SIZE {
        assert!(
            ours.is_err(),
            "turtl accepted a {}-byte public key",
            pk.len()
        );
        return false;
    }
    let (pk_m, pk_x) = pk.split_at(r::EK_LEN);
    let Ok(ek) = r::EncapsKey::try_from_bytes(pk_m.try_into().unwrap()) else {
        assert!(ours.is_err(), "turtl accepted a key the reference refuses");
        return false;
    };
    let (ct, ss) = ours.expect("turtl refused a key the reference accepts");

    // encapsulateDerand: eseed = m || X25519 ephemeral scalar.
    let (m, ephemeral) = seed.split_at(32);
    let (ss_m, ct_m) = ek.encaps_from_seed(m.try_into().unwrap());
    let pk_x: [u8; 32] = pk_x.try_into().unwrap();
    let ephemeral: [u8; 32] = ephemeral.try_into().unwrap();
    let ct_x = x25519(ephemeral, X25519_BASEPOINT_BYTES);
    let ss_x = x25519(ephemeral, pk_x);
    let mut expected_ct = ct_m.into_bytes().to_vec();
    expected_ct.extend_from_slice(&ct_x);
    assert_eq!(ct.as_bytes(), &expected_ct[..], "ciphertext differs");
    assert_eq!(
        ss.as_bytes(),
        &combiner(&ss_m.into_bytes(), &ss_x, &ct_x, &pk_x),
        "encapsulated secret differs"
    );
    true
}

/// Apply sparse `(position, xor)` edits to `base`.
fn edit(base: &[u8], edits: &[u8]) -> Vec<u8> {
    let mut v = base.to_vec();
    for e in edits.as_chunks::<3>().0 {
        let pos = u16::from_le_bytes([e[0], e[1]]) as usize % v.len();
        v[pos] ^= e[2];
    }
    v
}

/// Entry point of the `xwing` fuzz target. The first byte chooses between
/// decapsulating raw bytes or an edited genuine ciphertext, and encapsulating
/// to raw bytes or an edited genuine key.
pub fn fuzz_xwing(data: &[u8]) -> bool {
    let Some((&mode, rest)) = data.split_first() else {
        return false;
    };
    let (pk, ct) = genuine();
    match mode % 4 {
        0 => xwing_decaps(rest),
        1 => xwing_decaps(&edit(ct, rest)),
        2 => xwing_encaps(rest),
        _ => {
            let Some((seed, edits)) = rest.split_first_chunk::<64>() else {
                return false;
            };
            xwing_encaps(&[&seed[..], &edit(pk, edits)].concat())
        }
    }
}
