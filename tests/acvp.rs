//! NIST ACVP test vectors (see the header of `tests/data/acvp.txt`).
//!
//! Independent of the reference crates used elsewhere, and the only outside
//! check on HashML-DSA with SHA3-256, SHA3-512 and SHAKE256.

use std::collections::BTreeMap;
use turtl::common::hash::sha3_256;
use turtl::dsa::{self, HashFunction, SigningMode};
use turtl::kem;

fn unhex(s: &str) -> Vec<u8> {
    if s == "-" {
        vec![]
    } else {
        hex::decode(s).unwrap()
    }
}

fn seed(s: &str) -> [u8; 32] {
    unhex(s).try_into().unwrap()
}

/// SHA3-256 in hex, as long outputs are stored in the data file.
fn digest(bytes: &[u8]) -> String {
    hex::encode(sha3_256(bytes))
}

fn kem_set(s: &str) -> kem::ParameterSet {
    match s {
        "512" => kem::ParameterSet::MlKem512,
        "768" => kem::ParameterSet::MlKem768,
        "1024" => kem::ParameterSet::MlKem1024,
        _ => panic!("unknown ML-KEM set {s}"),
    }
}

fn dsa_set(s: &str) -> dsa::ParameterSet {
    match s {
        "44" => dsa::ParameterSet::MlDsa44,
        "65" => dsa::ParameterSet::MlDsa65,
        "87" => dsa::ParameterSet::MlDsa87,
        _ => panic!("unknown ML-DSA set {s}"),
    }
}

/// `None` means pure ML-DSA.
fn prehash(s: &str) -> Option<HashFunction> {
    match s {
        "pure" => None,
        "SHA3-256" => Some(HashFunction::SHA3_256),
        "SHA3-512" => Some(HashFunction::SHA3_512),
        "SHAKE-128" => Some(HashFunction::SHAKE128),
        "SHAKE-256" => Some(HashFunction::SHAKE256),
        _ => panic!("unknown mode {s}"),
    }
}

fn check(f: &[&str]) {
    match f[0] {
        "kk" => {
            let kp = kem::KeyPair::from_seeds(&seed(f[2]), &seed(f[3]), kem_set(f[1])).unwrap();
            assert_eq!(digest(kp.public_key().as_bytes()), f[4]);
            assert_eq!(digest(kp.private_key().as_bytes()), f[5]);
        }
        "ke" => {
            let pk = kem::PublicKey::new(unhex(f[2]), kem_set(f[1])).unwrap();
            let (ct, ss) = kem::encapsulate_deterministic(&pk, &seed(f[3])).unwrap();
            assert_eq!(digest(ct.as_bytes()), f[4]);
            assert_eq!(ss.as_bytes(), &seed(f[5]));
        }
        "kd" => {
            let sk = kem::PrivateKey::new(unhex(f[2]), kem_set(f[1])).unwrap();
            let ct = kem::Ciphertext::new(unhex(f[3]), kem_set(f[1])).unwrap();
            let ss = kem::decapsulate(&sk, &ct).unwrap();
            assert_eq!(ss.as_bytes(), &seed(f[4]));
        }
        "kec" => {
            let ok = kem::PublicKey::new(unhex(f[2]), kem_set(f[1])).is_ok();
            assert_eq!(ok, f[3] == "1");
        }
        "kdc" => {
            let ok = kem::PrivateKey::new(unhex(f[2]), kem_set(f[1])).is_ok();
            assert_eq!(ok, f[3] == "1");
        }
        "dk" => {
            let kp = dsa::KeyPair::from_seed(&unhex(f[2]), dsa_set(f[1])).unwrap();
            assert_eq!(digest(kp.public_key().as_bytes()), f[3]);
            assert_eq!(digest(kp.private_key().as_bytes()), f[4]);
        }
        "dg" => {
            let sk = dsa::PrivateKey::new(unhex(f[3]), dsa_set(f[1])).unwrap();
            let (msg, ctx) = (unhex(f[4]), unhex(f[5]));
            let mode = SigningMode::Deterministic;
            let sig = match prehash(f[2]) {
                None => dsa::sign(&sk, &msg, &ctx, mode),
                Some(h) => dsa::hash_sign(&sk, &msg, &ctx, h, mode),
            };
            assert_eq!(digest(sig.unwrap().as_bytes()), f[6]);
        }
        "dv" => {
            let pk = dsa::PublicKey::new(unhex(f[3]), dsa_set(f[1])).unwrap();
            let (msg, ctx) = (unhex(f[4]), unhex(f[5]));
            let ok = dsa::Signature::new(unhex(f[6]), dsa_set(f[1]))
                .and_then(|sig| match prehash(f[2]) {
                    None => dsa::verify(&pk, &msg, &sig, &ctx),
                    Some(h) => dsa::hash_verify(&pk, &msg, &sig, &ctx, h),
                })
                .unwrap_or(false);
            assert_eq!(ok, f[7] == "1");
        }
        kind => panic!("unknown vector kind {kind}"),
    }
}

#[test]
fn nist_acvp_vectors() {
    let mut counts: BTreeMap<&str, usize> = BTreeMap::new();
    for (i, line) in include_str!("data/acvp.txt").lines().enumerate() {
        if line.starts_with('#') {
            continue;
        }
        let fields: Vec<&str> = line.split(' ').collect();
        println!(
            "line {}: {} {} {}",
            i + 1,
            fields[0],
            fields[1],
            &fields[2][..8.min(fields[2].len())]
        );
        check(&fields);
        *counts.entry(fields[0]).or_default() += 1;
    }
    // Every kind of vector must actually have run.
    let kinds: Vec<&str> = counts.into_keys().collect();
    assert_eq!(kinds, ["dg", "dk", "dv", "kd", "kdc", "ke", "kec", "kk"]);
}
