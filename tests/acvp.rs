//! NIST ACVP test vectors (see the header of `tests/data/acvp.txt`).
//!
//! Independent of the reference crates used elsewhere, and the only outside
//! check on HashML-DSA with SHA3-256, SHA3-512 and SHAKE256.

use std::collections::BTreeSet;
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};
use turtl::common::hash::sha3_256;
use turtl::dsa::{self, HashFunction, SigningMode};
use turtl::{kem, slh_dsa};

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

fn slh_set(s: &str) -> slh_dsa::ParameterSet {
    match s {
        "SHAKE-128s" => slh_dsa::ParameterSet::SlhDsaShake128s,
        "SHAKE-128f" => slh_dsa::ParameterSet::SlhDsaShake128f,
        "SHAKE-192s" => slh_dsa::ParameterSet::SlhDsaShake192s,
        "SHAKE-192f" => slh_dsa::ParameterSet::SlhDsaShake192f,
        "SHAKE-256s" => slh_dsa::ParameterSet::SlhDsaShake256s,
        "SHAKE-256f" => slh_dsa::ParameterSet::SlhDsaShake256f,
        "SHA2-128s" => slh_dsa::ParameterSet::SlhDsaSha2_128s,
        "SHA2-128f" => slh_dsa::ParameterSet::SlhDsaSha2_128f,
        "SHA2-192s" => slh_dsa::ParameterSet::SlhDsaSha2_192s,
        "SHA2-192f" => slh_dsa::ParameterSet::SlhDsaSha2_192f,
        "SHA2-256s" => slh_dsa::ParameterSet::SlhDsaSha2_256s,
        "SHA2-256f" => slh_dsa::ParameterSet::SlhDsaSha2_256f,
        _ => panic!("unknown SLH-DSA set {s}"),
    }
}

/// `None` means pure signing.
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

/// ACVP pairs every pre-hash with every parameter set. turtl refuses a hash
/// weaker than the set's λ (FIPS 204 Section 5.4, FIPS 205 Section 10.2.2),
/// so those vectors must fail with `HashTooWeak` instead.
fn too_weak(mode: &str, lambda: usize) -> bool {
    prehash(mode).is_some_and(|h| h.collision_strength() < lambda)
}

/// A generator that gives one fixed 32-byte value: the rnd of a hedged ACVP
/// case, which turtl draws in a single call.
struct Fixed([u8; 32]);

impl rand::TryRng for Fixed {
    type Error = core::convert::Infallible;
    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        unreachable!("turtl draws rnd with one fill")
    }
    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        unreachable!("turtl draws rnd with one fill")
    }
    fn try_fill_bytes(&mut self, out: &mut [u8]) -> Result<(), Self::Error> {
        out.copy_from_slice(&self.0);
        Ok(())
    }
}

impl rand::TryCryptoRng for Fixed {}

fn check(f: &[&str]) {
    let weak = match f[0] {
        "dg" | "dv" => too_weak(f[2], dsa_set(f[1]).lambda()),
        "sg" | "sv" => too_weak(f[2], slh_set(f[1]).lambda()),
        _ => false,
    };
    if weak {
        let h = prehash(f[2]).unwrap();
        let (msg, ctx) = (unhex(f[4]), unhex(f[5]));
        let err = match f[0] {
            "dg" => dsa::PrivateKey::new(unhex(f[3]), dsa_set(f[1]))
                .and_then(|sk| dsa::hash_sign(&sk, &msg, &ctx, h, SigningMode::Deterministic))
                .map(|_| ()),
            "dv" => dsa::PublicKey::new(unhex(f[3]), dsa_set(f[1])).and_then(|pk| {
                let sig = dsa::Signature::new(unhex(f[6]), dsa_set(f[1]))?;
                dsa::hash_verify(&pk, &msg, &sig, &ctx, h).map(|_| ())
            }),
            "sg" => slh_dsa::PrivateKey::new(unhex(f[3]), slh_set(f[1]))
                .and_then(|sk| slh_dsa::hash_sign(&sk, &msg, &ctx, h, SigningMode::Deterministic))
                .map(|_| ()),
            _ => slh_dsa::PublicKey::new(unhex(f[3]), slh_set(f[1])).and_then(|pk| {
                let sig = slh_dsa::Signature::new(unhex(f[6]), slh_set(f[1]))?;
                slh_dsa::hash_verify(&pk, &msg, &sig, &ctx, h).map(|_| ())
            }),
        };
        // A malformed signature in a "dv"/"sv" case is rejected first.
        let malformed = matches!(err, Err(turtl::Error::InvalidSignature)) && f[7] == "0";
        assert!(
            err == Err(turtl::Error::HashTooWeak) || malformed,
            "{f:?}: {err:?}"
        );
        return;
    }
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
            let kp =
                dsa::KeyPair::from_seed(&unhex(f[2]).try_into().unwrap(), dsa_set(f[1])).unwrap();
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
        "dm" => {
            let sk = dsa::PrivateKey::new(unhex(f[3]), dsa_set(f[1])).unwrap();
            let mu = dsa::Mu::from_bytes(unhex(f[2]).try_into().unwrap());
            let rnd: [u8; 32] = unhex(f[4]).try_into().unwrap();
            let sig = if rnd == [0; 32] {
                dsa::sign_mu(&sk, &mu, SigningMode::Deterministic)
            } else {
                dsa::sign_mu_with_rng(&sk, &mu, &mut Fixed(rnd))
            };
            assert_eq!(digest(sig.unwrap().as_bytes()), f[5]);
        }
        "dmv" => {
            let pk = dsa::PublicKey::new(unhex(f[2]), dsa_set(f[1])).unwrap();
            let mu = dsa::Mu::from_bytes(unhex(f[3]).try_into().unwrap());
            let ok = dsa::Signature::new(unhex(f[4]), dsa_set(f[1]))
                .and_then(|sig| dsa::verify_mu(&pk, &mu, &sig))
                .unwrap_or(false);
            assert_eq!(ok, f[5] == "1");
        }
        "sk" => {
            let [sk_seed, sk_prf, pk_seed] = [f[2], f[3], f[4]].map(unhex);
            let kp = slh_dsa::KeyPair::from_seeds(&sk_seed, &sk_prf, &pk_seed, slh_set(f[1]));
            let kp = kp.unwrap();
            assert_eq!(kp.public_key().as_bytes(), unhex(f[5]));
            let sk = [sk_seed, sk_prf, unhex(f[5])].concat();
            assert_eq!(kp.private_key().as_bytes(), sk);
        }
        "sg" => {
            let sk = slh_dsa::PrivateKey::new(unhex(f[3]), slh_set(f[1])).unwrap();
            let (msg, ctx) = (unhex(f[4]), unhex(f[5]));
            let mode = SigningMode::Deterministic;
            let sig = match prehash(f[2]) {
                None => slh_dsa::sign(&sk, &msg, &ctx, mode),
                Some(h) => slh_dsa::hash_sign(&sk, &msg, &ctx, h, mode),
            };
            assert_eq!(digest(sig.unwrap().as_bytes()), f[6]);
        }
        "sv" => {
            let pk = slh_dsa::PublicKey::new(unhex(f[3]), slh_set(f[1])).unwrap();
            let (msg, ctx) = (unhex(f[4]), unhex(f[5]));
            let ok = slh_dsa::Signature::new(unhex(f[6]), slh_set(f[1]))
                .and_then(|sig| match prehash(f[2]) {
                    None => slh_dsa::verify(&pk, &msg, &sig, &ctx),
                    Some(h) => slh_dsa::hash_verify(&pk, &msg, &sig, &ctx, h),
                })
                .unwrap_or(false);
            assert_eq!(ok, f[7] == "1");
        }
        kind => panic!("unknown vector kind {kind}"),
    }
}

#[test]
fn nist_acvp_vectors() {
    let file = include_str!("data/acvp.txt").lines().enumerate();
    let vectors: Vec<(usize, Vec<&str>)> = file
        .filter(|(_, line)| !line.starts_with('#'))
        .map(|(i, line)| (i + 1, line.split(' ').collect()))
        .collect();
    // SLH-DSA signing is slow, so share the work between threads.
    let next = AtomicUsize::new(0);
    std::thread::scope(|scope| {
        for _ in 0..std::thread::available_parallelism().map_or(1, usize::from) {
            scope.spawn(|| {
                while let Some((line, f)) = vectors.get(next.fetch_add(1, Relaxed)) {
                    let start = &f[2][..8.min(f[2].len())];
                    println!("line {line}: {} {} {start}", f[0], f[1]);
                    check(f);
                }
            });
        }
    });
    // Every kind of vector must be there.
    let kinds: BTreeSet<&str> = vectors.iter().map(|(_, f)| f[0]).collect();
    let expected = [
        "dg", "dk", "dm", "dmv", "dv", "kd", "kdc", "ke", "kec", "kk", "sg", "sk", "sv",
    ];
    assert_eq!(kinds, BTreeSet::from(expected));
    // Every pre-hash still has vectors at a strength turtl accepts, for both
    // algorithms, so refusing the weak pairings loses no hash's coverage.
    for (kinds, lambda) in [
        (
            ["dg", "dv"],
            &(|f: &[&str]| dsa_set(f[1]).lambda()) as &dyn Fn(&[&str]) -> usize,
        ),
        (["sg", "sv"], &|f: &[&str]| slh_set(f[1]).lambda()),
    ] {
        for kind in kinds {
            let modes: BTreeSet<&str> = vectors
                .iter()
                .filter(|(_, f)| f[0] == kind && f[2] != "pure" && !too_weak(f[2], lambda(f)))
                .map(|(_, f)| f[2])
                .collect();
            let all: BTreeSet<&str> = vectors
                .iter()
                .filter(|(_, f)| f[0] == kind && f[2] != "pure")
                .map(|(_, f)| f[2])
                .collect();
            assert_eq!(
                modes, all,
                "{kind}: a pre-hash has only weak-pairing vectors"
            );
        }
    }
}
