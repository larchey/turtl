//! Every NIST ACVP test case for ML-KEM, ML-DSA and SLH-DSA that turtl's
//! public API can express: the full `gen-val/json-files` of
//! usnistgov/ACVP-Server, both revisions of each file (the `-tr1` files add
//! seed-form keys and more cases). `tests/acvp.rs` runs a fixed subset offline
//! on every `cargo test`; this runs all of them.
//!
//! ```sh
//! git clone --filter=blob:none --sparse https://github.com/usnistgov/ACVP-Server
//! # check out the commit CI pins, then:
//! TURTL_ACVP_DIR=ACVP-Server/gen-val/json-files \
//!     cargo test --release --test acvp_server -- --ignored --nocapture
//! ```
//!
//! At the pinned commit there are 4,926 cases: 3,042 match, 315 are refused
//! as they must be, and 1,569 cannot be expressed (303 with a 224-bit
//! pre-hash, 594 for the 2^24-signature sets, 672 for SLH-DSA's internal
//! interface). It takes about five minutes on three cores.
//!
//! Each case ends in one of three ways, and the totals must match
//! [`EXPECTED`] exactly, so a case cannot be skipped without notice:
//!
//! - **matched**: turtl produced NIST's output (key, ciphertext, secret,
//!   signature) or NIST's verdict (valid or invalid).
//! - **refused**: a pre-hash weaker than the parameter set's security
//!   (FIPS 204 Section 5.4, FIPS 205 Section 10.2.2), which turtl refuses by
//!   design; the test checks it fails with `HashTooWeak`.
//! - **not expressible**: SLH-DSA's internal interface (`slh_sign_internal`,
//!   `slh_verify_internal`), which turtl does not expose, and the 224-bit
//!   pre-hashes (SHA2-224, SHA2-512/224, SHA3-224), which turtl does not
//!   offer at all. ML-DSA's internal interface is reached through external mu
//!   (FIPS 204 Section 6.2), with mu computed here from tr and the message.

use serde_json::Value;
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};
use std::sync::Mutex;
use turtl::common::hash::shake256;
use turtl::dsa::{self, HashFunction, SigningMode};
use turtl::{kem, slh_dsa};

/// Per file: (matched, refused, not expressible).
const EXPECTED: &[(&str, [usize; 3])] = &[
    ("ML-DSA-keyGen-FIPS204", [75, 0, 0]),
    ("ML-DSA-sigGen-FIPS204", [311, 27, 22]),
    ("ML-DSA-sigGen-FIPS204-tr1", [625, 52, 43]),
    ("ML-DSA-sigVer-FIPS204", [155, 13, 12]),
    ("ML-KEM-encapDecap-FIPS203", [165, 0, 0]),
    ("ML-KEM-encapDecap-FIPS203-tr1", [261, 0, 0]),
    ("ML-KEM-keyGen-FIPS203", [75, 0, 0]),
    ("SLH-DSA-keyGen-FIPS205", [120, 0, 0]),
    ("SLH-DSA-keyGen-FIPS205-tr1", [120, 0, 30]),
    ("SLH-DSA-sigGen-FIPS205", [304, 80, 240]),
    ("SLH-DSA-sigGen-FIPS205-tr1", [304, 80, 552]),
    ("SLH-DSA-sigVer-FIPS205", [264, 31, 209]),
    ("SLH-DSA-sigVer-FIPS205-tr1", [263, 32, 461]),
];

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Outcome {
    Matched,
    Refused,
    NotExpressible(&'static str),
}

use Outcome::NotExpressible;
const INTERNAL: &str = "SLH-DSA internal interface";
const HASH_224: &str = "224-bit pre-hash";
const SET_24: &str = "SLH-DSA 2^24-signature sets (SP 800-230)";

fn hex(v: &Value, key: &str) -> Vec<u8> {
    v.get(key)
        .and_then(Value::as_str)
        .map_or_else(Vec::new, |s| hex::decode(s).unwrap())
}

fn hex32(v: &Value, key: &str) -> [u8; 32] {
    hex(v, key).try_into().unwrap()
}

fn text<'a>(v: &'a Value, key: &str) -> &'a str {
    v.get(key).and_then(Value::as_str).unwrap_or("")
}

fn flag(v: &Value, key: &str) -> bool {
    v.get(key).and_then(Value::as_bool).unwrap()
}

fn kem_set(s: &str) -> kem::ParameterSet {
    match s {
        "ML-KEM-512" => kem::ParameterSet::MlKem512,
        "ML-KEM-768" => kem::ParameterSet::MlKem768,
        "ML-KEM-1024" => kem::ParameterSet::MlKem1024,
        _ => panic!("unknown set {s}"),
    }
}

fn dsa_set(s: &str) -> dsa::ParameterSet {
    match s {
        "ML-DSA-44" => dsa::ParameterSet::MlDsa44,
        "ML-DSA-65" => dsa::ParameterSet::MlDsa65,
        "ML-DSA-87" => dsa::ParameterSet::MlDsa87,
        _ => panic!("unknown set {s}"),
    }
}

/// `None` for the sets of SP 800-230, which turtl does not implement.
fn slh_set(s: &str) -> Option<slh_dsa::ParameterSet> {
    use slh_dsa::ParameterSet as P;
    Some(match s.strip_prefix("SLH-DSA-").unwrap() {
        "SHA2-128s" => P::SlhDsaSha2_128s,
        "SHA2-128f" => P::SlhDsaSha2_128f,
        "SHA2-192s" => P::SlhDsaSha2_192s,
        "SHA2-192f" => P::SlhDsaSha2_192f,
        "SHA2-256s" => P::SlhDsaSha2_256s,
        "SHA2-256f" => P::SlhDsaSha2_256f,
        "SHAKE-128s" => P::SlhDsaShake128s,
        "SHAKE-128f" => P::SlhDsaShake128f,
        "SHAKE-192s" => P::SlhDsaShake192s,
        "SHAKE-192f" => P::SlhDsaShake192f,
        "SHAKE-256s" => P::SlhDsaShake256s,
        "SHAKE-256f" => P::SlhDsaShake256f,
        "SHA2-128-24" | "SHA2-192-24" | "SHA2-256-24" | "SHAKE-128-24" | "SHAKE-192-24"
        | "SHAKE-256-24" => return None,
        _ => panic!("unknown set {s}"),
    })
}

/// The pre-hash of a case: `Ok(None)` for pure signing, `Err(())` for a hash
/// turtl does not offer.
fn prehash(name: &str) -> Result<Option<HashFunction>, ()> {
    Ok(Some(match name {
        "" | "none" => return Ok(None),
        "SHA2-256" => HashFunction::SHA2_256,
        "SHA2-384" => HashFunction::SHA2_384,
        "SHA2-512" => HashFunction::SHA2_512,
        "SHA2-512/256" => HashFunction::SHA2_512_256,
        "SHA3-256" => HashFunction::SHA3_256,
        "SHA3-384" => HashFunction::SHA3_384,
        "SHA3-512" => HashFunction::SHA3_512,
        "SHAKE-128" => HashFunction::SHAKE128,
        "SHAKE-256" => HashFunction::SHAKE256,
        "SHA2-224" | "SHA2-512/224" | "SHA3-224" => return Err(()),
        _ => panic!("unknown hash {name}"),
    }))
}

/// A generator that gives one fixed value: the rnd of a hedged ML-DSA case
/// or the additional randomness of an SLH-DSA one, which turtl draws in a
/// single call of exactly that length.
struct Fixed(Vec<u8>);

impl rand::TryRng for Fixed {
    type Error = core::convert::Infallible;
    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        unreachable!("turtl draws its randomness with one fill")
    }
    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        unreachable!("turtl draws its randomness with one fill")
    }
    fn try_fill_bytes(&mut self, out: &mut [u8]) -> Result<(), Self::Error> {
        out.copy_from_slice(&self.0);
        Ok(())
    }
}

impl rand::TryCryptoRng for Fixed {}

/// Check a signing result against NIST's signature, or a refusal of a weak
/// pre-hash.
fn signed<S: AsRef<[u8]>>(result: turtl::Result<S>, weak: bool, expected: &[u8]) -> Outcome {
    if weak {
        assert_eq!(result.err(), Some(turtl::Error::HashTooWeak));
        Outcome::Refused
    } else {
        assert!(result.unwrap().as_ref() == expected, "signature differs");
        Outcome::Matched
    }
}

/// Check a verification result against NIST's verdict, or a refusal of a
/// weak pre-hash. A signature of the wrong length fails before the hash is
/// looked at.
fn verified(result: turtl::Result<bool>, weak: bool, passed: bool) -> Outcome {
    if weak && result != Err(turtl::Error::InvalidSignature) {
        assert_eq!(result, Err(turtl::Error::HashTooWeak));
        return Outcome::Refused;
    }
    assert_eq!(result.unwrap_or(false), passed, "verdict differs");
    Outcome::Matched
}

/// mu for ML-DSA's internal interface: SHAKE256(tr || M', 64), with tr
/// from the expanded private key or hashed from the public key.
fn internal_mu(pk: &[u8], message: &[u8]) -> dsa::Mu {
    let tr = shake256(pk, 64);
    let mu = shake256(&[&tr[..], message].concat(), 64);
    dsa::Mu::from_bytes(mu.try_into().unwrap())
}

fn run(file: &str, group: &Value, case: &Value) -> Outcome {
    let set = text(group, "parameterSet");
    match file.trim_end_matches("-tr1") {
        "ML-KEM-keyGen-FIPS203" => {
            let kp = kem::KeyPair::from_seeds(&hex32(case, "d"), &hex32(case, "z"), kem_set(set));
            let kp = kp.unwrap();
            assert_eq!(kp.public_key().as_bytes(), hex(case, "ek"));
            assert_eq!(kp.private_key().as_bytes(), hex(case, "dk"));
            Outcome::Matched
        }
        "ML-KEM-encapDecap-FIPS203" => {
            let set = kem_set(set);
            match text(group, "function") {
                "encapsulation" => {
                    let pk = kem::PublicKey::new(hex(case, "ek"), set).unwrap();
                    let (ct, ss) = kem::encapsulate_deterministic(&pk, &hex32(case, "m")).unwrap();
                    assert_eq!(ct.as_bytes(), hex(case, "c"));
                    assert_eq!(ss.as_bytes(), &hex(case, "k")[..]);
                }
                "decapsulation" => {
                    let sk = if text(group, "keyFormat") == "seed" {
                        let kp =
                            kem::KeyPair::from_seeds(&hex32(case, "d"), &hex32(case, "z"), set);
                        let kp = kp.unwrap();
                        assert_eq!(kp.private_key().as_bytes(), hex(case, "dk"));
                        kp.private_key()
                    } else {
                        kem::PrivateKey::new(hex(case, "dk"), set).unwrap()
                    };
                    let ct = kem::Ciphertext::new(hex(case, "c"), set).unwrap();
                    let ss = kem::decapsulate(&sk, &ct).unwrap();
                    assert_eq!(ss.as_bytes(), &hex(case, "k")[..]);
                }
                "encapsulationKeyCheck" => {
                    let ok = kem::PublicKey::new(hex(case, "ek"), set).is_ok();
                    assert_eq!(ok, flag(case, "testPassed"));
                }
                "decapsulationKeyCheck" => {
                    let ok = kem::PrivateKey::new(hex(case, "dk"), set).is_ok();
                    assert_eq!(ok, flag(case, "testPassed"));
                }
                f => panic!("unknown function {f}"),
            }
            Outcome::Matched
        }
        "ML-DSA-keyGen-FIPS204" => {
            let kp = dsa::KeyPair::from_seed(&hex32(case, "seed"), dsa_set(set)).unwrap();
            assert_eq!(kp.public_key().as_bytes(), hex(case, "pk"));
            assert_eq!(kp.private_key().as_bytes(), hex(case, "sk"));
            Outcome::Matched
        }
        "ML-DSA-sigGen-FIPS204" => {
            let set = dsa_set(set);
            let sk = if text(group, "keyFormat") == "seed" {
                let kp = dsa::KeyPair::from_seed(&hex32(case, "seed"), set).unwrap();
                assert_eq!(kp.public_key().as_bytes(), hex(case, "pk"));
                kp.private_key()
            } else {
                dsa::PrivateKey::new(hex(case, "sk"), set).unwrap()
            };
            let hedged = !flag(group, "deterministic");
            let mut rng = Fixed(hex(case, "rnd"));
            let mode = SigningMode::Deterministic;
            let expected = hex(case, "signature");
            let (msg, ctx) = (hex(case, "message"), hex(case, "context"));
            let (mu_given, internal) = (
                flag(group, "externalMu"),
                text(group, "signatureInterface") == "internal",
            );
            if internal {
                let mu = if mu_given {
                    dsa::Mu::from_bytes(hex(case, "mu").try_into().unwrap())
                } else {
                    internal_mu(&hex(case, "pk"), &msg)
                };
                let sig = if hedged {
                    dsa::sign_mu_with_rng(&sk, &mu, &mut rng)
                } else {
                    dsa::sign_mu(&sk, &mu, mode)
                };
                return signed(sig.map(|s| s.as_bytes().to_vec()), false, &expected);
            }
            let Ok(hash) = prehash(text(case, "hashAlg")) else {
                return NotExpressible(HASH_224);
            };
            let weak = hash.is_some_and(|h| h.collision_strength() < set.lambda());
            let sig = match (hash, hedged) {
                (None, false) => dsa::sign(&sk, &msg, &ctx, mode),
                (None, true) => dsa::sign_with_rng(&sk, &msg, &ctx, &mut rng),
                (Some(h), false) => dsa::hash_sign(&sk, &msg, &ctx, h, mode),
                (Some(h), true) => dsa::hash_sign_with_rng(&sk, &msg, &ctx, h, &mut rng),
            };
            signed(sig.map(|s| s.as_bytes().to_vec()), weak, &expected)
        }
        "ML-DSA-sigVer-FIPS204" => {
            let set = dsa_set(set);
            let pk = dsa::PublicKey::new(hex(case, "pk"), set).unwrap();
            let passed = flag(case, "testPassed");
            let (msg, ctx) = (hex(case, "message"), hex(case, "context"));
            let sig = dsa::Signature::new(hex(case, "signature"), set);
            if text(group, "signatureInterface") == "internal" {
                let mu = if flag(group, "externalMu") {
                    dsa::Mu::from_bytes(hex(case, "mu").try_into().unwrap())
                } else {
                    internal_mu(pk.as_bytes(), &msg)
                };
                let ok = sig.and_then(|sig| dsa::verify_mu(&pk, &mu, &sig));
                return verified(ok, false, passed);
            }
            let Ok(hash) = prehash(text(case, "hashAlg")) else {
                return NotExpressible(HASH_224);
            };
            let weak = hash.is_some_and(|h| h.collision_strength() < set.lambda());
            let ok = sig.and_then(|sig| match hash {
                None => dsa::verify(&pk, &msg, &sig, &ctx),
                Some(h) => dsa::hash_verify(&pk, &msg, &sig, &ctx, h),
            });
            verified(ok, weak, passed)
        }
        "SLH-DSA-keyGen-FIPS205" => {
            let Some(set) = slh_set(set) else {
                return NotExpressible(SET_24);
            };
            let [sk_seed, sk_prf, pk_seed] = ["skSeed", "skPrf", "pkSeed"].map(|k| hex(case, k));
            let kp = slh_dsa::KeyPair::from_seeds(&sk_seed, &sk_prf, &pk_seed, set);
            let kp = kp.unwrap();
            assert_eq!(kp.public_key().as_bytes(), hex(case, "pk"));
            assert_eq!(kp.private_key().as_bytes(), hex(case, "sk"));
            Outcome::Matched
        }
        "SLH-DSA-sigGen-FIPS205" => {
            let Some(set) = slh_set(set) else {
                return NotExpressible(SET_24);
            };
            if text(group, "signatureInterface") == "internal" {
                return NotExpressible(INTERNAL);
            }
            let Ok(hash) = prehash(text(case, "hashAlg")) else {
                return NotExpressible(HASH_224);
            };
            let weak = hash.is_some_and(|h| h.collision_strength() < set.lambda());
            let sk = slh_dsa::PrivateKey::new(hex(case, "sk"), set).unwrap();
            let (msg, ctx) = (hex(case, "message"), hex(case, "context"));
            let mode = SigningMode::Deterministic;
            let mut rng = Fixed(hex(case, "additionalRandomness"));
            let sig = match (hash, flag(group, "deterministic")) {
                (None, true) => slh_dsa::sign(&sk, &msg, &ctx, mode),
                (None, false) => slh_dsa::sign_with_rng(&sk, &msg, &ctx, &mut rng),
                (Some(h), true) => slh_dsa::hash_sign(&sk, &msg, &ctx, h, mode),
                (Some(h), false) => slh_dsa::hash_sign_with_rng(&sk, &msg, &ctx, h, &mut rng),
            };
            signed(
                sig.map(|s| s.as_bytes().to_vec()),
                weak,
                &hex(case, "signature"),
            )
        }
        "SLH-DSA-sigVer-FIPS205" => {
            let Some(set) = slh_set(set) else {
                return NotExpressible(SET_24);
            };
            if text(group, "signatureInterface") == "internal" {
                return NotExpressible(INTERNAL);
            }
            let Ok(hash) = prehash(text(case, "hashAlg")) else {
                return NotExpressible(HASH_224);
            };
            let weak = hash.is_some_and(|h| h.collision_strength() < set.lambda());
            let pk = slh_dsa::PublicKey::new(hex(case, "pk"), set).unwrap();
            let (msg, ctx) = (hex(case, "message"), hex(case, "context"));
            let ok =
                slh_dsa::Signature::new(hex(case, "signature"), set).and_then(|sig| match hash {
                    None => slh_dsa::verify(&pk, &msg, &sig, &ctx),
                    Some(h) => slh_dsa::hash_verify(&pk, &msg, &sig, &ctx, h),
                });
            verified(ok, weak, flag(case, "testPassed"))
        }
        _ => panic!("no runner for {file}"),
    }
}

#[test]
#[ignore = "needs TURTL_ACVP_DIR, the gen-val/json-files of usnistgov/ACVP-Server"]
fn every_acvp_server_case() {
    let dir = std::env::var("TURTL_ACVP_DIR").expect("set TURTL_ACVP_DIR");
    let mut cases = Vec::new();
    for (file, _) in EXPECTED {
        // One file is spelled with a capital I.
        let path = ["internalProjection.json", "InternalProjection.json"]
            .iter()
            .map(|name| format!("{dir}/{file}/{name}"))
            .find(|p| std::path::Path::new(p).exists())
            .unwrap_or_else(|| panic!("{file}: no internalProjection.json"));
        let json: Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        for group in json["testGroups"].as_array().unwrap() {
            for case in group["tests"].as_array().unwrap() {
                cases.push((*file, group.clone(), case.clone()));
            }
        }
    }
    // Slowest first (SLH-DSA signing), shared between threads.
    cases.sort_by_key(|(file, ..)| !file.starts_with("SLH-DSA-sigGen"));
    let totals: Mutex<BTreeMap<&str, [usize; 3]>> = Mutex::new(BTreeMap::new());
    let reasons: Mutex<BTreeMap<&str, usize>> = Mutex::new(BTreeMap::new());
    let next = AtomicUsize::new(0);
    let threads = std::env::var("TURTL_ACVP_THREADS")
        .ok()
        .and_then(|t| t.parse().ok())
        .unwrap_or_else(|| std::thread::available_parallelism().map_or(1, usize::from));
    std::thread::scope(|scope| {
        for _ in 0..threads {
            scope.spawn(|| {
                while let Some((file, group, case)) = cases.get(next.fetch_add(1, Relaxed)) {
                    let id = (group["tgId"].as_u64(), case["tcId"].as_u64());
                    let outcome = std::panic::catch_unwind(|| run(file, group, case))
                        .unwrap_or_else(|_| panic!("{file} group {:?} case {:?}", id.0, id.1));
                    let slot = match outcome {
                        Outcome::Matched => 0,
                        Outcome::Refused => 1,
                        NotExpressible(why) => {
                            *reasons.lock().unwrap().entry(why).or_default() += 1;
                            2
                        }
                    };
                    totals.lock().unwrap().entry(file).or_default()[slot] += 1;
                }
            });
        }
    });
    let totals = totals.into_inner().unwrap();
    let mut sum = [0; 3];
    println!(
        "{:<32} {:>8} {:>8} {:>15}",
        "file", "matched", "refused", "not expressible"
    );
    for (file, counts) in &totals {
        println!(
            "{file:<32} {:>8} {:>8} {:>15}",
            counts[0], counts[1], counts[2]
        );
        (0..3).for_each(|i| sum[i] += counts[i]);
    }
    println!("{:<32} {:>8} {:>8} {:>15}", "total", sum[0], sum[1], sum[2]);
    for (why, n) in reasons.into_inner().unwrap() {
        println!("not expressible, {why}: {n}");
    }
    let expected: BTreeMap<&str, [usize; 3]> = EXPECTED.iter().copied().collect();
    assert_eq!(totals, expected);
}
