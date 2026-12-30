//! dudect-style timing-leakage checks (Welch's t-test on two input classes).
//!
//! Ignored by default because wall-clock measurements are noisy; the
//! adversarial workflow runs them on a quiet runner with:
//!
//! ```text
//! cargo test --release --test timing_leakage -- --ignored --test-threads=1 --nocapture
//! ```
//!
//! Each test interleaves the two classes in random order, drops the slowest
//! samples (interrupts, migrations), and fails if |t| exceeds `T_THRESHOLD`.
//! dudect treats |t| > 4.5 as evidence of a leak; we fail at 10 to stay robust
//! against shared-runner noise and report the statistic either way.

use rand::rngs::ChaCha20Rng;
use rand::{RngExt, SeedableRng};
use std::hint::black_box;
use std::time::Instant;
use turtl::{dsa, kem};

const T_THRESHOLD: f64 = 10.0;

fn samples() -> usize {
    std::env::var("TURTL_TIMING_SAMPLES")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(20_000)
}

/// Welch's t statistic between two sample sets, after dropping the slowest 5%
/// of each.
fn welch_t(mut a: Vec<f64>, mut b: Vec<f64>) -> f64 {
    for v in [&mut a, &mut b] {
        v.sort_by(|x, y| x.partial_cmp(y).unwrap());
        let keep = v.len() * 95 / 100;
        v.truncate(keep);
    }
    let stats = |v: &[f64]| {
        let n = v.len() as f64;
        let mean = v.iter().sum::<f64>() / n;
        let var = v.iter().map(|x| (x - mean).powi(2)).sum::<f64>() / (n - 1.0);
        (mean, var, n)
    };
    let (ma, va, na) = stats(&a);
    let (mb, vb, nb) = stats(&b);
    (ma - mb) / (va / na + vb / nb).sqrt()
}

/// Time `op` on inputs of two classes in random order.
///
/// `inputs` returns the bytes for class 0 and class 1, and `build` turns the
/// chosen ones into the argument of `op`. Both happen outside the timed region,
/// with the same memory accesses for either class, and the argument is always
/// rebuilt in the memory just freed. The classes therefore differ only in data.
/// Two objects at different addresses do not do: cache placement alone gave
/// |t| = 14 for two copies of the same key.
fn measure<'a, T>(
    mut inputs: impl FnMut() -> [&'a [u8]; 2],
    build: impl Fn(Vec<u8>) -> T,
    op: impl Fn(&T),
) -> f64 {
    let mut rng = ChaCha20Rng::seed_from_u64(0xdec0de);
    let mut times = [Vec::new(), Vec::new()];
    const WARM_UP: usize = 200;
    for i in 0..WARM_UP + samples() {
        let class: bool = rng.random();
        let [a, b] = inputs();
        let mask = black_box(class as u8).wrapping_neg();
        let bytes = a.iter().zip(b).map(|(x, y)| (x & !mask) | (y & mask));
        let input = build(bytes.collect());
        let start = Instant::now();
        op(black_box(&input));
        let ns = start.elapsed().as_nanos() as f64;
        if i >= WARM_UP {
            times[class as usize].push(ns);
        }
    }
    let [a, b] = times;
    welch_t(a, b)
}

fn check(name: &str, t: f64) {
    println!("{name}: |t| = {:.2} (threshold {T_THRESHOLD})", t.abs());
    assert!(
        t.abs() < T_THRESHOLD,
        "{name}: timing differs between classes (|t| = {:.2})",
        t.abs()
    );
}

/// Implicit rejection must not be distinguishable by timing: decapsulating a
/// valid ciphertext vs. a tampered one (which yields the rejection key K̄).
#[test]
#[ignore]
fn decaps_valid_vs_invalid_ciphertext() {
    let ps = kem::ParameterSet::MlKem768;
    let kp = kem::KeyPair::from_seeds(&[1; 32], &[2; 32], ps).unwrap();
    let (valid, _) = kem::encapsulate_deterministic(&kp.public_key(), &[3; 32]).unwrap();
    let mut invalid = valid.as_bytes().to_vec();
    invalid[0] ^= 1;
    let sk = kp.private_key();

    let t = measure(
        || [valid.as_bytes(), &invalid],
        |ct| kem::Ciphertext::new(ct, ps).unwrap(),
        |ct| {
            black_box(kem::decapsulate(black_box(&sk), ct).unwrap());
        },
    );
    check("ML-KEM-768 decaps valid/invalid", t);
}

/// Shared-secret comparison, which is turtl's constant-time slice comparison:
/// equal secrets vs. secrets differing in the first byte (the case an
/// early-exit comparison would leak).
#[test]
#[ignore]
fn shared_secret_eq_equal_vs_first_byte_differs() {
    let a = [0x5au8; 32];
    let mut other = a;
    other[0] ^= 0xff;
    let secret = kem::SharedSecret::new(a);

    let t = measure(
        || [&a, &other],
        |input| kem::SharedSecret::new(input.try_into().unwrap()),
        |input| {
            black_box(black_box(&secret) == input);
        },
    );
    check("SharedSecret == equal/first-byte-differs", t);
}

/// Control: the harness must flag a deliberately leaky early-exit comparison,
/// otherwise a passing result above means nothing.
#[test]
#[ignore]
fn harness_detects_early_exit_compare() {
    fn leaky_eq(a: &[u8], b: &[u8]) -> bool {
        a.iter().zip(b).all(|(x, y)| x == y)
    }
    let a = vec![0x5au8; 1088];
    let mut other = a.clone();
    other[0] ^= 0xff;

    let t = measure(
        || [&a, &other],
        |input| input,
        |input| {
            black_box(leaky_eq(black_box(&a), input));
        },
    );
    println!("control (leaky compare): |t| = {:.2}", t.abs());
    assert!(
        t.abs() > T_THRESHOLD,
        "harness failed to detect a known leak"
    );
}

/// Secret-dependent arithmetic in decryption: with one key, decapsulate an
/// all-zero ciphertext (so s·u = 0) vs. random ciphertexts (s·u spans the whole
/// range). Both are implicitly rejected, and everything else in the pipeline is
/// data-independent, so a difference comes from arithmetic on the secret key.
/// This is the KyberSlash shape: variable-time division on secret products.
#[test]
#[ignore]
fn decaps_zero_vs_random_ciphertext() {
    let ps = kem::ParameterSet::MlKem768;
    let kp = kem::KeyPair::from_seeds(&[1; 32], &[2; 32], ps).unwrap();
    let sk = kp.private_key();
    let zero = vec![0u8; ps.ciphertext_size()];
    let mut rng = ChaCha20Rng::seed_from_u64(7);
    let random: Vec<Vec<u8>> = (0..64)
        .map(|_| {
            let mut b = vec![0u8; ps.ciphertext_size()];
            rng.fill(&mut b[..]);
            b
        })
        .collect();
    let mut random = random.iter().cycle();

    let t = measure(
        || [&zero, random.next().unwrap()],
        |ct| kem::Ciphertext::new(ct, ps).unwrap(),
        |ct| {
            black_box(kem::decapsulate(black_box(&sk), ct).unwrap());
        },
    );
    check("ML-KEM-768 decaps zero/random ciphertext", t);
}

/// Secret-key dependence: one ciphertext and one public key, but two different
/// secrets s (H(ek) covers only ek, so s can be swapped), including the extreme
/// s = 0. Nothing public differs between the classes.
#[test]
#[ignore]
fn decaps_same_public_key_different_secret() {
    let ps = kem::ParameterSet::MlKem768;
    let key = |d: u8| {
        let kp = kem::KeyPair::from_seeds(&[d; 32], &[2; 32], ps).unwrap();
        kp.private_key().as_bytes().to_vec()
    };
    let a = key(1);
    let s_len = ps.public_key_size() - 32; // 384k
    let mut ct = vec![0u8; ps.ciphertext_size()];
    ChaCha20Rng::seed_from_u64(7).fill(&mut ct[..]);
    let ct = kem::Ciphertext::new(ct, ps).unwrap();

    for (name, s) in [
        // Control: identical inputs must look identical.
        ("the same s", a[..s_len].to_vec()),
        ("random s", key(9)[..s_len].to_vec()),
        ("s = 0", vec![0u8; s_len]),
    ] {
        let mut b = a.clone();
        b[..s_len].copy_from_slice(&s);
        let t = measure(
            || [&a, &b],
            |sk| kem::PrivateKey::new(sk, ps).unwrap(),
            |sk| {
                black_box(kem::decapsulate(sk, black_box(&ct)).unwrap());
            },
        );
        check(&format!("ML-KEM-768 decaps key vs. {name}"), t);
    }
}

/// Two ML-DSA keys with the same public parts (rho and tr) but different
/// secrets K, s1, s2 and t0. The second one's signatures do not verify, which
/// signing does not notice.
fn dsa_keys_with_same_public_part(ps: dsa::ParameterSet) -> [dsa::PrivateKey; 2] {
    let key = |d: u8| dsa::KeyPair::from_seed(&[d; 32], ps).unwrap().private_key();
    let a = key(1);
    let mut b = key(9).as_bytes().to_vec();
    b[..32].copy_from_slice(&a.as_bytes()[..32]);
    b[64..128].copy_from_slice(&a.as_bytes()[64..128]);
    [a, dsa::PrivateKey::new(b, ps).unwrap()]
}

/// Loading a private key decodes s1, s2 and t0.
#[test]
#[ignore]
fn dsa_load_different_secret() {
    // ML-DSA-87 is the set hatch and shell use.
    for ps in [dsa::ParameterSet::MlDsa65, dsa::ParameterSet::MlDsa87] {
        dsa_load(ps);
    }
}

fn dsa_load(ps: dsa::ParameterSet) {
    let [a, b] = dsa_keys_with_same_public_part(ps);
    let t = measure(
        || [a.as_bytes(), b.as_bytes()],
        |bytes| bytes,
        |bytes| {
            black_box(dsa::PrivateKey::new(bytes.clone(), ps).unwrap());
        },
    );
    check(&format!("{ps:?} load private key"), t);
}

/// Signing with two different secrets. The number of attempts varies with the
/// key and message, and is public, so each key signs only messages for which its
/// first attempt succeeds.
#[test]
#[ignore]
fn dsa_sign_different_secret() {
    for ps in [dsa::ParameterSet::MlDsa65, dsa::ParameterSet::MlDsa87] {
        dsa_sign(ps);
    }
}

fn dsa_sign(ps: dsa::ParameterSet) {
    const POOL: usize = 40;
    let keys = dsa_keys_with_same_public_part(ps);
    let sign = |k: usize, m: u32| {
        let mode = dsa::SigningMode::Deterministic;
        black_box(dsa::sign(black_box(&keys[k]), &m.to_le_bytes(), b"", mode).unwrap());
    };
    // The best of many runs tells the number of attempts: a second attempt adds
    // about a third. Going over all messages again and again, rather than
    // repeating each one, keeps a busy moment from spoiling any of them.
    let mut costs = [[u128::MAX; 400]; 2];
    for _ in 0..30 {
        for (k, costs) in costs.iter_mut().enumerate() {
            for (m, best) in costs.iter_mut().enumerate() {
                let start = Instant::now();
                sign(k, m as u32);
                *best = start.elapsed().as_nanos().min(*best);
            }
        }
    }
    let fastest = *costs.iter().flatten().min().unwrap();
    let pools = costs.map(|costs| {
        let first = (0..400).filter(|&m| costs[m as usize] * 5 < fastest * 6);
        let pool: Vec<u32> = first.take(POOL).collect();
        assert_eq!(pool.len(), POOL, "too few messages of similar cost");
        pool
    });

    // Key and message in one buffer.
    let inputs = [0, 1].map(|k| {
        let key = keys[k].as_bytes();
        pools[k]
            .iter()
            .map(|m| [key, &m.to_le_bytes()].concat())
            .collect::<Vec<_>>()
    });

    let mut i = 0;
    let t = measure(
        || {
            i = (i + 1) % POOL;
            [&inputs[0][i], &inputs[1][i]]
        },
        |mut key| {
            let message = key.split_off(ps.private_key_size());
            (dsa::PrivateKey::new(key, ps).unwrap(), message)
        },
        |(sk, message)| {
            let mode = dsa::SigningMode::Deterministic;
            black_box(dsa::sign(sk, message, b"", mode).unwrap());
        },
    );
    check(&format!("{ps:?} sign"), t);
}

/// ECDH with a sparse secret (one set bit, so nearly every window is zero
/// and adds the identity) vs. a dense one: an unprotected ladder or window
/// method would take visibly different times.
#[cfg(feature = "ecdh")]
macro_rules! ecdh_timing {
    ($test:ident, $curve:ident, $len:literal, $name:literal) => {
        #[test]
        #[ignore]
        fn $test() {
            use turtl::ecdh::$curve::SecretKey;
            let mut sparse = [0u8; $len];
            sparse[$len - 1] = 1;
            let dense = [0x7b; $len];
            let peer = SecretKey::from_bytes(&[0x2a; $len]).unwrap().public_key();
            let t = measure(
                || [&sparse, &dense],
                |d| SecretKey::from_bytes(&d).unwrap(),
                |key| {
                    black_box(key.diffie_hellman(black_box(&peer)).unwrap());
                },
            );
            check(concat!($name, " ECDH sparse/dense secret"), t);
        }
    };
}

#[cfg(feature = "ecdh")]
ecdh_timing!(p256_ecdh_sparse_vs_dense_secret, p256, 32, "P-256");
#[cfg(feature = "ecdh")]
ecdh_timing!(p384_ecdh_sparse_vs_dense_secret, p384, 48, "P-384");

/// X25519 with a sparse clamped scalar vs. a dense one: the ladder runs all
/// 255 steps either way.
#[cfg(feature = "ecdh")]
#[test]
#[ignore]
fn x25519_sparse_vs_dense_secret() {
    use turtl::ecdh::x25519::SecretKey;
    let sparse = [0u8; 32];
    let dense = [0xff; 32];
    let peer = SecretKey::from_bytes(&[0x2a; 32]).unwrap().public_key();
    let t = measure(
        || [&sparse, &dense],
        |d| SecretKey::from_bytes(&d).unwrap(),
        |key| {
            black_box(key.diffie_hellman(black_box(&peer)).unwrap());
        },
    );
    check("X25519 sparse/dense secret", t);
}

/// Hybrid decapsulation of a valid vs. a tampered ciphertext (the ML-KEM
/// half rejected implicitly), for X25519MLKEM768 and SecP384r1MLKEM1024.
#[test]
#[ignore]
fn hybrid_decapsulation_valid_vs_rejected() {
    use turtl::hybrid::{decapsulate, encapsulate, Ciphertext, Group, KeyPair};
    for group in [Group::X25519MlKem768, Group::SecP384r1MlKem1024] {
        let keys = KeyPair::generate(group).unwrap();
        let (good, _) = encapsulate(&keys.public_key()).unwrap();
        let good = good.as_bytes().to_vec();
        let mut bad = good.clone();
        let at = if group == Group::X25519MlKem768 {
            0
        } else {
            100
        };
        bad[at] ^= 1;
        let sk = keys.private_key();
        let t = measure(
            || [&good, &bad],
            |bytes| Ciphertext::new(bytes, group).unwrap(),
            |ct| {
                black_box(decapsulate(&sk, ct).unwrap());
            },
        );
        check(&format!("{group:?} decapsulation valid/rejected"), t);
    }
}
