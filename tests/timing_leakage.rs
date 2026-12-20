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

use rand::{Rng, SeedableRng};
use rand_chacha::ChaCha20Rng;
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

/// Time `op(class)` for randomly interleaved classes 0 and 1.
fn measure(mut op: impl FnMut(bool)) -> f64 {
    let mut rng = ChaCha20Rng::seed_from_u64(0xdec0de);
    let (mut a, mut b) = (Vec::new(), Vec::new());
    // warm-up
    for i in 0..200 {
        op(i % 2 == 0);
    }
    for _ in 0..samples() {
        let class: bool = rng.gen();
        let start = Instant::now();
        op(class);
        let ns = start.elapsed().as_nanos() as f64;
        if class {
            a.push(ns)
        } else {
            b.push(ns)
        }
    }
    welch_t(a, b)
}

/// Like [`measure`], but `setup(class)` prepares the input *outside* the timed
/// region, writing both classes into the same buffer so they differ only in
/// data, never in address or cache placement.
fn measure_prepared<S>(
    state: &mut S,
    mut setup: impl FnMut(&mut S, bool),
    mut op: impl FnMut(&S),
) -> f64 {
    let mut rng = ChaCha20Rng::seed_from_u64(0xdec0de);
    let (mut a, mut b) = (Vec::new(), Vec::new());
    for i in 0..200 {
        setup(state, i % 2 == 0);
        op(state);
    }
    for _ in 0..samples() {
        let class: bool = rng.gen();
        setup(state, class);
        let start = Instant::now();
        op(state);
        let ns = start.elapsed().as_nanos() as f64;
        if class {
            a.push(ns)
        } else {
            b.push(ns)
        }
    }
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
    let mut bad = valid.as_bytes().to_vec();
    bad[0] ^= 1;
    let invalid = kem::Ciphertext::new(bad, ps).unwrap();
    let sk = kp.private_key();

    let t = measure(|c| {
        let ct = if c { &valid } else { &invalid };
        black_box(kem::decapsulate(black_box(&sk), black_box(ct)).unwrap());
    });
    check("ML-KEM-768 decaps valid/invalid", t);
}

/// Constant-time slice comparison: equal inputs vs. inputs differing in the
/// first byte (the case an early-exit comparison would leak).
#[test]
#[ignore]
fn ct_eq_equal_vs_first_byte_differs() {
    let a = vec![0x5au8; 1088];
    let mut other = a.clone();

    let t = measure_prepared(
        &mut other,
        |other, equal| {
            other.copy_from_slice(&a);
            // Same store in both classes; only the value differs.
            other[0] = a[0] ^ if equal { 0 } else { 0xff };
        },
        |other| {
            black_box(turtl::security::ct_eq(black_box(&a), black_box(other)));
        },
    );
    check("ct_eq equal/first-byte-differs", t);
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

    let t = measure_prepared(
        &mut other,
        |other, equal| {
            other.copy_from_slice(&a);
            // Same store in both classes; only the value differs.
            other[0] = a[0] ^ if equal { 0 } else { 0xff };
        },
        |other| {
            black_box(leaky_eq(black_box(&a), black_box(other)));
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
    let zero = kem::Ciphertext::new(vec![0u8; ps.ciphertext_size()], ps).unwrap();
    let mut rng = ChaCha20Rng::seed_from_u64(7);
    let random: Vec<kem::Ciphertext> = (0..64)
        .map(|_| {
            let mut b = vec![0u8; ps.ciphertext_size()];
            rng.fill(&mut b[..]);
            kem::Ciphertext::new(b, ps).unwrap()
        })
        .collect();
    let mut i = 0;

    let t = measure(|c| {
        let ct = if c {
            &zero
        } else {
            i = (i + 1) % random.len();
            &random[i]
        };
        black_box(kem::decapsulate(black_box(&sk), black_box(ct)).unwrap());
    });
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
        kem::KeyPair::from_seeds(&[d; 32], &[2; 32], ps)
            .unwrap()
            .private_key()
    };
    let a = key(1);
    let s_len = 384 * ps.k();
    let mut ct = vec![0u8; ps.ciphertext_size()];
    ChaCha20Rng::seed_from_u64(7).fill(&mut ct[..]);
    let ct = kem::Ciphertext::new(ct, ps).unwrap();

    for (name, s) in [
        ("random s", key(9).as_bytes()[..s_len].to_vec()),
        ("s = 0", vec![0u8; s_len]),
    ] {
        let mut b = a.as_bytes().to_vec();
        b[..s_len].copy_from_slice(&s);
        let b = kem::PrivateKey::new(b, ps).unwrap();
        let t = measure(|c| {
            let sk = if c { &a } else { &b };
            black_box(kem::decapsulate(black_box(sk), black_box(&ct)).unwrap());
        });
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
    let ps = dsa::ParameterSet::MlDsa65;
    let keys = dsa_keys_with_same_public_part(ps);
    let mut bytes = keys[0].as_bytes().to_vec();
    let t = measure_prepared(
        &mut bytes,
        |bytes, c| bytes.copy_from_slice(keys[c as usize].as_bytes()),
        |bytes| {
            black_box(dsa::PrivateKey::new(black_box(bytes).clone(), ps).unwrap());
        },
    );
    check("ML-DSA-65 load private key", t);
}

/// Signing with two different secrets. The number of attempts varies with the
/// key and message, and is public, so each key signs only messages for which its
/// first attempt succeeds.
#[test]
#[ignore]
fn dsa_sign_different_secret() {
    const POOL: usize = 40;
    let ps = dsa::ParameterSet::MlDsa65;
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

    let mut i = 0;
    let t = measure(|c| {
        i += 1;
        sign(c as usize, pools[c as usize][i % POOL]);
    });
    check("ML-DSA-65 sign", t);
}
