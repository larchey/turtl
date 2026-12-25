//! Adversarial differential tests (stable Rust, runs in normal CI).
//!
//! Drives the oracles in `tests/support/oracles.rs` with seeded, structure-aware
//! mutations of genuine keys, ciphertexts and signatures: bit flips, byte
//! edits, coefficient overflows, truncations and random bytes. The same oracles
//! back the coverage-guided libFuzzer targets in `fuzz/`.
//!
//! Tune with environment variables:
//! - `TURTL_ADV_ITERS` — mutations per oracle and parameter set (default 48)
//! - `TURTL_ADV_SEED`  — RNG seed (default fixed, so CI is reproducible)

#[path = "support/oracles.rs"]
mod oracles;
#[cfg(feature = "xwing")]
#[path = "support/xwing_oracle.rs"]
mod xwing_oracle;

use fips203::traits::{Encaps as _, KeyGen as _, SerDes as _};
use fips204::traits::{KeyGen as _, SerDes as _};
use rand::rngs::ChaCha20Rng;
use rand::{Rng, RngExt, SeedableRng};

fn iters() -> usize {
    std::env::var("TURTL_ADV_ITERS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(48)
}

fn rng(stream: u64) -> ChaCha20Rng {
    let seed = std::env::var("TURTL_ADV_SEED")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(0x7u64 << 40);
    let mut r = ChaCha20Rng::seed_from_u64(seed);
    r.set_stream(stream);
    r
}

/// Structure-aware mutation of a genuine encoding.
fn mutate(rng: &mut ChaCha20Rng, base: &[u8]) -> Vec<u8> {
    let mut v = base.to_vec();
    match rng.random_range(0..8) {
        // single bit flip
        0 => {
            let i = rng.random_range(0..v.len());
            v[i] ^= 1 << rng.random_range(0..8);
        }
        // a few random byte edits
        1 => {
            for _ in 0..rng.random_range(1..8) {
                let i = rng.random_range(0..v.len());
                v[i] = rng.random();
            }
        }
        // saturate a 12-bit/packed field (pushes coefficients out of range)
        2 => {
            let i = rng.random_range(0..v.len().saturating_sub(1));
            v[i] = 0xFF;
            v[i + 1] |= 0x0F;
        }
        // overwrite a run with 0xFF / 0x00
        3 | 4 => {
            let fill = if rng.random() { 0xFF } else { 0x00 };
            let start = rng.random_range(0..v.len());
            let end = (start + rng.random_range(1..64)).min(v.len());
            v[start..end].fill(fill);
        }
        // tail edits (hint / z / t0 regions live at the end)
        5 => {
            let n = v.len();
            for _ in 0..rng.random_range(1..4) {
                let i = n - 1 - rng.random_range(0..n.min(96));
                v[i] = rng.random();
            }
        }
        // fully random bytes of the right length
        6 => rng.fill_bytes(&mut v),
        // wrong length
        _ => {
            if rng.random() {
                v.truncate(rng.random_range(0..v.len()));
            } else {
                v.push(rng.random());
            }
        }
    }
    v
}

fn with_selector(sel: u8, body: &[u8]) -> Vec<u8> {
    let mut v = vec![sel];
    v.extend_from_slice(body);
    v
}

macro_rules! kem_suite {
    ($name:ident, $refmod:path, $sel:expr) => {
        #[test]
        fn $name() {
            use $refmod as r;
            let mut rng = rng(0x100 + $sel as u64);
            let (ek, dk) = r::KG::keygen_from_seed([0x5a; 32], [0xa5; 32]);
            let (_, ct) = ek.encaps_from_seed(&[0x33; 32]);
            let (ek, dk, ct) = (ek.into_bytes(), dk.into_bytes(), ct.into_bytes());

            for _ in 0..iters() {
                oracles::kem_decaps(&with_selector($sel, &mutate(&mut rng, &ct)));

                let mut m = [0u8; 32];
                rng.fill_bytes(&mut m);
                let mut input = m.to_vec();
                input.extend_from_slice(&mutate(&mut rng, &ek));
                oracles::kem_encaps(&with_selector($sel, &input));

                oracles::kem_dk(&with_selector($sel, &mutate(&mut rng, &dk)));
            }
            // genuine inputs must also agree
            oracles::kem_decaps(&with_selector($sel, &ct));
            oracles::kem_dk(&with_selector($sel, &dk));
        }
    };
}

kem_suite!(adversarial_kem_512, fips203::ml_kem_512, 0u8);
kem_suite!(adversarial_kem_768, fips203::ml_kem_768, 1u8);
kem_suite!(adversarial_kem_1024, fips203::ml_kem_1024, 2u8);

macro_rules! dsa_suite {
    ($name:ident, $refmod:path, $sel:expr) => {
        #[test]
        fn $name() {
            use $refmod as r;
            let mut rng = rng(0x200 + $sel as u64);
            let (pk, sk) = r::KG::keygen_from_seed(&[0x3c; 32]);
            let (pk, sk) = (pk.into_bytes(), sk.into_bytes());

            for i in 0..iters() {
                // sparse edits of a genuine signature (mode 1), with a context
                let ctx_len = if i % 4 == 0 {
                    rng.random_range(0..8)
                } else {
                    0u8
                };
                let mut input = vec![$sel, 1, ctx_len];
                input.extend((0..ctx_len).map(|_| rng.random::<u8>()));
                for _ in 0..rng.random_range(1..6) {
                    let pos: u16 = rng.random();
                    input.extend_from_slice(&pos.to_le_bytes());
                    input.push(rng.random_range(1..=255));
                }
                oracles::dsa_verify(&input);

                // raw random signature bytes (mode 0)
                let mut raw = vec![0u8; r::SIG_LEN];
                rng.fill_bytes(&mut raw);
                let mut input = vec![$sel, 0, 0];
                input.extend_from_slice(&raw);
                oracles::dsa_verify(&input);

                oracles::dsa_pk(&with_selector($sel, &mutate(&mut rng, &pk)));
                oracles::dsa_sk(&with_selector($sel, &mutate(&mut rng, &sk)));
            }
            // unmodified signature and keys must also agree
            oracles::dsa_verify(&[$sel, 1, 0]);
            oracles::dsa_pk(&with_selector($sel, &pk));
            oracles::dsa_sk(&with_selector($sel, &sk));
            let _ = r::PrivateKey::try_from_bytes(sk);
        }
    };
}

dsa_suite!(adversarial_dsa_44, fips204::ml_dsa_44, 0u8);
dsa_suite!(adversarial_dsa_65, fips204::ml_dsa_65, 1u8);
dsa_suite!(adversarial_dsa_87, fips204::ml_dsa_87, 2u8);

/// Tries forgeries against every set. `f` sets run in debug builds too.
#[test]
fn adversarial_slh_dsa() {
    let mut rng = rng(0x280);
    // Selectors 0..3 and 6..9 are the `f` sets, SHAKE then SHA-2.
    let fast = |sel: &u8| !cfg!(debug_assertions) || sel % 6 < 3;
    for sel in (0..12).filter(fast) {
        // The genuine signature, under all ways to leave it alone.
        for mode in [1, 4, 0x84] {
            assert!(oracles::slh_verify(&[sel, mode]));
        }
        assert!(oracles::slh_verify(
            &[&[sel, 2][..], b"adversarial oracle message"].concat()
        ));
        assert!(oracles::slh_verify(&[&[sel, 3][..], b"ctx"].concat()));
        // Slow, and any edit changes nearly every hash: fewer rounds will do.
        for _ in 0..iters().div_ceil(4) {
            let mut input = vec![sel, rng.random()];
            let len = rng.random_range(0..16);
            input.extend((0..len).map(|_| rng.random::<u8>()));
            oracles::fuzz_slh_verify(&input);
        }
        // Too long a context
        assert!(!oracles::slh_verify(&[&[sel, 3][..], &[7; 256]].concat()));
    }
}

/// X-Wing against ML-KEM-768, X25519 and SHA-3 from other crates.
#[cfg(feature = "xwing")]
#[test]
fn adversarial_xwing() {
    let mut rng = rng(0x380);
    let (pk, ct) = xwing_oracle::genuine();
    assert!(xwing_oracle::xwing_decaps(ct));
    assert!(xwing_oracle::xwing_encaps(&[&[0x55; 64][..], pk].concat()));
    for _ in 0..iters() {
        xwing_oracle::xwing_decaps(&mutate(&mut rng, ct));
        let mut input = vec![0u8; 64];
        rng.fill_bytes(&mut input);
        input.extend_from_slice(&mutate(&mut rng, pk));
        xwing_oracle::xwing_encaps(&input);
    }
    // The fuzz entry point must reach the algorithm from short inputs too.
    let n = iters().max(48) * 4;
    let mut reached = 0;
    for i in 0..n {
        let mut data = vec![0u8; rng.random_range(2..96)];
        rng.fill_bytes(&mut data);
        data[0] = (i % 4) as u8;
        reached += xwing_oracle::fuzz_xwing(&data) as usize;
    }
    println!("xwing: reached {reached} of {n}");
    assert!(
        reached * 8 > n,
        "only {reached} of {n} inputs reached X-Wing"
    );
}

/// Guards against vacuous fuzzing: short random inputs, like those libFuzzer
/// starts from, must regularly reach the algorithms and not stop at a length or validity check.
#[test]
fn fuzz_entry_points_reach_the_algorithms() {
    type Entry = (&'static str, fn(&[u8]) -> bool);
    let entries: [Entry; 7] = [
        ("kem_decaps", oracles::fuzz_kem_decaps),
        ("kem_encaps", oracles::fuzz_kem_encaps),
        ("kem_dk", oracles::fuzz_kem_dk),
        ("dsa_verify", oracles::fuzz_dsa_verify),
        ("dsa_pk", oracles::fuzz_dsa_pk),
        ("dsa_sk", oracles::fuzz_dsa_sk),
        ("slh_verify", oracles::fuzz_slh_verify),
    ];
    let mut rng = rng(0x300);
    for (name, entry) in entries {
        let n = iters().max(48) * 4;
        let mut reached = [0usize; 3];
        for i in 0..n {
            let mut data = vec![0u8; rng.random_range(2..48)];
            rng.fill_bytes(&mut data);
            data[0] = (i % 3) as u8;
            reached[i % 3] += entry(&data) as usize;
        }
        println!("{name}: reached {reached:?} of {}", n / 3);
        for (ps, r) in reached.iter().enumerate() {
            assert!(
                *r * 8 > n / 3,
                "{name} (parameter set {ps}): only {r} of {} inputs reached the algorithm",
                n / 3
            );
        }
    }
}
