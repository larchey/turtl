//! Constant-time modular reduction.
//!
//! `%` / `rem_euclid` by a modulus that is only known at run time compiles to a
//! hardware divide, whose latency depends on its operands on many CPUs. Doing
//! that on secret coefficients leaks them through timing (cf. KyberSlash). The
//! helpers here use Barrett or Montgomery reduction (multiplies and shifts) plus
//! mask-based corrections, so there is no divide and no secret-dependent branch.

/// ML-KEM modulus.
pub const Q_KEM: i32 = 3329;
/// ML-DSA modulus.
pub const Q_DSA: i32 = 8_380_417;

/// Barrett constant ⌊2^64 / q⌋ for a (public) modulus `q`.
#[inline]
pub const fn barrett_const(q: i32) -> i128 {
    ((1u128 << 64) / q as u128) as i128
}

const M_KEM: i128 = barrett_const(Q_KEM);
const M_DSA: i128 = barrett_const(Q_DSA);

/// Barrett constant for `q`, without a run-time division for the two moduli
/// this crate uses.
#[inline]
pub fn barrett_for(q: i32) -> i128 {
    match q {
        Q_KEM => M_KEM,
        Q_DSA => M_DSA,
        _ => barrett_const(q),
    }
}

/// `x mod q` in `[0, q)`, in constant time, for any `|x| < 2^62`.
///
/// With `m = ⌊2^64/q⌋`, the estimated quotient is off by at most one in either
/// direction, so `x - quot·q` lies in `[-q, 2q)`; two masked corrections bring
/// it into `[0, q)`.
#[inline(always)]
pub fn ct_mod(x: i64, q: i32, m: i128) -> i32 {
    let q = q as i64;
    let quot = ((x as i128 * m) >> 64) as i64;
    let mut r = x - quot * q; // [-q, 2q)
    r += q & (r >> 63); // [0, 2q)
    r -= q; // [-q, q)
    r += q & (r >> 63); // [0, q)
    r as i32
}

/// Map `x` in `(-q, 2q)` into `[0, q)` without branching.
#[inline(always)]
pub fn ct_normalize_small(x: i32, q: i32) -> i32 {
    let mut r = x;
    r += q & (r >> 31); // (-q, 2q) -> [0, 2q)
    r -= q;
    r += q & (r >> 31); // [0, q)
    r
}

/// `x mod Q` in `[0, Q)`, in constant time, for any `x`.
///
/// Barrett reduction like [`ct_mod`], but in 64-bit arithmetic with constants
/// known at compile time. With `M = ⌊2^k/Q⌋ < 2^32` and `k = 32 + ⌊log2 Q⌋` the
/// estimated quotient is off by at most one in either direction.
#[inline(always)]
pub fn reduce<const Q: i32>(x: i32) -> i32 {
    let k = const { 63 - Q.leading_zeros() };
    let m = const { (1i64 << (63 - Q.leading_zeros())) / Q as i64 };
    let quot = ((x as i64 * m) >> k) as i32;
    ct_normalize_small(x.wrapping_sub(quot.wrapping_mul(Q)), Q)
}

/// Q^-1 mod 2^32, by Newton iteration (each step doubles the correct bits).
const fn inverse_mod_2_32(q: i32) -> i32 {
    let mut inv = q; // correct to 3 bits for any odd q
    let mut i = 0;
    while i < 4 {
        inv = inv.wrapping_mul(2i32.wrapping_sub(q.wrapping_mul(inv)));
        i += 1;
    }
    inv
}

/// Montgomery reduction: `a · 2^-32 mod Q`, in `(-Q, Q)`, for `|a| < Q · 2^31`.
#[inline(always)]
pub fn montgomery<const Q: i32>(a: i64) -> i32 {
    let t = (a as i32).wrapping_mul(const { inverse_mod_2_32(Q) });
    ((a - t as i64 * Q as i64) >> 32) as i32
}

/// `x · 2^32 mod q`, centred: the factor for which [`montgomery`] of a product
/// with it multiplies by `x`.
pub const fn to_montgomery(x: i32, q: i32) -> i32 {
    let r = (((x as i64) << 32) % q as i64) as i32;
    if r > q / 2 {
        r - q
    } else {
        r
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::{RngExt, SeedableRng};

    fn check(q: i32, x: i64) {
        assert_eq!(
            ct_mod(x, q, barrett_for(q)) as i64,
            x.rem_euclid(q as i64),
            "q={q} x={x}"
        );
    }

    #[test]
    fn ct_mod_matches_rem_euclid() {
        let mut rng = rand::rngs::ChaCha20Rng::seed_from_u64(1);
        for q in [Q_KEM, Q_DSA] {
            let qq = q as i64;
            for x in [
                0,
                1,
                -1,
                qq - 1,
                qq,
                qq + 1,
                -qq,
                -qq - 1,
                i64::from(i32::MAX),
                i64::from(i32::MIN),
            ] {
                check(q, x);
            }
            for x in [
                qq * qq,
                -qq * qq,
                qq * qq * 4,
                (1i64 << 62) - 1,
                -(1i64 << 62) + 1,
            ] {
                check(q, x);
            }
            for _ in 0..200_000 {
                check(q, rng.random_range(-(1i64 << 62) + 1..(1i64 << 62)));
                check(q, rng.random_range(-qq * qq..qq * qq));
            }
        }
    }

    fn check_const<const Q: i32>() {
        let mut rng = rand::rngs::ChaCha20Rng::seed_from_u64(2);
        let q = Q as i64;
        let edges = [
            0,
            1,
            -1,
            Q - 1,
            Q,
            Q + 1,
            -Q,
            -Q - 1,
            -Q + 1,
            i32::MAX,
            i32::MIN,
        ];
        // Multiples of Q at both ends of the range, where the estimate is worst.
        let (hi, lo) = (i32::MAX / Q * Q, i32::MIN / Q * Q);
        let ends = [hi - 1, hi, hi + 1, lo - 1, lo, lo + 1];
        for x in edges.into_iter().chain(ends) {
            assert_eq!(reduce::<Q>(x) as i64, (x as i64).rem_euclid(q), "x={x}");
        }
        let limit = q << 31;
        for i in 0..400_000 {
            let x: i32 = rng.random();
            assert_eq!(reduce::<Q>(x) as i64, (x as i64).rem_euclid(q), "x={x}");
            let a = match i {
                0 => limit - 1,
                1 => 1 - limit,
                _ => rng.random_range(1 - limit..limit),
            };
            let r = montgomery::<Q>(a) as i64;
            assert!(r.abs() < q, "a={a}");
            assert_eq!(
                ((r as i128) << 32).rem_euclid(q as i128),
                (a as i128).rem_euclid(q as i128)
            );
            let (x, y) = (rng.random_range(0..Q), rng.random_range(-Q..Q));
            assert!(to_montgomery(x, Q).abs() <= Q / 2, "not centred");
            let product = montgomery::<Q>(to_montgomery(x, Q) as i64 * y as i64) as i64;
            assert_eq!(product.rem_euclid(q), (x as i64 * y as i64).rem_euclid(q));
        }
    }

    #[test]
    fn const_reductions_match_rem_euclid() {
        check_const::<Q_KEM>();
        check_const::<Q_DSA>();
    }

    #[test]
    fn ct_normalize_small_matches() {
        for q in [Q_KEM, Q_DSA] {
            for x in [-q + 1, -1, 0, 1, q - 1, q, 2 * q - 1] {
                assert_eq!(ct_normalize_small(x, q), x.rem_euclid(q), "q={q} x={x}");
            }
        }
    }
}
