//! Arithmetic modulo the field prime of a NIST curve, generic over the number
//! of 64-bit limbs: four for P-256, six for P-384.
//!
//! An element is N little-endian limbs in Montgomery form (x·R mod p,
//! R = 2^(64N)) and is always fully reduced, below p. Nothing here branches
//! on, or indexes memory by, the value of an element: carries and borrows are
//! turned into all-ones or all-zero masks, and selections are made with those
//! masks. Only the exponents of [`Fe::invert`] and [`Fe::sqrt`] steer control
//! flow, and they are public constants.

use core::hint::black_box;
use core::marker::PhantomData;

/// The constants of a prime field with N limbs.
pub(crate) trait Modulus<const N: usize>: Copy + 'static {
    /// The prime p, least significant limb first.
    const P: [u64; N];
    /// −p⁻¹ mod 2^64.
    const P_INV: u64;
    /// R mod p: 1 in Montgomery form.
    const R: [u64; N];
    /// R² mod p: multiplying by it moves a value into Montgomery form.
    const R2: [u64; N];
    /// p − 2, the exponent of Fermat inversion.
    const P_MINUS_2: [u64; N];
}

/// A prime field with p ≡ 3 (mod 4), where a^((p+1)/4) is a square root of a
/// whenever a has one: the fields of P-256 and P-384.
pub(crate) trait SqrtModulus<const N: usize>: Modulus<N> {
    /// (p + 1) / 4.
    const SQRT_EXP: [u64; N];
}

/// A mask that is all ones when `bit` is 1 and zero when it is 0. `bit` must
/// be 0 or 1.
#[inline(always)]
pub(crate) fn mask_from_bit(bit: u64) -> u64 {
    black_box(0u64.wrapping_sub(bit))
}

/// All ones when `x` is zero, zero otherwise.
#[inline(always)]
pub(crate) fn mask_is_zero(x: u64) -> u64 {
    // The top bit of x | −x is set exactly when x is non-zero.
    mask_from_bit(((x | x.wrapping_neg()) >> 63) ^ 1)
}

/// a + b + carry, returning the low word and the carry out (0 or 1).
#[inline(always)]
fn adc(a: u64, b: u64, carry: u64) -> (u64, u64) {
    let t = u128::from(a) + u128::from(b) + u128::from(carry);
    (t as u64, (t >> 64) as u64)
}

/// a − b − borrow, returning the low word and the borrow out (0 or 1).
#[inline(always)]
fn sbb(a: u64, b: u64, borrow: u64) -> (u64, u64) {
    let t = u128::from(a).wrapping_sub(u128::from(b) + u128::from(borrow));
    (t as u64, (t >> 127) as u64)
}

/// a + b·c + carry, returning the low word and the high word. Cannot
/// overflow: the largest value is (2^64 − 1)² + 2(2^64 − 1) = 2^128 − 1.
#[inline(always)]
fn mac(a: u64, b: u64, c: u64, carry: u64) -> (u64, u64) {
    let t = u128::from(a) + u128::from(b) * u128::from(c) + u128::from(carry);
    (t as u64, (t >> 64) as u64)
}

/// The borrow (0 or 1) of `a − b`: 1 exactly when a < b.
#[inline(always)]
pub(crate) fn borrow_of_sub<const N: usize>(a: &[u64; N], b: &[u64; N]) -> u64 {
    let mut borrow = 0;
    for i in 0..N {
        (_, borrow) = sbb(a[i], b[i], borrow);
    }
    borrow
}

/// Big-endian bytes (8N of them) to little-endian limbs.
#[inline(always)]
pub(crate) fn limbs_from_be<const N: usize>(bytes: &[u8]) -> [u64; N] {
    assert_eq!(bytes.len(), 8 * N, "a field-sized encoding");
    let mut limbs = [0u64; N];
    for (i, limb) in limbs.iter_mut().enumerate() {
        let start = 8 * (N - 1 - i);
        *limb = u64::from_be_bytes(
            bytes[start..start + 8]
                .try_into()
                .expect("an 8-byte window"),
        );
    }
    limbs
}

/// Little-endian limbs to big-endian bytes (8N of them).
#[inline(always)]
pub(crate) fn limbs_to_be<const N: usize>(limbs: &[u64; N], out: &mut [u8]) {
    assert_eq!(out.len(), 8 * N, "a field-sized encoding");
    for (i, limb) in limbs.iter().enumerate() {
        let start = 8 * (N - 1 - i);
        out[start..start + 8].copy_from_slice(&limb.to_be_bytes());
    }
}

/// A field element, in Montgomery form and fully reduced.
pub(crate) struct Fe<const N: usize, M: Modulus<N>>(pub(crate) [u64; N], PhantomData<M>);

impl<const N: usize, M: Modulus<N>> Clone for Fe<N, M> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<const N: usize, M: Modulus<N>> Copy for Fe<N, M> {}

impl<const N: usize, M: Modulus<N>> Fe<N, M> {
    pub(crate) const ZERO: Self = Self([0; N], PhantomData);
    pub(crate) const ONE: Self = Self(M::R, PhantomData);

    /// An element from limbs that are already in Montgomery form and below p.
    pub(crate) const fn from_montgomery(limbs: [u64; N]) -> Self {
        Self(limbs, PhantomData)
    }

    /// Subtract p from the value `hi·2^(64N) + lo` if it is at least p. The
    /// value must be below 2p.
    #[inline(always)]
    fn reduce_once(lo: [u64; N], hi: u64) -> Self {
        let mut reduced = [0u64; N];
        let mut borrow = 0;
        for i in 0..N {
            (reduced[i], borrow) = sbb(lo[i], M::P[i], borrow);
        }
        (_, borrow) = sbb(hi, 0, borrow);
        // A borrow means the value was below p: keep it as it was.
        let keep = mask_from_bit(borrow);
        for i in 0..N {
            reduced[i] = (lo[i] & keep) | (reduced[i] & !keep);
        }
        Self(reduced, PhantomData)
    }

    pub(crate) fn add(&self, rhs: &Self) -> Self {
        let mut sum = [0u64; N];
        let mut carry = 0;
        for i in 0..N {
            (sum[i], carry) = adc(self.0[i], rhs.0[i], carry);
        }
        Self::reduce_once(sum, carry)
    }

    pub(crate) fn double(&self) -> Self {
        self.add(self)
    }

    pub(crate) fn sub(&self, rhs: &Self) -> Self {
        let mut diff = [0u64; N];
        let mut borrow = 0;
        for i in 0..N {
            (diff[i], borrow) = sbb(self.0[i], rhs.0[i], borrow);
        }
        // On a borrow the result wrapped around 2^(64N): add p back.
        let wrap = mask_from_bit(borrow);
        let mut carry = 0;
        for i in 0..N {
            (diff[i], carry) = adc(diff[i], M::P[i] & wrap, carry);
        }
        Self(diff, PhantomData)
    }

    pub(crate) fn neg(&self) -> Self {
        Self::ZERO.sub(self)
    }

    /// Montgomery multiplication, a·b·R⁻¹ mod p, by coarsely integrated
    /// operand scanning (CIOS).
    pub(crate) fn mul(&self, rhs: &Self) -> Self {
        let (a, b) = (&self.0, &rhs.0);
        // t, extended by the words hi and top, holds a running value below
        // 2p, so after each round hi is at most 1; top catches the carry of
        // the multiply step before reduction shifts it back down.
        let mut t = [0u64; N];
        let (mut hi, mut top);
        hi = 0;
        for i in 0..N {
            let mut carry = 0;
            for j in 0..N {
                (t[j], carry) = mac(t[j], a[j], b[i], carry);
            }
            (hi, top) = adc(hi, carry, 0);

            // Add m·p, which makes t divisible by 2^64, and shift down a limb.
            let m = t[0].wrapping_mul(M::P_INV);
            let (_, mut carry) = mac(t[0], m, M::P[0], 0);
            for j in 1..N {
                (t[j - 1], carry) = mac(t[j], m, M::P[j], carry);
            }
            (t[N - 1], carry) = adc(hi, carry, 0);
            hi = top + carry;
        }
        Self::reduce_once(t, hi)
    }

    pub(crate) fn square(&self) -> Self {
        self.mul(self)
    }

    /// self^exp for a public exponent.
    fn pow_public(&self, exp: &[u64; N]) -> Self {
        let mut result = Self::ONE;
        for limb in exp.iter().rev() {
            for bit in (0..64).rev() {
                result = result.square();
                if (limb >> bit) & 1 == 1 {
                    result = result.mul(self);
                }
            }
        }
        result
    }

    /// The inverse by Fermat's little theorem, a^(p−2). Zero maps to zero.
    pub(crate) fn invert(&self) -> Self {
        self.pow_public(&M::P_MINUS_2)
    }

    /// All ones if equal, zero if not.
    pub(crate) fn ct_eq(&self, rhs: &Self) -> u64 {
        let mut diff = 0;
        for i in 0..N {
            diff |= self.0[i] ^ rhs.0[i];
        }
        mask_is_zero(diff)
    }

    /// All ones if zero, zero if not.
    pub(crate) fn is_zero(&self) -> u64 {
        self.ct_eq(&Self::ZERO)
    }

    /// `b` where the mask is all ones, `a` where it is zero.
    #[inline(always)]
    pub(crate) fn select(a: &Self, b: &Self, mask: u64) -> Self {
        let mut out = [0u64; N];
        for i in 0..N {
            out[i] = (a.0[i] & !mask) | (b.0[i] & mask);
        }
        Self(out, PhantomData)
    }

    /// Parse a big-endian encoding of 8N bytes. The mask is all ones if it
    /// is canonical (below p), zero if not; a non-canonical input gives an
    /// unspecified element.
    pub(crate) fn from_be_bytes(bytes: &[u8]) -> (Self, u64) {
        let limbs = limbs_from_be::<N>(bytes);
        let canonical = mask_from_bit(borrow_of_sub(&limbs, &M::P));
        (
            Self(limbs, PhantomData).mul(&Self(M::R2, PhantomData)),
            canonical,
        )
    }

    /// The canonical big-endian encoding, into 8N bytes.
    pub(crate) fn write_be_bytes(&self, out: &mut [u8]) {
        // Montgomery reduction of the bare value divides out R.
        let mut one = [0u64; N];
        one[0] = 1;
        let plain = self.mul(&Self(one, PhantomData));
        limbs_to_be(&plain.0, out);
    }

    /// The parity of the canonical value: 1 if odd.
    pub(crate) fn is_odd(&self) -> u64 {
        let mut one = [0u64; N];
        one[0] = 1;
        self.mul(&Self(one, PhantomData)).0[0] & 1
    }

    /// Wipe the limbs.
    pub(crate) fn wipe(&mut self) {
        zeroize::Zeroize::zeroize(&mut self.0);
    }
}

impl<const N: usize, M: SqrtModulus<N>> Fe<N, M> {
    /// A square root and a mask that is all ones if it is one (self is a
    /// square), zero if not.
    pub(crate) fn sqrt(&self) -> (Self, u64) {
        let root = self.pow_public(&M::SQRT_EXP);
        let ok = root.square().ct_eq(self);
        (root, ok)
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::vec::Vec;

    fn p_bytes<const N: usize, M: Modulus<N>>() -> Vec<u8> {
        let mut out = std::vec![0u8; 8 * N];
        limbs_to_be(&M::P, &mut out);
        out
    }

    /// The constants of a modulus are consistent with p.
    pub(crate) fn check_constants<const N: usize, M: Modulus<N>>() {
        use num_bigint::BigUint;
        let p = BigUint::from_bytes_be(&p_bytes::<N, M>());
        let limbs = |x: &[u64; N]| {
            let mut out = std::vec![0u8; 8 * N];
            limbs_to_be(x, &mut out);
            BigUint::from_bytes_be(&out)
        };
        let r = BigUint::from(1u8) << (64 * N);
        assert_eq!(M::P[0].wrapping_mul(M::P_INV), u64::MAX, "P_INV");
        assert_eq!(limbs(&M::R), &r % &p, "R");
        assert_eq!(limbs(&M::R2), (&r * &r) % &p, "R2");
        assert_eq!(limbs(&M::P_MINUS_2), &p - 2u8, "P_MINUS_2");
    }

    /// The square root exponent is (p + 1) / 4 with p ≡ 3 (mod 4), and
    /// square roots work: every square has one, and −1 has none.
    pub(crate) fn check_sqrt<const N: usize, M: SqrtModulus<N>>() {
        use num_bigint::BigUint;
        use rand::rngs::ChaCha20Rng;
        use rand::{Rng, SeedableRng};
        let p = BigUint::from_bytes_be(&p_bytes::<N, M>());
        let mut exp = std::vec![0u8; 8 * N];
        limbs_to_be(&M::SQRT_EXP, &mut exp);
        assert_eq!(&p % 4u8, BigUint::from(3u8), "p ≡ 3 (mod 4)");
        assert_eq!(BigUint::from_bytes_be(&exp), (&p + 1u8) / 4u8, "SQRT_EXP");
        let mut rng = ChaCha20Rng::seed_from_u64(0x5927 + N as u64);
        for k in 0..300u64 {
            let mut limbs = [0u64; N];
            for limb in &mut limbs {
                *limb = rng.next_u64();
            }
            limbs[0] ^= k;
            let a = Fe::<N, M>::from_montgomery(limbs).mul(&Fe::ONE);
            let square = a.square();
            let (root, ok) = square.sqrt();
            assert_eq!(ok, u64::MAX, "a square has a root");
            assert_eq!(root.square().ct_eq(&square), u64::MAX, "root² = a²");
            // −a² is not a square, as −1 is not.
            if square.is_zero() == 0 {
                assert_eq!(square.neg().sqrt().1, 0, "−a² has no root");
            }
        }
        assert_eq!(Fe::<N, M>::ONE.neg().sqrt().1, 0);
    }

    /// Every operation against arbitrary-precision arithmetic, on inputs
    /// built from limbs that sit at carry and borrow boundaries (random
    /// inputs almost never reach the rare carry chains), plus random ones.
    pub(crate) fn check_against_bigint<const N: usize, M: Modulus<N>>() {
        use num_bigint::BigUint;
        use rand::rngs::ChaCha20Rng;
        use rand::{Rng, RngExt, SeedableRng};

        let p = BigUint::from_bytes_be(&p_bytes::<N, M>());
        let from_big = |x: &BigUint| -> Fe<N, M> {
            let raw = (x % &p).to_bytes_be();
            let mut bytes = std::vec![0u8; 8 * N];
            bytes[8 * N - raw.len()..].copy_from_slice(&raw);
            let (fe, ok) = Fe::<N, M>::from_be_bytes(&bytes);
            assert_eq!(ok, u64::MAX);
            fe
        };
        let check = |got: Fe<N, M>, want: BigUint, what: &str| {
            let mut bytes = std::vec![0u8; 8 * N];
            got.write_be_bytes(&mut bytes);
            assert_eq!(BigUint::from_bytes_be(&bytes), want % &p, "{what}");
        };

        const EDGES: [u64; 12] = [
            0,
            1,
            2,
            0xffff_fffe,
            0xffff_ffff,
            0x1_0000_0000,
            0x1_0000_0001,
            0x7fff_ffff_ffff_ffff,
            0x8000_0000_0000_0000,
            0xffff_fffe_ffff_ffff,
            0xffff_ffff_ffff_fffe,
            u64::MAX,
        ];
        let mut rng = ChaCha20Rng::seed_from_u64(0xf1e1d + N as u64);
        let mut values: Vec<BigUint> = Vec::new();
        for k in 0..64u32 {
            values.push(&p - BigUint::from(k + 1)); // p − 1, p − 2, …
            values.push(BigUint::from(k));
            values.push(BigUint::from(1u8) << (k * (N as u32)));
        }
        for _ in 0..400 {
            let mut limbs = [0u64; N];
            for limb in &mut limbs {
                *limb = match rng.random_range(0..4) {
                    0 => rng.next_u64(),
                    1 => M::P[rng.random_range(0..N)],
                    _ => EDGES[rng.random_range(0..EDGES.len())],
                };
            }
            let mut bytes = std::vec![0u8; 8 * N];
            limbs_to_be(&limbs, &mut bytes);
            values.push(BigUint::from_bytes_be(&bytes));
        }

        for (i, a) in values.iter().enumerate() {
            let fa = from_big(a);
            let a = a % &p;
            check(fa.square(), &a * &a, "square");
            check(fa.neg(), &p - &a, "neg");
            if a != BigUint::from(0u8) {
                check(fa.invert(), a.modpow(&(&p - 2u8), &p), "invert");
            }
            assert_eq!(fa.is_odd(), u64::from(a.bit(0)), "is_odd");
            // Each value against a few others, including its neighbours.
            for j in [
                0,
                i / 2,
                (i + 1) % values.len(),
                rng.random_range(0..values.len()),
            ] {
                let fb = from_big(&values[j]);
                let b = &values[j] % &p;
                check(fa.add(&fb), &a + &b, "add");
                check(fa.sub(&fb), &a + &p - &b, "sub");
                check(fa.mul(&fb), &a * &b, "mul");
                assert_eq!(fa.ct_eq(&fb) == u64::MAX, a == b, "ct_eq");
            }
        }
        assert_eq!(Fe::<N, M>::ZERO.invert().is_zero(), u64::MAX);
    }

    /// p and above are refused; p − 1 round-trips.
    pub(crate) fn check_canonical_encoding<const N: usize, M: Modulus<N>>() {
        let p = p_bytes::<N, M>();
        assert_eq!(Fe::<N, M>::from_be_bytes(&p).1, 0);
        assert_eq!(Fe::<N, M>::from_be_bytes(&std::vec![0xff; 8 * N]).1, 0);
        let mut p_minus_1 = p.clone();
        *p_minus_1.last_mut().unwrap() -= 1;
        let (x, ok) = Fe::<N, M>::from_be_bytes(&p_minus_1);
        assert_eq!(ok, u64::MAX);
        let mut out = std::vec![0u8; 8 * N];
        x.write_be_bytes(&mut out);
        assert_eq!(out, p_minus_1);
        assert_eq!(x.add(&Fe::ONE).is_zero(), u64::MAX);
    }
}
