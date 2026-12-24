//! Arithmetic modulo p = 2^384 − 2^128 − 2^96 + 2^32 − 1, the P-384 field
//! prime, and comparisons against the group order n.
//!
//! An element is six little-endian 64-bit limbs in Montgomery form (x·R mod p,
//! R = 2^384) and is always fully reduced, below p. Nothing here branches on,
//! or indexes memory by, the value of an element: carries and borrows are
//! turned into all-ones or all-zero masks, and selections are made with those
//! masks. Only the exponents of [`Fe::invert`] and [`Fe::sqrt`] steer control
//! flow, and they are public constants.

use core::hint::black_box;

/// The modulus p, least significant limb first.
pub(crate) const P: [u64; 6] = [
    0x0000_0000_ffff_ffff,
    0xffff_ffff_0000_0000,
    0xffff_ffff_ffff_fffe,
    0xffff_ffff_ffff_ffff,
    0xffff_ffff_ffff_ffff,
    0xffff_ffff_ffff_ffff,
];

/// The group order n, least significant limb first.
pub(crate) const N: [u64; 6] = [
    0xecec_196a_ccc5_2973,
    0x581a_0db2_48b0_a77a,
    0xc763_4d81_f437_2ddf,
    0xffff_ffff_ffff_ffff,
    0xffff_ffff_ffff_ffff,
    0xffff_ffff_ffff_ffff,
];

/// −p⁻¹ mod 2^64, the Montgomery reduction constant.
const P_INV: u64 = 0x0000_0001_0000_0001;

/// R² mod p: multiplying by it moves a value into Montgomery form.
const R2: Fe = Fe([
    0xffff_fffe_0000_0001,
    0x0000_0002_0000_0000,
    0xffff_fffe_0000_0000,
    0x0000_0002_0000_0000,
    0x0000_0000_0000_0001,
    0x0000_0000_0000_0000,
]);

/// p − 2, the exponent of Fermat inversion.
const P_MINUS_2: [u64; 6] = [
    0x0000_0000_ffff_fffd,
    0xffff_ffff_0000_0000,
    0xffff_ffff_ffff_fffe,
    0xffff_ffff_ffff_ffff,
    0xffff_ffff_ffff_ffff,
    0xffff_ffff_ffff_ffff,
];

/// (p + 1) / 4: since p ≡ 3 (mod 4), a^((p+1)/4) is a square root of a
/// whenever a has one.
const P_PLUS_1_DIV_4: [u64; 6] = [
    0x0000_0000_4000_0000,
    0xbfff_ffff_c000_0000,
    0xffff_ffff_ffff_ffff,
    0xffff_ffff_ffff_ffff,
    0xffff_ffff_ffff_ffff,
    0x3fff_ffff_ffff_ffff,
];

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

/// The borrow (0 or 1) of `a − b` over six limbs: 1 exactly when a < b.
#[inline(always)]
pub(crate) fn borrow_of_sub(a: &[u64; 6], b: &[u64; 6]) -> u64 {
    let mut borrow = 0;
    for i in 0..6 {
        (_, borrow) = sbb(a[i], b[i], borrow);
    }
    borrow
}

/// Big-endian bytes to little-endian limbs.
#[inline(always)]
pub(crate) fn limbs_from_be(bytes: &[u8; 48]) -> [u64; 6] {
    let mut limbs = [0u64; 6];
    for (i, limb) in limbs.iter_mut().enumerate() {
        let start = 48 - 8 * (i + 1);
        *limb = u64::from_be_bytes(
            bytes[start..start + 8]
                .try_into()
                .expect("an 8-byte window of a 48-byte array"),
        );
    }
    limbs
}

/// A field element, in Montgomery form and fully reduced.
#[derive(Clone, Copy)]
pub(crate) struct Fe(pub(crate) [u64; 6]);

impl Fe {
    pub(crate) const ZERO: Self = Self([0; 6]);
    /// 1 in Montgomery form: R mod p.
    pub(crate) const ONE: Self = Self([
        0xffff_ffff_0000_0001,
        0x0000_0000_ffff_ffff,
        0x0000_0000_0000_0001,
        0,
        0,
        0,
    ]);

    /// Subtract p from the 385-bit value `hi·2^384 + lo` if it is at least p.
    /// The value must be below 2p.
    #[inline(always)]
    fn reduce_once(lo: [u64; 6], hi: u64) -> Self {
        let mut reduced = [0u64; 6];
        let mut borrow = 0;
        for i in 0..6 {
            (reduced[i], borrow) = sbb(lo[i], P[i], borrow);
        }
        (_, borrow) = sbb(hi, 0, borrow);
        // A borrow means the value was below p: keep it as it was.
        let keep = mask_from_bit(borrow);
        for i in 0..6 {
            reduced[i] = (lo[i] & keep) | (reduced[i] & !keep);
        }
        Self(reduced)
    }

    pub(crate) fn add(&self, rhs: &Self) -> Self {
        let mut sum = [0u64; 6];
        let mut carry = 0;
        for i in 0..6 {
            (sum[i], carry) = adc(self.0[i], rhs.0[i], carry);
        }
        Self::reduce_once(sum, carry)
    }

    pub(crate) fn double(&self) -> Self {
        self.add(self)
    }

    pub(crate) fn sub(&self, rhs: &Self) -> Self {
        let mut diff = [0u64; 6];
        let mut borrow = 0;
        for i in 0..6 {
            (diff[i], borrow) = sbb(self.0[i], rhs.0[i], borrow);
        }
        // On a borrow the result wrapped around 2^384: add p back.
        let wrap = mask_from_bit(borrow);
        let mut carry = 0;
        for i in 0..6 {
            (diff[i], carry) = adc(diff[i], P[i] & wrap, carry);
        }
        Self(diff)
    }

    pub(crate) fn neg(&self) -> Self {
        Self::ZERO.sub(self)
    }

    /// Montgomery multiplication, a·b·R⁻¹ mod p, by coarsely integrated
    /// operand scanning (CIOS).
    pub(crate) fn mul(&self, rhs: &Self) -> Self {
        let (a, b) = (&self.0, &rhs.0);
        // t holds a running value below 2p, so t[6] is at most 1; t[7]
        // catches the carry of the multiply step before reduction shifts it
        // back down.
        let mut t = [0u64; 8];
        for i in 0..6 {
            let mut carry = 0;
            for j in 0..6 {
                (t[j], carry) = mac(t[j], a[j], b[i], carry);
            }
            (t[6], t[7]) = adc(t[6], carry, 0);

            // Add m·p, which makes t divisible by 2^64, and shift down a limb.
            let m = t[0].wrapping_mul(P_INV);
            let (_, mut carry) = mac(t[0], m, P[0], 0);
            for j in 1..6 {
                (t[j - 1], carry) = mac(t[j], m, P[j], carry);
            }
            (t[5], carry) = adc(t[6], carry, 0);
            t[6] = t[7] + carry;
        }
        Self::reduce_once([t[0], t[1], t[2], t[3], t[4], t[5]], t[6])
    }

    pub(crate) fn square(&self) -> Self {
        self.mul(self)
    }

    /// self^exp for a public exponent.
    fn pow_public(&self, exp: &[u64; 6]) -> Self {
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
        self.pow_public(&P_MINUS_2)
    }

    /// A square root and a mask that is all ones if it is one (self is a
    /// square), zero if not.
    pub(crate) fn sqrt(&self) -> (Self, u64) {
        let root = self.pow_public(&P_PLUS_1_DIV_4);
        let ok = root.square().ct_eq(self);
        (root, ok)
    }

    /// All ones if equal, zero if not.
    pub(crate) fn ct_eq(&self, rhs: &Self) -> u64 {
        let mut diff = 0;
        for i in 0..6 {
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
        let mut out = [0u64; 6];
        for i in 0..6 {
            out[i] = (a.0[i] & !mask) | (b.0[i] & mask);
        }
        Self(out)
    }

    /// Parse a big-endian encoding. The mask is all ones if it is canonical
    /// (below p), zero if not; a non-canonical input gives an unspecified
    /// element.
    pub(crate) fn from_be_bytes(bytes: &[u8; 48]) -> (Self, u64) {
        let limbs = limbs_from_be(bytes);
        let canonical = mask_from_bit(borrow_of_sub(&limbs, &P));
        (Self(limbs).mul(&R2), canonical)
    }

    /// The canonical big-endian encoding.
    pub(crate) fn to_be_bytes(self) -> [u8; 48] {
        // Montgomery reduction of the bare value divides out R.
        let plain = self.mul(&Self([1, 0, 0, 0, 0, 0]));
        let mut out = [0u8; 48];
        for (i, limb) in plain.0.iter().enumerate() {
            let start = 48 - 8 * (i + 1);
            out[start..start + 8].copy_from_slice(&limb.to_be_bytes());
        }
        out
    }

    /// The parity of the canonical value: 1 if odd.
    pub(crate) fn is_odd(&self) -> u64 {
        u64::from(self.to_be_bytes()[47] & 1)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn montgomery_constants() {
        // P_INV·p ≡ −1 (mod 2^64).
        assert_eq!(P[0].wrapping_mul(P_INV), u64::MAX);
        // ONE encodes 1 and R2 encodes R mod p.
        assert_eq!(Fe::ONE.to_be_bytes()[47], 1);
        assert_eq!(Fe::ONE.to_be_bytes()[..47], [0u8; 47]);
        assert_eq!(Fe::ONE.mul(&Fe::ONE).ct_eq(&Fe::ONE), u64::MAX);
    }

    #[test]
    fn inverse_and_square_root() {
        let mut x = Fe::ONE;
        for _ in 0..50 {
            x = x.add(&x.square()).add(&Fe::ONE);
            assert_eq!(x.mul(&x.invert()).ct_eq(&Fe::ONE), u64::MAX);
            let (root, ok) = x.square().sqrt();
            assert_eq!(ok, u64::MAX);
            assert_eq!(root.square().ct_eq(&x.square()), u64::MAX);
        }
        assert_eq!(Fe::ZERO.invert().is_zero(), u64::MAX);
        // −1 is not a square, as p ≡ 3 (mod 4).
        assert_eq!(Fe::ONE.neg().sqrt().1, 0);
    }

    /// Every operation against arbitrary-precision arithmetic, on inputs
    /// built from limbs that sit at carry and borrow boundaries (random
    /// inputs almost never reach the rare carry chains), plus random ones.
    #[test]
    fn agrees_with_bigint_arithmetic() {
        use num_bigint::BigUint;
        use rand::rngs::ChaCha20Rng;
        use rand::{Rng, RngExt, SeedableRng};

        let to_big = |bytes: &[u8; 48]| BigUint::from_bytes_be(bytes);
        let p = to_big(&{
            let mut out = [0u8; 48];
            for (i, limb) in P.iter().enumerate() {
                out[48 - 8 * (i + 1)..48 - 8 * i].copy_from_slice(&limb.to_be_bytes());
            }
            out
        });
        let from_big = |x: &BigUint| -> (Fe, [u8; 48]) {
            let raw = (x % &p).to_bytes_be();
            let mut bytes = [0u8; 48];
            bytes[48 - raw.len()..].copy_from_slice(&raw);
            let (fe, ok) = Fe::from_be_bytes(&bytes);
            assert_eq!(ok, u64::MAX);
            (fe, bytes)
        };
        let check = |got: Fe, want: BigUint, what: &str| {
            assert_eq!(to_big(&got.to_be_bytes()), want % &p, "{what}");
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
        let mut rng = ChaCha20Rng::seed_from_u64(0xf1e1d);
        let mut values: std::vec::Vec<BigUint> = std::vec::Vec::new();
        for k in 0..64u32 {
            values.push(&p - BigUint::from(k + 1)); // p − 1, p − 2, …
            values.push(BigUint::from(k));
            values.push(BigUint::from(1u8) << (6 * k));
        }
        for _ in 0..400 {
            let mut limbs = [0u64; 6];
            for limb in &mut limbs {
                *limb = match rng.random_range(0..4) {
                    0 => rng.next_u64(),
                    1 => P[rng.random_range(0..6)],
                    _ => EDGES[rng.random_range(0..EDGES.len())],
                };
            }
            let mut bytes = std::vec::Vec::new();
            for limb in limbs.iter().rev() {
                bytes.extend_from_slice(&limb.to_be_bytes());
            }
            values.push(BigUint::from_bytes_be(&bytes));
        }

        for (i, a) in values.iter().enumerate() {
            let (fa, _) = from_big(a);
            let a = a % &p;
            check(fa.square(), &a * &a, "square");
            check(fa.neg(), &p - &a, "neg");
            if a != BigUint::from(0u8) {
                check(fa.invert(), a.modpow(&(&p - 2u8), &p), "invert");
            }
            let (root, ok) = fa.square().sqrt();
            assert_eq!(ok, u64::MAX);
            check(root.square(), &a * &a, "sqrt");
            // Each value against a few others, including its neighbours.
            for j in [
                0,
                i / 2,
                (i + 1) % values.len(),
                rng.random_range(0..values.len()),
            ] {
                let (fb, _) = from_big(&values[j]);
                let b = &values[j] % &p;
                check(fa.add(&fb), &a + &b, "add");
                check(fa.sub(&fb), &a + &p - &b, "sub");
                check(fa.mul(&fb), &a * &b, "mul");
                assert_eq!(fa.ct_eq(&fb) == u64::MAX, a == b, "ct_eq");
            }
        }
    }

    #[test]
    fn canonical_encoding() {
        let mut p_bytes = [0u8; 48];
        for (i, limb) in P.iter().enumerate() {
            p_bytes[48 - 8 * (i + 1)..48 - 8 * i].copy_from_slice(&limb.to_be_bytes());
        }
        assert_eq!(Fe::from_be_bytes(&p_bytes).1, 0);
        let mut p_minus_1 = p_bytes;
        p_minus_1[47] -= 1;
        let (x, ok) = Fe::from_be_bytes(&p_minus_1);
        assert_eq!(ok, u64::MAX);
        assert_eq!(x.to_be_bytes(), p_minus_1);
        assert_eq!(x.add(&Fe::ONE).is_zero(), u64::MAX);
        assert_eq!(Fe::from_be_bytes(&[0xff; 48]).1, 0);
    }
}
