//! P-384 points in projective coordinates and constant-time scalar
//! multiplication.
//!
//! The curve is y² = x³ − 3x + b. Points are (X : Y : Z) with x = X/Z and
//! y = Y/Z; the identity is (0 : 1 : 0). Addition and doubling use the
//! complete formulas of Renes, Costello and Batina, "Complete addition
//! formulas for prime order elliptic curves" (EUROCRYPT 2016, eprint
//! 2015/1060), Algorithms 4 and 6, which are correct for every pair of
//! inputs, the identity and equal points included. So scalar multiplication
//! needs no special cases, and no branch on secret data.

use super::field::{mask_is_zero, Fe};
use crate::security::declassify::declassify;
use zeroize::Zeroize;

/// The curve coefficient b, in Montgomery form.
const B: Fe = Fe([
    0x0811_8871_9d41_2dcc,
    0xf729_add8_7a4c_32ec,
    0x77f2_209b_1920_022e,
    0xe337_4bee_9493_8ae2,
    0xb62b_21f4_1f02_2094,
    0xcd08_114b_604f_bff9,
]);

/// The base point G, in Montgomery form.
const GX: Fe = Fe([
    0x3dd0_7566_49c0_b528,
    0x20e3_78e2_a0d6_ce38,
    0x879c_3afc_541b_4d6e,
    0x6454_8684_59a3_0eff,
    0x812f_f723_614e_de2b,
    0x4d3a_adc2_299e_1513,
]);
const GY: Fe = Fe([
    0x2304_3dad_4b03_a4fe,
    0xa1bf_a8bf_7bb4_a9ac,
    0x8bad_e756_2e83_b050,
    0xc6c3_5219_68f4_ffd9,
    0xdd80_0226_3969_a840,
    0x2b78_abc2_5a15_c5e9,
]);

/// A point in projective coordinates.
#[derive(Clone, Copy)]
pub(crate) struct Point {
    x: Fe,
    y: Fe,
    z: Fe,
}

/// A point in affine coordinates; never the identity.
#[derive(Clone, Copy)]
pub(crate) struct Affine {
    pub(crate) x: Fe,
    pub(crate) y: Fe,
}

impl Affine {
    /// Whether (x, y) satisfies y² = x³ − 3x + b, as a mask.
    pub(crate) fn is_on_curve(&self) -> u64 {
        Self::rhs(&self.x).ct_eq(&self.y.square())
    }

    /// x³ − 3x + b.
    pub(crate) fn rhs(x: &Fe) -> Fe {
        let three_x = x.double().add(x);
        x.square().mul(x).sub(&three_x).add(&B)
    }
}

impl Zeroize for Point {
    fn zeroize(&mut self) {
        self.x.0.zeroize();
        self.y.0.zeroize();
        self.z.0.zeroize();
    }
}

impl Point {
    pub(crate) const IDENTITY: Self = Self {
        x: Fe::ZERO,
        y: Fe::ONE,
        z: Fe::ZERO,
    };

    pub(crate) const GENERATOR: Self = Self {
        x: GX,
        y: GY,
        z: Fe::ONE,
    };

    pub(crate) fn from_affine(p: &Affine) -> Self {
        Self {
            x: p.x,
            y: p.y,
            z: Fe::ONE,
        }
    }

    /// The affine point, or None for the identity. Branches only on whether
    /// the result is the identity, which the caller learns anyway.
    pub(crate) fn to_affine(self) -> Option<Affine> {
        let z_inv = self.z.invert();
        let affine = Affine {
            x: self.x.mul(&z_inv),
            y: self.y.mul(&z_inv),
        };
        if declassify(self.z.is_zero()) == 0 {
            Some(affine)
        } else {
            None
        }
    }

    /// Complete addition, Renes–Costello–Batina Algorithm 4 (a = −3).
    pub(crate) fn add(&self, rhs: &Self) -> Self {
        let (x1, y1, z1) = (&self.x, &self.y, &self.z);
        let (x2, y2, z2) = (&rhs.x, &rhs.y, &rhs.z);
        let mut t0 = x1.mul(x2); // 1
        let mut t1 = y1.mul(y2); // 2
        let mut t2 = z1.mul(z2); // 3
        let mut t3 = x1.add(y1); // 4
        let mut t4 = x2.add(y2); // 5
        t3 = t3.mul(&t4); // 6
        t4 = t0.add(&t1); // 7
        t3 = t3.sub(&t4); // 8
        t4 = y1.add(z1); // 9
        let mut x3 = y2.add(z2); // 10
        t4 = t4.mul(&x3); // 11
        x3 = t1.add(&t2); // 12
        t4 = t4.sub(&x3); // 13
        x3 = x1.add(z1); // 14
        let mut y3 = x2.add(z2); // 15
        x3 = x3.mul(&y3); // 16
        y3 = t0.add(&t2); // 17
        y3 = x3.sub(&y3); // 18
        let mut z3 = B.mul(&t2); // 19
        x3 = y3.sub(&z3); // 20
        z3 = x3.double(); // 21
        x3 = x3.add(&z3); // 22
        z3 = t1.sub(&x3); // 23
        x3 = t1.add(&x3); // 24
        y3 = B.mul(&y3); // 25
        t1 = t2.double(); // 26
        t2 = t1.add(&t2); // 27
        y3 = y3.sub(&t2); // 28
        y3 = y3.sub(&t0); // 29
        t1 = y3.double(); // 30
        y3 = t1.add(&y3); // 31
        t1 = t0.double(); // 32
        t0 = t1.add(&t0); // 33
        t0 = t0.sub(&t2); // 34
        t1 = t4.mul(&y3); // 35
        t2 = t0.mul(&y3); // 36
        y3 = x3.mul(&z3); // 37
        y3 = y3.add(&t2); // 38
        x3 = t3.mul(&x3); // 39
        x3 = x3.sub(&t1); // 40
        z3 = t4.mul(&z3); // 41
        t1 = t3.mul(&t0); // 42
        z3 = z3.add(&t1); // 43
        Self {
            x: x3,
            y: y3,
            z: z3,
        }
    }

    /// Exception-free doubling, Renes–Costello–Batina Algorithm 6 (a = −3).
    pub(crate) fn double(&self) -> Self {
        let (x, y, z) = (&self.x, &self.y, &self.z);
        let mut t0 = x.square(); // 1
        let t1 = y.square(); // 2
        let mut t2 = z.square(); // 3
        let mut t3 = x.mul(y); // 4
        t3 = t3.double(); // 5
        let mut z3 = x.mul(z); // 6
        z3 = z3.double(); // 7
        let mut y3 = B.mul(&t2); // 8
        y3 = y3.sub(&z3); // 9
        let mut x3 = y3.double(); // 10
        y3 = x3.add(&y3); // 11
        x3 = t1.sub(&y3); // 12
        y3 = t1.add(&y3); // 13
        y3 = x3.mul(&y3); // 14
        x3 = x3.mul(&t3); // 15
        t3 = t2.double(); // 16
        t2 = t2.add(&t3); // 17
        z3 = B.mul(&z3); // 18
        z3 = z3.sub(&t2); // 19
        z3 = z3.sub(&t0); // 20
        t3 = z3.double(); // 21
        z3 = z3.add(&t3); // 22
        t3 = t0.double(); // 23
        t0 = t3.add(&t0); // 24
        t0 = t0.sub(&t2); // 25
        t0 = t0.mul(&z3); // 26
        y3 = y3.add(&t0); // 27
        t0 = y.mul(z); // 28
        t0 = t0.double(); // 29
        z3 = t0.mul(&z3); // 30
        x3 = x3.sub(&z3); // 31
        z3 = t0.mul(&t1); // 32
        z3 = z3.double(); // 33
        z3 = z3.double(); // 34
        Self {
            x: x3,
            y: y3,
            z: z3,
        }
    }

    /// `b` where the mask is all ones, `a` where it is zero.
    fn select(a: &Self, b: &Self, mask: u64) -> Self {
        Self {
            x: Fe::select(&a.x, &b.x, mask),
            y: Fe::select(&a.y, &b.y, mask),
            z: Fe::select(&a.z, &b.z, mask),
        }
    }

    /// Whether two points are equal, as a mask: X1·Z2 = X2·Z1 and
    /// Y1·Z2 = Y2·Z1.
    #[cfg(test)]
    pub(crate) fn ct_eq(&self, rhs: &Self) -> u64 {
        self.x.mul(&rhs.z).ct_eq(&rhs.x.mul(&self.z))
            & self.y.mul(&rhs.z).ct_eq(&rhs.y.mul(&self.z))
    }

    /// scalar·self, for a 384-bit big-endian scalar, in constant time.
    ///
    /// A fixed 4-bit window: a table of 0·P to 15·P, then for each nibble of
    /// the scalar, most significant first, four doublings and the addition
    /// of the table entry. Each entry is picked by reading all sixteen
    /// under a mask, so neither memory access nor control flow depends on
    /// the scalar. The scalar need not be reduced modulo n.
    pub(crate) fn mul(&self, scalar: &[u8; 48]) -> Self {
        let mut table = [Self::IDENTITY; 16];
        for i in 1..16 {
            table[i] = table[i - 1].add(self);
        }
        let mut acc = Self::IDENTITY;
        for byte in scalar {
            for nibble in [byte >> 4, byte & 0x0f] {
                for _ in 0..4 {
                    acc = acc.double();
                }
                let mut entry = Self::IDENTITY;
                for (i, candidate) in table.iter().enumerate() {
                    let hit = mask_is_zero(u64::from(nibble ^ i as u8));
                    entry = Self::select(&entry, candidate, hit);
                }
                acc = acc.add(&entry);
                entry.zeroize();
            }
        }
        table.zeroize();
        acc
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::p384::field::N;

    fn n_bytes() -> [u8; 48] {
        let mut out = [0u8; 48];
        for (i, limb) in N.iter().enumerate() {
            out[48 - 8 * (i + 1)..48 - 8 * i].copy_from_slice(&limb.to_be_bytes());
        }
        out
    }

    #[test]
    fn generator_is_on_the_curve() {
        assert_eq!(
            Affine { x: GX, y: GY }.is_on_curve(),
            u64::MAX,
            "G must satisfy the curve equation"
        );
    }

    #[test]
    fn doubling_matches_addition() {
        let mut p = Point::GENERATOR;
        for _ in 0..20 {
            assert_eq!(p.double().ct_eq(&p.add(&p)), u64::MAX);
            p = p.double().add(&Point::GENERATOR);
        }
        let id = Point::IDENTITY;
        assert_eq!(id.double().ct_eq(&id), u64::MAX);
        assert_eq!(id.add(&id).ct_eq(&id), u64::MAX);
        assert_eq!(p.add(&id).ct_eq(&p), u64::MAX);
    }

    #[test]
    fn order_of_the_generator() {
        let g = Point::GENERATOR;
        assert!(g.mul(&n_bytes()).to_affine().is_none(), "n·G = O");
        let mut n_minus_1 = n_bytes();
        n_minus_1[47] -= 1;
        let minus_g = g.mul(&n_minus_1).to_affine().expect("not the identity");
        let g_affine = g.to_affine().expect("not the identity");
        assert_eq!(minus_g.x.ct_eq(&g_affine.x), u64::MAX);
        assert_eq!(minus_g.y.ct_eq(&g_affine.y.neg()), u64::MAX);
        // P + (−P) = O through the complete formula.
        assert!(g.add(&Point::from_affine(&minus_g)).to_affine().is_none());
    }

    #[test]
    fn scalar_multiplication_is_linear() {
        let mut one = [0u8; 48];
        one[47] = 1;
        let mut two = [0u8; 48];
        two[47] = 2;
        let mut three = [0u8; 48];
        three[47] = 3;
        let g = Point::GENERATOR;
        assert_eq!(g.mul(&one).ct_eq(&g), u64::MAX);
        assert_eq!(g.mul(&two).ct_eq(&g.double()), u64::MAX);
        assert_eq!(g.mul(&three).ct_eq(&g.double().add(&g)), u64::MAX);
        assert!(g.mul(&[0u8; 48]).to_affine().is_none());
    }
}
