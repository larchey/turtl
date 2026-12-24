//! Points of a prime-order short Weierstrass curve y² = x³ − 3x + b, in
//! projective coordinates, and constant-time scalar multiplication. Generic
//! over the curve: P-256 and P-384 both have a = −3 and cofactor 1.
//!
//! Points are (X : Y : Z) with x = X/Z and y = Y/Z; the identity is
//! (0 : 1 : 0). Addition and doubling use the complete formulas of Renes,
//! Costello and Batina, "Complete addition formulas for prime order elliptic
//! curves" (EUROCRYPT 2016, eprint 2015/1060), Algorithms 4 and 6, which are
//! correct for every pair of inputs, the identity and equal points included.
//! So scalar multiplication needs no special cases, and no branch on secret
//! data.

use super::field::{mask_is_zero, Fe, SqrtModulus};
use crate::security::declassify::declassify;

/// The constants of a curve over a field of N limbs.
pub(crate) trait Curve<const N: usize>: Copy + 'static {
    /// The field.
    type F: SqrtModulus<N>;
    /// The coefficient b, in Montgomery form.
    const B: [u64; N];
    /// The base point G, in Montgomery form.
    const GX: [u64; N];
    const GY: [u64; N];
    /// The group order n, least significant limb first (not Montgomery).
    const ORDER: [u64; N];
}

type F<const N: usize, C> = Fe<N, <C as Curve<N>>::F>;

/// A point in projective coordinates.
pub(crate) struct Point<const N: usize, C: Curve<N>> {
    x: F<N, C>,
    y: F<N, C>,
    z: F<N, C>,
}

impl<const N: usize, C: Curve<N>> Clone for Point<N, C> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<const N: usize, C: Curve<N>> Copy for Point<N, C> {}

/// A point in affine coordinates; never the identity.
pub(crate) struct Affine<const N: usize, C: Curve<N>> {
    pub(crate) x: F<N, C>,
    pub(crate) y: F<N, C>,
}

impl<const N: usize, C: Curve<N>> Clone for Affine<N, C> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<const N: usize, C: Curve<N>> Copy for Affine<N, C> {}

impl<const N: usize, C: Curve<N>> Affine<N, C> {
    /// Whether (x, y) satisfies y² = x³ − 3x + b, as a mask.
    pub(crate) fn is_on_curve(&self) -> u64 {
        Self::rhs(&self.x).ct_eq(&self.y.square())
    }

    /// x³ − 3x + b.
    pub(crate) fn rhs(x: &F<N, C>) -> F<N, C> {
        let three_x = x.double().add(x);
        x.square()
            .mul(x)
            .sub(&three_x)
            .add(&Fe::from_montgomery(C::B))
    }

    pub(crate) fn wipe(&mut self) {
        self.x.wipe();
        self.y.wipe();
    }
}

impl<const N: usize, C: Curve<N>> Point<N, C> {
    pub(crate) const IDENTITY: Self = Self {
        x: Fe::ZERO,
        y: Fe::ONE,
        z: Fe::ZERO,
    };

    pub(crate) const GENERATOR: Self = Self {
        x: Fe::from_montgomery(C::GX),
        y: Fe::from_montgomery(C::GY),
        z: Fe::ONE,
    };

    pub(crate) fn from_affine(p: &Affine<N, C>) -> Self {
        Self {
            x: p.x,
            y: p.y,
            z: Fe::ONE,
        }
    }

    pub(crate) fn wipe(&mut self) {
        self.x.wipe();
        self.y.wipe();
        self.z.wipe();
    }

    /// The affine point, or None for the identity. Branches only on whether
    /// the result is the identity, which the caller learns anyway.
    pub(crate) fn to_affine(self) -> Option<Affine<N, C>> {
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
        let b = Fe::from_montgomery(C::B);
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
        let mut z3 = b.mul(&t2); // 19
        x3 = y3.sub(&z3); // 20
        z3 = x3.double(); // 21
        x3 = x3.add(&z3); // 22
        z3 = t1.sub(&x3); // 23
        x3 = t1.add(&x3); // 24
        y3 = b.mul(&y3); // 25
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
        let b = Fe::from_montgomery(C::B);
        let (x, y, z) = (&self.x, &self.y, &self.z);
        let mut t0 = x.square(); // 1
        let t1 = y.square(); // 2
        let mut t2 = z.square(); // 3
        let mut t3 = x.mul(y); // 4
        t3 = t3.double(); // 5
        let mut z3 = x.mul(z); // 6
        z3 = z3.double(); // 7
        let mut y3 = b.mul(&t2); // 8
        y3 = y3.sub(&z3); // 9
        let mut x3 = y3.double(); // 10
        y3 = x3.add(&y3); // 11
        x3 = t1.sub(&y3); // 12
        y3 = t1.add(&y3); // 13
        y3 = x3.mul(&y3); // 14
        x3 = x3.mul(&t3); // 15
        t3 = t2.double(); // 16
        t2 = t2.add(&t3); // 17
        z3 = b.mul(&z3); // 18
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

    /// scalar·self, for a big-endian scalar of 8N bytes, in constant time.
    ///
    /// A fixed 4-bit window: a table of 0·P to 15·P, then for each nibble of
    /// the scalar, most significant first, four doublings and the addition
    /// of the table entry. Each entry is picked by reading all sixteen
    /// under a mask, so neither memory access nor control flow depends on
    /// the scalar. The scalar need not be reduced modulo n.
    pub(crate) fn mul(&self, scalar: &[u8]) -> Self {
        assert_eq!(scalar.len(), 8 * N, "a field-sized scalar");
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
                entry.wipe();
            }
        }
        for entry in &mut table {
            entry.wipe();
        }
        acc
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::ecc::field::limbs_to_be;
    use std::vec::Vec;

    fn order_bytes<const N: usize, C: Curve<N>>() -> Vec<u8> {
        let mut out = std::vec![0u8; 8 * N];
        limbs_to_be(&C::ORDER, &mut out);
        out
    }

    fn small<const N: usize>(k: u8) -> Vec<u8> {
        let mut out = std::vec![0u8; 8 * N];
        out[8 * N - 1] = k;
        out
    }

    /// G is on the curve, n·G is the identity, (n − 1)·G is −G, doubling
    /// agrees with addition, and small multiples agree with repeated
    /// addition.
    pub(crate) fn check_group_law<const N: usize, C: Curve<N>>() {
        let g = Point::<N, C>::GENERATOR;
        let g_affine = g.to_affine().expect("not the identity");
        assert_eq!(g_affine.is_on_curve(), u64::MAX, "G is on the curve");

        assert!(
            g.mul(&order_bytes::<N, C>()).to_affine().is_none(),
            "n·G = O"
        );
        let mut n_minus_1 = order_bytes::<N, C>();
        *n_minus_1.last_mut().unwrap() -= 1;
        let minus_g = g.mul(&n_minus_1).to_affine().expect("not the identity");
        assert_eq!(minus_g.x.ct_eq(&g_affine.x), u64::MAX);
        assert_eq!(minus_g.y.ct_eq(&g_affine.y.neg()), u64::MAX);
        assert!(g.add(&Point::from_affine(&minus_g)).to_affine().is_none());

        let mut p = g;
        for _ in 0..20 {
            assert_eq!(p.double().ct_eq(&p.add(&p)), u64::MAX);
            p = p.double().add(&g);
        }
        let id = Point::<N, C>::IDENTITY;
        assert_eq!(id.double().ct_eq(&id), u64::MAX);
        assert_eq!(id.add(&id).ct_eq(&id), u64::MAX);
        assert_eq!(p.add(&id).ct_eq(&p), u64::MAX);

        let mut multiple = id;
        for k in 0..=40u8 {
            assert_eq!(g.mul(&small::<N>(k)).ct_eq(&multiple), u64::MAX, "{k}·G");
            multiple = multiple.add(&g);
        }
    }
}
