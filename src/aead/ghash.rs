//! GHASH (NIST SP 800-38D Section 6.4), in constant time.
//!
//! Multiplication in GF(2^128) is done with ordinary integer multiplication
//! on words with "holes": each operand is split into four words that keep
//! every fourth bit, so the carries of an integer product land in the holes
//! and are masked away (the method of BearSSL's `ghash_ctmul64`). There are no
//! tables and no branches on the hash key or the data. It relies on 64-bit
//! multiplication taking the same time whatever its operands are, which holds
//! on the CPUs turtl targets.

use zeroize::Zeroize;

/// The low 64 bits of the carry-less product of `x` and `y`.
fn bmul64(x: u64, y: u64) -> u64 {
    const M0: u64 = 0x1111_1111_1111_1111;
    const M1: u64 = 0x2222_2222_2222_2222;
    const M2: u64 = 0x4444_4444_4444_4444;
    const M3: u64 = 0x8888_8888_8888_8888;
    let (x0, x1, x2, x3) = (x & M0, x & M1, x & M2, x & M3);
    let (y0, y1, y2, y3) = (y & M0, y & M1, y & M2, y & M3);
    let m = u64::wrapping_mul;
    let z0 = m(x0, y0) ^ m(x1, y3) ^ m(x2, y2) ^ m(x3, y1);
    let z1 = m(x0, y1) ^ m(x1, y0) ^ m(x2, y3) ^ m(x3, y2);
    let z2 = m(x0, y2) ^ m(x1, y1) ^ m(x2, y0) ^ m(x3, y3);
    let z3 = m(x0, y3) ^ m(x1, y2) ^ m(x2, y1) ^ m(x3, y0);
    (z0 & M0) | (z1 & M1) | (z2 & M2) | (z3 & M3)
}

/// GHASH under the hash key `H`, fed whole blocks.
#[derive(Clone)]
pub(super) struct Ghash {
    /// `H`, as two words, with their bit reversals and XORs for Karatsuba.
    h: [u64; 6],
    /// The running value `Y`, high word first.
    y: [u64; 2],
}

impl Drop for Ghash {
    fn drop(&mut self) {
        self.h.zeroize();
        self.y.zeroize();
    }
}

impl Ghash {
    pub(super) fn new(h: &[u8; 16]) -> Self {
        let h1 = u64::from_be_bytes(h[..8].try_into().unwrap());
        let h0 = u64::from_be_bytes(h[8..].try_into().unwrap());
        let (h0r, h1r) = (h0.reverse_bits(), h1.reverse_bits());
        Self {
            h: [h0, h1, h0 ^ h1, h0r, h1r, h0r ^ h1r],
            y: [0; 2],
        }
    }

    /// `Y = (Y xor X) * H`.
    pub(super) fn block(&mut self, x: &[u8; 16]) {
        let [h0, h1, h2, h0r, h1r, h2r] = self.h;
        let y1 = self.y[0] ^ u64::from_be_bytes(x[..8].try_into().unwrap());
        let y0 = self.y[1] ^ u64::from_be_bytes(x[8..].try_into().unwrap());
        let (y0r, y1r) = (y0.reverse_bits(), y1.reverse_bits());
        let (y2, y2r) = (y0 ^ y1, y0r ^ y1r);

        // The 256-bit carry-less product by Karatsuba; the bit-reversed
        // products give the high halves.
        let z0 = bmul64(y0, h0);
        let z1 = bmul64(y1, h1);
        let mut z2 = bmul64(y2, h2);
        let mut z0h = bmul64(y0r, h0r);
        let mut z1h = bmul64(y1r, h1r);
        let mut z2h = bmul64(y2r, h2r);
        z2 ^= z0 ^ z1;
        z2h ^= z0h ^ z1h;
        z0h = z0h.reverse_bits() >> 1;
        z1h = z1h.reverse_bits() >> 1;
        z2h = z2h.reverse_bits() >> 1;

        // GCM's bit order is reflected: shift left by one, then reduce
        // modulo x^128 + x^7 + x^2 + x + 1.
        let (mut v0, mut v1, mut v2, mut v3) = (z0, z0h ^ z2, z1 ^ z2h, z1h);
        v3 = (v3 << 1) | (v2 >> 63);
        v2 = (v2 << 1) | (v1 >> 63);
        v1 = (v1 << 1) | (v0 >> 63);
        v0 <<= 1;
        v2 ^= v0 ^ (v0 >> 1) ^ (v0 >> 2) ^ (v0 >> 7);
        v1 ^= (v0 << 63) ^ (v0 << 62) ^ (v0 << 57);
        v3 ^= v1 ^ (v1 >> 1) ^ (v1 >> 2) ^ (v1 >> 7);
        v2 ^= (v1 << 63) ^ (v1 << 62) ^ (v1 << 57);
        self.y = [v3, v2];
    }

    /// Feeds `data`, the last block padded with zeros.
    pub(super) fn update_padded(&mut self, data: &[u8]) {
        let (blocks, rest) = data.as_chunks::<16>();
        for block in blocks {
            self.block(block);
        }
        if !rest.is_empty() {
            let mut last = [0u8; 16];
            last[..rest.len()].copy_from_slice(rest);
            self.block(&last);
            last.zeroize();
        }
    }

    pub(super) fn finish(self) -> [u8; 16] {
        let mut out = [0u8; 16];
        out[..8].copy_from_slice(&self.y[0].to_be_bytes());
        out[8..].copy_from_slice(&self.y[1].to_be_bytes());
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Multiplication in GCM's field straight from SP 800-38D Algorithm 1, one
    /// bit at a time.
    fn reference_mul(x: u128, y: u128) -> u128 {
        const R: u128 = 0xe1 << 120;
        let (mut z, mut v) = (0u128, y);
        for i in 0..128 {
            if (x >> (127 - i)) & 1 == 1 {
                z ^= v;
            }
            v = if v & 1 == 1 { (v >> 1) ^ R } else { v >> 1 };
        }
        z
    }

    #[test]
    fn matches_the_bitwise_definition() {
        let mut state = 0x0123_4567_89ab_cdef_fedc_ba98_7654_3210u128;
        let mut next = || {
            // A fixed xorshift sequence: varied operands, no RNG needed.
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        let edges = [(0, 0), (1, 1 << 127), (u128::MAX, u128::MAX), (1 << 127, 1)];
        let random: [(u128, u128); 200] = core::array::from_fn(|_| (next(), next()));
        for (h, x) in edges.into_iter().chain(random) {
            let mut g = Ghash::new(&h.to_be_bytes());
            g.block(&x.to_be_bytes());
            assert_eq!(
                u128::from_be_bytes(g.finish()),
                reference_mul(x, h),
                "{h:032x} * {x:032x}"
            );
        }
    }

    /// SP 800-38D Algorithm 2 over two blocks: `((X1 * H) ^ X2) * H`.
    #[test]
    fn chains_blocks() {
        let (h, x1, x2) = (
            0x66e9_4bd4_ef8a_2c3b_884c_fa59_ca34_2b2eu128,
            7u128 << 90,
            3u128,
        );
        let mut g = Ghash::new(&h.to_be_bytes());
        g.update_padded(&[x1.to_be_bytes(), x2.to_be_bytes()].concat());
        let expected = reference_mul(reference_mul(x1, h) ^ x2, h);
        assert_eq!(u128::from_be_bytes(g.finish()), expected);
    }
}
