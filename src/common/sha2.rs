//! SHA-256 and the SHA-512 family (SHA-512, SHA-384, SHA-512/256) of FIPS
//! 180-4, with HMAC (RFC 2104) and MGF1 (RFC 8017) on top for SLH-DSA.
//!
//! The compression functions use only additions, rotations and bitwise
//! operations, with no branches or table lookups that depend on the data, so
//! they are constant-time for secret inputs. Lengths decide the control flow,
//! and they are public. Every state is wiped on drop.

use zeroize::Zeroize;

/// The SHA-256 round constants (FIPS 180-4 §4.2.2).
const K256: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

/// The SHA-512 round constants (FIPS 180-4 §4.2.3).
const K512: [u64; 80] = [
    0x428a2f98d728ae22,
    0x7137449123ef65cd,
    0xb5c0fbcfec4d3b2f,
    0xe9b5dba58189dbbc,
    0x3956c25bf348b538,
    0x59f111f1b605d019,
    0x923f82a4af194f9b,
    0xab1c5ed5da6d8118,
    0xd807aa98a3030242,
    0x12835b0145706fbe,
    0x243185be4ee4b28c,
    0x550c7dc3d5ffb4e2,
    0x72be5d74f27b896f,
    0x80deb1fe3b1696b1,
    0x9bdc06a725c71235,
    0xc19bf174cf692694,
    0xe49b69c19ef14ad2,
    0xefbe4786384f25e3,
    0x0fc19dc68b8cd5b5,
    0x240ca1cc77ac9c65,
    0x2de92c6f592b0275,
    0x4a7484aa6ea6e483,
    0x5cb0a9dcbd41fbd4,
    0x76f988da831153b5,
    0x983e5152ee66dfab,
    0xa831c66d2db43210,
    0xb00327c898fb213f,
    0xbf597fc7beef0ee4,
    0xc6e00bf33da88fc2,
    0xd5a79147930aa725,
    0x06ca6351e003826f,
    0x142929670a0e6e70,
    0x27b70a8546d22ffc,
    0x2e1b21385c26c926,
    0x4d2c6dfc5ac42aed,
    0x53380d139d95b3df,
    0x650a73548baf63de,
    0x766a0abb3c77b2a8,
    0x81c2c92e47edaee6,
    0x92722c851482353b,
    0xa2bfe8a14cf10364,
    0xa81a664bbc423001,
    0xc24b8b70d0f89791,
    0xc76c51a30654be30,
    0xd192e819d6ef5218,
    0xd69906245565a910,
    0xf40e35855771202a,
    0x106aa07032bbd1b8,
    0x19a4c116b8d2d0c8,
    0x1e376c085141ab53,
    0x2748774cdf8eeb99,
    0x34b0bcb5e19b48a8,
    0x391c0cb3c5c95a63,
    0x4ed8aa4ae3418acb,
    0x5b9cca4f7763e373,
    0x682e6ff3d6b2b8a3,
    0x748f82ee5defb2fc,
    0x78a5636f43172f60,
    0x84c87814a1f0ab72,
    0x8cc702081a6439ec,
    0x90befffa23631e28,
    0xa4506cebde82bde9,
    0xbef9a3f7b2c67915,
    0xc67178f2e372532b,
    0xca273eceea26619c,
    0xd186b8c721c0c207,
    0xeada7dd6cde0eb1e,
    0xf57d4f7fee6ed178,
    0x06f067aa72176fba,
    0x0a637dc5a2c898a6,
    0x113f9804bef90dae,
    0x1b710b35131c471b,
    0x28db77f523047d84,
    0x32caab7b40c72493,
    0x3c9ebe0a15c9bebc,
    0x431d67c49c100d4c,
    0x4cc5d4becb3e42b6,
    0x597f299cfc657e2a,
    0x5fcb6fab3ad6faec,
    0x6c44198c4a475817,
];

/// A Merkle–Damgård hash: SHA-256 or a member of the SHA-512 family.
pub trait Hash: Clone {
    /// Output size in bytes.
    const OUTPUT: usize;
    /// Block size in bytes.
    const BLOCK: usize;
    fn new() -> Self;
    fn update(&mut self, data: &[u8]);
    /// Write the first `out.len()` bytes of the digest (at most `OUTPUT`).
    fn finalize_into(self, out: &mut [u8]);
}

/// The block buffering shared by both word sizes.
macro_rules! md_hash {
    ([$($g:tt)*] $name:ty, $block:literal, $len:ty, $compress:ident) => {
        impl<$($g)*> $name {
            fn absorb(&mut self, mut data: &[u8]) {
                self.total = self.total.wrapping_add(data.len() as $len);
                if self.used > 0 {
                    let take = ($block - self.used).min(data.len());
                    self.buffer[self.used..self.used + take].copy_from_slice(&data[..take]);
                    self.used += take;
                    data = &data[take..];
                    if self.used < $block {
                        return;
                    }
                    $compress(&mut self.state, &self.buffer);
                    self.used = 0;
                }
                let (blocks, rest) = data.as_chunks::<$block>();
                for block in blocks {
                    $compress(&mut self.state, block);
                }
                self.buffer[..rest.len()].copy_from_slice(rest);
                self.used = rest.len();
            }

            /// Pad (FIPS 180-4 §5.1) in the buffer and run the last blocks.
            fn pad(&mut self) {
                const LEN: usize = core::mem::size_of::<$len>();
                let bit_len = self.total.wrapping_mul(8);
                let used = self.used;
                self.buffer[used] = 0x80;
                self.buffer[used + 1..].fill(0);
                if used + 1 > $block - LEN {
                    $compress(&mut self.state, &self.buffer);
                    self.buffer.fill(0);
                }
                self.buffer[$block - LEN..].copy_from_slice(&bit_len.to_be_bytes());
                $compress(&mut self.state, &self.buffer);
            }

            /// The first `out.len()` bytes of the state, big-endian.
            fn output(&self, out: &mut [u8]) {
                for (bytes, word) in out.chunks_mut(core::mem::size_of_val(&self.state[0])).zip(self.state) {
                    bytes.copy_from_slice(&word.to_be_bytes()[..bytes.len()]);
                }
            }
        }

        impl<$($g)*> Drop for $name {
            fn drop(&mut self) {
                self.state.zeroize();
                self.buffer.zeroize();
            }
        }
    };
}

/// The compression function (FIPS 180-4 §6.2.2 and §6.4.2). `sigma` gives
/// the rotations and shift of σ0 and σ1, `sum` the rotations of Σ0 and Σ1.
/// The rounds are unrolled by eight, renaming the working variables instead of
/// moving them.
macro_rules! compress {
    ($name:ident, $word:ty, $rounds:literal, $k:ident, [$s0a:literal, $s0b:literal, $s0c:literal, $s1a:literal, $s1b:literal, $s1c:literal], [$e0a:literal, $e0b:literal, $e0c:literal, $e1a:literal, $e1b:literal, $e1c:literal]) => {
        fn $name(state: &mut [$word; 8], block: &[u8; 16 * core::mem::size_of::<$word>()]) {
            const BYTES: usize = core::mem::size_of::<$word>();
            let mut w = [0 as $word; $rounds];
            for (w, bytes) in w.iter_mut().zip(block.as_chunks::<BYTES>().0) {
                *w = <$word>::from_be_bytes(*bytes);
            }
            for t in 16..$rounds {
                let (x, y) = (w[t - 15], w[t - 2]);
                let s0 = x.rotate_right($s0a) ^ x.rotate_right($s0b) ^ (x >> $s0c);
                let s1 = y.rotate_right($s1a) ^ y.rotate_right($s1b) ^ (y >> $s1c);
                w[t] = w[t - 16]
                    .wrapping_add(s0)
                    .wrapping_add(w[t - 7])
                    .wrapping_add(s1);
            }
            let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *state;
            macro_rules! round {
                ($a:ident, $b:ident, $c:ident, $d:ident, $e:ident, $f:ident, $g:ident, $h:ident, $t:expr) => {
                    let s1 = $e.rotate_right($e1a) ^ $e.rotate_right($e1b) ^ $e.rotate_right($e1c);
                    let ch = ($e & $f) ^ (!$e & $g);
                    let t1 = $h
                        .wrapping_add(s1)
                        .wrapping_add(ch)
                        .wrapping_add($k[$t])
                        .wrapping_add(w[$t]);
                    let s0 = $a.rotate_right($e0a) ^ $a.rotate_right($e0b) ^ $a.rotate_right($e0c);
                    let maj = ($a & $b) ^ ($a & $c) ^ ($b & $c);
                    $d = $d.wrapping_add(t1);
                    $h = t1.wrapping_add(s0.wrapping_add(maj));
                };
            }
            for t in (0..$rounds).step_by(8) {
                round!(a, b, c, d, e, f, g, h, t);
                round!(h, a, b, c, d, e, f, g, t + 1);
                round!(g, h, a, b, c, d, e, f, t + 2);
                round!(f, g, h, a, b, c, d, e, t + 3);
                round!(e, f, g, h, a, b, c, d, t + 4);
                round!(d, e, f, g, h, a, b, c, t + 5);
                round!(c, d, e, f, g, h, a, b, t + 6);
                round!(b, c, d, e, f, g, h, a, t + 7);
            }
            for (s, v) in state.iter_mut().zip([a, b, c, d, e, f, g, h]) {
                *s = s.wrapping_add(v);
            }
            w.zeroize();
        }
    };
}

/// SHA-256.
#[derive(Clone)]
pub struct Sha256 {
    state: [u32; 8],
    buffer: [u8; 64],
    used: usize,
    total: u64,
}

md_hash!([] Sha256, 64, u64, compress256);

compress!(
    compress256,
    u32,
    64,
    K256,
    [7, 18, 3, 17, 19, 10],
    [2, 13, 22, 6, 11, 25]
);

impl Hash for Sha256 {
    const OUTPUT: usize = 32;
    const BLOCK: usize = 64;

    fn new() -> Self {
        Self {
            state: [
                0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
                0x5be0cd19,
            ],
            buffer: [0; 64],
            used: 0,
            total: 0,
        }
    }

    fn update(&mut self, data: &[u8]) {
        self.absorb(data);
    }

    fn finalize_into(mut self, out: &mut [u8]) {
        assert!(out.len() <= Self::OUTPUT);
        self.pad();
        self.output(out);
    }
}

/// SHA-512 and the hashes that truncate it with their own initial values.
#[derive(Clone)]
pub struct Sha512Family<const OUT: usize> {
    state: [u64; 8],
    buffer: [u8; 128],
    used: usize,
    total: u128,
}

/// SHA-512.
pub type Sha512 = Sha512Family<64>;
/// SHA-384.
pub type Sha384 = Sha512Family<48>;
/// SHA-512/256.
pub type Sha512_256 = Sha512Family<32>;

md_hash!([const OUT: usize] Sha512Family<OUT>, 128, u128, compress512);

compress!(
    compress512,
    u64,
    80,
    K512,
    [1, 8, 7, 19, 61, 6],
    [28, 34, 39, 14, 18, 41]
);

impl<const OUT: usize> Hash for Sha512Family<OUT> {
    const OUTPUT: usize = OUT;
    const BLOCK: usize = 128;

    fn new() -> Self {
        // FIPS 180-4 §5.3.4 to §5.3.6.
        let state = match OUT {
            64 => [
                0x6a09e667f3bcc908,
                0xbb67ae8584caa73b,
                0x3c6ef372fe94f82b,
                0xa54ff53a5f1d36f1,
                0x510e527fade682d1,
                0x9b05688c2b3e6c1f,
                0x1f83d9abfb41bd6b,
                0x5be0cd19137e2179,
            ],
            48 => [
                0xcbbb9d5dc1059ed8,
                0x629a292a367cd507,
                0x9159015a3070dd17,
                0x152fecd8f70e5939,
                0x67332667ffc00b31,
                0x8eb44a8768581511,
                0xdb0c2e0d64f98fa7,
                0x47b5481dbefa4fa4,
            ],
            32 => [
                0x22312194fc2bf72c,
                0x9f555fa3c84c64c2,
                0x2393b86b6f53b151,
                0x963877195940eabd,
                0x96283ee2a88effe3,
                0xbe5e1e2553863992,
                0x2b0199fc2c85b8aa,
                0x0eb72ddc81c52ca2,
            ],
            _ => panic!("no SHA-512 variant with a {OUT}-byte output"),
        };
        Self {
            state,
            buffer: [0; 128],
            used: 0,
            total: 0,
        }
    }

    fn update(&mut self, data: &[u8]) {
        self.absorb(data);
    }

    fn finalize_into(mut self, out: &mut [u8]) {
        assert!(out.len() <= Self::OUTPUT);
        self.pad();
        self.output(out);
    }
}

/// The digest of the concatenated `parts`, as `OUTPUT` bytes.
pub fn digest<H: Hash>(parts: &[&[u8]]) -> alloc::vec::Vec<u8> {
    let mut h = H::new();
    parts.iter().for_each(|p| h.update(p));
    let mut out = alloc::vec![0u8; H::OUTPUT];
    h.finalize_into(&mut out);
    out
}

/// MGF1 (RFC 8017 Appendix B.2.1) of the concatenated `seed` parts, filling
/// `out`.
pub fn mgf1<H: Hash>(seed: &[&[u8]], out: &mut [u8]) {
    let mut h = H::new();
    seed.iter().for_each(|p| h.update(p));
    for (counter, block) in (0u32..).zip(out.chunks_mut(H::OUTPUT)) {
        let mut h = h.clone();
        h.update(&counter.to_be_bytes());
        h.finalize_into(block);
    }
}

/// HMAC (RFC 2104, FIPS 198-1), as `out.len()` bytes (at most `OUTPUT`).
/// A key longer than the block is hashed first, as RFC 2104 says.
pub fn hmac<H: Hash>(key: &[u8], message: &[&[u8]], out: &mut [u8]) {
    let mut pad = [0u8; 128];
    let pad = &mut pad[..H::BLOCK];
    if key.len() > H::BLOCK {
        let mut h = H::new();
        h.update(key);
        h.finalize_into(&mut pad[..H::OUTPUT]);
    } else {
        pad[..key.len()].copy_from_slice(key);
    }
    pad.iter_mut().for_each(|b| *b ^= 0x36);
    let mut inner = H::new();
    inner.update(pad);
    message.iter().for_each(|p| inner.update(p));
    let mut inner_hash = [0u8; 64];
    let inner_hash = &mut inner_hash[..H::OUTPUT];
    inner.finalize_into(inner_hash);
    pad.iter_mut().for_each(|b| *b ^= 0x36 ^ 0x5c);
    let mut outer = H::new();
    outer.update(pad);
    outer.update(inner_hash);
    outer.finalize_into(out);
    pad.zeroize();
    inner_hash.zeroize();
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(s: &str) -> alloc::vec::Vec<u8> {
        hex::decode(s).unwrap()
    }

    /// FIPS 180-4's "abc" and two-block examples.
    #[test]
    fn known_answers() {
        assert_eq!(
            digest::<Sha256>(&[b"abc"]),
            hex("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
        );
        assert_eq!(
            digest::<Sha256>(&[b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"]),
            hex("248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1")
        );
        assert_eq!(
            digest::<Sha512>(&[b"abc"]),
            hex("ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f")
        );
        assert_eq!(
            digest::<Sha384>(&[b"abc"]),
            hex("cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed8086072ba1e7cc2358baeca134c825a7")
        );
        assert_eq!(
            digest::<Sha512_256>(&[b"abc"]),
            hex("53048e2681941ef99b2e29b76b4c7dabe4c2d0c634fc6d46e0e2f13107e7af23")
        );
    }

    /// RFC 4231 test case 2 (a key shorter than the block).
    #[test]
    fn hmac_rfc4231() {
        let mut out = [0u8; 32];
        hmac::<Sha256>(b"Jefe", &[b"what do ya want ", b"for nothing?"], &mut out);
        assert_eq!(
            out.to_vec(),
            hex("5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843")
        );
        let mut out = [0u8; 64];
        hmac::<Sha512>(b"Jefe", &[b"what do ya want for nothing?"], &mut out);
        assert_eq!(
            out.to_vec(),
            hex("164b7a7bfcf819e2e395fbe73b56e0a387bd64222e831fd610270cd7ea2505549758bf75c05a994a6d034f65f8f0e6fdcaeab1a34d4a6b4b636e070a38bce737")
        );
    }

    /// Feeding the input in pieces of any size gives the same digest, around
    /// the block and length-field boundaries.
    #[test]
    fn chunking() {
        let data: alloc::vec::Vec<u8> = (0..400u32).map(|i| (i * 13 + 1) as u8).collect();
        for len in [
            0, 1, 55, 56, 63, 64, 65, 111, 112, 119, 120, 127, 128, 129, 255, 256, 400,
        ] {
            let whole = digest::<Sha256>(&[&data[..len]]);
            let whole512 = digest::<Sha512>(&[&data[..len]]);
            for step in [1, 5, 63, 64, 65, 127, 128, 129] {
                let mut h = Sha256::new();
                let mut h512 = Sha512::new();
                for piece in data[..len].chunks(step) {
                    h.update(piece);
                    h512.update(piece);
                }
                let mut out = [0u8; 32];
                h.finalize_into(&mut out);
                assert_eq!(out.to_vec(), whole, "len {len} step {step}");
                let mut out = [0u8; 64];
                h512.finalize_into(&mut out);
                assert_eq!(out.to_vec(), whole512, "len {len} step {step}");
            }
        }
    }
}
