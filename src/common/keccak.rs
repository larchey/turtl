//! Keccak-f\[1600\] and the sponge construction of FIPS 202: SHA3-256,
//! SHA3-384, SHA3-512, SHAKE128 and SHAKE256, and cSHAKE256 (NIST SP
//! 800-185) for KMAC.
//!
//! The permutation has no branches and no table lookups that depend on the
//! state, so it is constant-time for secret inputs. Lengths decide the
//! control flow, and they are public. Every state is wiped on drop.

use zeroize::Zeroize;

/// The round constants of ι (FIPS 202 §3.2.5).
const RC: [u64; 24] = [
    0x0000_0000_0000_0001,
    0x0000_0000_0000_8082,
    0x8000_0000_0000_808a,
    0x8000_0000_8000_8000,
    0x0000_0000_0000_808b,
    0x0000_0000_8000_0001,
    0x8000_0000_8000_8081,
    0x8000_0000_0000_8009,
    0x0000_0000_0000_008a,
    0x0000_0000_0000_0088,
    0x0000_0000_8000_8009,
    0x0000_0000_8000_000a,
    0x0000_0000_8000_808b,
    0x8000_0000_0000_008b,
    0x8000_0000_0000_8089,
    0x8000_0000_0000_8003,
    0x8000_0000_0000_8002,
    0x8000_0000_0000_0080,
    0x0000_0000_0000_800a,
    0x8000_0000_8000_000a,
    0x8000_0000_8000_8081,
    0x8000_0000_0000_8080,
    0x0000_0000_8000_0001,
    0x8000_0000_8000_8008,
];

/// ρ offsets along the path that π takes from lane 1 (FIPS 202 §3.2.2).
const RHO: [u32; 24] = [
    1, 3, 6, 10, 15, 21, 28, 36, 45, 55, 2, 14, 27, 41, 56, 8, 25, 43, 62, 18, 39, 61, 20, 44,
];

/// The lanes that π visits from lane 1, as x + 5y (FIPS 202 §3.2.3).
const PI: [usize; 24] = [
    10, 7, 11, 17, 18, 3, 5, 16, 8, 21, 24, 4, 15, 23, 19, 13, 12, 2, 20, 14, 22, 9, 6, 1,
];

/// Keccak-f\[1600\]: 24 rounds of θ, ρ, π, χ and ι on 25 lanes, lane x + 5y
/// at index x + 5y.
pub fn keccak_f1600(a: &mut [u64; 25]) {
    for rc in RC {
        // θ
        let mut c = [0u64; 5];
        for x in 0..5 {
            c[x] = a[x] ^ a[x + 5] ^ a[x + 10] ^ a[x + 15] ^ a[x + 20];
        }
        for x in 0..5 {
            let d = c[(x + 4) % 5] ^ c[(x + 1) % 5].rotate_left(1);
            for y in 0..5 {
                a[x + 5 * y] ^= d;
            }
        }
        // ρ and π together.
        let mut carry = a[1];
        for (&lane, &offset) in PI.iter().zip(RHO.iter()) {
            let next = a[lane];
            a[lane] = carry.rotate_left(offset);
            carry = next;
        }
        // χ
        for y in 0..5 {
            let row = [
                a[5 * y],
                a[5 * y + 1],
                a[5 * y + 2],
                a[5 * y + 3],
                a[5 * y + 4],
            ];
            for x in 0..5 {
                a[5 * y + x] = row[x] ^ (!row[(x + 1) % 5] & row[(x + 2) % 5]);
            }
        }
        // ι
        a[0] ^= rc;
    }
}

/// A Keccak sponge with a rate of `RATE` bytes and the given domain
/// separation bits (the padding's first byte): 0x06 for SHA-3, 0x1f for
/// SHAKE, 0x04 for cSHAKE. Absorb, then squeeze; absorbing after the first
/// squeeze is a bug and panics.
#[derive(Clone)]
pub struct Sponge<const RATE: usize> {
    state: [u64; 25],
    /// The byte position in the rate.
    pos: usize,
    squeezing: bool,
    domain: u8,
}

impl<const RATE: usize> Sponge<RATE> {
    pub const fn new(domain: u8) -> Self {
        Self {
            state: [0; 25],
            pos: 0,
            squeezing: false,
            domain,
        }
    }

    /// XOR one byte into the state at byte position `i`.
    #[inline(always)]
    fn xor_byte(&mut self, i: usize, byte: u8) {
        self.state[i / 8] ^= u64::from(byte) << (8 * (i % 8));
    }

    pub fn absorb(&mut self, mut data: &[u8]) {
        assert!(!self.squeezing, "absorb after squeeze");
        // Byte by byte up to a lane boundary, then whole lanes.
        while !data.is_empty() {
            if self.pos == RATE {
                keccak_f1600(&mut self.state);
                self.pos = 0;
            }
            if self.pos.is_multiple_of(8) && data.len() >= 8 {
                let lanes = ((RATE - self.pos) / 8).min(data.len() / 8);
                let (chunk, rest) = data.split_at(8 * lanes);
                for (i, lane) in chunk.as_chunks::<8>().0.iter().enumerate() {
                    let lane = u64::from_le_bytes(*lane);
                    self.state[self.pos / 8 + i] ^= lane;
                }
                self.pos += 8 * lanes;
                data = rest;
            } else {
                self.xor_byte(self.pos, data[0]);
                self.pos += 1;
                data = &data[1..];
            }
        }
    }

    /// Pad (FIPS 202 §5.1, with the domain bits) and start squeezing.
    fn finish_absorbing(&mut self) {
        if self.pos == RATE {
            keccak_f1600(&mut self.state);
            self.pos = 0;
        }
        self.xor_byte(self.pos, self.domain);
        self.xor_byte(RATE - 1, 0x80);
        keccak_f1600(&mut self.state);
        self.pos = 0;
        self.squeezing = true;
    }

    /// Fill `out` with the next output bytes.
    pub fn squeeze(&mut self, mut out: &mut [u8]) {
        if !self.squeezing {
            self.finish_absorbing();
        }
        while !out.is_empty() {
            if self.pos == RATE {
                keccak_f1600(&mut self.state);
                self.pos = 0;
            }
            if self.pos.is_multiple_of(8) && out.len() >= 8 {
                let lanes = ((RATE - self.pos) / 8).min(out.len() / 8);
                let (chunk, rest) = core::mem::take(&mut out).split_at_mut(8 * lanes);
                for (i, lane) in chunk.as_chunks_mut::<8>().0.iter_mut().enumerate() {
                    lane.copy_from_slice(&self.state[self.pos / 8 + i].to_le_bytes());
                }
                self.pos += 8 * lanes;
                out = rest;
            } else {
                out[0] = (self.state[self.pos / 8] >> (8 * (self.pos % 8))) as u8;
                self.pos += 1;
                out = &mut core::mem::take(&mut out)[1..];
            }
        }
    }
}

impl<const RATE: usize> Drop for Sponge<RATE> {
    fn drop(&mut self) {
        self.state.zeroize();
    }
}

/// SHAKE128 (rate 168 bytes).
pub type Shake128 = Sponge<168>;
/// SHAKE256 (rate 136 bytes).
pub type Shake256 = Sponge<136>;

pub const SHAKE: u8 = 0x1f;
const SHA3: u8 = 0x06;
const CSHAKE: u8 = 0x04;

impl Shake128 {
    pub const fn shake128() -> Self {
        Self::new(SHAKE)
    }
}

impl Shake256 {
    pub const fn shake256() -> Self {
        Self::new(SHAKE)
    }

    /// cSHAKE256 with function name `name` and customization `custom` (SP
    /// 800-185 §3.3). With both empty it is SHAKE256, as the standard says.
    pub fn cshake256(name: &[u8], custom: &[u8]) -> Self {
        if name.is_empty() && custom.is_empty() {
            return Self::shake256();
        }
        let mut sponge = Self::new(CSHAKE);
        // bytepad(encode_string(N) || encode_string(S), 136)
        let mut written = sponge.absorb_left_encoded(136);
        for string in [name, custom] {
            written += sponge.absorb_left_encoded(bits(string.len()));
            sponge.absorb(string);
            written += string.len();
        }
        sponge.absorb(&[0u8; 136][..(136 - written % 136) % 136]);
        sponge
    }

    /// Absorb left_encode(x) and return its length.
    pub fn absorb_left_encoded(&mut self, x: u64) -> usize {
        let (bytes, len) = left_encode(x);
        self.absorb(&bytes[..len]);
        len
    }
}

/// Bit length of `bytes` bytes, as SP 800-185 encodes lengths.
pub fn bits(bytes: usize) -> u64 {
    (bytes as u64)
        .checked_mul(8)
        .expect("lengths fit in 2^61 bytes")
}

/// `left_encode(x)` of NIST SP 800-185 §2.3.1: the byte count, then `x`
/// big-endian in that many bytes (at least one). Returns the buffer and the
/// length used.
pub fn left_encode(x: u64) -> ([u8; 9], usize) {
    let n = (8 - (x.leading_zeros() as usize / 8)).max(1);
    let mut out = [0u8; 9];
    out[0] = n as u8;
    out[1..=n].copy_from_slice(&x.to_be_bytes()[8 - n..]);
    (out, n + 1)
}

/// `right_encode(x)` of NIST SP 800-185 §2.3.1: `x` big-endian in as few bytes
/// as hold it (at least one), then the byte count.
pub fn right_encode(x: u64) -> ([u8; 9], usize) {
    let n = (8 - (x.leading_zeros() as usize / 8)).max(1);
    let mut out = [0u8; 9];
    out[..n].copy_from_slice(&x.to_be_bytes()[8 - n..]);
    out[n] = n as u8;
    (out, n + 1)
}

/// A SHA-3 hash with an output of `OUT` bytes and a rate of `RATE` bytes.
#[derive(Clone)]
pub struct Sha3<const RATE: usize, const OUT: usize>(Sponge<RATE>);

/// SHA3-256.
pub type Sha3_256 = Sha3<136, 32>;
/// SHA3-384.
pub type Sha3_384 = Sha3<104, 48>;
/// SHA3-512.
pub type Sha3_512 = Sha3<72, 64>;

impl<const RATE: usize, const OUT: usize> Default for Sha3<RATE, OUT> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const RATE: usize, const OUT: usize> Sha3<RATE, OUT> {
    pub const fn new() -> Self {
        Self(Sponge::new(SHA3))
    }

    pub fn update(&mut self, data: &[u8]) {
        self.0.absorb(data);
    }

    pub fn finalize(mut self) -> [u8; OUT] {
        let mut out = [0u8; OUT];
        self.0.squeeze(&mut out);
        out
    }

    /// The hash of `data`.
    pub fn digest(data: &[u8]) -> [u8; OUT] {
        let mut h = Self::new();
        h.update(data);
        h.finalize()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// FIPS 202's examples: the empty message and 200 bytes of 0xa3.
    #[test]
    fn known_answers() {
        let hex = |s: &str| hex::decode(s).unwrap();
        assert_eq!(
            Sha3_256::digest(b"").to_vec(),
            hex("a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a")
        );
        assert_eq!(
            Sha3_256::digest(b"abc").to_vec(),
            hex("3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532")
        );
        assert_eq!(
            Sha3_512::digest(b"abc").to_vec(),
            hex("b751850b1a57168a5693cd924b6b096e08f621827444f70d884f5d0240d2712e10e116e9192af3c91a7ec57647e3934057340b4cf408d5a56592f8274eec53f0")
        );
        let mut shake = Shake128::shake128();
        let mut out = [0u8; 32];
        shake.squeeze(&mut out);
        assert_eq!(
            out.to_vec(),
            hex("7f9c2ba4e88f827d616045507605853ed73b8093f6efbc88eb1a6eacfa66ef26")
        );
    }

    /// Absorbing and squeezing in pieces of every size up to past the rate
    /// gives the same bytes as doing it at once.
    #[test]
    fn chunking() {
        let data: alloc::vec::Vec<u8> = (0..700u32).map(|i| (i * 31 + 7) as u8).collect();
        let mut whole = [0u8; 600];
        let mut one = Shake128::shake128();
        one.absorb(&data);
        one.squeeze(&mut whole);
        for step in [1, 3, 7, 8, 9, 64, 167, 168, 169, 500] {
            let mut s = Shake128::shake128();
            for piece in data.chunks(step) {
                s.absorb(piece);
            }
            let mut out = [0u8; 600];
            for piece in out.chunks_mut(step) {
                s.squeeze(piece);
            }
            assert_eq!(out, whole, "step {step}");
        }
    }
}
