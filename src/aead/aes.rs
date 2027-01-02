//! The AES-256 block cipher (FIPS 197), bitsliced so that it runs in constant
//! time.
//!
//! A table-driven AES looks up the S-box at an index that depends on the key
//! and the data, and cache timing reveals that index. Here the S-box is a
//! Boolean circuit instead (Boyar and Peralta's, as BearSSL's `aes_ct64` uses
//! it): four blocks are spread over eight 64-bit words, one bit of every byte
//! per word, and each round is a fixed sequence of AND, XOR, shift and
//! rotation on those words, whatever the key and data are.
//!
//! GCM runs AES in counter mode, so it only encrypts. Decryption is for CBC
//! (encrypted PKCS #8 files), where speed matters little: its inverse S-box is
//! the forward circuit between two inverse affine maps, and InvShiftRows and
//! InvMixColumns are ShiftRows and MixColumns three times (both have order
//! four).

use zeroize::Zeroize;

const ROUNDS: usize = 14;

/// An expanded AES-256 key, in the bitsliced form: 15 round keys of 8 words.
#[derive(Clone)]
pub(crate) struct Aes256 {
    round_keys: [[u64; 8]; ROUNDS + 1],
}

impl Drop for Aes256 {
    fn drop(&mut self) {
        self.round_keys.zeroize();
    }
}

impl Aes256 {
    pub(crate) fn new(key: &[u8; 32]) -> Self {
        // FIPS 197 Section 5.2: the key schedule, on 32-bit words that hold
        // the key bytes in little-endian order (so a byte rotation of the
        // standard's big-endian word is a rotation right by 8 here).
        let mut w = [0u32; 4 * (ROUNDS + 1)];
        for (word, bytes) in w.iter_mut().zip(key.as_chunks::<4>().0) {
            *word = u32::from_le_bytes(*bytes);
        }
        let mut rcon = 1u32;
        for i in 8..w.len() {
            let mut t = w[i - 1];
            if i % 8 == 0 {
                t = sub_word(t.rotate_right(8)) ^ rcon;
                rcon = (rcon << 1) ^ (0x11b & 0u32.wrapping_sub(rcon >> 7));
            } else if i % 8 == 4 {
                t = sub_word(t);
            }
            w[i] = w[i - 8] ^ t;
        }
        let mut round_keys = [[0u64; 8]; ROUNDS + 1];
        for (rk, words) in round_keys.iter_mut().zip(w.as_chunks::<4>().0) {
            // The same round key for each of the four blocks.
            let (a, b) = interleave_in(words);
            *rk = [a, a, a, a, b, b, b, b];
            ortho(rk);
        }
        w.zeroize();
        Self { round_keys }
    }

    /// Encrypts four blocks at once.
    pub(crate) fn encrypt4(&self, blocks: &mut [[u8; 16]; 4]) {
        let mut q = load(blocks);
        add_round_key(&mut q, &self.round_keys[0]);
        for rk in &self.round_keys[1..ROUNDS] {
            sbox(&mut q);
            shift_rows(&mut q);
            mix_columns(&mut q);
            add_round_key(&mut q, rk);
        }
        sbox(&mut q);
        shift_rows(&mut q);
        add_round_key(&mut q, &self.round_keys[ROUNDS]);
        store(&mut q, blocks);
    }

    #[cfg(any(test, feature = "pkcs8-encryption"))]
    /// Decrypts four blocks at once (FIPS 197 Section 5.3, the inverse
    /// cipher).
    pub(crate) fn decrypt4(&self, blocks: &mut [[u8; 16]; 4]) {
        let mut q = load(blocks);
        add_round_key(&mut q, &self.round_keys[ROUNDS]);
        for rk in self.round_keys[1..ROUNDS].iter().rev() {
            inv_shift_rows(&mut q);
            inv_sbox(&mut q);
            add_round_key(&mut q, rk);
            inv_mix_columns(&mut q);
        }
        inv_shift_rows(&mut q);
        inv_sbox(&mut q);
        add_round_key(&mut q, &self.round_keys[0]);
        store(&mut q, blocks);
    }

    /// Encrypts one block.
    pub(crate) fn encrypt(&self, block: &mut [u8; 16]) {
        let mut blocks = [*block, [0; 16], [0; 16], [0; 16]];
        self.encrypt4(&mut blocks);
        *block = blocks[0];
        blocks.zeroize();
    }
}

/// Four blocks in the bitsliced layout.
fn load(blocks: &[[u8; 16]; 4]) -> [u64; 8] {
    let mut q = [0u64; 8];
    for (i, block) in blocks.iter().enumerate() {
        let mut w = [0u32; 4];
        for (word, bytes) in w.iter_mut().zip(block.as_chunks::<4>().0) {
            *word = u32::from_le_bytes(*bytes);
        }
        (q[i], q[i + 4]) = interleave_in(&w);
        w.zeroize();
    }
    ortho(&mut q);
    q
}

/// The inverse of [`load`]; wipes `q`.
fn store(q: &mut [u64; 8], blocks: &mut [[u8; 16]; 4]) {
    ortho(q);
    for (i, block) in blocks.iter_mut().enumerate() {
        let w = interleave_out(q[i], q[i + 4]);
        for (bytes, word) in block.as_chunks_mut::<4>().0.iter_mut().zip(w) {
            *bytes = word.to_le_bytes();
        }
    }
    q.zeroize();
}

/// The S-box applied to each byte of a word.
fn sub_word(x: u32) -> u32 {
    let mut q = [u64::from(x), 0, 0, 0, 0, 0, 0, 0];
    ortho(&mut q);
    sbox(&mut q);
    ortho(&mut q);
    let out = q[0] as u32;
    q.zeroize();
    out
}

/// The AES S-box on 64 bytes in parallel: bit `i` of each byte is in `q[i]`.
///
/// Boyar and Peralta, "A depth-16 circuit for the AES S-box" (2011): 32 AND
/// gates and 83 XOR/XNOR gates.
#[allow(clippy::many_single_char_names)]
fn sbox(q: &mut [u64; 8]) {
    let (x0, x1, x2, x3) = (q[7], q[6], q[5], q[4]);
    let (x4, x5, x6, x7) = (q[3], q[2], q[1], q[0]);

    // The top linear transformation.
    let y14 = x3 ^ x5;
    let y13 = x0 ^ x6;
    let y9 = x0 ^ x3;
    let y8 = x0 ^ x5;
    let t0 = x1 ^ x2;
    let y1 = t0 ^ x7;
    let y4 = y1 ^ x3;
    let y12 = y13 ^ y14;
    let y2 = y1 ^ x0;
    let y5 = y1 ^ x6;
    let y3 = y5 ^ y8;
    let t1 = x4 ^ y12;
    let y15 = t1 ^ x5;
    let y20 = t1 ^ x1;
    let y6 = y15 ^ x7;
    let y10 = y15 ^ t0;
    let y11 = y20 ^ y9;
    let y7 = x7 ^ y11;
    let y17 = y10 ^ y11;
    let y19 = y10 ^ y8;
    let y16 = t0 ^ y11;
    let y21 = y13 ^ y16;
    let y18 = x0 ^ y16;

    // The non-linear middle: inversion in GF(2^4)^2.
    let t2 = y12 & y15;
    let t3 = y3 & y6;
    let t4 = t3 ^ t2;
    let t5 = y4 & x7;
    let t6 = t5 ^ t2;
    let t7 = y13 & y16;
    let t8 = y5 & y1;
    let t9 = t8 ^ t7;
    let t10 = y2 & y7;
    let t11 = t10 ^ t7;
    let t12 = y9 & y11;
    let t13 = y14 & y17;
    let t14 = t13 ^ t12;
    let t15 = y8 & y10;
    let t16 = t15 ^ t12;
    let t17 = t4 ^ t14;
    let t18 = t6 ^ t16;
    let t19 = t9 ^ t14;
    let t20 = t11 ^ t16;
    let t21 = t17 ^ y20;
    let t22 = t18 ^ y19;
    let t23 = t19 ^ y21;
    let t24 = t20 ^ y18;

    let t25 = t21 ^ t22;
    let t26 = t21 & t23;
    let t27 = t24 ^ t26;
    let t28 = t25 & t27;
    let t29 = t28 ^ t22;
    let t30 = t23 ^ t24;
    let t31 = t22 ^ t26;
    let t32 = t31 & t30;
    let t33 = t32 ^ t24;
    let t34 = t23 ^ t33;
    let t35 = t27 ^ t33;
    let t36 = t24 & t35;
    let t37 = t36 ^ t34;
    let t38 = t27 ^ t36;
    let t39 = t29 & t38;
    let t40 = t25 ^ t39;

    let t41 = t40 ^ t37;
    let t42 = t29 ^ t33;
    let t43 = t29 ^ t40;
    let t44 = t33 ^ t37;
    let t45 = t42 ^ t41;
    let z0 = t44 & y15;
    let z1 = t37 & y6;
    let z2 = t33 & x7;
    let z3 = t43 & y16;
    let z4 = t40 & y1;
    let z5 = t29 & y7;
    let z6 = t42 & y11;
    let z7 = t45 & y17;
    let z8 = t41 & y10;
    let z9 = t44 & y12;
    let z10 = t37 & y3;
    let z11 = t33 & y4;
    let z12 = t43 & y13;
    let z13 = t40 & y5;
    let z14 = t29 & y2;
    let z15 = t42 & y9;
    let z16 = t45 & y14;
    let z17 = t41 & y8;

    // The bottom linear transformation, with the S-box's affine constant.
    let t46 = z15 ^ z16;
    let t47 = z10 ^ z11;
    let t48 = z5 ^ z13;
    let t49 = z9 ^ z10;
    let t50 = z2 ^ z12;
    let t51 = z2 ^ z5;
    let t52 = z7 ^ z8;
    let t53 = z0 ^ z3;
    let t54 = z6 ^ z7;
    let t55 = z16 ^ z17;
    let t56 = z12 ^ t48;
    let t57 = t50 ^ t53;
    let t58 = z4 ^ t46;
    let t59 = z3 ^ t54;
    let t60 = t46 ^ t57;
    let t61 = z14 ^ t57;
    let t62 = t52 ^ t58;
    let t63 = t49 ^ t58;
    let t64 = z4 ^ t59;
    let t65 = t61 ^ t62;
    let t66 = z1 ^ t63;
    let s0 = t59 ^ t63;
    let s6 = t56 ^ !t62;
    let s7 = t48 ^ !t60;
    let t67 = t64 ^ t65;
    let s3 = t53 ^ t66;
    let s4 = t51 ^ t66;
    let s5 = t47 ^ t65;
    let s1 = t64 ^ !s3;
    let s2 = t55 ^ !t67;

    *q = [s7, s6, s5, s4, s3, s2, s1, s0];
}

#[cfg(any(test, feature = "pkcs8-encryption"))]
/// The inverse of the S-box's affine map (FIPS 197 Section 5.3.2):
/// `b = (y <<< 1) ^ (y <<< 3) ^ (y <<< 6) ^ 0x05`, bit `i` of each byte in
/// `q[i]`.
fn inv_affine(q: &mut [u64; 8]) {
    let y = *q;
    for (i, q) in q.iter_mut().enumerate() {
        *q = y[(i + 7) % 8] ^ y[(i + 5) % 8] ^ y[(i + 2) % 8];
    }
    q[0] = !q[0];
    q[2] = !q[2];
}

#[cfg(any(test, feature = "pkcs8-encryption"))]
/// The inverse S-box: `S^-1 = A^-1 . S . A^-1`, since `S = A . inv`.
fn inv_sbox(q: &mut [u64; 8]) {
    inv_affine(q);
    sbox(q);
    inv_affine(q);
}

#[cfg(any(test, feature = "pkcs8-encryption"))]
fn inv_shift_rows(q: &mut [u64; 8]) {
    for _ in 0..3 {
        shift_rows(q);
    }
}

#[cfg(any(test, feature = "pkcs8-encryption"))]
fn inv_mix_columns(q: &mut [u64; 8]) {
    for _ in 0..3 {
        mix_columns(q);
    }
}

/// Swaps the `s`-bit groups that `cl` and `ch` select between `x` and `y`.
#[inline(always)]
fn swap(x: &mut u64, y: &mut u64, cl: u64, ch: u64, s: u32) {
    let (a, b) = (*x, *y);
    *x = (a & cl) | ((b & cl) << s);
    *y = ((a & ch) >> s) | (b & ch);
}

/// Moves between the byte-wise layout and the bitsliced one; its own inverse.
fn ortho(q: &mut [u64; 8]) {
    const M1: (u64, u64) = (0x5555_5555_5555_5555, 0xaaaa_aaaa_aaaa_aaaa);
    const M2: (u64, u64) = (0x3333_3333_3333_3333, 0xcccc_cccc_cccc_cccc);
    const M4: (u64, u64) = (0x0f0f_0f0f_0f0f_0f0f, 0xf0f0_f0f0_f0f0_f0f0);
    for (i, j, (cl, ch), s) in [
        (0, 1, M1, 1),
        (2, 3, M1, 1),
        (4, 5, M1, 1),
        (6, 7, M1, 1),
        (0, 2, M2, 2),
        (1, 3, M2, 2),
        (4, 6, M2, 2),
        (5, 7, M2, 2),
        (0, 4, M4, 4),
        (1, 5, M4, 4),
        (2, 6, M4, 4),
        (3, 7, M4, 4),
    ] {
        let (mut x, mut y) = (q[i], q[j]);
        swap(&mut x, &mut y, cl, ch, s);
        (q[i], q[j]) = (x, y);
    }
}

/// Spreads a block's four words over two 64-bit words, ready for [`ortho`].
fn interleave_in(w: &[u32; 4]) -> (u64, u64) {
    let mut x = w.map(u64::from);
    for x in &mut x {
        *x |= *x << 16;
        *x &= 0x0000_ffff_0000_ffff;
        *x |= *x << 8;
        *x &= 0x00ff_00ff_00ff_00ff;
    }
    (x[0] | (x[2] << 8), x[1] | (x[3] << 8))
}

/// The inverse of [`interleave_in`].
fn interleave_out(q0: u64, q1: u64) -> [u32; 4] {
    let mut x = [
        q0 & 0x00ff_00ff_00ff_00ff,
        q1 & 0x00ff_00ff_00ff_00ff,
        (q0 >> 8) & 0x00ff_00ff_00ff_00ff,
        (q1 >> 8) & 0x00ff_00ff_00ff_00ff,
    ];
    for x in &mut x {
        *x |= *x >> 8;
        *x &= 0x0000_ffff_0000_ffff;
    }
    x.map(|x| x as u32 | (x >> 16) as u32)
}

fn add_round_key(q: &mut [u64; 8], rk: &[u64; 8]) {
    for (q, k) in q.iter_mut().zip(rk) {
        *q ^= k;
    }
}

fn shift_rows(q: &mut [u64; 8]) {
    for x in q {
        *x = (*x & 0x0000_0000_0000_ffff)
            | ((*x & 0x0000_0000_fff0_0000) >> 4)
            | ((*x & 0x0000_0000_000f_0000) << 12)
            | ((*x & 0x0000_ff00_0000_0000) >> 8)
            | ((*x & 0x0000_00ff_0000_0000) << 8)
            | ((*x & 0xf000_0000_0000_0000) >> 12)
            | ((*x & 0x0fff_0000_0000_0000) << 4);
    }
}

fn mix_columns(q: &mut [u64; 8]) {
    let [q0, q1, q2, q3, q4, q5, q6, q7] = *q;
    let [r0, r1, r2, r3, r4, r5, r6, r7] = q.map(|x| x.rotate_right(16));
    let rotr32 = |x: u64| x.rotate_right(32);
    *q = [
        q7 ^ r7 ^ r0 ^ rotr32(q0 ^ r0),
        q0 ^ r0 ^ q7 ^ r7 ^ r1 ^ rotr32(q1 ^ r1),
        q1 ^ r1 ^ r2 ^ rotr32(q2 ^ r2),
        q2 ^ r2 ^ q7 ^ r7 ^ r3 ^ rotr32(q3 ^ r3),
        q3 ^ r3 ^ q7 ^ r7 ^ r4 ^ rotr32(q4 ^ r4),
        q4 ^ r4 ^ r5 ^ rotr32(q5 ^ r5),
        q5 ^ r5 ^ r6 ^ rotr32(q6 ^ r6),
        q6 ^ r6 ^ r7 ^ rotr32(q7 ^ r7),
    ];
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The S-box from its definition (FIPS 197 Section 5.1.1): the inverse in
    /// GF(2^8), then the affine map.
    fn reference_sbox(x: u8) -> u8 {
        let mul = |mut a: u8, mut b: u8| {
            let mut p = 0u8;
            while b != 0 {
                if b & 1 != 0 {
                    p ^= a;
                }
                a = (a << 1) ^ if a & 0x80 != 0 { 0x1b } else { 0 };
                b >>= 1;
            }
            p
        };
        let inverse = (1..=255u8).find(|&y| mul(x, y) == 1).unwrap_or(0);
        let b = inverse;
        b ^ b.rotate_left(1) ^ b.rotate_left(2) ^ b.rotate_left(3) ^ b.rotate_left(4) ^ 0x63
    }

    /// The circuit gives the S-box for every byte.
    #[test]
    fn sbox_circuit_is_the_sbox() {
        assert_eq!(reference_sbox(0x00), 0x63);
        assert_eq!(reference_sbox(0x53), 0xed);
        for x in 0..=255u8 {
            let mut q = [0u64; 8];
            for (i, q) in q.iter_mut().enumerate() {
                *q = 0u64.wrapping_sub(u64::from((x >> i) & 1));
            }
            sbox(&mut q);
            for lane in [0, 17, 63] {
                let y = (0..8).fold(0u8, |y, i| y | ((((q[i] >> lane) & 1) as u8) << i));
                assert_eq!(y, reference_sbox(x), "S({x:#04x})");
            }
        }
    }

    /// The inverse circuit undoes the S-box for every byte.
    #[test]
    fn inverse_sbox_circuit() {
        for x in 0..=255u8 {
            let mut q = [0u64; 8];
            for (i, q) in q.iter_mut().enumerate() {
                *q = 0u64.wrapping_sub(u64::from((reference_sbox(x) >> i) & 1));
            }
            inv_sbox(&mut q);
            for lane in [0, 30, 63] {
                let y = (0..8).fold(0u8, |y, i| y | ((((q[i] >> lane) & 1) as u8) << i));
                assert_eq!(y, x, "S^-1(S({x:#04x}))");
            }
        }
    }

    #[test]
    fn sub_word_applies_the_sbox_to_each_byte() {
        let x = u32::from_le_bytes([0x00, 0x53, 0x01, 0xff]);
        let y = sub_word(x).to_le_bytes();
        assert_eq!(y, [0x63, 0xed, 0x7c, 0x16]);
    }

    fn hex<const N: usize>(s: &str) -> [u8; N] {
        let mut out = [0u8; N];
        for (i, o) in out.iter_mut().enumerate() {
            *o = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap();
        }
        out
    }

    /// FIPS 197 Appendix C.3, and the key expansion of Appendix A.3.
    #[test]
    fn fips197_aes256() {
        let key = hex::<32>("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");
        let mut block = hex::<16>("00112233445566778899aabbccddeeff");
        let aes = Aes256::new(&key);
        aes.encrypt(&mut block);
        assert_eq!(block, hex::<16>("8ea2b7ca516745bfeafc49904b496089"));
        // C.3's inverse cipher.
        let mut blocks = [block, [0; 16], [0; 16], block];
        aes.decrypt4(&mut blocks);
        assert_eq!(blocks[0], hex::<16>("00112233445566778899aabbccddeeff"));
        assert_eq!(blocks[3], blocks[0]);

        // A.3: the last round key (w[56..60]) for the key 603deb10...
        let key = hex::<32>("603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4");
        let aes = Aes256::new(&key);
        let mut rk = aes.round_keys[ROUNDS];
        ortho(&mut rk);
        let w = interleave_out(rk[0], rk[4]);
        let mut bytes = [0u8; 16];
        for (b, w) in bytes.as_chunks_mut::<4>().0.iter_mut().zip(w) {
            *b = w.to_le_bytes();
        }
        assert_eq!(bytes, hex::<16>("fe4890d1e6188d0b046df344706c631e"));
    }

    /// The four lanes are independent: each block comes out as if encrypted
    /// alone.
    #[test]
    fn four_blocks_match_one_at_a_time() {
        let aes = Aes256::new(&[0x5a; 32]);
        let mut blocks = [[1u8; 16], [2; 16], [0xff; 16], *b"0123456789abcdef"];
        let mut single = blocks;
        aes.encrypt4(&mut blocks);
        for b in &mut single {
            aes.encrypt(b);
        }
        assert_eq!(blocks, single);
        assert_ne!(blocks[0], blocks[1]);
        aes.decrypt4(&mut blocks);
        assert_eq!(
            blocks,
            [[1u8; 16], [2; 16], [0xff; 16], *b"0123456789abcdef"]
        );
    }
}
