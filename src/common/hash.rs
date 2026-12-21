//! Hash function wrappers for ML-KEM and ML-DSA.
//!
//! This module provides wrappers around SHAKE and SHA3 hash functions
//! used in both ML-KEM and ML-DSA algorithms.

use alloc::{vec, vec::Vec};
use sha3::{
    digest::{ExtendableOutput, Update, XofReader},
    Digest, Sha3_256, Sha3_512, Shake128, Shake256,
};
use zeroize::Zeroizing;

/// Bytes that SHAKE128 produces per permutation
pub const SHAKE128_RATE: usize = 168;
/// Bytes that SHAKE256 produces per permutation
pub const SHAKE256_RATE: usize = 136;

/// Hash/XOF function type
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HashFunction {
    /// SHA3-256 hash function
    SHA3_256,
    /// SHA3-512 hash function
    SHA3_512,
    /// SHAKE128 extendable-output function
    SHAKE128,
    /// SHAKE256 extendable-output function
    SHAKE256,
}

/// Wrapper for SHAKE256 extendable-output function
pub fn shake256(input: &[u8], output_len: usize) -> Vec<u8> {
    let mut hasher = Shake256::default();
    Update::update(&mut hasher, input);
    let mut reader = hasher.finalize_xof();
    let mut output = vec![0u8; output_len];
    reader.read(&mut output);
    output
}

/// Wrapper for SHAKE128 extendable-output function
pub fn shake128(input: &[u8], output_len: usize) -> Vec<u8> {
    let mut hasher = Shake128::default();
    Update::update(&mut hasher, input);
    let mut reader = hasher.finalize_xof();
    let mut output = vec![0u8; output_len];
    reader.read(&mut output);
    output
}

/// Wrapper for SHA3-256 hash function
pub fn sha3_256(input: &[u8]) -> [u8; 32] {
    let mut hasher = Sha3_256::new();
    Update::update(&mut hasher, input);
    let result = hasher.finalize();
    let mut output = [0u8; 32];
    output.copy_from_slice(&result);
    output
}

/// Wrapper for SHA3-512 hash function
pub fn sha3_512(input: &[u8]) -> [u8; 64] {
    let mut hasher = Sha3_512::new();
    Update::update(&mut hasher, input);
    let result = hasher.finalize();
    let mut output = [0u8; 64];
    output.copy_from_slice(&result);
    output
}

/// Generate two 32-byte outputs from a single input using SHA3-512
///
/// Both halves are secret in most uses (K, r, sigma), so they are wiped on drop.
pub fn g_function(input: &[u8]) -> (Zeroizing<[u8; 32]>, Zeroizing<[u8; 32]>) {
    let output = Zeroizing::new(sha3_512(input));
    let mut a = Zeroizing::new([0u8; 32]);
    let mut b = Zeroizing::new([0u8; 32]);

    a.copy_from_slice(&output[0..32]);
    b.copy_from_slice(&output[32..64]);

    (a, b)
}

/// H function (SHAKE256 wrapper) as used in ML-KEM and ML-DSA
pub fn h_function(input: &[u8], output_len: usize) -> Vec<u8> {
    shake256(input, output_len)
}

/// SHAKE256 context for incremental operations
pub struct SHAKE256Context {
    inner: Shake256,
    reader: Option<sha3::Shake256Reader>,
}

impl SHAKE256Context {
    /// Initialize a new SHAKE256 context
    pub fn init() -> Self {
        Self {
            inner: Shake256::default(),
            reader: None,
        }
    }

    /// Absorb input data
    pub fn absorb(&mut self, input: &[u8]) {
        self.inner.update(input);
    }

    /// Squeeze output bytes
    ///
    /// The output is wiped on drop, since callers sample secrets from it.
    pub fn squeeze(&mut self, output_len: usize) -> Zeroizing<Vec<u8>> {
        let mut output = Zeroizing::new(vec![0u8; output_len]);
        self.squeeze_into(&mut output);
        output
    }

    /// Fill `output` with the next output bytes
    pub fn squeeze_into(&mut self, output: &mut [u8]) {
        // Finalize on first squeeze, then reuse reader to advance state
        let inner = &mut self.inner;
        self.reader
            .get_or_insert_with(|| core::mem::take(inner).finalize_xof())
            .read(output);
    }
}

/// SHAKE128 context for incremental operations
pub struct SHAKE128Context {
    inner: Shake128,
    reader: Option<sha3::Shake128Reader>,
}

impl SHAKE128Context {
    /// Initialize a new SHAKE128 context
    pub fn init() -> Self {
        Self {
            inner: Shake128::default(),
            reader: None,
        }
    }

    /// Absorb input data
    pub fn absorb(&mut self, input: &[u8]) {
        self.inner.update(input);
    }

    /// Squeeze output bytes
    ///
    /// The output is wiped on drop, since callers sample secrets from it.
    pub fn squeeze(&mut self, output_len: usize) -> Zeroizing<Vec<u8>> {
        let mut output = Zeroizing::new(vec![0u8; output_len]);
        self.squeeze_into(&mut output);
        output
    }

    /// Fill `output` with the next output bytes
    pub fn squeeze_into(&mut self, output: &mut [u8]) {
        // Finalize on first squeeze, then reuse reader to advance state
        let inner = &mut self.inner;
        self.reader
            .get_or_insert_with(|| core::mem::take(inner).finalize_xof())
            .read(output);
    }
}

/// `left_encode(x)` of NIST SP 800-185 §2.3.1: the byte count, then `x`
/// big-endian in that many bytes (at least one). Returns the buffer and the
/// length used.
fn left_encode(x: u64) -> ([u8; 9], usize) {
    let n = (8 - (x.leading_zeros() as usize / 8)).max(1);
    let mut out = [0u8; 9];
    out[0] = n as u8;
    out[1..=n].copy_from_slice(&x.to_be_bytes()[8 - n..]);
    (out, n + 1)
}

/// `right_encode(x)` of NIST SP 800-185 §2.3.1: `x` big-endian in as few bytes
/// as hold it (at least one), then the byte count.
fn right_encode(x: u64) -> ([u8; 9], usize) {
    let n = (8 - (x.leading_zeros() as usize / 8)).max(1);
    let mut out = [0u8; 9];
    out[..n].copy_from_slice(&x.to_be_bytes()[8 - n..]);
    out[n] = n as u8;
    (out, n + 1)
}

/// Bit length of `bytes` bytes, as SP 800-185 encodes lengths.
fn bits(bytes: usize) -> u64 {
    (bytes as u64)
        .checked_mul(8)
        .expect("lengths fit in 2^61 bytes")
}

/// KMAC256 of NIST SP 800-185 §4.3, filling `out` (so L is `8 * out.len()`):
///
/// cSHAKE256(bytepad(encode_string(K), 136) || X || right_encode(L), L, "KMAC", S)
pub fn kmac256(key: &[u8], data: &[u8], customization: &[u8], out: &mut [u8]) {
    let mut xof = sha3::CShake256::from_core(sha3::CShake256Core::new_with_function_name(
        b"KMAC",
        customization,
    ));
    // bytepad(encode_string(K), 136): left_encode(136) || left_encode(len(K)) || K,
    // then zeros to a multiple of the rate.
    let (w, w_len) = left_encode(SHAKE256_RATE as u64);
    let (k_len, k_len_len) = left_encode(bits(key.len()));
    Update::update(&mut xof, &w[..w_len]);
    Update::update(&mut xof, &k_len[..k_len_len]);
    Update::update(&mut xof, key);
    let written = w_len + k_len_len + key.len();
    let zeros = [0u8; SHAKE256_RATE];
    Update::update(
        &mut xof,
        &zeros[..(SHAKE256_RATE - written % SHAKE256_RATE) % SHAKE256_RATE],
    );
    Update::update(&mut xof, data);
    let (l, l_len) = right_encode(bits(out.len()));
    Update::update(&mut xof, &l[..l_len]);
    xof.finalize_xof().read(out);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(s: &str) -> Vec<u8> {
        hex::decode(s.replace(' ', "")).unwrap()
    }

    #[test]
    fn length_encodings() {
        // SP 800-185 §2.3.1: x = 0 still takes one byte.
        assert_eq!(&left_encode(0).0[..2], [1, 0]);
        assert_eq!(&right_encode(0).0[..2], [0, 1]);
        assert_eq!(&left_encode(136).0[..2], [1, 136]);
        assert_eq!(&left_encode(256).0[..3], [2, 1, 0]);
        assert_eq!(&right_encode(512).0[..3], [2, 0, 2]);
        assert_eq!(
            left_encode(u64::MAX).0,
            [8, 255, 255, 255, 255, 255, 255, 255, 255]
        );
    }

    /// The KMAC256 samples NIST publishes for SP 800-185 (KMAC_samples.pdf,
    /// samples 4 to 6).
    #[test]
    fn kmac256_nist_samples() {
        let key: Vec<u8> = (0x40..=0x5f).collect();
        let short = [0u8, 1, 2, 3];
        let long: Vec<u8> = (0..=0xc7).collect();
        let tag = b"My Tagged Application";
        let cases: [(&[u8], &[u8], &str); 3] = [
            (&short, tag, "20C570C31346F703C9AC36C61C03CB64C3970D0CFC787E9B79599D273A68D2F7F69D4CC3DE9D104A351689F27CF6F5951F0103F33F4F24871024D9C27773A8DD"),
            (&long, b"", "75358CF39E41494E949707927CEE0AF20A3FF553904C86B08F21CC414BCFD691589D27CF5E15369CBBFF8B9A4C2EB17800855D0235FF635DA82533EC6B759B69"),
            (&long, tag, "B58618F71F92E1D56C1B8C55DDD7CD188B97B4CA4D99831EB2699A837DA2E4D970FBACFDE50033AEA585F1A2708510C32D07880801BD182898FE476876FC8965"),
        ];
        for (data, custom, expected) in cases {
            let mut out = [0u8; 64];
            kmac256(&key, data, custom, &mut out);
            assert_eq!(out.to_vec(), hex(expected));
        }
    }

    /// Boundary cases, from pycryptodome 3 (whose `bytepad` follows SP 800-185
    /// to the letter): key blocks one byte short of, exactly at and past 136
    /// bytes (key lengths 130 to 132), customization strings that end the
    /// cSHAKE prefix block exactly (125 bytes), data at the rate, and output
    /// lengths whose bit counts take one to three bytes to encode. Inputs are
    /// slices of one fixed pattern; the expected tag's length is L.
    ///
    /// tiny-keccak 2.0.2 absorbs an extra zero block when the key block is
    /// exactly full, so it cannot serve as the reference here.
    #[test]
    fn kmac256_boundaries() {
        let bytes: Vec<u8> = (0..400u32).map(|i| (i * 7 + 3) as u8).collect();
        let cases: [(usize, usize, usize, &str); 21] = [
            (32, 3, 0, "fab5729ce9d065ff7f8a657a147c2b49629b34c733d6fa18bfc591bd12fc1cec"),
            (129, 3, 0, "8f815ef0dff834862aaaddf072cd1ccaaf70c0f49d6d1d47766902f98611154a"),
            (130, 3, 0, "2a5f121f95bd46c9dfe8a3c9d2e8cf15bfa380729fc7f256df697edb1cf0e3e2"),
            (131, 3, 0, "a1ab3e73d73e2b79836289d9cefd2a40518c30adeb2e4fe03ed5ba2461fefdff"),
            (132, 3, 0, "85363f2e0be6fc95845fce18f33af7902cfd3cb508a4c304e60ca78f913f2c23"),
            (133, 3, 0, "bbe0a3f87c021a901d96efc872a6ce97a1a55d5aad448a627e18df5af1e3fd65"),
            (137, 3, 0, "9165faea261fd0a7eb7b6eb0190e7da26e996f8b7c5081f516f078a81b63dfac"),
            (300, 3, 0, "3f40112ad791c690097d64fac3a8d1f05b88e3345d679f7faf20a0b0b28943be"),
            (32, 0, 124, "6c0aaa78efa8d51937a4bcf419d9aef0768423cbb419f48dec458608cacb5352"),
            (32, 0, 125, "0b118a27be0e675cfcc6f24d3c3a9071142748ce1bf6da1c5a0f05c53730c434"),
            (32, 0, 126, "c151a83baa3251350e79c7340d1bcdd4286a8c2399cec610589ddea1622d60da"),
            (32, 0, 127, "95e138febc4b03892d307ec1532b528819f78e049cfe38eed93dc69702f27e53"),
            (64, 0, 21, "92ff9e3f4b4a3f0e749aa9cfa6a5c3d10bd9e9658a45aee8fdad947d5fd52dcae8f5c21b6efd0ae8a234765e4847f5a4b11cb1f710e15b83a0774a0dec8b3587"),
            (64, 135, 21, "62c9e07be0a44a3ae218f7805fc6dc6fa4cadde007bb0f63219615676a7c32e6d10d80119454f6ffcb385cf830021699948c1bde8a4093a7cc50f8b82c0318d6"),
            (64, 136, 21, "44d3b6c2c27252798c7bc96688642dd178cbd5c31b2216302aea40ecd19ee7b7270f9e626863647e128884e505d25036248024e3374ac25d1aac7c934aef1be1"),
            (64, 400, 21, "fac269500daf781ba23e109434d997c5edda431b3752e901b699f4dc0d3d1c0c9bb3b51a67da0e9d08f191b6b3222bb778f10924e5c2932ceb7aafafd4756ee0"),
            (131, 136, 0, "9bf8f20aebd7fb58"),
            (131, 136, 0, "f65505f39721ed335b4a487c555252c5c4e1fc5e3b103f562b301e493fb729"),
            (131, 136, 0, "890e8952c14e6d2d4e61b2b3f2dab6a13bb1322b77cd30fcab01867b998d86f73e"),
            (131, 136, 0, "7b180d51e2bac2ef3f2ff505f8d7d15307778a3edfa35d42970ce4122cffcf6858f164bcf6a1cdb6747a6a452f070a497cb30e37b66ec5f8cb2619d129688bee73b2aafaf121c31bd1d163d6332311ad04a78f79d4be73e89a692f7c78defaa66723966d5ac6f46b80697502181d2337639071ba673a9530ec3c8ea930673a9bd8e3b61dcc1539d2"),
            (131, 136, 0, "bdbcba23e5646bdb673ddf7f7fa84b702a8d5c463836e44d85f3a70b9fded5a4068c3b4b8fb34b41f7a8d64c76a162b3ebeadff1f6d81faa88ccbb56bf84dda73daf56e7a56e84bb522a58a687a99ad695f671c81ebd8c698a6754d15bc744a5ef4d456a679966665fc63b9aa3535b5a7209d16ec49f71e247f8762bebe65e633d9b3527ed7c8f09188827d9551b9176258076323f5c00c138563a798d6ad7de0d62294ee2460f8510e64e9dac768098435b6401e17285a90c866098c3a33cbf8b7b136d4ec2828a0e6a1f5f30237695d7607c146a677205f7bf2e80c37412dec8b277fef334e566f58d6efa9a399aeb72083de52777ceefa10216697cd56f7380c797719c82987f2f4c0910eec79b3d96ab841e589a2a29d9d7a701743d86cf6745bb70f91e7692c934d121"),
        ];
        for (key_len, data_len, custom_len, expected) in cases {
            let expected = hex(expected);
            let mut out = vec![0u8; expected.len()];
            let custom = &bytes[100..100 + custom_len];
            kmac256(&bytes[..key_len], &bytes[..data_len], custom, &mut out);
            assert_eq!(
                out, expected,
                "key {key_len} data {data_len} custom {custom_len}"
            );
        }
    }

    #[test]
    fn test_shake256() {
        let input = b"TURTL test input";
        let output = shake256(input, 32);

        // Output should be 32 bytes
        assert_eq!(output.len(), 32);

        // Output should be deterministic
        let output2 = shake256(input, 32);
        assert_eq!(output, output2);
    }

    #[test]
    fn test_shake128() {
        let input = b"TURTL test input";
        let output = shake128(input, 16);

        // Output should be 16 bytes
        assert_eq!(output.len(), 16);

        // Output should be deterministic
        let output2 = shake128(input, 16);
        assert_eq!(output, output2);
    }

    #[test]
    fn test_g_function() {
        let input = b"TURTL test input";
        let (a, b) = g_function(input);

        // Each output should be 32 bytes
        assert_eq!(a.len(), 32);
        assert_eq!(b.len(), 32);

        // Outputs should be different
        assert_ne!(a, b);
    }

    #[test]
    fn test_shake256_context() {
        let mut ctx = SHAKE256Context::init();

        // Absorb data in multiple chunks
        ctx.absorb(b"TURTL ");
        ctx.absorb(b"test ");
        ctx.absorb(b"input");

        // Squeeze output
        let output1 = ctx.squeeze(32);

        // Create a new context for comparison
        let mut ctx2 = SHAKE256Context::init();
        ctx2.absorb(b"TURTL test input");

        // Get expected output from standard function
        let expected = shake256(b"TURTL test input", 32);

        // Compare outputs
        assert_eq!(*output1, expected);

        // For testing different outputs after multiple squeezes,
        // we need to reset the context and absorb new data
        let mut ctx3 = SHAKE256Context::init();
        ctx3.absorb(b"Different input");
        let output2 = ctx3.squeeze(32);

        // These outputs should definitely be different
        assert_ne!(output1, output2);
    }

    #[test]
    fn shake128_context_matches_one_shot() {
        let mut ctx = SHAKE128Context::init();
        ctx.absorb(b"TURTL ");
        ctx.absorb(b"test input");
        let mut output = ctx.squeeze(200).to_vec();
        output.extend_from_slice(&ctx.squeeze(40));
        assert_eq!(output, shake128(b"TURTL test input", 240));
    }
}
