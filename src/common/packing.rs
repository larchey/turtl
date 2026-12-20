//! Packing of 256 coefficients at a fixed number of bits each, little-endian
//! (FIPS 203 ByteEncode/ByteDecode, FIPS 204 SimpleBitPack/BitPack).
//!
//! The running time depends only on the width, never on the values.

use alloc::vec::Vec;
use zeroize::Zeroizing;

/// Append `coeffs` to `out`, `bits` bits each. Every value must fit.
///
/// Reserve the space beforehand when the values are secret: growing the Vec
/// would leave a copy in freed memory.
pub(crate) fn pack(out: &mut Vec<u8>, coeffs: impl Iterator<Item = u32>, bits: usize) {
    let (mut acc, mut filled) = (0u64, 0);
    for c in coeffs {
        acc |= u64::from(c) << filled;
        filled += bits;
        while filled >= 8 {
            out.push(acc as u8);
            acc >>= 8;
            filled -= 8;
        }
    }
}

/// Read 256 values of `bits` bits each. `bytes` must hold at least `32 * bits`.
pub(crate) fn unpack(bytes: &[u8], bits: usize) -> Zeroizing<[u32; 256]> {
    let mut out = Zeroizing::new([0u32; 256]);
    let mut bytes = bytes[..32 * bits].iter();
    let (mut acc, mut filled) = (0u64, 0);
    for c in out.iter_mut() {
        while filled < bits {
            acc |= u64::from(*bytes.next().unwrap()) << filled;
            filled += 8;
        }
        *c = (acc & ((1 << bits) - 1)) as u32;
        acc >>= bits;
        filled -= bits;
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unpack_inverts_pack_at_every_width() {
        for bits in 1..=24 {
            let mask = (1u32 << bits) - 1;
            let values: Vec<u32> = (0..256u32)
                .map(|i| i.wrapping_mul(0x9e37_79b1) & mask)
                .collect();
            let mut bytes = Vec::new();
            pack(&mut bytes, values.iter().copied(), bits);
            assert_eq!(bytes.len(), 32 * bits);
            assert_eq!(unpack(&bytes, bits)[..], values[..]);
            // The first value starts at the lowest bit.
            assert_eq!(u32::from(bytes[0]) & mask & 0xff, values[0] & 0xff);
        }
    }
}
