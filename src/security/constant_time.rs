//! Constant-time operations.
//!
//! Timing attacks extract secret information by measuring the time taken by
//! cryptographic operations. These helpers take the same time whatever the
//! secret data they process.
//!
//! Every condition passes through `black_box` before it becomes a mask.
//! Without it the optimizer can see that the mask is all zeros or all ones and
//! turn the selection back into a branch, as it once did in ML-KEM
//! decapsulation. `tests/ctgrind.rs` checks the compiled code.

use core::hint::black_box;

/// `x` if `cond` is true, `y` otherwise, in constant time.
#[inline]
pub(crate) fn ct_select_byte(x: u8, y: u8, cond: bool) -> u8 {
    let mask = black_box(cond as u8).wrapping_neg();
    (x & mask) | (y & !mask)
}

/// Whether `x` is zero, in constant time.
#[inline]
fn ct_is_zero_u8(x: u8) -> bool {
    // (x - 1) & !x has its high bit set exactly when x is 0.
    ((!x & x.wrapping_sub(1)) >> 7) == 1
}

/// Compares two byte slices for equality in constant time.
///
/// The running time depends only on the slice lengths, never on their contents
/// or on where the first difference is. Slices of different lengths compare
/// unequal (lengths are treated as public).
#[inline]
pub(crate) fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }

    let mut diff: u8 = 0;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }

    // Keep the optimizer from turning the accumulation into an early-exit loop.
    ct_is_zero_u8(black_box(diff))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn select_byte_every_pair() {
        for x in 0..=255u8 {
            for y in 0..=255u8 {
                assert_eq!(ct_select_byte(x, y, true), x);
                assert_eq!(ct_select_byte(x, y, false), y);
            }
        }
    }

    #[test]
    fn is_zero_every_byte() {
        for x in 0..=255u8 {
            assert_eq!(ct_is_zero_u8(x), x == 0, "{x}");
        }
    }

    #[test]
    fn eq_finds_every_difference() {
        assert!(ct_eq(&[], &[]));
        assert!(!ct_eq(&[0; 32], &[0; 16]), "lengths differ");
        let a = [0xa5u8; 32];
        assert!(ct_eq(&a, &a.clone()));
        // Every single-bit flip, in every position.
        for i in 0..a.len() {
            for bit in 0..8 {
                let mut b = a;
                b[i] ^= 1 << bit;
                assert!(!ct_eq(&a, &b), "byte {i} bit {bit}");
            }
        }
    }
}
