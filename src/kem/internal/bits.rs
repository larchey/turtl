//! Auxiliary functions for ML-KEM.
//!
//! This module provides helper functions used in the ML-KEM implementation.

/// Compute the ceiling of log base 2 of an integer
pub(crate) fn ceil_log2(x: u32) -> u32 {
    if x <= 1 {
        return 0;
    }
    32 - (x - 1).leading_zeros()
}
