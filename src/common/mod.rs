//! Common functionality shared between ML-KEM and ML-DSA implementations:
//! the Number-Theoretic Transform, polynomial arithmetic, and hash wrappers.

pub mod base64;
pub mod hash;
pub mod keccak;
pub mod ntt;
pub(crate) mod packing;
pub mod poly;
pub mod reduce;
pub mod sha2;
