//! ML-KEM encapsulation implementation.
//!
//! This module implements the encapsulation algorithm for ML-KEM.

use super::internal::encapsulate_internal;
use super::{Ciphertext, PublicKey, SharedSecret};
use crate::error::Result;
use rand::{CryptoRng, RngCore};

/// Encapsulate a shared secret using a public key, with the operating system's
/// random number generator
#[cfg(feature = "getrandom")]
#[cfg_attr(docsrs, doc(cfg(feature = "getrandom")))]
pub fn encapsulate(public_key: &PublicKey) -> Result<(Ciphertext, SharedSecret)> {
    encapsulate_internal(public_key, &mut rand::rngs::OsRng)
}

/// Encapsulate a shared secret using a public key, with `rng`
pub fn encapsulate_with_rng<R>(
    public_key: &PublicKey,
    rng: &mut R,
) -> Result<(Ciphertext, SharedSecret)>
where
    R: RngCore + CryptoRng,
{
    encapsulate_internal(public_key, rng)
}
