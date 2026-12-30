//! ML-DSA key generation implementation.
//!
//! This module implements the key generation algorithm for ML-DSA.

use super::internal::{keys_match, seed_to_keypair};
use super::{ParameterSet, PrivateKey, PublicKey};
use crate::error::{Error, Result};
use rand_core::TryCryptoRng;
use zeroize::Zeroizing;

/// ML-DSA key pair
#[derive(Clone, Debug)]
pub struct KeyPair {
    /// Public key
    public_key: PublicKey,
    /// Private key
    private_key: PrivateKey,
}

impl KeyPair {
    /// Generate a new ML-DSA key pair with the operating system's random
    /// number generator
    #[cfg(feature = "getrandom")]
    #[cfg_attr(docsrs, doc(cfg(feature = "getrandom")))]
    pub fn generate(parameter_set: ParameterSet) -> Result<Self> {
        Self::generate_with_rng(parameter_set, &mut getrandom::SysRng)
    }

    /// Generate a new ML-DSA key pair with `rng`
    pub fn generate_with_rng<R>(parameter_set: ParameterSet, rng: &mut R) -> Result<Self>
    where
        R: TryCryptoRng + ?Sized,
    {
        let mut seed = Zeroizing::new([0u8; 32]);
        rng.try_fill_bytes(seed.as_mut())
            .map_err(|_| Error::RandomnessError)?;

        seed_to_keypair(&seed, parameter_set)
    }

    /// Create a new key pair from existing public and private keys
    ///
    /// # Errors
    ///
    /// - `Error::InvalidParameterSet` if the keys have different parameter sets
    /// - `Error::InvalidPublicKey` if the public key does not belong to the
    ///   private key, or the private key is damaged
    pub fn from_keys(public_key: PublicKey, private_key: PrivateKey) -> Result<Self> {
        // Ensure both keys use the same parameter set
        if public_key.parameter_set() != private_key.parameter_set() {
            return Err(Error::InvalidParameterSet);
        }

        if !keys_match(public_key.as_bytes(), &private_key)? {
            return Err(Error::InvalidPublicKey);
        }

        Ok(Self::from_matching_keys(public_key, private_key))
    }

    /// The caller guarantees that the two keys belong together.
    pub(super) fn from_matching_keys(public_key: PublicKey, private_key: PrivateKey) -> Self {
        Self {
            public_key,
            private_key,
        }
    }

    /// Create a key pair from the 32-byte seed ξ of FIPS 204 ML-DSA.KeyGen
    pub fn from_seed(seed: &[u8; 32], parameter_set: ParameterSet) -> Result<Self> {
        seed_to_keypair(seed, parameter_set)
    }

    /// Get the public key
    pub fn public_key(&self) -> PublicKey {
        self.public_key.clone()
    }

    /// Get the private key
    pub fn private_key(&self) -> PrivateKey {
        self.private_key.clone()
    }

    /// Get the parameter set associated with this key pair
    pub fn parameter_set(&self) -> ParameterSet {
        self.public_key.parameter_set()
    }

    /// Pairwise consistency test, as FIPS 140-3 asks for after key
    /// generation: sign a fixed message deterministically and verify it.
    ///
    /// Run it after `generate` where a computation fault
    /// must not go unnoticed; it costs about one signature and one
    /// verification. [`from_keys`](Self::from_keys) already checks that the
    /// keys belong together.
    ///
    /// # Errors
    ///
    /// - `Error::InvalidPrivateKey` if the signature does not verify
    pub fn pairwise_check(&self) -> Result<()> {
        let message = b"turtl pairwise consistency test";
        let mode = super::SigningMode::Deterministic;
        let signature = super::sign(&self.private_key, message, b"", mode)?;
        match super::verify(&self.public_key, message, &signature, b"") {
            Ok(true) => Ok(()),
            _ => Err(Error::InvalidPrivateKey),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pairwise_check() {
        let ps = ParameterSet::MlDsa87;
        let a = KeyPair::from_seed(&[1; 32], ps).unwrap();
        let b = KeyPair::from_seed(&[2; 32], ps).unwrap();
        assert_eq!(a.pairwise_check(), Ok(()));
        let mixed = KeyPair::from_matching_keys(a.public_key(), b.private_key());
        assert_eq!(mixed.pairwise_check(), Err(Error::InvalidPrivateKey));
    }
}
