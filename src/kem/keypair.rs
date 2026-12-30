//! ML-KEM key generation implementation.
//!
//! This module implements the key generation algorithm for ML-KEM.

use super::internal::{decapsulate_internal, encapsulate_deterministic_internal, seed_to_keypair};
use super::{ParameterSet, PrivateKey, PublicKey};
use crate::error::{Error, Result};
use crate::security::declassify::declassify;
use rand_core::TryCryptoRng;
use zeroize::Zeroizing;

/// ML-KEM key pair
#[derive(Clone, Debug)]
pub struct KeyPair {
    /// Public key (encapsulation key)
    public_key: PublicKey,
    /// Private key (decapsulation key)
    private_key: PrivateKey,
}

impl KeyPair {
    /// Generate a new ML-KEM key pair with the operating system's random
    /// number generator
    #[cfg(feature = "getrandom")]
    #[cfg_attr(docsrs, doc(cfg(feature = "getrandom")))]
    pub fn generate(parameter_set: ParameterSet) -> Result<Self> {
        Self::generate_with_rng(parameter_set, &mut getrandom::SysRng)
    }

    /// Generate a new ML-KEM key pair with `rng`
    pub fn generate_with_rng<R>(parameter_set: ParameterSet, rng: &mut R) -> Result<Self>
    where
        R: TryCryptoRng + ?Sized,
    {
        // FIPS 203 KeyGen draws two independent 32-byte seeds d and z.
        let mut d = Zeroizing::new([0u8; 32]);
        let mut z = Zeroizing::new([0u8; 32]);
        rng.try_fill_bytes(d.as_mut())
            .and_then(|()| rng.try_fill_bytes(z.as_mut()))
            .map_err(|_| Error::RandomnessError)?;

        seed_to_keypair(&d, &z, parameter_set)
    }

    /// Create a new key pair from existing public and private keys
    ///
    /// # Errors
    ///
    /// - `Error::InvalidParameterSet` if the keys have different parameter sets
    /// - `Error::InvalidPublicKey` if the public key does not belong to the
    ///   private key
    /// - `Error::InvalidPrivateKey` if the private key cannot decapsulate what
    ///   the public key encapsulates
    pub fn from_keys(public_key: PublicKey, private_key: PrivateKey) -> Result<Self> {
        // Ensure both keys use the same parameter set
        if public_key.parameter_set() != private_key.parameter_set() {
            return Err(Error::InvalidParameterSet);
        }

        // The private key contains its public key.
        if private_key.extract_public_key_bytes()? != public_key.as_bytes() {
            return Err(Error::InvalidPublicKey);
        }

        let pair = Self::from_matching_keys(public_key, private_key);
        pair.pairwise_check()?;
        Ok(pair)
    }

    /// The caller guarantees that the two keys belong together.
    pub(super) fn from_matching_keys(public_key: PublicKey, private_key: PrivateKey) -> Self {
        Self {
            public_key,
            private_key,
        }
    }

    /// Create a key pair from the two 32-byte seeds `d` and `z`, matching
    /// FIPS 203 ML-KEM.KeyGen_internal(d, z). This is the deterministic,
    /// KAT-reproducible entry point.
    pub fn from_seeds(d: &[u8; 32], z: &[u8; 32], parameter_set: ParameterSet) -> Result<Self> {
        seed_to_keypair(d, z, parameter_set)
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

    /// Pairwise consistency test (FIPS 203 Section 7.1, and the test FIPS 140-3
    /// asks for after key generation): encapsulate to the public key and check
    /// that the private key decapsulates the same secret.
    ///
    /// [`from_keys`](Self::from_keys) runs it. Run it after
    /// `generate` where a computation fault must not go
    /// unnoticed; it costs about one encapsulation and one decapsulation.
    ///
    /// # Errors
    ///
    /// - `Error::InvalidPrivateKey` if the private key does not decapsulate
    ///   what the public key encapsulates
    pub fn pairwise_check(&self) -> Result<()> {
        // It protects nothing, so the message can be fixed. Its outcome is
        // public: the error says it.
        let (ciphertext, secret) = encapsulate_deterministic_internal(&self.public_key, &[0; 32])?;
        if !declassify(decapsulate_internal(&self.private_key, &ciphertext)? == secret) {
            return Err(Error::InvalidPrivateKey);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pairwise_check() {
        let ps = ParameterSet::MlKem768;
        let a = KeyPair::from_seeds(&[1; 32], &[2; 32], ps).unwrap();
        let b = KeyPair::from_seeds(&[3; 32], &[4; 32], ps).unwrap();
        assert_eq!(a.pairwise_check(), Ok(()));
        let mixed = KeyPair::from_matching_keys(a.public_key(), b.private_key());
        assert_eq!(mixed.pairwise_check(), Err(Error::InvalidPrivateKey));
    }
}
