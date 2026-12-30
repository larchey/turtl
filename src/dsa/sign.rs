//! ML-DSA signing implementation.
//!
//! This module implements the signing algorithms for ML-DSA.

use super::internal::{
    ml_dsa_hash_sign_internal, ml_dsa_sign_internal, pure_message_prefix, Message,
};
use super::{HashFunction, Mu, PrivateKey, Signature, SigningMode};
use crate::error::{Error, Result};
use rand_core::TryCryptoRng;
use zeroize::Zeroizing;

/// Sign a message using ML-DSA
pub fn sign(
    private_key: &PrivateKey,
    message: &[u8],
    context: &[u8],
    mode: SigningMode,
) -> Result<Signature> {
    let rnd = mode_randomness(mode)?;
    sign_with_randomness(private_key, message, context, &rnd)
}

/// Sign a message using ML-DSA, hedged with randomness from `rng`
pub fn sign_with_rng<R>(
    private_key: &PrivateKey,
    message: &[u8],
    context: &[u8],
    rng: &mut R,
) -> Result<Signature>
where
    R: TryCryptoRng + ?Sized,
{
    let rnd = rng_randomness(rng)?;
    sign_with_randomness(private_key, message, context, &rnd)
}

fn sign_with_randomness(
    private_key: &PrivateKey,
    message: &[u8],
    context: &[u8],
    rnd: &[u8; 32],
) -> Result<Signature> {
    let prefix = pure_message_prefix(context)?;

    // Call internal signing function
    let signature_bytes = ml_dsa_sign_internal(
        private_key.as_bytes(),
        Message::Encoded(&[&prefix, message]),
        rnd,
        private_key.parameter_set(),
    )?;

    // Create signature object
    Signature::new(signature_bytes, private_key.parameter_set())
}

/// Sign mu, computed by the caller
pub fn sign_mu(private_key: &PrivateKey, mu: &Mu, mode: SigningMode) -> Result<Signature> {
    let rnd = mode_randomness(mode)?;
    sign_mu_with_randomness(private_key, mu, &rnd)
}

/// Sign mu, hedged with randomness from `rng`
pub fn sign_mu_with_rng<R>(private_key: &PrivateKey, mu: &Mu, rng: &mut R) -> Result<Signature>
where
    R: TryCryptoRng + ?Sized,
{
    let rnd = rng_randomness(rng)?;
    sign_mu_with_randomness(private_key, mu, &rnd)
}

fn sign_mu_with_randomness(private_key: &PrivateKey, mu: &Mu, rnd: &[u8; 32]) -> Result<Signature> {
    let signature_bytes = ml_dsa_sign_internal(
        private_key.as_bytes(),
        Message::Mu(mu.as_bytes()),
        rnd,
        private_key.parameter_set(),
    )?;
    Signature::new(signature_bytes, private_key.parameter_set())
}

/// Sign a message with pre-hashing using ML-DSA
pub fn hash_sign(
    private_key: &PrivateKey,
    message: &[u8],
    context: &[u8],
    hash_function: HashFunction,
    mode: SigningMode,
) -> Result<Signature> {
    let rnd = mode_randomness(mode)?;
    hash_sign_with_randomness(private_key, message, context, hash_function, &rnd)
}

/// Sign a message with pre-hashing using ML-DSA, hedged with randomness from
/// `rng`
pub fn hash_sign_with_rng<R>(
    private_key: &PrivateKey,
    message: &[u8],
    context: &[u8],
    hash_function: HashFunction,
    rng: &mut R,
) -> Result<Signature>
where
    R: TryCryptoRng + ?Sized,
{
    let rnd = rng_randomness(rng)?;
    hash_sign_with_randomness(private_key, message, context, hash_function, &rnd)
}

fn hash_sign_with_randomness(
    private_key: &PrivateKey,
    message: &[u8],
    context: &[u8],
    hash_function: HashFunction,
    rnd: &[u8; 32],
) -> Result<Signature> {
    // Call internal hash-then-sign function
    let signature_bytes = ml_dsa_hash_sign_internal(
        private_key.as_bytes(),
        message,
        context,
        hash_function,
        rnd,
        private_key.parameter_set(),
    )?;

    // Create signature object
    Signature::new(signature_bytes, private_key.parameter_set())
}

/// Fresh randomness from the operating system for hedged signing, zeros for
/// deterministic signing. Without the `getrandom` feature there is no
/// generator to use, and hedged signing fails.
fn mode_randomness(mode: SigningMode) -> Result<Zeroizing<[u8; 32]>> {
    match mode {
        SigningMode::Deterministic => Ok(Zeroizing::new([0u8; 32])),
        #[cfg(feature = "getrandom")]
        SigningMode::Hedged => rng_randomness(&mut getrandom::SysRng),
        #[cfg(not(feature = "getrandom"))]
        SigningMode::Hedged => Err(Error::RandomnessError),
    }
}

/// Fresh randomness from `rng`.
fn rng_randomness<R: TryCryptoRng + ?Sized>(rng: &mut R) -> Result<Zeroizing<[u8; 32]>> {
    let mut rnd = Zeroizing::new([0u8; 32]);
    rng.try_fill_bytes(rnd.as_mut())
        .map_err(|_| Error::RandomnessError)?;
    Ok(rnd)
}

// These tests sign with the operating system's random number generator.
#[cfg(all(test, feature = "getrandom"))]
mod tests {
    use super::*;
    use crate::dsa::{verify, KeyPair, ParameterSet};

    #[test]
    fn test_sign_verify() -> Result<()> {
        // Generate a key pair with the test parameter set
        let pair = KeyPair::generate(ParameterSet::MlDsa44)?;
        let (public_key, private_key) = (pair.public_key(), pair.private_key());

        // Test message
        let message = b"TURTL test message";
        let context = b"";

        // Sign the message
        let signature = sign(&private_key, message, context, SigningMode::Hedged)?;

        // Verify the signature
        let is_valid = verify(&public_key, message, &signature, context)?;

        assert!(is_valid);
        Ok(())
    }

    #[test]
    fn test_deterministic_signing() -> Result<()> {
        // Generate a key pair with the test parameter set
        let pair = KeyPair::generate(ParameterSet::MlDsa44)?;
        let (public_key, private_key) = (pair.public_key(), pair.private_key());

        // Test message
        let message = b"TURTL deterministic signature test";
        let context = b"";

        // Sign the message deterministically
        let signature1 = sign(&private_key, message, context, SigningMode::Deterministic)?;
        let signature2 = sign(&private_key, message, context, SigningMode::Deterministic)?;

        // Both signatures should be identical
        assert_eq!(signature1.as_bytes(), signature2.as_bytes());

        // Verify the signature
        let is_valid = verify(&public_key, message, &signature1, context)?;

        assert!(is_valid);
        Ok(())
    }
}
