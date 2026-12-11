//! ML-DSA signing implementation.
//!
//! This module implements the signing algorithms for ML-DSA.

use super::internal::{ml_dsa_hash_sign_internal, ml_dsa_sign_internal, pure_message};
use super::{HashFunction, PrivateKey, Signature, SigningMode};
use crate::error::{Error, Result};
use rand::{rngs::OsRng, RngCore};
use zeroize::Zeroizing;

/// Sign a message using ML-DSA
pub fn sign(
    private_key: &PrivateKey,
    message: &[u8],
    context: &[u8],
    mode: SigningMode,
) -> Result<Signature> {
    let rnd = signing_randomness(mode)?;

    let formatted_message = pure_message(message, context)?;

    // Call internal signing function
    let signature_bytes = ml_dsa_sign_internal(
        private_key.as_bytes(),
        &formatted_message,
        &rnd,
        private_key.parameter_set(),
    )?;

    // Create signature object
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
    let rnd = signing_randomness(mode)?;

    // Call internal hash-then-sign function
    let signature_bytes = ml_dsa_hash_sign_internal(
        private_key.as_bytes(),
        message,
        context,
        hash_function,
        &rnd,
        private_key.parameter_set(),
    )?;

    // Create signature object
    Signature::new(signature_bytes, private_key.parameter_set())
}

/// Fresh randomness for hedged signing, zeros for deterministic signing.
fn signing_randomness(mode: SigningMode) -> Result<Zeroizing<[u8; 32]>> {
    let mut rnd = Zeroizing::new([0u8; 32]);
    if let SigningMode::Hedged = mode {
        OsRng
            .try_fill_bytes(rnd.as_mut())
            .map_err(|_| Error::RandomnessError)?;
    }
    Ok(rnd)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dsa::{key_gen, verify, ParameterSet};

    #[test]
    fn test_sign_verify() -> Result<()> {
        // Generate a key pair with the test parameter set
        let (public_key, private_key) = key_gen(ParameterSet::MlDsa44)?;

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
        let (public_key, private_key) = key_gen(ParameterSet::MlDsa44)?;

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
