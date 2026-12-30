//! External mu (FIPS 204 Section 6.2).
//!
//! Pure ML-DSA signs the message representative
//! mu = SHAKE256(tr || 0 || |ctx| || ctx || M, 64), where tr = SHAKE256(pk, 64).
//! [`MuHasher`] computes mu over a message fed in pieces, so a large file or
//! stream never has to be in memory at once, and mu can be computed on another
//! machine than the one holding the private key. [`sign_mu`](super::sign_mu)
//! and [`verify_mu`](super::verify_mu) take it. The signatures are ordinary
//! ML-DSA signatures: [`verify`](super::verify) accepts them for the whole
//! message, and `verify_mu` accepts those of [`sign`](super::sign).

use super::internal::pure_message_prefix;
use super::PublicKey;
use crate::common::hash::{h_function, SHAKE256Context};
use crate::error::Result;

/// The message representative mu of FIPS 204, 64 bytes.
///
/// It is computed from the public key, the context and the message, all public,
/// so it is not secret.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Mu([u8; 64]);

impl Mu {
    /// Compute mu for a whole message in memory: the same as feeding it to a
    /// [`MuHasher`] in one piece.
    ///
    /// # Errors
    ///
    /// - `Error::ContextTooLong` if the context has more than 255 bytes
    pub fn new(public_key: &PublicKey, message: &[u8], context: &[u8]) -> Result<Self> {
        let mut hasher = MuHasher::new(public_key, context)?;
        hasher.update(message);
        Ok(hasher.finalize())
    }

    /// Take mu computed elsewhere, for example by another implementation's
    /// external-mu interface. It must have been computed with the signer's
    /// public key; a signature made from any other mu does not verify.
    pub const fn from_bytes(bytes: [u8; 64]) -> Self {
        Self(bytes)
    }

    /// The 64 bytes of mu.
    pub const fn as_bytes(&self) -> &[u8; 64] {
        &self.0
    }
}

/// Computes [`Mu`] over a message given in pieces.
///
/// ```
/// use turtl::dsa::{verify, verify_mu, sign_mu, KeyPair, MuHasher, ParameterSet, SigningMode};
///
/// # fn main() -> Result<(), turtl::Error> {
/// let pair = KeyPair::from_seed(&[7; 32], ParameterSet::MlDsa87)?;
/// let mut hasher = MuHasher::new(&pair.public_key(), b"bundle-v1")?;
/// for chunk in [&b"first part, "[..], b"second part"] {
///     hasher.update(chunk);
/// }
/// let mu = hasher.finalize();
/// let signature = sign_mu(&pair.private_key(), &mu, SigningMode::Deterministic)?;
///
/// assert!(verify_mu(&pair.public_key(), &mu, &signature)?);
/// let whole = b"first part, second part";
/// assert!(verify(&pair.public_key(), whole, &signature, b"bundle-v1")?);
/// # Ok(())
/// # }
/// ```
pub struct MuHasher(SHAKE256Context);

impl MuHasher {
    /// Start computing mu for a message signed under `public_key` with the
    /// context string `context`.
    ///
    /// # Errors
    ///
    /// - `Error::ContextTooLong` if the context has more than 255 bytes
    pub fn new(public_key: &PublicKey, context: &[u8]) -> Result<Self> {
        let prefix = pure_message_prefix(context)?;
        let mut shake = SHAKE256Context::init();
        shake.absorb(&h_function(public_key.as_bytes(), 64));
        shake.absorb(&prefix);
        Ok(Self(shake))
    }

    /// Feed the next piece of the message.
    pub fn update(&mut self, piece: &[u8]) {
        self.0.absorb(piece);
    }

    /// Finish: mu for the pieces fed so far.
    pub fn finalize(mut self) -> Mu {
        let mut mu = [0u8; 64];
        self.0.squeeze_into(&mut mu);
        Mu(mu)
    }
}

impl core::fmt::Debug for MuHasher {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("MuHasher")
    }
}
