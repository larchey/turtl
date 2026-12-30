//! ML-DSA (Module-Lattice-Based Digital Signature Algorithm) implementation.
//!
//! This module implements the ML-DSA algorithm as specified in NIST FIPS 204.
//! ML-DSA is a post-quantum digital signature scheme based on the Module-LWE problem.
//!
//! # Overview
//!
//! ML-DSA is a digital signature algorithm standardized by NIST (FIPS 204) that provides
//! security against both classical and quantum computer attacks. It is based on the
//! mathematical hardness of the Module Learning With Errors (M-LWE) and Module Short Integer
//! Solution (M-SIS) problems over polynomial rings.
//!
//! # Parameter Sets
//!
//! ML-DSA defines three parameter sets with different security levels:
//!
//! - **ML-DSA-44**: Security category 2 (comparable to SHA-256/SHA3-256)
//! - **ML-DSA-65**: Security category 3 (comparable to AES-192)
//! - **ML-DSA-87**: Security category 5 (comparable to AES-256)
//!
//! # Signing Modes
//!
//! This implementation supports two signing modes:
//!
//! - **Hedged Mode** (recommended): Combines deterministic signing with fresh randomness
//!   to provide defense-in-depth against side-channel attacks and RNG failures.
//! - **Deterministic Mode**: Uses only the message and private key (no randomness),
//!   producing the same signature for the same message/key combination.
//!
//! # Context Strings
//!
//! ML-DSA supports optional context strings (up to 255 bytes) that can be used to
//! provide domain separation or additional authenticated data. The context is bound
//! to the signature and must match during verification.
//!
//! # Security notes
//!
//! - **Input validation**: `PrivateKey::new` checks that s1/s2 coefficients lie in [-η, η];
//!   `verify` returns `Ok(false)` for any malformed signature.
//! - **Side channels**: arithmetic on secret data is branch-free and division-free; the
//!   number of signing iterations is observable, as in FIPS 204 itself.
//! - **Zeroization**: private keys and intermediate secrets are wiped on drop.
//!
//! See `SECURITY.md` for the assurance evidence and limitations.
//!
//! # Usage Example
//!
//! ```no_run
//! use turtl::dsa::{KeyPair, sign, verify, ParameterSet, SigningMode};
//!
//! # fn main() -> Result<(), turtl::error::Error> {
//! // Generate a key pair
//! let pair = KeyPair::generate(ParameterSet::MlDsa65)?;
//! let (public_key, private_key) = (pair.public_key(), pair.private_key());
//!
//! // Sign a message in hedged mode (recommended)
//! let message = b"Hello, post-quantum world!";
//! let context = b"example-app-v1";
//! let signature = sign(&private_key, message, context, SigningMode::Hedged)?;
//!
//! // Verify the signature
//! let is_valid = verify(&public_key, message, &signature, context)?;
//! assert!(is_valid);
//! # Ok(())
//! # }
//! ```
//!
//! # FIPS 204 Compliance
//!
//! All parameter sets are implemented and checked against NIST's ACVP vectors. The
//! implementation is not a validated (CAVP/CMVP) module, and it has no protection
//! against fault attacks.

use crate::error::{Error, Result};
use alloc::vec::Vec;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

#[cfg(feature = "pkcs8")]
mod der_keys;
pub(crate) mod internal;
#[cfg(feature = "pkcs8")]
pub use der_keys::encode_seed_pkcs8;
mod keypair;
mod mu;
mod params;
mod sign;
mod verify;

pub use keypair::KeyPair;
pub use mu::{Mu, MuHasher};
pub use params::ParameterSet;

/// ML-DSA signing mode.
///
/// This enum specifies how randomness is used during the signing operation.
/// ML-DSA supports two signing modes as specified in FIPS 204.
///
/// # Modes
///
/// - **Hedged** (recommended): Combines deterministic signing with fresh randomness
///   to provide defense-in-depth against side-channel attacks and RNG failures.
///   This is the recommended mode for most applications.
/// - **Deterministic**: Uses only the message and private key (no randomness),
///   producing the same signature for the same message/key combination. This mode
///   can be useful for testing or specific applications requiring reproducibility.
///
/// # Security Considerations
///
/// - **Hedged mode** is more resistant to side-channel attacks and provides protection
///   against RNG failures or manipulation.
/// - **Deterministic mode** may be vulnerable to attacks if the same message is signed
///   multiple times and side-channel information is leaked.
/// - For production use, hedged mode is strongly recommended unless there is a specific
///   requirement for deterministic signatures.
///
/// # Example
///
/// ```no_run
/// use turtl::dsa::{KeyPair, sign, SigningMode, ParameterSet};
///
/// # fn main() -> Result<(), turtl::error::Error> {
/// let pair = KeyPair::generate(ParameterSet::MlDsa65)?;
/// let (public_key, private_key) = (pair.public_key(), pair.private_key());
/// let message = b"Important message";
/// let context = b"";
///
/// // Use hedged mode (recommended)
/// let signature1 = sign(&private_key, message, context, SigningMode::Hedged)?;
///
/// // Use deterministic mode
/// let signature2 = sign(&private_key, message, context, SigningMode::Deterministic)?;
/// # Ok(())
/// # }
/// ```
///
/// # Reference
///
/// FIPS 204 Section 3.4 - hedged and deterministic signing
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SigningMode {
    /// Default mode that uses fresh randomness for protection against side-channel attacks
    ///
    /// The randomness comes from the operating system, through the `getrandom`
    /// feature. Without it, signing in this mode returns
    /// `Error::RandomnessError`: use `sign_with_rng` or `hash_sign_with_rng`.
    Hedged,
    /// Deterministic mode that does not use fresh randomness
    Deterministic,
}

/// ML-DSA public key (verification key).
///
/// This type represents a public key for the ML-DSA digital signature algorithm.
/// The public key is used to verify signatures created with the corresponding private key.
///
/// # Security Features
///
/// - Immutable after creation to prevent accidental modification
/// - Size validated during construction
///
/// # Example
///
/// ```no_run
/// use turtl::dsa::{KeyPair, sign, verify, SigningMode, ParameterSet};
///
/// # fn main() -> Result<(), turtl::error::Error> {
/// let pair = KeyPair::generate(ParameterSet::MlDsa65)?;
/// let (public_key, private_key) = (pair.public_key(), pair.private_key());
///
/// let message = b"Message to sign";
/// let context = b"";
/// let signature = sign(&private_key, message, context, SigningMode::Hedged)?;
///
/// // Use public key to verify the signature
/// let is_valid = verify(&public_key, message, &signature, context)?;
/// assert!(is_valid);
///
/// println!("Public key size: {} bytes", public_key.as_bytes().len());
/// println!("Parameter set: {:?}", public_key.parameter_set());
/// # Ok(())
/// # }
/// ```
///
/// # Reference
///
/// FIPS 204 Section 5.1 - Key Generation
#[derive(Clone, Debug)]
pub struct PublicKey {
    /// Raw byte representation of the public key
    bytes: Vec<u8>,
    /// Parameter set associated with this key
    parameter_set: ParameterSet,
}

impl Zeroize for PublicKey {
    fn zeroize(&mut self) {
        self.bytes.zeroize();
    }
}

impl PublicKey {
    /// Create a new public key from raw bytes.
    ///
    /// # Arguments
    ///
    /// * `bytes` - The raw byte representation of the public key
    /// * `parameter_set` - The ML-DSA parameter set this key belongs to
    ///
    /// # Returns
    ///
    /// A new `PublicKey` instance if the bytes are valid.
    ///
    /// # Errors
    ///
    /// Returns `Error::InvalidPublicKey` if the byte length doesn't match the
    /// expected size for the given parameter set.
    ///
    /// # Example
    ///
    /// ```no_run
    /// use turtl::dsa::{PublicKey, ParameterSet};
    ///
    /// # fn main() -> Result<(), turtl::error::Error> {
    /// let bytes = vec![0u8; ParameterSet::MlDsa65.public_key_size()];
    /// let public_key = PublicKey::new(bytes, ParameterSet::MlDsa65)?;
    /// # Ok(())
    /// # }
    /// ```
    pub fn new(bytes: Vec<u8>, parameter_set: ParameterSet) -> Result<Self> {
        // Check if the bytes have the correct length
        let expected_len = parameter_set.public_key_size();
        if bytes.len() != expected_len {
            return Err(Error::InvalidPublicKey);
        }

        Ok(Self {
            bytes,
            parameter_set,
        })
    }

    /// Get the raw bytes of the public key.
    ///
    /// Returns a reference to the byte representation of this public key.
    /// This can be used for serialization or transmission.
    ///
    /// # Example
    ///
    /// ```no_run
    /// use turtl::dsa::{KeyPair, ParameterSet};
    ///
    /// # fn main() -> Result<(), turtl::error::Error> {
    /// let public_key = KeyPair::generate(ParameterSet::MlDsa65)?.public_key();
    /// let bytes = public_key.as_bytes();
    /// assert_eq!(bytes.len(), ParameterSet::MlDsa65.public_key_size());
    /// # Ok(())
    /// # }
    /// ```
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Get the parameter set associated with this key.
    ///
    /// Returns the ML-DSA parameter set (ML-DSA-44, ML-DSA-65, or ML-DSA-87)
    /// that was used to generate this key.
    ///
    /// # Example
    ///
    /// ```no_run
    /// use turtl::dsa::{KeyPair, ParameterSet};
    ///
    /// # fn main() -> Result<(), turtl::error::Error> {
    /// let public_key = KeyPair::generate(ParameterSet::MlDsa65)?.public_key();
    /// assert_eq!(public_key.parameter_set(), ParameterSet::MlDsa65);
    /// # Ok(())
    /// # }
    /// ```
    pub fn parameter_set(&self) -> ParameterSet {
        self.parameter_set
    }
}

/// ML-DSA private key (signing key).
///
/// This type represents a private key for the ML-DSA digital signature algorithm.
/// The private key is used to create signatures that can be verified using the
/// corresponding public key.
///
/// # Security Features
///
/// - Zeroized on drop; `Debug` output is redacted
/// - Immutable after creation to prevent accidental modification
/// - Size validated during construction
///
/// # Example
///
/// ```no_run
/// use turtl::dsa::{KeyPair, sign, verify, SigningMode, ParameterSet};
///
/// # fn main() -> Result<(), turtl::error::Error> {
/// let pair = KeyPair::generate(ParameterSet::MlDsa65)?;
/// let (public_key, private_key) = (pair.public_key(), pair.private_key());
///
/// let message = b"Message to sign";
/// let context = b"";
/// let signature = sign(&private_key, message, context, SigningMode::Hedged)?;
///
/// let is_valid = verify(&public_key, message, &signature, context)?;
/// assert!(is_valid);
/// # Ok(())
/// # }
/// ```
///
/// # Reference
///
/// FIPS 204 Section 5.1 - Key Generation
#[derive(Clone)]
pub struct PrivateKey {
    /// Raw byte representation of the private key
    bytes: Vec<u8>,
    /// Parameter set associated with this key
    parameter_set: ParameterSet,
}

impl Zeroize for PrivateKey {
    fn zeroize(&mut self) {
        self.bytes.zeroize();
    }
}

impl ZeroizeOnDrop for PrivateKey {}

impl Drop for PrivateKey {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl core::fmt::Debug for PrivateKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("PrivateKey")
            .field("parameter_set", &self.parameter_set)
            .field("bytes", &"<redacted>")
            .finish()
    }
}

impl PrivateKey {
    /// Create a new private key from raw bytes.
    ///
    /// # Arguments
    ///
    /// * `bytes` - The raw byte representation of the private key
    /// * `parameter_set` - The ML-DSA parameter set this key belongs to
    ///
    /// # Returns
    ///
    /// A new `PrivateKey` instance if the bytes are valid.
    ///
    /// # Errors
    ///
    /// Returns `Error::InvalidPrivateKey` if the byte length doesn't match the
    /// expected size for the given parameter set.
    ///
    /// # Security
    ///
    /// The private key will be automatically zeroized when dropped.
    ///
    /// # Example
    ///
    /// ```no_run
    /// use turtl::dsa::{PrivateKey, ParameterSet};
    ///
    /// # fn main() -> Result<(), turtl::error::Error> {
    /// let bytes = vec![0u8; ParameterSet::MlDsa65.private_key_size()];
    /// let private_key = PrivateKey::new(bytes, ParameterSet::MlDsa65)?;
    /// # Ok(())
    /// # }
    /// ```
    pub fn new(bytes: Vec<u8>, parameter_set: ParameterSet) -> Result<Self> {
        // Check if the bytes have the correct length
        // Wiped if the key is rejected below.
        let mut bytes = Zeroizing::new(bytes);
        let expected_len = parameter_set.private_key_size();
        if bytes.len() != expected_len {
            return Err(Error::InvalidPrivateKey);
        }

        // Reject keys whose s1/s2 coefficients fall outside [-η, η] here, rather
        // than letting every later sign() call fail with an encoding error.
        if !internal::private_key_is_well_formed(&bytes, parameter_set) {
            return Err(Error::InvalidPrivateKey);
        }

        Ok(Self {
            bytes: core::mem::take(&mut *bytes),
            parameter_set,
        })
    }

    /// Get the raw bytes of the private key.
    ///
    /// Returns a reference to the byte representation of this private key.
    ///
    /// # Security
    ///
    /// Handle these bytes with care as they contain sensitive cryptographic material.
    /// The private key should be stored securely and never transmitted in plaintext.
    ///
    /// # Example
    ///
    /// ```no_run
    /// use turtl::dsa::{KeyPair, ParameterSet};
    ///
    /// # fn main() -> Result<(), turtl::error::Error> {
    /// let private_key = KeyPair::generate(ParameterSet::MlDsa65)?.private_key();
    /// let bytes = private_key.as_bytes();
    /// assert_eq!(bytes.len(), ParameterSet::MlDsa65.private_key_size());
    /// # Ok(())
    /// # }
    /// ```
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Get the parameter set associated with this key.
    ///
    /// Returns the ML-DSA parameter set (ML-DSA-44, ML-DSA-65, or ML-DSA-87)
    /// that was used to generate this key.
    ///
    /// # Example
    ///
    /// ```no_run
    /// use turtl::dsa::{KeyPair, ParameterSet};
    ///
    /// # fn main() -> Result<(), turtl::error::Error> {
    /// let private_key = KeyPair::generate(ParameterSet::MlDsa65)?.private_key();
    /// assert_eq!(private_key.parameter_set(), ParameterSet::MlDsa65);
    /// # Ok(())
    /// # }
    /// ```
    pub fn parameter_set(&self) -> ParameterSet {
        self.parameter_set
    }
}

/// ML-DSA signature.
///
/// This type represents a digital signature produced by the ML-DSA signing operation.
/// The signature can be verified using the corresponding public key to authenticate
/// the message and prove it was signed by the holder of the private key.
///
/// # Security Features
///
/// - Immutable after creation
/// - Size validated during construction
///
/// # Example
///
/// ```no_run
/// use turtl::dsa::{KeyPair, sign, verify, SigningMode, ParameterSet};
///
/// # fn main() -> Result<(), turtl::error::Error> {
/// let pair = KeyPair::generate(ParameterSet::MlDsa65)?;
/// let (public_key, private_key) = (pair.public_key(), pair.private_key());
/// let message = b"Important message";
/// let context = b"";
///
/// // Create a signature
/// let signature = sign(&private_key, message, context, SigningMode::Hedged)?;
///
/// // Verify the signature
/// let is_valid = verify(&public_key, message, &signature, context)?;
/// assert!(is_valid);
///
/// println!("Signature size: {} bytes", signature.as_bytes().len());
/// # Ok(())
/// # }
/// ```
///
/// # Reference
///
/// FIPS 204 Section 5.2 - Signature Generation
#[derive(Clone, Debug)]
pub struct Signature {
    /// Raw byte representation of the signature
    bytes: Vec<u8>,
    /// Parameter set associated with this signature
    parameter_set: ParameterSet,
}

impl Zeroize for Signature {
    fn zeroize(&mut self) {
        self.bytes.zeroize();
    }
}

impl Signature {
    /// Create a new signature from raw bytes.
    ///
    /// # Arguments
    ///
    /// * `bytes` - The raw byte representation of the signature
    /// * `parameter_set` - The ML-DSA parameter set this signature belongs to
    ///
    /// # Returns
    ///
    /// A new `Signature` instance if the bytes are valid.
    ///
    /// # Errors
    ///
    /// Returns `Error::InvalidSignature` if the byte length doesn't match the
    /// expected size for the given parameter set.
    ///
    /// # Example
    ///
    /// ```no_run
    /// use turtl::dsa::{Signature, ParameterSet};
    ///
    /// # fn main() -> Result<(), turtl::error::Error> {
    /// let bytes = vec![0u8; ParameterSet::MlDsa65.signature_size()];
    /// let signature = Signature::new(bytes, ParameterSet::MlDsa65)?;
    /// # Ok(())
    /// # }
    /// ```
    pub fn new(bytes: Vec<u8>, parameter_set: ParameterSet) -> Result<Self> {
        // Check if the bytes have the correct length
        let expected_len = parameter_set.signature_size();
        if bytes.len() != expected_len {
            return Err(Error::InvalidSignature);
        }

        Ok(Self {
            bytes,
            parameter_set,
        })
    }

    /// Get the raw bytes of the signature.
    ///
    /// Returns a reference to the byte representation of this signature.
    /// This can be used for serialization or transmission.
    ///
    /// # Example
    ///
    /// ```no_run
    /// use turtl::dsa::{KeyPair, sign, SigningMode, ParameterSet};
    ///
    /// # fn main() -> Result<(), turtl::error::Error> {
    /// let private_key = KeyPair::generate(ParameterSet::MlDsa65)?.private_key();
    /// let signature = sign(&private_key, b"message", b"", SigningMode::Hedged)?;
    /// let bytes = signature.as_bytes();
    /// assert_eq!(bytes.len(), ParameterSet::MlDsa65.signature_size());
    /// # Ok(())
    /// # }
    /// ```
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Get the parameter set associated with this signature.
    ///
    /// Returns the ML-DSA parameter set that was used to create this signature.
    ///
    /// # Example
    ///
    /// ```no_run
    /// use turtl::dsa::{KeyPair, sign, SigningMode, ParameterSet};
    ///
    /// # fn main() -> Result<(), turtl::error::Error> {
    /// let private_key = KeyPair::generate(ParameterSet::MlDsa65)?.private_key();
    /// let signature = sign(&private_key, b"message", b"", SigningMode::Hedged)?;
    /// assert_eq!(signature.parameter_set(), ParameterSet::MlDsa65);
    /// # Ok(())
    /// # }
    /// ```
    pub fn parameter_set(&self) -> ParameterSet {
        self.parameter_set
    }
}

/// Supported hash functions for pre-hash mode.
///
/// This enum specifies the hash function to use when signing or verifying
/// messages in pre-hash mode. Pre-hash mode is useful for signing large
/// messages, as the message is hashed before signing rather than processing
/// the entire message directly.
///
/// # Hash Functions
///
/// - **SHA3-256**: 256-bit output from SHA3-256
/// - **SHA3-512**: 512-bit output from SHA3-512
/// - **SHAKE128**: 256-bit output from SHAKE128 XOF
/// - **SHAKE256**: 512-bit output from SHAKE256 XOF
///
/// # Strength
///
/// The signature is only as strong as the hash. FIPS 204 Section 5.4 and
/// FIPS 205 Section 10.2.2 ask for at least λ bits of collision and second
/// preimage strength, where λ is 128, 192 or 256 for the parameter set, and
/// turtl enforces it: a weaker hash fails with
/// [`Error::HashTooWeak`], when signing and when
/// verifying.
///
/// | Collision strength | Hash functions | Parameter sets |
/// |---|---|---|
/// | 128 bits | SHA-256, SHA-512/256, SHA3-256, SHAKE128 | ML-DSA-44, SLH-DSA-*-128* |
/// | 192 bits | SHA-384, SHA3-384 | the above, ML-DSA-65, SLH-DSA-*-192* |
/// | 256 bits | SHA-512, SHA3-512, SHAKE256 | every parameter set |
///
/// The 224-bit hashes whose OIDs the standards also define (SHA-224,
/// SHA-512/224, SHA3-224) have 112 bits of collision strength, too little
/// for any parameter set, so turtl leaves them out.
///
/// # Example
///
/// ```no_run
/// use turtl::dsa::{KeyPair, hash_sign, hash_verify, SigningMode, HashFunction, ParameterSet};
///
/// # fn main() -> Result<(), turtl::error::Error> {
/// let pair = KeyPair::generate(ParameterSet::MlDsa65)?;
/// let (public_key, private_key) = (pair.public_key(), pair.private_key());
/// let large_message = vec![0u8; 1024 * 1024]; // 1 MB message
/// let context = b"";
///
/// // Use pre-hash mode with SHA3-512
/// let signature = hash_sign(
///     &private_key,
///     &large_message,
///     context,
///     HashFunction::SHA3_512,
///     SigningMode::Hedged
/// )?;
///
/// let is_valid = hash_verify(
///     &public_key,
///     &large_message,
///     &signature,
///     context,
///     HashFunction::SHA3_512
/// )?;
/// assert!(is_valid);
/// # Ok(())
/// # }
/// ```
///
/// # Reference
///
/// FIPS 204 Section 5.4 - HashML-DSA

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum HashFunction {
    /// SHA3-256 hash function with 256-bit output
    SHA3_256,
    /// SHA3-512 hash function with 512-bit output
    SHA3_512,
    /// SHAKE128 extendable-output function with 256-bit output
    SHAKE128,
    /// SHAKE256 extendable-output function with 512-bit output
    SHAKE256,
    /// SHA-256 (FIPS 180-4)
    SHA2_256,
    /// SHA-384 (FIPS 180-4)
    SHA2_384,
    /// SHA-512 (FIPS 180-4)
    SHA2_512,
    /// SHA-512/256 (FIPS 180-4)
    SHA2_512_256,
    /// SHA3-384 (FIPS 202)
    SHA3_384,
}

impl HashFunction {
    /// Collision strength in bits: half the digest length.
    ///
    /// Pre-hash signing and verification need at least the parameter set's
    /// λ ([`ParameterSet::lambda`], or 8n for SLH-DSA) and fail with
    /// [`Error::HashTooWeak`] otherwise.
    pub const fn collision_strength(&self) -> usize {
        match self {
            Self::SHA2_256 | Self::SHA2_512_256 | Self::SHA3_256 | Self::SHAKE128 => 128,
            Self::SHA2_384 | Self::SHA3_384 => 192,
            Self::SHA2_512 | Self::SHA3_512 | Self::SHAKE256 => 256,
        }
    }
}

/// Sign a message.
///
/// This function creates a digital signature for the provided message using the
/// private key. The signature can later be verified using the corresponding public key.
///
/// # Arguments
///
/// * `private_key` - The ML-DSA private key to use for signing
/// * `message` - The message to sign (arbitrary length)
/// * `context` - Optional context string (up to 255 bytes) for domain separation
/// * `mode` - Signing mode (Hedged or Deterministic)
///
/// # Returns
///
/// A `Signature` that can be verified with the corresponding public key.
///
/// # Errors
///
/// - `Error::ContextTooLong` if the context exceeds 255 bytes
/// - `Error::RandomnessError` if RNG fails (only in Hedged mode)
///
/// # Example
///
/// ```no_run
/// use turtl::dsa::{KeyPair, sign, verify, SigningMode, ParameterSet};
///
/// # fn main() -> Result<(), turtl::error::Error> {
/// let pair = KeyPair::generate(ParameterSet::MlDsa65)?;
/// let (public_key, private_key) = (pair.public_key(), pair.private_key());
///
/// // Sign a message in hedged mode (recommended)
/// let message = b"Important message";
/// let context = b"app-v1.0";
/// let signature = sign(&private_key, message, context, SigningMode::Hedged)?;
///
/// // Verify the signature
/// let is_valid = verify(&public_key, message, &signature, context)?;
/// assert!(is_valid);
/// # Ok(())
/// # }
/// ```
///
/// # Security
///
/// - Hedged mode (recommended) provides defense-in-depth against side-channel attacks
/// - Context strings provide domain separation and prevent signature reuse across applications
/// - The signature proves knowledge of the private key without revealing it
/// - Each signature in hedged mode uses fresh randomness
///
/// # Reference
///
/// FIPS 204 Section 5.2 - ML-DSA.Sign
pub fn sign(
    private_key: &PrivateKey,
    message: &[u8],
    context: &[u8],
    mode: SigningMode,
) -> Result<Signature> {
    sign::sign(private_key, message, context, mode)
}

/// Sign a message, hedged with randomness from `rng`.
///
/// The same as [`sign()`](fn@sign) in hedged mode, for platforms without an
/// operating system random number generator, or to choose the generator.
///
/// # Errors
///
/// - `Error::ContextTooLong` if the context has more than 255 bytes
/// - `Error::RandomnessError` if `rng` fails
pub fn sign_with_rng<R>(
    private_key: &PrivateKey,
    message: &[u8],
    context: &[u8],
    rng: &mut R,
) -> Result<Signature>
where
    R: rand_core::TryCryptoRng + ?Sized,
{
    sign::sign_with_rng(private_key, message, context, rng)
}

/// Verify a signature.
///
/// This function verifies that a signature is valid for a given message and public key.
/// It checks that the signature was created by the holder of the corresponding private key.
///
/// # Arguments
///
/// * `public_key` - The ML-DSA public key to use for verification
/// * `message` - The message that was signed (must match exactly)
/// * `signature` - The signature to verify
/// * `context` - Context string used during signing (must match exactly)
///
/// # Returns
///
/// Returns `Ok(true)` if the signature is valid, `Ok(false)` if invalid.
///
/// # Errors
///
/// - `Error::ContextTooLong` if the context exceeds 255 bytes
/// - `Error::InvalidParameterSet` if the key and the signature have different parameter sets
///
/// # Example
///
/// ```no_run
/// use turtl::dsa::{KeyPair, sign, verify, SigningMode, ParameterSet};
///
/// # fn main() -> Result<(), turtl::error::Error> {
/// let pair = KeyPair::generate(ParameterSet::MlDsa65)?;
/// let (public_key, private_key) = (pair.public_key(), pair.private_key());
///
/// let message = b"Message to authenticate";
/// let context = b"";
/// let signature = sign(&private_key, message, context, SigningMode::Hedged)?;
///
/// // Verify with correct message
/// assert!(verify(&public_key, message, &signature, context)?);
///
/// // Verification fails with wrong message
/// let wrong_message = b"Different message";
/// assert!(!verify(&public_key, wrong_message, &signature, context)?);
/// # Ok(())
/// # }
/// ```
///
/// # Security
///
/// - Verification handles only public data and is not constant-time
/// - Both the message and context must match exactly for verification to succeed
/// - A valid signature proves the signer had access to the private key
/// - Invalid signatures return `false` rather than an error
///
/// # Reference
///
/// FIPS 204 Section 5.3 - ML-DSA.Verify
pub fn verify(
    public_key: &PublicKey,
    message: &[u8],
    signature: &Signature,
    context: &[u8],
) -> Result<bool> {
    verify::verify(public_key, message, signature, context)
}

/// Sign mu, the message representative, computed by the caller (FIPS 204
/// Section 6.2, "external mu").
///
/// The signature is the one [`sign()`](fn@sign) makes for the same message and
/// context. Use a [`MuHasher`] to compute mu over a message too large to hold
/// in memory, or on another machine than the one with the private key.
///
/// # Errors
///
/// - `Error::RandomnessError` if the generator fails (only in hedged mode)
///
/// # Security
///
/// mu must come from the signer's own public key: a signature made from any
/// other mu does not verify. Signing mu that someone else computed signs
/// whatever message they hashed, so take it only from a party you would let
/// choose the message.
pub fn sign_mu(private_key: &PrivateKey, mu: &Mu, mode: SigningMode) -> Result<Signature> {
    sign::sign_mu(private_key, mu, mode)
}

/// Sign mu, hedged with randomness from `rng`.
///
/// The same as [`sign_mu()`](fn@sign_mu) in hedged mode.
///
/// # Errors
///
/// - `Error::RandomnessError` if `rng` fails
pub fn sign_mu_with_rng<R>(private_key: &PrivateKey, mu: &Mu, rng: &mut R) -> Result<Signature>
where
    R: rand_core::TryCryptoRng + ?Sized,
{
    sign::sign_mu_with_rng(private_key, mu, rng)
}

/// Verify a signature over mu, the message representative, computed by the
/// caller (FIPS 204 Section 6.2, "external mu").
///
/// Accepts exactly the signatures [`verify()`](fn@verify) accepts for the
/// message and context mu was computed from, with this public key.
///
/// Returns `Ok(false)` for an invalid signature.
///
/// # Errors
///
/// - `Error::InvalidParameterSet` if the key and the signature have different parameter sets
pub fn verify_mu(public_key: &PublicKey, mu: &Mu, signature: &Signature) -> Result<bool> {
    verify::verify_mu(public_key, mu, signature)
}

/// Sign a message with pre-hashing.
///
/// This function signs a pre-hashed version of the message rather than the message itself.
/// Pre-hashing is useful for signing large messages, as only the hash needs to be processed
/// by the signature algorithm. This is also known as HashML-DSA.
///
/// # Arguments
///
/// * `private_key` - The ML-DSA private key to use for signing
/// * `message` - The message to hash and sign (arbitrary length)
/// * `context` - Optional context string (up to 255 bytes) for domain separation
/// * `hash_function` - Hash function to use for pre-hashing
/// * `mode` - Signing mode (Hedged or Deterministic)
///
/// # Returns
///
/// A `Signature` that can be verified with `hash_verify` using the same hash function.
///
/// # Errors
///
/// - `Error::ContextTooLong` if the context exceeds 255 bytes
/// - `Error::HashTooWeak` if the hash is weaker than the parameter set (see [`HashFunction`])
/// - `Error::RandomnessError` if RNG fails (only in Hedged mode)
///
/// # Example
///
/// ```no_run
/// use turtl::dsa::{KeyPair, hash_sign, hash_verify, SigningMode, HashFunction, ParameterSet};
///
/// # fn main() -> Result<(), turtl::error::Error> {
/// let pair = KeyPair::generate(ParameterSet::MlDsa65)?;
/// let (public_key, private_key) = (pair.public_key(), pair.private_key());
///
/// // Sign a large message using pre-hashing
/// let large_message = vec![0u8; 1024 * 1024]; // 1 MB
/// let context = b"";
/// let signature = hash_sign(
///     &private_key,
///     &large_message,
///     context,
///     HashFunction::SHA3_512,
///     SigningMode::Hedged
/// )?;
///
/// // Verify using the same hash function
/// let is_valid = hash_verify(
///     &public_key,
///     &large_message,
///     &signature,
///     context,
///     HashFunction::SHA3_512
/// )?;
/// assert!(is_valid);
/// # Ok(())
/// # }
/// ```
///
/// # Security
///
/// - Pre-hashing improves performance for large messages
/// - The hash function used for signing MUST match the one used for verification
/// - The signature is only as strong as the hash: see [`HashFunction`] for which one to use
/// - For maximum security with small messages, use `sign()` instead
///
/// # Reference
///
/// FIPS 204 Section 5.4 - HashML-DSA.Sign
pub fn hash_sign(
    private_key: &PrivateKey,
    message: &[u8],
    context: &[u8],
    hash_function: HashFunction,
    mode: SigningMode,
) -> Result<Signature> {
    sign::hash_sign(private_key, message, context, hash_function, mode)
}

/// Sign a message with pre-hashing, hedged with randomness from `rng`.
///
/// The same as [`hash_sign`] in hedged mode, for platforms without an
/// operating system random number generator, or to choose the generator.
///
/// # Errors
///
/// - `Error::ContextTooLong` if the context has more than 255 bytes
/// - `Error::HashTooWeak` if the hash is weaker than the parameter set (see [`HashFunction`])
/// - `Error::RandomnessError` if `rng` fails
pub fn hash_sign_with_rng<R>(
    private_key: &PrivateKey,
    message: &[u8],
    context: &[u8],
    hash_function: HashFunction,
    rng: &mut R,
) -> Result<Signature>
where
    R: rand_core::TryCryptoRng + ?Sized,
{
    sign::hash_sign_with_rng(private_key, message, context, hash_function, rng)
}

/// Verify a signature with pre-hashing.
///
/// This function verifies a signature created with `hash_sign()`. The message is hashed
/// using the specified hash function before verification, matching the pre-hash mode
/// used during signing.
///
/// # Arguments
///
/// * `public_key` - The ML-DSA public key to use for verification
/// * `message` - The message that was signed (will be hashed before verification)
/// * `signature` - The signature to verify
/// * `context` - Context string used during signing (must match exactly)
/// * `hash_function` - Hash function to use (must match the one used for signing)
///
/// # Returns
///
/// Returns `Ok(true)` if the signature is valid, `Ok(false)` if invalid.
///
/// # Errors
///
/// - `Error::ContextTooLong` if the context exceeds 255 bytes
/// - `Error::HashTooWeak` if the hash is weaker than the parameter set (see [`HashFunction`])
/// - `Error::InvalidParameterSet` if the key and the signature have different parameter sets
///
/// # Example
///
/// ```no_run
/// use turtl::dsa::{KeyPair, hash_sign, hash_verify, SigningMode, HashFunction, ParameterSet};
///
/// # fn main() -> Result<(), turtl::error::Error> {
/// let pair = KeyPair::generate(ParameterSet::MlDsa65)?;
/// let (public_key, private_key) = (pair.public_key(), pair.private_key());
///
/// let message = vec![0u8; 1024 * 1024]; // Large message
/// let context = b"";
/// let signature = hash_sign(
///     &private_key,
///     &message,
///     context,
///     HashFunction::SHA3_512,
///     SigningMode::Hedged
/// )?;
///
/// // Verify with correct hash function
/// assert!(hash_verify(&public_key, &message, &signature, context, HashFunction::SHA3_512)?);
///
/// // Verification fails with wrong hash function
/// assert!(!hash_verify(&public_key, &message, &signature, context, HashFunction::SHAKE256)?);
/// # Ok(())
/// # }
/// ```
///
/// # Security
///
/// - The hash function MUST match the one used during signing
/// - Verification handles only public data and is not constant-time
/// - The context string must match exactly
/// - Using the wrong hash function will cause verification to fail
///
/// # Reference
///
/// FIPS 204 Section 5.4 - HashML-DSA.Verify
pub fn hash_verify(
    public_key: &PublicKey,
    message: &[u8],
    signature: &Signature,
    context: &[u8],
    hash_function: HashFunction,
) -> Result<bool> {
    verify::hash_verify(public_key, message, signature, context, hash_function)
}
