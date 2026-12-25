//! ML-KEM (Module-Lattice-Based Key-Encapsulation Mechanism) implementation.
//!
//! This module implements the ML-KEM algorithm as specified in NIST FIPS 203.
//! ML-KEM is a post-quantum key encapsulation mechanism based on the Module-LWE problem.
//!
//! # Overview
//!
//! ML-KEM is a key encapsulation mechanism (KEM) standardized by NIST (FIPS 203) that provides
//! security against both classical and quantum computer attacks. It is based on the mathematical
//! hardness of the Module Learning With Errors (M-LWE) problem.
//!
//! A key encapsulation mechanism is used to establish a shared secret between two parties.
//! Unlike traditional key exchange mechanisms, a KEM is a one-way mechanism where:
//!
//! 1. Party A generates a keypair (public key and private key)
//! 2. Party A shares the public key with Party B
//! 3. Party B uses the public key to encapsulate a random shared secret, producing a ciphertext
//! 4. Party B sends the ciphertext to Party A
//! 5. Party A uses their private key to decapsulate the ciphertext, recovering the same shared secret
//!
//! # Parameter Sets
//!
//! ML-KEM defines three parameter sets with different security levels:
//!
//! - **ML-KEM-512**: Security category 1 (equivalent to AES-128)
//! - **ML-KEM-768**: Security category 3 (equivalent to AES-192)
//! - **ML-KEM-1024**: Security category 5 (equivalent to AES-256)
//!
//! # Security notes
//!
//! - **Input validation**: `PublicKey::new` applies the FIPS 203 modulus check and
//!   `PrivateKey::new` the hash check; lengths are checked everywhere.
//! - **Implicit rejection**: an invalid ciphertext yields a pseudorandom shared secret, selected
//!   without branching, never an error.
//! - **Side channels**: arithmetic on secret data is branch-free and division-free.
//! - **Zeroization**: private keys, shared secrets and intermediate secrets are wiped on drop.
//!
//! See `SECURITY.md` for the assurance evidence and limitations.
//!
//! # Usage Example
//!
//! ```
//! use turtl::kem::{decapsulate, encapsulate, KeyPair, ParameterSet};
//!
//! # fn main() -> turtl::Result<()> {
//! // Receiver generates a keypair and publishes the public key.
//! let keypair = KeyPair::generate(ParameterSet::MlKem768)?;
//!
//! // Sender encapsulates a fresh shared secret to that public key.
//! let (ciphertext, sender_secret) = encapsulate(&keypair.public_key())?;
//!
//! // Receiver recovers the same secret from the ciphertext.
//! let receiver_secret = decapsulate(&keypair.private_key(), &ciphertext)?;
//! assert_eq!(sender_secret, receiver_secret);
//! # Ok(())
//! # }
//! ```

use crate::error::{Error, Result};
use alloc::vec::Vec;
// Import only what we need
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

#[cfg(feature = "pkcs8")]
mod der_keys;
#[cfg(feature = "pkcs8")]
pub use der_keys::encode_seed_pkcs8;
mod internal;
mod keypair;
mod params;

pub use keypair::KeyPair;
pub use params::ParameterSet;

/// ML-KEM public key (encapsulation key).
///
/// This type represents a public key for the ML-KEM key encapsulation mechanism.
/// The public key is used by a sender to encapsulate a shared secret, producing
/// a ciphertext that only the holder of the corresponding private key can decapsulate.
///
/// # Security Features
///
/// - Immutable after creation to prevent accidental modification
/// - Size validated during construction
///
/// # Example
///
/// ```no_run
/// use turtl::kem::{KeyPair, ParameterSet};
///
/// # fn main() -> Result<(), turtl::error::Error> {
/// let pair = KeyPair::generate(ParameterSet::MlKem768)?;
/// let (public_key, _private_key) = (pair.public_key(), pair.private_key());
///
/// println!("Public key size: {} bytes", public_key.as_bytes().len());
/// println!("Parameter set: {:?}", public_key.parameter_set());
/// # Ok(())
/// # }
/// ```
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
    /// * `parameter_set` - The ML-KEM parameter set this key belongs to
    ///
    /// # Returns
    ///
    /// A new `PublicKey` instance if the bytes are valid.
    ///
    /// # Errors
    ///
    /// Returns `Error::InvalidPublicKey` if the byte length doesn't match the
    /// expected size for the given parameter set, or if the key fails the FIPS 203
    /// encapsulation-key modulus check (an encoded coefficient is not below q).
    ///
    /// # Example
    ///
    /// ```
    /// use turtl::kem::{PublicKey, ParameterSet};
    ///
    /// # fn main() -> Result<(), turtl::error::Error> {
    /// let bytes = vec![0u8; ParameterSet::MlKem768.public_key_size()];
    /// let public_key = PublicKey::new(bytes, ParameterSet::MlKem768)?;
    /// # Ok(())
    /// # }
    /// ```
    pub fn new(bytes: Vec<u8>, parameter_set: ParameterSet) -> Result<Self> {
        // Check if the bytes have the correct length for the parameter set
        let expected_len = parameter_set.public_key_size();
        if bytes.len() != expected_len {
            return Err(Error::InvalidPublicKey);
        }

        // FIPS 203 Section 7.2 input check: ByteEncode_12(ByteDecode_12(ek)) == ek.
        if !internal::k_pke::encoded_coeffs_below_q(&bytes[..384 * parameter_set.k()]) {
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
    /// use turtl::kem::{KeyPair, ParameterSet};
    ///
    /// # fn main() -> Result<(), turtl::error::Error> {
    /// let public_key = KeyPair::generate(ParameterSet::MlKem768)?.public_key();
    /// let bytes = public_key.as_bytes();
    /// assert_eq!(bytes.len(), ParameterSet::MlKem768.public_key_size());
    /// # Ok(())
    /// # }
    /// ```
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Get the parameter set associated with this key.
    ///
    /// Returns the ML-KEM parameter set (ML-KEM-512, ML-KEM-768, or ML-KEM-1024)
    /// that was used to generate this key.
    pub fn parameter_set(&self) -> ParameterSet {
        self.parameter_set
    }
}

/// ML-KEM private key (decapsulation key).
///
/// This type represents a private key for the ML-KEM key encapsulation mechanism.
/// The private key is used to decapsulate a ciphertext and recover the shared secret
/// that was encapsulated by the sender using the corresponding public key.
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
/// use turtl::kem::{KeyPair, encapsulate, decapsulate, ParameterSet};
///
/// # fn main() -> Result<(), turtl::error::Error> {
/// let pair = KeyPair::generate(ParameterSet::MlKem768)?;
/// let (public_key, private_key) = (pair.public_key(), pair.private_key());
/// let (ciphertext, shared_secret1) = encapsulate(&public_key)?;
/// let shared_secret2 = decapsulate(&private_key, &ciphertext)?;
///
/// assert_eq!(shared_secret1, shared_secret2);
/// # Ok(())
/// # }
/// ```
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
    /// * `parameter_set` - The ML-KEM parameter set this key belongs to
    ///
    /// # Returns
    ///
    /// A new `PrivateKey` instance if the bytes are valid.
    ///
    /// # Errors
    ///
    /// Returns `Error::InvalidPrivateKey` if the byte length doesn't match the
    /// expected size for the given parameter set, or if the key fails the FIPS 203
    /// decapsulation-key hash check (the embedded `H(ek)` does not match `ek`).
    ///
    /// # Security
    ///
    /// The private key will be automatically zeroized when dropped.
    pub fn new(bytes: Vec<u8>, parameter_set: ParameterSet) -> Result<Self> {
        // Check if the bytes have the correct length for the parameter set
        // Wiped if the key is rejected below.
        let mut bytes = Zeroizing::new(bytes);
        let expected_len = parameter_set.private_key_size();
        if bytes.len() != expected_len {
            return Err(Error::InvalidPrivateKey);
        }

        // Every packed s-hat and t-hat coefficient must be below q; otherwise each
        // later decapsulate() call would fail. Valid keys never exit this early.
        let k = parameter_set.k();
        if !internal::k_pke::encoded_coeffs_below_q(&bytes[..768 * k]) {
            return Err(Error::InvalidPrivateKey);
        }

        // FIPS 203 Section 7.3 input check: H(dk[384k : 768k+32]) == dk[768k+32 : 768k+64].
        let ek = &bytes[384 * k..768 * k + 32];
        let h = &bytes[768 * k + 32..768 * k + 64];
        if !crate::security::constant_time::ct_eq(&crate::common::hash::sha3_256(ek), h) {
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
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Get the parameter set associated with this key.
    ///
    /// Returns the ML-KEM parameter set (ML-KEM-512, ML-KEM-768, or ML-KEM-1024)
    /// that was used to generate this key.
    pub fn parameter_set(&self) -> ParameterSet {
        self.parameter_set
    }

    /// Extract the public key bytes from the private key.
    ///
    /// ML-KEM private key contains the public key as part of its structure.
    /// According to FIPS 203, the ML-KEM private key format is:
    /// dk_pke || ek_pke || H(ek_pke) || z
    ///
    /// This method extracts the embedded public key (ek_pke) from the private key.
    pub(crate) fn extract_public_key_bytes(&self) -> Result<Vec<u8>> {
        // ML-KEM private key format (FIPS 203):
        // - dk_pke: ByteEncode_12(s) for each polynomial in s (k * 384 bytes)
        // - ek_pke: public key (parameter_set.public_key_size() bytes)
        // - H(ek_pke): hash of public key (32 bytes)
        // - z: random value (32 bytes)

        let k = self.parameter_set.k();
        let dk_pke_size = k * 384;
        let pk_size = self.parameter_set.public_key_size();

        // Ensure the private key is long enough
        if self.bytes.len() < dk_pke_size + pk_size + 64 {
            return Err(Error::InvalidPrivateKey);
        }

        // Extract the public key portion (ek_pke)
        let pk_bytes = self.bytes[dk_pke_size..(dk_pke_size + pk_size)].to_vec();

        // Verify the extracted bytes length matches the expected public key size
        if pk_bytes.len() != pk_size {
            return Err(Error::InvalidPublicKey);
        }

        Ok(pk_bytes)
    }

    /// Extract the public key from the private key.
    ///
    /// ML-KEM private keys contain the public key as part of their structure,
    /// allowing the public key to be reconstructed from the private key.
    ///
    /// # Returns
    ///
    /// The corresponding `PublicKey` for this private key.
    ///
    /// # Errors
    ///
    /// Returns `Error::InvalidPrivateKey` if the private key structure is malformed.
    ///
    /// # Example
    ///
    /// ```no_run
    /// use turtl::kem::{KeyPair, ParameterSet};
    ///
    /// # fn main() -> Result<(), turtl::error::Error> {
    /// let pair = KeyPair::generate(ParameterSet::MlKem768)?;
    /// let (original_pk, private_key) = (pair.public_key(), pair.private_key());
    /// let extracted_pk = private_key.extract_public_key()?;
    ///
    /// assert_eq!(original_pk.as_bytes(), extracted_pk.as_bytes());
    /// # Ok(())
    /// # }
    /// ```
    pub fn extract_public_key(&self) -> Result<PublicKey> {
        let pk_bytes = self.extract_public_key_bytes()?;
        PublicKey::new(pk_bytes, self.parameter_set)
    }
}

/// ML-KEM ciphertext.
///
/// This type represents a ciphertext produced by the ML-KEM encapsulation operation.
/// The ciphertext encapsulates a shared secret and can only be decapsulated by the
/// holder of the corresponding private key.
///
/// # Security Features
///
/// - Immutable after creation
/// - Size validated during construction
///
/// # Example
///
/// ```no_run
/// use turtl::kem::{KeyPair, encapsulate, decapsulate, ParameterSet};
///
/// # fn main() -> Result<(), turtl::error::Error> {
/// let pair = KeyPair::generate(ParameterSet::MlKem768)?;
/// let (public_key, private_key) = (pair.public_key(), pair.private_key());
/// let (ciphertext, shared_secret1) = encapsulate(&public_key)?;
///
/// // Send ciphertext to the private key holder
/// let shared_secret2 = decapsulate(&private_key, &ciphertext)?;
///
/// assert_eq!(shared_secret1, shared_secret2);
/// # Ok(())
/// # }
/// ```
#[derive(Clone, Debug)]
pub struct Ciphertext {
    /// Raw byte representation of the ciphertext
    bytes: Vec<u8>,
    /// Parameter set associated with this ciphertext
    parameter_set: ParameterSet,
}

impl Zeroize for Ciphertext {
    fn zeroize(&mut self) {
        self.bytes.zeroize();
    }
}

impl Ciphertext {
    /// Create a new ciphertext from raw bytes.
    ///
    /// # Arguments
    ///
    /// * `bytes` - The raw byte representation of the ciphertext
    /// * `parameter_set` - The ML-KEM parameter set this ciphertext belongs to
    ///
    /// # Returns
    ///
    /// A new `Ciphertext` instance if the bytes are valid.
    ///
    /// # Errors
    ///
    /// Returns `Error::InvalidCiphertext` if the byte length doesn't match the
    /// expected size for the given parameter set.
    pub fn new(bytes: Vec<u8>, parameter_set: ParameterSet) -> Result<Self> {
        // Check if the bytes have the correct length for the parameter set
        let expected_len = parameter_set.ciphertext_size();
        if bytes.len() != expected_len {
            return Err(Error::InvalidCiphertext);
        }

        Ok(Self {
            bytes,
            parameter_set,
        })
    }

    /// Get the raw bytes of the ciphertext.
    ///
    /// Returns a reference to the byte representation of this ciphertext.
    /// This can be used for serialization or transmission.
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Get the parameter set associated with this ciphertext.
    ///
    /// Returns the ML-KEM parameter set that was used to create this ciphertext.
    pub fn parameter_set(&self) -> ParameterSet {
        self.parameter_set
    }
}

/// ML-KEM shared secret.
///
/// This type represents the shared secret established between two parties using ML-KEM.
/// The shared secret is a 32-byte value that can be used as a symmetric key for
/// subsequent encryption or as input to a key derivation function.
///
/// # Security Features
///
/// - Zeroized on drop; `Debug` output is redacted
/// - Fixed size of 32 bytes for all ML-KEM parameter sets
///
/// # Example
///
/// ```no_run
/// use turtl::kem::{KeyPair, encapsulate, decapsulate, ParameterSet};
///
/// # fn main() -> Result<(), turtl::error::Error> {
/// let pair = KeyPair::generate(ParameterSet::MlKem768)?;
/// let (public_key, private_key) = (pair.public_key(), pair.private_key());
/// let (ciphertext, sender_secret) = encapsulate(&public_key)?;
/// let receiver_secret = decapsulate(&private_key, &ciphertext)?;
///
/// // Both parties now have the same 32-byte shared secret
/// assert_eq!(sender_secret, receiver_secret);
/// assert_eq!(sender_secret.as_bytes().len(), 32);
/// # Ok(())
/// # }
/// ```
#[derive(Clone)]
pub struct SharedSecret {
    /// Raw byte representation of the shared secret
    bytes: [u8; 32],
}

// Manual implementation of Zeroize
impl Zeroize for SharedSecret {
    fn zeroize(&mut self) {
        self.bytes.zeroize();
    }
}

impl ZeroizeOnDrop for SharedSecret {}

impl Drop for SharedSecret {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl core::fmt::Debug for SharedSecret {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("SharedSecret")
            .field("bytes", &"<redacted>")
            .finish()
    }
}

/// Constant-time equality: comparing shared secrets must not leak, through timing,
/// how many leading bytes match.
impl PartialEq for SharedSecret {
    fn eq(&self, other: &Self) -> bool {
        crate::security::constant_time::ct_eq(&self.bytes, &other.bytes)
    }
}

impl Eq for SharedSecret {}

impl SharedSecret {
    /// Create a new shared secret from raw bytes.
    ///
    /// # Arguments
    ///
    /// * `bytes` - A 32-byte array containing the shared secret
    ///
    /// # Security
    ///
    /// The shared secret will be automatically zeroized when dropped.
    pub fn new(bytes: [u8; 32]) -> Self {
        Self { bytes }
    }

    /// Get the raw bytes of the shared secret.
    ///
    /// Returns a reference to the 32-byte shared secret.
    ///
    /// # Security
    ///
    /// Handle these bytes with care as they contain sensitive cryptographic material.
    /// Consider using a key derivation function (KDF) to derive session keys from
    /// this shared secret.
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.bytes
    }

    /// Derives an `N`-byte key with the KMAC-based key derivation function of
    /// NIST SP 800-108r1, §4.4:
    ///
    /// K_OUT = KMAC256(K = shared secret, X = `context`, L = 8N, S = `label`)
    ///
    /// `label` names what the key is for (say `b"MyApp v1 AES-256-GCM key"`);
    /// `context` binds it to the session, such as a transcript hash or the
    /// parties' identities. Keys with a different label, context or length
    /// are independent. Either may be empty, but a label unique to the
    /// protocol is what keeps its keys apart from any other use of the
    /// same secret.
    ///
    /// The key is wiped when dropped.
    ///
    /// ```
    /// # use turtl::kem::SharedSecret;
    /// # let secret = SharedSecret::new([7; 32]);
    /// let key = secret.derive_key::<32>(b"MyApp v1 AES-256-GCM key", b"session 42");
    /// assert_eq!(key.len(), 32);
    /// ```
    pub fn derive_key<const N: usize>(&self, label: &[u8], context: &[u8]) -> Zeroizing<[u8; N]> {
        const { assert!(N > 0, "SP 800-108r1 derives at least one byte") };
        let mut key = Zeroizing::new([0u8; N]);
        crate::common::hash::kmac256(&self.bytes, context, label, key.as_mut());
        key
    }
}

/// Encapsulate a shared secret using a public key.
///
/// This function generates a random shared secret and encapsulates it using the
/// provided public key, producing a ciphertext. The same shared secret can only
/// be recovered by decapsulating the ciphertext with the corresponding private key.
///
/// # Arguments
///
/// * `public_key` - The ML-KEM public key to use for encapsulation
///
/// # Returns
///
/// A tuple containing `(ciphertext, shared_secret)` on success.
/// - `ciphertext` - The encapsulated ciphertext to send to the private key holder
/// - `shared_secret` - The 32-byte shared secret established
///
/// # Errors
///
/// Returns `Error::RandomnessError` if the random number generator fails
/// (extremely rare with a properly functioning system RNG).
///
/// # Example
///
/// ```no_run
/// use turtl::kem::{KeyPair, encapsulate, ParameterSet};
///
/// # fn main() -> Result<(), turtl::error::Error> {
/// let pair = KeyPair::generate(ParameterSet::MlKem768)?;
/// let (public_key, _private_key) = (pair.public_key(), pair.private_key());
///
/// // Encapsulate a shared secret
/// let (ciphertext, shared_secret) = encapsulate(&public_key)?;
///
/// // The ciphertext can now be sent to the private key holder
/// println!("Ciphertext size: {} bytes", ciphertext.as_bytes().len());
/// println!("Shared secret: {} bytes", shared_secret.as_bytes().len());
/// # Ok(())
/// # }
/// ```
///
/// # Security
///
/// - Uses cryptographically secure randomness for shared secret generation
/// - The shared secret is automatically zeroized when dropped
/// - Each call generates a fresh, independent shared secret
///
/// # Reference
///
/// FIPS 203 Section 7.2 - ML-KEM.Encaps
#[cfg(feature = "getrandom")]
#[cfg_attr(docsrs, doc(cfg(feature = "getrandom")))]
pub fn encapsulate(public_key: &PublicKey) -> Result<(Ciphertext, SharedSecret)> {
    internal::encapsulate_internal(public_key, &mut getrandom::SysRng)
}

/// Encapsulate a shared secret using a public key, with `rng`.
///
/// The same as `encapsulate()`, for platforms without an
/// operating system random number generator, or to choose the generator.
///
/// # Errors
///
/// `Error::RandomnessError` if `rng` fails.
pub fn encapsulate_with_rng<R>(
    public_key: &PublicKey,
    rng: &mut R,
) -> Result<(Ciphertext, SharedSecret)>
where
    R: rand_core::TryCryptoRng + ?Sized,
{
    internal::encapsulate_internal(public_key, rng)
}

/// Encapsulate using a caller-supplied 32-byte message `m` instead of fresh
/// randomness. This is the deterministic, KAT-reproducible entry point
/// (FIPS 203 ML-KEM.Encaps_internal); for normal use call `encapsulate()` or
/// [`encapsulate_with_rng`].
pub fn encapsulate_deterministic(
    public_key: &PublicKey,
    message: &[u8; 32],
) -> Result<(Ciphertext, SharedSecret)> {
    internal::encapsulate_deterministic_internal(public_key, message)
}

/// Decapsulate a shared secret using a private key and ciphertext.
///
/// This function recovers the shared secret that was encapsulated in the ciphertext
/// using the corresponding public key. The recovered shared secret will match the
/// one produced during encapsulation.
///
/// # Arguments
///
/// * `private_key` - The ML-KEM private key to use for decapsulation
/// * `ciphertext` - The ciphertext received from the encapsulating party
///
/// # Returns
///
/// The 32-byte shared secret on success.
///
/// # Errors
///
/// Returns an error if decapsulation fails. Note that ML-KEM uses implicit rejection,
/// so invalid ciphertexts will not produce an explicit error but will return a
/// pseudorandom shared secret that differs from the one used during encapsulation.
///
/// # Example
///
/// ```no_run
/// use turtl::kem::{KeyPair, encapsulate, decapsulate, ParameterSet};
///
/// # fn main() -> Result<(), turtl::error::Error> {
/// let pair = KeyPair::generate(ParameterSet::MlKem768)?;
/// let (public_key, private_key) = (pair.public_key(), pair.private_key());
///
/// // Sender encapsulates
/// let (ciphertext, sender_secret) = encapsulate(&public_key)?;
///
/// // Receiver decapsulates
/// let receiver_secret = decapsulate(&private_key, &ciphertext)?;
///
/// // Both parties now have the same shared secret
/// assert_eq!(sender_secret, receiver_secret);
/// # Ok(())
/// # }
/// ```
///
/// # Security
///
/// - Implements implicit rejection (FIPS 203 Section 7.3)
/// - Invalid ciphertexts produce pseudorandom shared secrets instead of errors
/// - The shared secret is automatically zeroized when dropped
///
/// # Reference
///
/// FIPS 203 Section 7.3 - ML-KEM.Decaps
pub fn decapsulate(private_key: &PrivateKey, ciphertext: &Ciphertext) -> Result<SharedSecret> {
    internal::decapsulate_internal(private_key, ciphertext)
}

#[cfg(test)]
mod derive_key_tests {
    use super::*;
    use crate::common::hash::kmac256;

    /// `derive_key` is KMAC256 with the secret as key, the context as data and
    /// the label as customization string, in that order.
    #[test]
    fn derive_key_is_sp800_108_kmac() {
        let ss = [9u8; 32];
        let secret = SharedSecret::new(ss);
        let key = secret.derive_key::<48>(b"label", b"context");
        let mut expected = [0u8; 48];
        kmac256(&ss, b"context", b"label", &mut expected);
        assert_eq!(*key, expected);
        // Length is an input (L), not a truncation.
        assert_ne!(
            secret.derive_key::<32>(b"label", b"context")[..],
            expected[..32]
        );
        // Label and context are not interchangeable.
        assert_ne!(
            *secret.derive_key::<32>(b"context", b"label"),
            *secret.derive_key::<32>(b"label", b"context")
        );
        assert_ne!(
            *secret.derive_key::<32>(b"a", b""),
            *secret.derive_key::<32>(b"", b"a")
        );
    }
}
