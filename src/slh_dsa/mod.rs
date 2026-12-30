//! SLH-DSA (Stateless Hash-Based Digital Signature Algorithm), NIST FIPS 205.
//!
//! Its security rests only on the hash function, not on lattice problems like
//! that of ML-DSA. The price is large signatures (8 to 50 kB) and slow signing.
//! It suits signatures that are made rarely and must hold for a long time, such
//! as those on firmware and root certificates.
//!
//! All twelve parameter sets are available: six built on SHAKE256 and six on
//! SHA-256 and SHA-512 (FIPS 205 §11.2). A SHA-2 set has the same key and
//! signature sizes as the SHAKE set of the same name.
//!
//! # Security notes
//!
//! - **Side channels**: secrets are only hashed and copied. No branch or memory
//!   index depends on them.
//! - **Fault attacks**: there is no protection. A computation error while signing
//!   can produce a signature that lets others forge more. Hedged signing does not
//!   prevent this.
//! - **Zeroization**: private keys and derived secrets are wiped on drop.
//!
//! See `SECURITY.md` for the assurance evidence and limitations.
//!
//! # Example
//!
//! ```
//! use turtl::slh_dsa::{sign, verify, KeyPair, ParameterSet, SigningMode};
//!
//! # fn main() -> turtl::Result<()> {
//! let keypair = KeyPair::generate(ParameterSet::SlhDsaShake128f)?;
//! let signature = sign(&keypair.private_key(), b"hello", b"", SigningMode::Hedged)?;
//! assert!(verify(&keypair.public_key(), b"hello", &signature, b"")?);
//! # Ok(())
//! # }
//! ```

#[cfg(feature = "pkcs8")]
mod der_keys;
mod internal;
mod params;

pub use crate::dsa::{HashFunction, SigningMode};
pub use params::ParameterSet;

use crate::dsa::internal::{prehash_message, pure_message_prefix};
use crate::error::{Error, Result};
use alloc::vec::Vec;
use rand_core::TryCryptoRng;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

/// SLH-DSA public key: PK.seed and PK.root
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PublicKey {
    bytes: Vec<u8>,
    parameter_set: ParameterSet,
}

impl PublicKey {
    /// Create a public key from bytes
    ///
    /// # Errors
    ///
    /// `Error::InvalidPublicKey` if the length is wrong. Every value of the right
    /// length is a possible key.
    pub fn new(bytes: Vec<u8>, parameter_set: ParameterSet) -> Result<Self> {
        if bytes.len() != parameter_set.public_key_size() {
            return Err(Error::InvalidPublicKey);
        }
        Ok(Self {
            bytes,
            parameter_set,
        })
    }

    /// The key as bytes
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// The parameter set
    pub fn parameter_set(&self) -> ParameterSet {
        self.parameter_set
    }
}

/// SLH-DSA private key: SK.seed, SK.prf and the public key
#[derive(Clone)]
pub struct PrivateKey {
    bytes: Zeroizing<Vec<u8>>,
    parameter_set: ParameterSet,
}

impl Zeroize for PrivateKey {
    fn zeroize(&mut self) {
        self.bytes.zeroize();
    }
}

// The bytes are `Zeroizing`.
impl ZeroizeOnDrop for PrivateKey {}

impl core::fmt::Debug for PrivateKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("PrivateKey")
            .field("parameter_set", &self.parameter_set)
            .field("bytes", &"<redacted>")
            .finish()
    }
}

impl PrivateKey {
    /// Create a private key from bytes
    ///
    /// Only the length is checked. Finding out whether the parts of the key
    /// belong together takes as long as generating a key: see
    /// [`KeyPair::from_keys`]. [`sign`] refuses to sign with a damaged key.
    ///
    /// # Errors
    ///
    /// `Error::InvalidPrivateKey` if the length is wrong
    pub fn new(bytes: Vec<u8>, parameter_set: ParameterSet) -> Result<Self> {
        let bytes = Zeroizing::new(bytes); // wiped if the key is rejected
        if bytes.len() != parameter_set.private_key_size() {
            return Err(Error::InvalidPrivateKey);
        }
        Ok(Self {
            bytes,
            parameter_set,
        })
    }

    /// The key as bytes
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// The parameter set
    pub fn parameter_set(&self) -> ParameterSet {
        self.parameter_set
    }

    /// The public key, which the private key contains
    ///
    /// # Errors
    ///
    /// `Error::InvalidPrivateKey` if the key has been zeroized
    pub fn public_key(&self) -> Result<PublicKey> {
        let start = self.parameter_set.public_key_size();
        let bytes = self.bytes.get(start..).ok_or(Error::InvalidPrivateKey)?;
        PublicKey::new(bytes.to_vec(), self.parameter_set)
    }
}

/// SLH-DSA signature
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Signature {
    bytes: Vec<u8>,
    parameter_set: ParameterSet,
}

impl Signature {
    /// Create a signature from bytes
    ///
    /// # Errors
    ///
    /// `Error::InvalidSignature` if the length is wrong
    pub fn new(bytes: Vec<u8>, parameter_set: ParameterSet) -> Result<Self> {
        if bytes.len() != parameter_set.signature_size() {
            return Err(Error::InvalidSignature);
        }
        Ok(Self {
            bytes,
            parameter_set,
        })
    }

    /// The signature as bytes
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// The parameter set
    pub fn parameter_set(&self) -> ParameterSet {
        self.parameter_set
    }
}

/// SLH-DSA key pair
#[derive(Clone, Debug)]
pub struct KeyPair {
    public_key: PublicKey,
    private_key: PrivateKey,
}

impl KeyPair {
    /// Generate a key pair with the operating system's random number generator
    ///
    /// # Errors
    ///
    /// `Error::RandomnessError` if the generator fails
    #[cfg(feature = "getrandom")]
    #[cfg_attr(docsrs, doc(cfg(feature = "getrandom")))]
    pub fn generate(parameter_set: ParameterSet) -> Result<Self> {
        Self::generate_with_rng(parameter_set, &mut getrandom::SysRng)
    }

    /// Generate a key pair with the given random number generator
    ///
    /// # Errors
    ///
    /// `Error::RandomnessError` if the generator fails
    pub fn generate_with_rng<R>(parameter_set: ParameterSet, rng: &mut R) -> Result<Self>
    where
        R: TryCryptoRng + ?Sized,
    {
        let n = parameter_set.seed_size();
        let mut seeds = Zeroizing::new([0u8; 96]);
        let seeds = &mut seeds[..3 * n];
        fill(rng, seeds)?;
        Self::from_seeds(
            &seeds[..n],
            &seeds[n..2 * n],
            &seeds[2 * n..],
            parameter_set,
        )
    }

    /// Create a key pair from SK.seed, SK.prf and PK.seed
    ///
    /// The seeds must be independent and uniformly random. PK.seed is part of the
    /// public key, the other two are secret.
    ///
    /// # Errors
    ///
    /// `Error::InvalidPrivateKey` if a seed does not have
    /// [`ParameterSet::seed_size`] bytes
    pub fn from_seeds(
        sk_seed: &[u8],
        sk_prf: &[u8],
        pk_seed: &[u8],
        parameter_set: ParameterSet,
    ) -> Result<Self> {
        let n = parameter_set.seed_size();
        if [sk_seed, sk_prf, pk_seed].iter().any(|s| s.len() != n) {
            return Err(Error::InvalidPrivateKey);
        }
        let root = internal::public_root(parameter_set.params(), sk_seed, pk_seed);
        let private_key = PrivateKey::new(
            [sk_seed, sk_prf, pk_seed, &root[..n]].concat(),
            parameter_set,
        )?;
        Ok(Self {
            public_key: private_key.public_key()?,
            private_key,
        })
    }

    /// Create a key pair from existing keys
    ///
    /// Computes the public key again, which takes as long as generating a key.
    ///
    /// # Errors
    ///
    /// - `Error::InvalidParameterSet` if the keys have different parameter sets
    /// - `Error::InvalidPublicKey` if the public key does not belong to the
    ///   private key, or the private key is damaged
    pub fn from_keys(public_key: PublicKey, private_key: PrivateKey) -> Result<Self> {
        let parameter_set = private_key.parameter_set;
        if public_key.parameter_set != parameter_set {
            return Err(Error::InvalidParameterSet);
        }
        if private_key.public_key()? != public_key {
            return Err(Error::InvalidPublicKey);
        }
        let n = parameter_set.seed_size();
        let (pk_seed, pk_root) = public_key.bytes.split_at(n);
        let root = internal::public_root(parameter_set.params(), &private_key.bytes[..n], pk_seed);
        if &root[..n] != pk_root {
            return Err(Error::InvalidPublicKey);
        }
        Ok(Self {
            public_key,
            private_key,
        })
    }

    /// The public key
    pub fn public_key(&self) -> PublicKey {
        self.public_key.clone()
    }

    /// The private key
    pub fn private_key(&self) -> PrivateKey {
        self.private_key.clone()
    }

    /// The parameter set
    pub fn parameter_set(&self) -> ParameterSet {
        self.public_key.parameter_set
    }

    /// Pairwise consistency test, as FIPS 140-3 asks for after key
    /// generation: sign a fixed message deterministically and verify it.
    ///
    /// It costs one signature, which for the "s" (small) parameter sets takes
    /// far longer than generating the key. [`from_keys`](Self::from_keys)
    /// already checks that the keys belong together.
    ///
    /// # Errors
    ///
    /// - `Error::InvalidPrivateKey` if the signature does not verify
    pub fn pairwise_check(&self) -> Result<()> {
        let message = b"turtl pairwise consistency test";
        let signature = sign(&self.private_key, message, b"", SigningMode::Deterministic)?;
        match verify(&self.public_key, message, &signature, b"") {
            Ok(true) => Ok(()),
            _ => Err(Error::InvalidPrivateKey),
        }
    }
}

/// Sign a message
///
/// `context` (at most 255 bytes, often empty) is bound to the signature, and
/// verification needs the same one.
///
/// # Errors
///
/// - `Error::ContextTooLong` if the context has more than 255 bytes
/// - `Error::RandomnessError` if the random number generator fails, or in
///   hedged mode without the `getrandom` feature (use [`sign_with_rng`])
/// - `Error::InvalidPrivateKey` if the key is damaged
pub fn sign(
    private_key: &PrivateKey,
    message: &[u8],
    context: &[u8],
    mode: SigningMode,
) -> Result<Signature> {
    let prefix = pure_message_prefix(context)?;
    sign_with_mode(private_key, &[&prefix, message], mode)
}

/// Sign a message, hedged with randomness from `rng`
///
/// The same as [`sign`] in hedged mode, for platforms without an operating
/// system random number generator, or to choose the generator.
///
/// # Errors
///
/// - `Error::ContextTooLong` if the context has more than 255 bytes
/// - `Error::RandomnessError` if `rng` fails
/// - `Error::InvalidPrivateKey` if the key is damaged
pub fn sign_with_rng<R>(
    private_key: &PrivateKey,
    message: &[u8],
    context: &[u8],
    rng: &mut R,
) -> Result<Signature>
where
    R: TryCryptoRng + ?Sized,
{
    let prefix = pure_message_prefix(context)?;
    sign_internal(private_key, &[&prefix, message], |r| fill(rng, r))
}

/// Verify a signature made by [`sign`]
///
/// Returns `Ok(false)` if the signature is not valid.
///
/// # Errors
///
/// - `Error::InvalidParameterSet` if key and signature have different parameter sets
/// - `Error::ContextTooLong` if the context has more than 255 bytes
pub fn verify(
    public_key: &PublicKey,
    message: &[u8],
    signature: &Signature,
    context: &[u8],
) -> Result<bool> {
    let prefix = pure_message_prefix(context)?;
    verify_internal(public_key, &[&prefix, message], signature)
}

/// Sign the hash of a message (HashSLH-DSA)
///
/// Prefer [`sign`], which does not depend on the collision resistance of a hash
/// function. The hash must be at least as strong as the parameter set (FIPS 205
/// Section 10.2.2); a weaker one is refused with `Error::HashTooWeak`.
///
/// # Errors
///
/// As for [`sign`], and `Error::HashTooWeak` if the hash is weaker than the
/// parameter set (see [`HashFunction`])
pub fn hash_sign(
    private_key: &PrivateKey,
    message: &[u8],
    context: &[u8],
    hash_function: HashFunction,
    mode: SigningMode,
) -> Result<Signature> {
    let message = prehash_message(
        message,
        context,
        hash_function,
        private_key.parameter_set.lambda(),
    )?;
    sign_with_mode(private_key, &[&message], mode)
}

/// Sign the hash of a message (HashSLH-DSA), hedged with randomness from `rng`
///
/// # Errors
///
/// As for [`sign_with_rng`], and `Error::HashTooWeak` if the hash is weaker
/// than the parameter set (see [`HashFunction`])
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
    let message = prehash_message(
        message,
        context,
        hash_function,
        private_key.parameter_set.lambda(),
    )?;
    sign_internal(private_key, &[&message], |r| fill(rng, r))
}

/// Verify a signature made by [`hash_sign`]
///
/// Returns `Ok(false)` if the signature is not valid.
///
/// # Errors
///
/// As for [`verify`], and `Error::HashTooWeak` if the hash is weaker than the
/// parameter set (see [`HashFunction`])
pub fn hash_verify(
    public_key: &PublicKey,
    message: &[u8],
    signature: &Signature,
    context: &[u8],
    hash_function: HashFunction,
) -> Result<bool> {
    let message = prehash_message(
        message,
        context,
        hash_function,
        public_key.parameter_set.lambda(),
    )?;
    verify_internal(public_key, &[&message], signature)
}

/// Hedged signing takes its randomness from the operating system. Without the
/// `getrandom` feature there is no generator to use, and it fails.
fn sign_with_mode(
    private_key: &PrivateKey,
    message: &[&[u8]],
    mode: SigningMode,
) -> Result<Signature> {
    match mode {
        SigningMode::Deterministic => sign_internal(private_key, message, |_| Ok(())),
        #[cfg(feature = "getrandom")]
        SigningMode::Hedged => {
            sign_internal(private_key, message, |r| fill(&mut getrandom::SysRng, r))
        }
        #[cfg(not(feature = "getrandom"))]
        SigningMode::Hedged => Err(Error::RandomnessError),
    }
}

/// Signs with the randomness `randomize` writes over PK.seed, or deterministically
/// when it leaves PK.seed in place.
fn sign_internal(
    private_key: &PrivateKey,
    message: &[&[u8]],
    randomize: impl FnOnce(&mut [u8]) -> Result<()>,
) -> Result<Signature> {
    let parameter_set = private_key.parameter_set;
    let n = parameter_set.seed_size();
    // FIPS 205 Section 9.2: PK.seed replaces the randomness in deterministic mode.
    let mut opt_rand = [0u8; 32];
    let opt_rand = &mut opt_rand[..n];
    opt_rand.copy_from_slice(&private_key.public_key()?.bytes[..n]);
    randomize(opt_rand)?;
    let bytes = internal::sign(
        parameter_set.params(),
        &private_key.bytes,
        message,
        opt_rand,
    )
    .ok_or(Error::InvalidPrivateKey)?;
    Signature::new(bytes, parameter_set)
}

/// Fills `dst` from `rng`; any failure is [`Error::RandomnessError`].
fn fill<R: TryCryptoRng + ?Sized>(rng: &mut R, dst: &mut [u8]) -> Result<()> {
    rng.try_fill_bytes(dst).map_err(|_| Error::RandomnessError)
}

fn verify_internal(
    public_key: &PublicKey,
    message: &[&[u8]],
    signature: &Signature,
) -> Result<bool> {
    let parameter_set = public_key.parameter_set;
    if signature.parameter_set != parameter_set {
        return Err(Error::InvalidParameterSet);
    }
    Ok(internal::verify(
        parameter_set.params(),
        &public_key.bytes,
        message,
        &signature.bytes,
    ))
}

#[cfg(test)]
mod pairwise_tests {
    use super::*;

    #[test]
    fn pairwise_check() {
        let ps = ParameterSet::SlhDsaShake128f;
        let a = KeyPair::from_seeds(&[1; 16], &[2; 16], &[3; 16], ps).unwrap();
        let b = KeyPair::from_seeds(&[4; 16], &[5; 16], &[6; 16], ps).unwrap();
        assert_eq!(a.pairwise_check(), Ok(()));
        let mixed = KeyPair {
            public_key: a.public_key(),
            private_key: b.private_key(),
        };
        assert_eq!(mixed.pairwise_check(), Err(Error::InvalidPrivateKey));
    }
}
