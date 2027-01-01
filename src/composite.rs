//! Composite ML-DSA signatures (RFC 10073): ML-DSA and ECDSA P-384 over the
//! same message, as one signature that holds only if both parts do.
//!
//! The two algorithms RFC 10073 defines with the parts turtl has:
//!
//! | [`Algorithm`] | OID | ML-DSA | ECDSA |
//! |---|---|---|---|
//! | `MlDsa65EcdsaP384` | `1.3.6.1.5.5.7.6.46` | ML-DSA-65 | P-384, SHA-384 |
//! | `MlDsa87EcdsaP384` | `1.3.6.1.5.5.7.6.49` | ML-DSA-87 | P-384, SHA-384 |
//!
//! Both sign the message representative
//!
//! ```text
//! M' = "CompositeAlgorithmSignatures2025" || Label || len(ctx) || ctx || SHA-512(M)
//! ```
//!
//! with ML-DSA (the label as its context) and with ECDSA, and the signature is
//! the ML-DSA signature followed by the DER ECDSA signature. The public key is
//! the ML-DSA public key followed by the uncompressed P-384 point, and the
//! private key the 32-byte ML-DSA seed followed by an RFC 5915 ECPrivateKey.
//! These are the raw forms of RFC 10073 Section 4; the [`pkcs8`](crate::pkcs8)
//! traits put them in PKCS #8 and SubjectPublicKeyInfo, as X.509 does.
//!
//! ```
//! # #[cfg(feature = "getrandom")]
//! # fn main() -> turtl::Result<()> {
//! use turtl::composite::{Algorithm, PublicKey, SigningKey};
//!
//! let key = SigningKey::generate(Algorithm::MlDsa87EcdsaP384)?;
//! let signature = key.sign(b"message", b"")?;
//!
//! let public = PublicKey::from_bytes(Algorithm::MlDsa87EcdsaP384, &key.public_key().to_bytes())?;
//! assert!(public.verify(b"message", b"", &signature)?);
//! assert!(!public.verify(b"another message", b"", &signature)?);
//! # Ok(())
//! # }
//! # #[cfg(not(feature = "getrandom"))]
//! # fn main() {}
//! ```
//!
//! # Security notes
//!
//! - A forger must break both ML-DSA and ECDSA. ECDSA alone is not
//!   post-quantum safe; ML-DSA carries the signature against a quantum
//!   computer, and ECDSA against a flaw found in ML-DSA.
//! - The label binds each part to this algorithm, so neither part can be
//!   stripped off and passed off as a plain ML-DSA or ECDSA signature of the
//!   message.
//! - Signing is hedged by default: both parts mix fresh randomness into their
//!   nonces. [`SigningKey::sign_deterministic`] uses none.

use crate::common::sha2::{digest, Sha512};
use crate::dsa;
use crate::ecdsa::p384 as ecdsa;
use crate::pkcs8::ec::P384;
use crate::pkcs8::{
    encode_pkcs8_with, encode_spki_with, split_pkcs8, split_spki, DecodePrivateKey,
    DecodePublicKey, EncodePrivateKey, EncodePublicKey,
};
use crate::{Error, Result};
use alloc::vec::Vec;
use rand_core::TryCryptoRng;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

/// The prefix of every composite message representative (RFC 10073 Section 2.2).
const PREFIX: &[u8; 32] = b"CompositeAlgorithmSignatures2025";
/// The longest context: its length is one byte of M'.
const MAX_CONTEXT: usize = 255;
/// The size of the ML-DSA seed at the start of a private key.
const SEED_SIZE: usize = 32;
/// The size of an uncompressed P-384 point.
const POINT_SIZE: usize = 97;

/// A composite algorithm of RFC 10073 built from ML-DSA and ECDSA P-384.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Algorithm {
    /// `id-MLDSA65-ECDSA-P384-SHA512`: ML-DSA-65 and ECDSA P-384.
    MlDsa65EcdsaP384,
    /// `id-MLDSA87-ECDSA-P384-SHA512`: ML-DSA-87 and ECDSA P-384, the
    /// pairing CNSA 2.0's ML-DSA-87 calls for.
    MlDsa87EcdsaP384,
}

const ALL: [Algorithm; 2] = [Algorithm::MlDsa65EcdsaP384, Algorithm::MlDsa87EcdsaP384];

impl Algorithm {
    /// The algorithm identifier, in dotted form.
    pub const fn oid(self) -> &'static str {
        match self {
            Algorithm::MlDsa65EcdsaP384 => "1.3.6.1.5.5.7.6.46",
            Algorithm::MlDsa87EcdsaP384 => "1.3.6.1.5.5.7.6.49",
        }
    }

    /// The algorithm for an identifier in dotted form.
    pub fn from_oid(oid: &str) -> Option<Self> {
        ALL.into_iter().find(|a| a.oid() == oid)
    }

    /// The label that goes into M' and is ML-DSA's context.
    pub const fn label(self) -> &'static [u8] {
        match self {
            Algorithm::MlDsa65EcdsaP384 => b"COMPSIG-MLDSA65-ECDSA-P384-SHA512",
            Algorithm::MlDsa87EcdsaP384 => b"COMPSIG-MLDSA87-ECDSA-P384-SHA512",
        }
    }

    /// The ML-DSA parameter set of the first part.
    pub const fn ml_dsa(self) -> dsa::ParameterSet {
        match self {
            Algorithm::MlDsa65EcdsaP384 => dsa::ParameterSet::MlDsa65,
            Algorithm::MlDsa87EcdsaP384 => dsa::ParameterSet::MlDsa87,
        }
    }

    /// The size of a public key: the ML-DSA key and a 97-byte point.
    pub fn public_key_size(self) -> usize {
        self.ml_dsa().public_key_size() + POINT_SIZE
    }

    /// The largest signature: the ML-DSA signature and a DER ECDSA signature
    /// of at most 104 bytes.
    pub fn max_signature_size(self) -> usize {
        self.ml_dsa().signature_size() + 104
    }

    /// The DER AlgorithmIdentifier, with absent parameters: under
    /// `1.3.6.1.5.5.7.6`.
    fn identifier(self) -> [u8; 12] {
        let number = match self {
            Algorithm::MlDsa65EcdsaP384 => 46,
            Algorithm::MlDsa87EcdsaP384 => 49,
        };
        [
            0x30, 10, 0x06, 8, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x06, number,
        ]
    }

    /// The algorithm named by AlgorithmIdentifier contents.
    fn from_identifier(contents: &[u8]) -> Result<Self> {
        ALL.into_iter()
            .find(|a| a.identifier()[2..] == *contents)
            .ok_or(Error::InvalidParameterSet)
    }

    /// M' for `message` and `context`.
    fn representative(self, message: &[u8], context: &[u8]) -> Result<Vec<u8>> {
        if context.len() > MAX_CONTEXT {
            return Err(Error::ContextTooLong);
        }
        let label = self.label();
        let mut m = Vec::with_capacity(PREFIX.len() + label.len() + 1 + context.len() + 64);
        m.extend_from_slice(PREFIX);
        m.extend_from_slice(label);
        m.push(context.len() as u8);
        m.extend_from_slice(context);
        m.extend_from_slice(&digest::<Sha512>(&[message]));
        Ok(m)
    }
}

/// A composite public key.
#[derive(Clone, Debug)]
pub struct PublicKey {
    algorithm: Algorithm,
    ml_dsa: dsa::PublicKey,
    ecdsa: ecdsa::VerifyingKey,
}

impl PartialEq for PublicKey {
    fn eq(&self, other: &Self) -> bool {
        self.algorithm == other.algorithm
            && self.ml_dsa.as_bytes() == other.ml_dsa.as_bytes()
            && self.ecdsa == other.ecdsa
    }
}

impl Eq for PublicKey {}

impl PublicKey {
    /// A key from its two parts.
    ///
    /// # Errors
    ///
    /// `Error::InvalidParameterSet` if `ml_dsa` is not the algorithm's
    /// parameter set.
    pub fn from_parts(
        algorithm: Algorithm,
        ml_dsa: dsa::PublicKey,
        ecdsa: ecdsa::VerifyingKey,
    ) -> Result<Self> {
        if ml_dsa.parameter_set() != algorithm.ml_dsa() {
            return Err(Error::InvalidParameterSet);
        }
        Ok(Self {
            algorithm,
            ml_dsa,
            ecdsa,
        })
    }

    /// Parse the raw form, the ML-DSA public key then the uncompressed point.
    ///
    /// # Errors
    ///
    /// `Error::InvalidPublicKey` for a wrong length, an ML-DSA key
    /// `dsa::PublicKey::new` refuses, or a point that is not an uncompressed
    /// point on P-384.
    pub fn from_bytes(algorithm: Algorithm, bytes: &[u8]) -> Result<Self> {
        if bytes.len() != algorithm.public_key_size() {
            return Err(Error::InvalidPublicKey);
        }
        let (ml_dsa, point) = bytes.split_at(algorithm.ml_dsa().public_key_size());
        if point[0] != 0x04 {
            return Err(Error::InvalidPublicKey);
        }
        let ml_dsa = dsa::PublicKey::new(ml_dsa.to_vec(), algorithm.ml_dsa())
            .map_err(|_| Error::InvalidPublicKey)?;
        let ecdsa = ecdsa::VerifyingKey::from_sec1_bytes(point)?;
        Ok(Self {
            algorithm,
            ml_dsa,
            ecdsa,
        })
    }

    /// The raw form.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.algorithm.public_key_size());
        out.extend_from_slice(self.ml_dsa.as_bytes());
        out.extend_from_slice(&self.ecdsa.to_uncompressed());
        out
    }

    /// The algorithm.
    pub fn algorithm(&self) -> Algorithm {
        self.algorithm
    }

    /// The ML-DSA part.
    pub fn ml_dsa(&self) -> &dsa::PublicKey {
        &self.ml_dsa
    }

    /// The ECDSA part.
    pub fn ecdsa(&self) -> &ecdsa::VerifyingKey {
        &self.ecdsa
    }

    /// Verify `signature` on `message` with `context` (empty for none).
    /// `Ok(false)` for any signature that does not hold, in either part, or
    /// that is not well formed.
    ///
    /// # Errors
    ///
    /// `Error::ContextTooLong` if `context` is longer than 255 bytes.
    pub fn verify(&self, message: &[u8], context: &[u8], signature: &[u8]) -> Result<bool> {
        let m = self.algorithm.representative(message, context)?;
        let size = self.algorithm.ml_dsa().signature_size();
        if signature.len() <= size {
            return Ok(false);
        }
        let (ml_dsa, ecdsa) = signature.split_at(size);
        let Ok(ml_dsa) = dsa::Signature::new(ml_dsa.to_vec(), self.algorithm.ml_dsa()) else {
            return Ok(false);
        };
        let Ok(ecdsa) = ecdsa::Signature::from_der(ecdsa) else {
            return Ok(false);
        };
        // Both are checked, so the time taken does not say which part failed.
        let ml_dsa_ok = dsa::verify(&self.ml_dsa, &m, &ml_dsa, self.algorithm.label()) == Ok(true);
        let ecdsa_ok = self.ecdsa.verify(&m, &ecdsa);
        Ok(ml_dsa_ok & ecdsa_ok)
    }
}

/// A composite signing key: the ML-DSA seed and key pair, and the ECDSA key.
/// Wiped on drop.
#[derive(Clone)]
pub struct SigningKey {
    algorithm: Algorithm,
    seed: Zeroizing<[u8; SEED_SIZE]>,
    ml_dsa: dsa::KeyPair,
    ecdsa: ecdsa::SigningKey,
}

impl core::fmt::Debug for SigningKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("composite::SigningKey")
            .field("algorithm", &self.algorithm)
            .finish_non_exhaustive()
    }
}

impl Zeroize for SigningKey {
    fn zeroize(&mut self) {
        self.seed.zeroize();
        self.ecdsa.zeroize();
    }
}

impl ZeroizeOnDrop for SigningKey {}

impl SigningKey {
    /// Generate a key from the operating system's random number generator.
    ///
    /// # Errors
    ///
    /// `Error::RandomnessError` if the generator fails.
    #[cfg(feature = "getrandom")]
    #[cfg_attr(docsrs, doc(cfg(feature = "getrandom")))]
    pub fn generate(algorithm: Algorithm) -> Result<Self> {
        Self::generate_with_rng(algorithm, &mut getrandom::SysRng)
    }

    /// Generate a key with randomness from `rng`.
    ///
    /// # Errors
    ///
    /// `Error::RandomnessError` if `rng` fails.
    pub fn generate_with_rng<R: TryCryptoRng + ?Sized>(
        algorithm: Algorithm,
        rng: &mut R,
    ) -> Result<Self> {
        let mut seed = Zeroizing::new([0u8; SEED_SIZE]);
        rng.try_fill_bytes(seed.as_mut())
            .map_err(|_| Error::RandomnessError)?;
        let ecdsa = ecdsa::SigningKey::generate_with_rng(rng)?;
        Self::from_parts(algorithm, &seed, ecdsa)
    }

    /// A key from the ML-DSA seed and the ECDSA key.
    ///
    /// # Errors
    ///
    /// Those of `dsa::KeyPair::from_seed`.
    pub fn from_parts(
        algorithm: Algorithm,
        ml_dsa_seed: &[u8; SEED_SIZE],
        ecdsa: ecdsa::SigningKey,
    ) -> Result<Self> {
        Ok(Self {
            algorithm,
            seed: Zeroizing::new(*ml_dsa_seed),
            ml_dsa: dsa::KeyPair::from_seed(ml_dsa_seed, algorithm.ml_dsa())?,
            ecdsa,
        })
    }

    /// Parse the raw form: the 32-byte ML-DSA seed, then an RFC 5915
    /// ECPrivateKey for P-384 that, as RFC 10073 requires, names the curve
    /// and has no public point.
    ///
    /// # Errors
    ///
    /// `Error::InvalidPrivateKey` for a short key, a scalar that is not 48
    /// bytes or not in [1, n − 1], or an ECPrivateKey without the curve or
    /// with a public point;
    /// `Error::InvalidEncoding` for malformed DER; `Error::InvalidParameterSet`
    /// if the ECPrivateKey names another curve.
    pub fn from_bytes(algorithm: Algorithm, bytes: &[u8]) -> Result<Self> {
        if bytes.len() <= SEED_SIZE {
            return Err(Error::InvalidPrivateKey);
        }
        let (seed, ec) = bytes.split_at(SEED_SIZE);
        let (scalar, named, point) = P384.decode_private_key(ec)?;
        if !named || point.is_some() {
            return Err(Error::InvalidPrivateKey);
        }
        let mut owned = Zeroizing::new([0u8; SEED_SIZE]);
        owned.copy_from_slice(seed);
        Self::from_parts(algorithm, &owned, ecdsa::SigningKey::from_bytes(scalar)?)
    }

    /// The raw form, in memory that is wiped on drop: the seed, then the
    /// ECPrivateKey with the named curve and no public point.
    pub fn to_bytes(&self) -> Zeroizing<Vec<u8>> {
        let ec = P384.encode_private_key(self.ecdsa.as_bytes(), true, None);
        let mut out = Zeroizing::new(Vec::with_capacity(SEED_SIZE + ec.len()));
        out.extend_from_slice(self.seed.as_ref());
        out.extend_from_slice(&ec);
        out
    }

    /// The algorithm.
    pub fn algorithm(&self) -> Algorithm {
        self.algorithm
    }

    /// The ML-DSA seed. Handle with care: it is half the key.
    pub fn ml_dsa_seed(&self) -> &[u8; SEED_SIZE] {
        &self.seed
    }

    /// The ECDSA part.
    pub fn ecdsa(&self) -> &ecdsa::SigningKey {
        &self.ecdsa
    }

    /// The matching public key.
    pub fn public_key(&self) -> PublicKey {
        PublicKey {
            algorithm: self.algorithm,
            ml_dsa: self.ml_dsa.public_key(),
            ecdsa: self.ecdsa.verifying_key(),
        }
    }

    /// Sign `message` with `context` (empty for none), hedged, with the
    /// operating system's random number generator.
    ///
    /// # Errors
    ///
    /// `Error::ContextTooLong` if `context` is longer than 255 bytes;
    /// `Error::RandomnessError` if the generator fails.
    #[cfg(feature = "getrandom")]
    #[cfg_attr(docsrs, doc(cfg(feature = "getrandom")))]
    pub fn sign(&self, message: &[u8], context: &[u8]) -> Result<Vec<u8>> {
        self.sign_with_rng(message, context, &mut getrandom::SysRng)
    }

    /// Sign hedged, with randomness from `rng`.
    ///
    /// # Errors
    ///
    /// `Error::ContextTooLong` if `context` is longer than 255 bytes;
    /// `Error::RandomnessError` if `rng` fails.
    pub fn sign_with_rng<R: TryCryptoRng + ?Sized>(
        &self,
        message: &[u8],
        context: &[u8],
        rng: &mut R,
    ) -> Result<Vec<u8>> {
        let m = self.algorithm.representative(message, context)?;
        let ml_dsa =
            dsa::sign_with_rng(&self.ml_dsa.private_key(), &m, self.algorithm.label(), rng)?;
        let ecdsa = self.ecdsa.sign_with_rng(&m, rng)?;
        Ok(join(ml_dsa.as_bytes(), &ecdsa))
    }

    /// Sign deterministically: the same key, message and context always give
    /// the same signature.
    ///
    /// # Errors
    ///
    /// `Error::ContextTooLong` if `context` is longer than 255 bytes.
    pub fn sign_deterministic(&self, message: &[u8], context: &[u8]) -> Result<Vec<u8>> {
        let m = self.algorithm.representative(message, context)?;
        let ml_dsa = dsa::sign(
            &self.ml_dsa.private_key(),
            &m,
            self.algorithm.label(),
            dsa::SigningMode::Deterministic,
        )?;
        Ok(join(ml_dsa.as_bytes(), &self.ecdsa.sign(&m)))
    }
}

/// The signature: the ML-DSA signature, then the DER ECDSA signature.
fn join(ml_dsa: &[u8], ecdsa: &ecdsa::Signature) -> Vec<u8> {
    let der = ecdsa.to_der();
    let mut out = Vec::with_capacity(ml_dsa.len() + der.len());
    out.extend_from_slice(ml_dsa);
    out.extend_from_slice(&der);
    out
}

/// SubjectPublicKeyInfo with the composite OID, absent parameters, and the raw
/// key in the BIT STRING (RFC 10073 Section 5).
impl EncodePublicKey for PublicKey {
    fn to_public_key_der(&self) -> Vec<u8> {
        encode_spki_with(&self.algorithm.identifier(), &self.to_bytes())
    }
}

/// Checks the key as [`PublicKey::from_bytes`] does.
impl DecodePublicKey for PublicKey {
    fn from_public_key_der(der: &[u8]) -> Result<Self> {
        let (identifier, key) = split_spki(der)?;
        Self::from_bytes(Algorithm::from_identifier(identifier)?, key)
    }
}

/// A version 1 OneAsymmetricKey with the composite OID and the raw key in the
/// privateKey OCTET STRING (RFC 10073 Section 5).
impl EncodePrivateKey for SigningKey {
    fn to_pkcs8_der(&self) -> Zeroizing<Vec<u8>> {
        encode_pkcs8_with(&self.algorithm.identifier(), &self.to_bytes())
    }
}

/// Checks the key as [`SigningKey::from_bytes`] does; a publicKey field, if
/// there, must be the key's own.
impl DecodePrivateKey for SigningKey {
    fn from_pkcs8_der(der: &[u8]) -> Result<Self> {
        let (identifier, private_key, public_key) = split_pkcs8(der)?;
        let key = Self::from_bytes(Algorithm::from_identifier(identifier)?, private_key)?;
        if let Some(public_key) = public_key {
            if public_key != key.public_key().to_bytes() {
                return Err(Error::InvalidPrivateKey);
            }
        }
        Ok(key)
    }
}
