//! Composite ML-KEM with ECDH P-384 (draft-ietf-lamps-pq-composite-kem-24):
//! ML-KEM and an ephemeral-static ECDH on P-384, combined into one shared
//! secret that stays secret while either part holds.
//!
//! The draft is in the RFC Editor's queue; the feature is off by default until
//! it is published, as X-Wing's is.
//!
//! | [`Algorithm`] | OID | ML-KEM | Label |
//! |---|---|---|---|
//! | `MlKem768EcdhP384` | `1.3.6.1.5.5.7.6.60` | ML-KEM-768 | `MLKEM768-P384` |
//! | `MlKem1024EcdhP384` | `1.3.6.1.5.5.7.6.63` | ML-KEM-1024 | `MLKEM1024-P384` |
//!
//! Encapsulation runs ML-KEM to the recipient's ML-KEM key and ECDH from a new
//! ephemeral P-384 key to the recipient's point, and combines the two:
//!
//! ```text
//! ss = SHA3-256(mlkemSS || ecdhSS || ephemeral point || recipient point || Label)
//! ```
//!
//! The ciphertext is the ML-KEM ciphertext followed by the ephemeral point,
//! the public key the ML-KEM key followed by the recipient's point (both
//! points uncompressed), and the private key the 64-byte ML-KEM seed `d || z`
//! followed by an RFC 5915 ECPrivateKey. The [`pkcs8`](crate::pkcs8) traits
//! put keys in PKCS #8 and SubjectPublicKeyInfo, as X.509 does.
//!
//! ```
//! # #[cfg(feature = "getrandom")]
//! # fn main() -> turtl::Result<()> {
//! use turtl::composite_kem::{Algorithm, PrivateKey, PublicKey};
//!
//! let private = PrivateKey::generate(Algorithm::MlKem1024EcdhP384)?;
//! let public = PublicKey::from_bytes(Algorithm::MlKem1024EcdhP384, &private.public_key().to_bytes())?;
//!
//! let (ciphertext, sender) = public.encapsulate()?;
//! let recipient = private.decapsulate(&ciphertext)?;
//! assert_eq!(sender.as_bytes(), recipient.as_bytes());
//! # Ok(())
//! # }
//! # #[cfg(not(feature = "getrandom"))]
//! # fn main() {}
//! ```
//!
//! # Security notes
//!
//! - An attacker must break both ML-KEM and ECDH to learn the secret. ECDH
//!   alone is not post-quantum safe.
//! - Decapsulation of a damaged ML-KEM ciphertext gives an unrelated secret
//!   (ML-KEM's implicit rejection), as ML-KEM itself does; a point that is not
//!   on P-384 is refused with `Error::InvalidCiphertext`.
//! - The combined secret is computed in memory that is wiped afterwards.

use crate::common::hash::sha3_256;
use crate::ecc::p384 as ecdh;
use crate::kem;
use crate::pkcs8::ec::P384;
use crate::pkcs8::{
    encode_pkcs8_with, encode_spki_with, split_pkcs8, split_spki, DecodePrivateKey,
    DecodePublicKey, EncodePrivateKey, EncodePublicKey,
};
use crate::{Error, Result};
use alloc::vec::Vec;
use rand_core::TryCryptoRng;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

/// The size of the ML-KEM seed `d || z` at the start of a private key.
const SEED_SIZE: usize = 64;
/// The size of an uncompressed P-384 point.
const POINT_SIZE: usize = 97;
/// The size of an ECDH P-384 shared secret, the x-coordinate.
const ECDH_SIZE: usize = 48;

/// A composite ML-KEM algorithm with ECDH P-384.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Algorithm {
    /// `id-MLKEM768-ECDH-P384-SHA3-256`: ML-KEM-768 and ECDH P-384.
    MlKem768EcdhP384,
    /// `id-MLKEM1024-ECDH-P384-SHA3-256`: ML-KEM-1024 and ECDH P-384, the
    /// pairing CNSA 2.0's ML-KEM-1024 calls for.
    MlKem1024EcdhP384,
}

const ALL: [Algorithm; 2] = [Algorithm::MlKem768EcdhP384, Algorithm::MlKem1024EcdhP384];

impl Algorithm {
    /// The algorithm identifier, in dotted form.
    pub const fn oid(self) -> &'static str {
        match self {
            Algorithm::MlKem768EcdhP384 => "1.3.6.1.5.5.7.6.60",
            Algorithm::MlKem1024EcdhP384 => "1.3.6.1.5.5.7.6.63",
        }
    }

    /// The algorithm for an identifier in dotted form.
    pub fn from_oid(oid: &str) -> Option<Self> {
        ALL.into_iter().find(|a| a.oid() == oid)
    }

    /// The label that ends the combiner's input.
    pub const fn label(self) -> &'static [u8] {
        match self {
            Algorithm::MlKem768EcdhP384 => b"MLKEM768-P384",
            Algorithm::MlKem1024EcdhP384 => b"MLKEM1024-P384",
        }
    }

    /// The ML-KEM parameter set of the first part.
    pub const fn ml_kem(self) -> kem::ParameterSet {
        match self {
            Algorithm::MlKem768EcdhP384 => kem::ParameterSet::MlKem768,
            Algorithm::MlKem1024EcdhP384 => kem::ParameterSet::MlKem1024,
        }
    }

    /// The size of a public key: the ML-KEM key and a 97-byte point.
    pub fn public_key_size(self) -> usize {
        self.ml_kem().public_key_size() + POINT_SIZE
    }

    /// The size of a ciphertext: the ML-KEM ciphertext and a 97-byte point.
    pub fn ciphertext_size(self) -> usize {
        self.ml_kem().ciphertext_size() + POINT_SIZE
    }

    /// The DER AlgorithmIdentifier, with absent parameters.
    fn identifier(self) -> [u8; 12] {
        let number = match self {
            Algorithm::MlKem768EcdhP384 => 60,
            Algorithm::MlKem1024EcdhP384 => 63,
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

    /// The combiner: SHA3-256 of both secrets, the ephemeral point, the
    /// recipient's point and the label.
    fn combine(
        self,
        ml_kem: &[u8; 32],
        ecdh: &[u8; ECDH_SIZE],
        ephemeral: &[u8],
        recipient: &[u8],
    ) -> SharedSecret {
        let label = self.label();
        let mut input = Zeroizing::new(Vec::with_capacity(
            32 + ECDH_SIZE + 2 * POINT_SIZE + label.len(),
        ));
        input.extend_from_slice(ml_kem);
        input.extend_from_slice(ecdh);
        input.extend_from_slice(ephemeral);
        input.extend_from_slice(recipient);
        input.extend_from_slice(label);
        SharedSecret(Zeroizing::new(sha3_256(&input)))
    }
}

/// The combined 32-byte shared secret. Wiped on drop.
pub struct SharedSecret(Zeroizing<[u8; 32]>);

impl SharedSecret {
    /// The secret. Handle with care.
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl core::fmt::Debug for SharedSecret {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("composite_kem::SharedSecret([REDACTED])")
    }
}

/// A composite encapsulation (public) key.
#[derive(Clone, Debug)]
pub struct PublicKey {
    algorithm: Algorithm,
    ml_kem: kem::PublicKey,
    ecdh: ecdh::PublicKey,
}

impl PartialEq for PublicKey {
    fn eq(&self, other: &Self) -> bool {
        self.algorithm == other.algorithm
            && self.ml_kem.as_bytes() == other.ml_kem.as_bytes()
            && self.ecdh.to_uncompressed() == other.ecdh.to_uncompressed()
    }
}

impl Eq for PublicKey {}

impl PublicKey {
    /// Parse the raw form, the ML-KEM public key then the uncompressed point.
    ///
    /// # Errors
    ///
    /// `Error::InvalidPublicKey` for a wrong length, an ML-KEM key that fails
    /// the FIPS 203 input check, or a point that is not an uncompressed point
    /// on P-384.
    pub fn from_bytes(algorithm: Algorithm, bytes: &[u8]) -> Result<Self> {
        if bytes.len() != algorithm.public_key_size() {
            return Err(Error::InvalidPublicKey);
        }
        let (ml_kem, point) = bytes.split_at(algorithm.ml_kem().public_key_size());
        if point[0] != 0x04 {
            return Err(Error::InvalidPublicKey);
        }
        let ml_kem = kem::PublicKey::new(ml_kem.to_vec(), algorithm.ml_kem())
            .map_err(|_| Error::InvalidPublicKey)?;
        let ecdh = ecdh::PublicKey::from_sec1_bytes(point).map_err(|_| Error::InvalidPublicKey)?;
        Ok(Self {
            algorithm,
            ml_kem,
            ecdh,
        })
    }

    /// The raw form.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.algorithm.public_key_size());
        out.extend_from_slice(self.ml_kem.as_bytes());
        out.extend_from_slice(&self.ecdh.to_uncompressed());
        out
    }

    /// The algorithm.
    pub fn algorithm(&self) -> Algorithm {
        self.algorithm
    }

    /// Encapsulate with the operating system's random number generator:
    /// the ciphertext to send, and the shared secret.
    ///
    /// # Errors
    ///
    /// `Error::RandomnessError` if the generator fails.
    #[cfg(feature = "getrandom")]
    #[cfg_attr(docsrs, doc(cfg(feature = "getrandom")))]
    pub fn encapsulate(&self) -> Result<(Vec<u8>, SharedSecret)> {
        self.encapsulate_with_rng(&mut getrandom::SysRng)
    }

    /// Encapsulate with randomness from `rng`.
    ///
    /// # Errors
    ///
    /// `Error::RandomnessError` if `rng` fails.
    pub fn encapsulate_with_rng<R: TryCryptoRng + ?Sized>(
        &self,
        rng: &mut R,
    ) -> Result<(Vec<u8>, SharedSecret)> {
        let (ml_kem_ct, ml_kem_ss) = kem::encapsulate_with_rng(&self.ml_kem, rng)?;
        let ephemeral = ecdh::SecretKey::generate_with_rng(rng)?;
        let ecdh_ss = ephemeral.diffie_hellman(&self.ecdh)?;
        let ephemeral = ephemeral.public_key().to_uncompressed();
        let ss = self.algorithm.combine(
            ml_kem_ss.as_bytes(),
            ecdh_ss.as_bytes(),
            &ephemeral,
            &self.ecdh.to_uncompressed(),
        );
        let mut ct = Vec::with_capacity(self.algorithm.ciphertext_size());
        ct.extend_from_slice(ml_kem_ct.as_bytes());
        ct.extend_from_slice(&ephemeral);
        Ok((ct, ss))
    }
}

/// A composite decapsulation (private) key: the ML-KEM seed and key pair, and
/// the ECDH key. Wiped on drop.
#[derive(Clone)]
pub struct PrivateKey {
    algorithm: Algorithm,
    seed: Zeroizing<[u8; SEED_SIZE]>,
    ml_kem: kem::KeyPair,
    ecdh: ecdh::SecretKey,
}

impl core::fmt::Debug for PrivateKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("composite_kem::PrivateKey")
            .field("algorithm", &self.algorithm)
            .finish_non_exhaustive()
    }
}

impl Zeroize for PrivateKey {
    fn zeroize(&mut self) {
        self.seed.zeroize();
        self.ecdh.zeroize();
    }
}

impl ZeroizeOnDrop for PrivateKey {}

impl PrivateKey {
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
        let ecdh = ecdh::SecretKey::generate_with_rng(rng)?;
        Self::from_parts(algorithm, &seed, ecdh)
    }

    /// A key from the ML-KEM seed `d || z` and the ECDH key.
    ///
    /// # Errors
    ///
    /// Those of `kem::KeyPair::from_seeds`.
    pub fn from_parts(
        algorithm: Algorithm,
        ml_kem_seed: &[u8; SEED_SIZE],
        ecdh: ecdh::SecretKey,
    ) -> Result<Self> {
        let (d, z) = ml_kem_seed.split_at(32);
        let (d, z) = (d.try_into().unwrap(), z.try_into().unwrap());
        Ok(Self {
            algorithm,
            seed: Zeroizing::new(*ml_kem_seed),
            ml_kem: kem::KeyPair::from_seeds(d, z, algorithm.ml_kem())?,
            ecdh,
        })
    }

    /// Parse the raw form: the 64-byte ML-KEM seed, then an RFC 5915
    /// ECPrivateKey for P-384 that, as the draft requires, names the curve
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
        Self::from_parts(algorithm, &owned, ecdh::SecretKey::from_bytes(scalar)?)
    }

    /// The raw form, in memory that is wiped on drop: the seed, then the
    /// ECPrivateKey with the named curve and no public point.
    pub fn to_bytes(&self) -> Zeroizing<Vec<u8>> {
        let ec = P384.encode_private_key(self.ecdh.as_bytes(), true, None);
        let mut out = Zeroizing::new(Vec::with_capacity(SEED_SIZE + ec.len()));
        out.extend_from_slice(self.seed.as_ref());
        out.extend_from_slice(&ec);
        out
    }

    /// The algorithm.
    pub fn algorithm(&self) -> Algorithm {
        self.algorithm
    }

    /// The matching public key.
    pub fn public_key(&self) -> PublicKey {
        PublicKey {
            algorithm: self.algorithm,
            ml_kem: self.ml_kem.public_key(),
            ecdh: self.ecdh.public_key(),
        }
    }

    /// Decapsulate `ciphertext` to the shared secret.
    ///
    /// # Errors
    ///
    /// `Error::InvalidCiphertext` if the ciphertext has the wrong length or
    /// its point is not an uncompressed point on P-384. A damaged ML-KEM
    /// ciphertext is not an error: it gives an unrelated secret.
    pub fn decapsulate(&self, ciphertext: &[u8]) -> Result<SharedSecret> {
        let a = self.algorithm;
        if ciphertext.len() != a.ciphertext_size() {
            return Err(Error::InvalidCiphertext);
        }
        let (ml_kem_ct, ephemeral) = ciphertext.split_at(a.ml_kem().ciphertext_size());
        if ephemeral[0] != 0x04 {
            return Err(Error::InvalidCiphertext);
        }
        let peer =
            ecdh::PublicKey::from_sec1_bytes(ephemeral).map_err(|_| Error::InvalidCiphertext)?;
        let ml_kem_ct = kem::Ciphertext::new(ml_kem_ct.to_vec(), a.ml_kem())?;
        let ml_kem_ss = kem::decapsulate(&self.ml_kem.private_key(), &ml_kem_ct)?;
        let ecdh_ss = self
            .ecdh
            .diffie_hellman(&peer)
            .map_err(|_| Error::InvalidCiphertext)?;
        Ok(a.combine(
            ml_kem_ss.as_bytes(),
            ecdh_ss.as_bytes(),
            ephemeral,
            &self.ecdh.public_key().to_uncompressed(),
        ))
    }
}

/// SubjectPublicKeyInfo with the composite OID, absent parameters, and the raw
/// key in the BIT STRING.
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
/// privateKey OCTET STRING.
impl EncodePrivateKey for PrivateKey {
    fn to_pkcs8_der(&self) -> Zeroizing<Vec<u8>> {
        encode_pkcs8_with(&self.algorithm.identifier(), &self.to_bytes())
    }
}

/// Checks the key as [`PrivateKey::from_bytes`] does; a publicKey field, if
/// there, must be the key's own.
impl DecodePrivateKey for PrivateKey {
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

#[cfg(test)]
mod tests {
    use super::*;

    fn unhex(s: &str) -> Vec<u8> {
        let s: Vec<u8> = s.bytes().filter(u8::is_ascii_hexdigit).collect();
        s.chunks(2)
            .map(|c| u8::from_str_radix(core::str::from_utf8(c).unwrap(), 16).unwrap())
            .collect()
    }

    /// The draft authors' worked example of the combiner for
    /// id-MLKEM1024-ECDH-P384-SHA3-256 (`kemCombiner_MLKEM1024_ECDH_P384_SHA3_256.md`).
    #[test]
    fn combiner_example() {
        let ml_kem = unhex("a1bf0978dd52244153fffb43f9fb9c53f241ff9a2e9fb3472abda461065cfa17");
        let ecdh = unhex(
            "474ebc8a04cda8a1c4e4cfbf0ff2f80d63838d40c593f58e9d634f1c24\
             cc4615ee515090dab100cc132f870b8155adc9",
        );
        let ephemeral = unhex(
            "04bef5ac801a13490f6d742bce6b11b4e2473ef33eba106396d146dba2\
             5a48767420e50b09e9248ea37bab38ef5a7462a7ced760aefdd9be61052750acdc1\
             8a7e51d77f278b1d0c276aa1cd1feeea5c4323b9c04835867d68945d37d9fdef4f1\
             c0",
        );
        let recipient = unhex(
            "0433d7799c45c83c8d960cd40f8879b32f2fa1f644eee907bf428d1735\
             1cffb91f75bc680d10ab3dd0e93b0b38e485f25bd2e8a1a6a63baeb94d31a92b647\
             3d1b77589de7ea75afe5e15015de9c75124e58198163b06d1b21261e215f198a0be\
             3a",
        );
        let ss = Algorithm::MlKem1024EcdhP384.combine(
            ml_kem.as_slice().try_into().unwrap(),
            ecdh.as_slice().try_into().unwrap(),
            &ephemeral,
            &recipient,
        );
        assert_eq!(
            ss.as_bytes()[..],
            unhex("e54a6e0b0f9ed8f94aeed36c06999ef9fc6af4882cba019eb6b6d650132b880b")
        );
        assert_eq!(
            Algorithm::MlKem1024EcdhP384.label(),
            unhex("4d4c4b454d313032342d50333834")
        );
    }
}
