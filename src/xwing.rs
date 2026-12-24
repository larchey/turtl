//! X-Wing, a hybrid KEM that combines ML-KEM-768 with X25519.
//!
//! Implements [draft-connolly-cfrg-xwing-kem-11]. The draft is not yet an
//! RFC and may still change, so this module sits behind the `xwing` cargo
//! feature. The shared secret stays safe as long as either ML-KEM-768 or
//! X25519 holds.
//!
//! [draft-connolly-cfrg-xwing-kem-11]: https://datatracker.ietf.org/doc/draft-connolly-cfrg-xwing-kem/11/
//!
//! ```
//! use turtl::xwing::{decapsulate, encapsulate, KeyPair};
//! # fn main() -> turtl::Result<()> {
//! let keypair = KeyPair::generate()?;
//! let (ciphertext, sender_secret) = encapsulate(&keypair.public_key())?;
//! let receiver_secret = decapsulate(&keypair.private_key(), &ciphertext)?;
//! assert_eq!(sender_secret, receiver_secret);
//! # Ok(())
//! # }
//! ```
//!
//! # Security notes
//!
//! - The private key is the 32-byte seed of the draft. The ML-KEM and X25519
//!   keys derived from it are kept with it, so that decapsulation need not
//!   derive them again.
//! - The ML-KEM-768 half of a public key passes the FIPS 203 §7.2 modulus check
//!   in [`PublicKey::new`], as the draft requires before encapsulation.
//! - X25519 is turtl's own (the same code as `turtl::ecdh::x25519`), and
//!   constant-time. As in the draft, an all-zero X25519 result is not
//!   rejected: the combiner still hashes in the ML-KEM secret.

use crate::ecc::x25519::{x25519, BASEPOINT};
use crate::kem::{self, ParameterSet::MlKem768, SharedSecret};
use crate::{Error, Result};
use alloc::vec::Vec;
use rand_core::TryCryptoRng;
use sha3::digest::{ExtendableOutput, Update, XofReader};
use sha3::{Digest, Sha3_256, Shake256};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

/// Size of a private key (the seed) in bytes.
pub const PRIVATE_KEY_SIZE: usize = 32;
/// Size of a public key in bytes: ML-KEM-768 then X25519.
pub const PUBLIC_KEY_SIZE: usize = ML_KEM_PK + 32;
/// Size of a ciphertext in bytes: ML-KEM-768 then X25519.
pub const CIPHERTEXT_SIZE: usize = ML_KEM_CT + 32;
/// Size of the randomness of [`encapsulate_deterministic`] in bytes.
pub const ENCAPSULATION_SEED_SIZE: usize = 64;

const ML_KEM_PK: usize = 1184;
const ML_KEM_CT: usize = 1088;

/// `\./` followed by `/^\`.
const LABEL: &[u8; 6] = b"\\.//^\\";

/// An X-Wing public (encapsulation) key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PublicKey {
    bytes: Vec<u8>,
}

impl PublicKey {
    /// Parse a public key.
    ///
    /// # Errors
    ///
    /// `Error::InvalidPublicKey` if the length is wrong or the ML-KEM-768 key
    /// fails the FIPS 203 §7.2 modulus check.
    pub fn new(bytes: Vec<u8>) -> Result<Self> {
        if bytes.len() != PUBLIC_KEY_SIZE {
            return Err(Error::InvalidPublicKey);
        }
        kem::PublicKey::new(bytes[..ML_KEM_PK].to_vec(), MlKem768)?;
        Ok(Self { bytes })
    }

    /// The encoded key.
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    fn ml_kem(&self) -> Result<kem::PublicKey> {
        kem::PublicKey::new(self.bytes[..ML_KEM_PK].to_vec(), MlKem768)
    }

    fn x25519(&self) -> [u8; 32] {
        self.bytes[ML_KEM_PK..].try_into().expect("length checked")
    }
}

/// An X-Wing private (decapsulation) key: a 32-byte seed and the keys derived
/// from it. Wiped on drop.
#[derive(Clone)]
pub struct PrivateKey {
    seed: Zeroizing<[u8; 32]>,
    ml_kem: kem::PrivateKey,
    x25519: Zeroizing<[u8; 32]>,
    public: PublicKey,
}

impl Zeroize for PrivateKey {
    fn zeroize(&mut self) {
        self.seed.zeroize();
        self.ml_kem.zeroize();
        self.x25519.zeroize();
    }
}

impl ZeroizeOnDrop for PrivateKey {}

impl core::fmt::Debug for PrivateKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("xwing::PrivateKey([REDACTED])")
    }
}

impl PrivateKey {
    /// Derive a private key from its 32-byte seed.
    ///
    /// # Errors
    ///
    /// `Error::InvalidPrivateKey` if the seed is not 32 bytes long.
    pub fn new(seed: &[u8]) -> Result<Self> {
        let seed: &[u8; 32] = seed.try_into().map_err(|_| Error::InvalidPrivateKey)?;
        Self::expand(seed)
    }

    /// The 32-byte seed. Handle with care: it is the whole private key.
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.seed
    }

    /// The matching public key.
    pub fn public_key(&self) -> PublicKey {
        self.public.clone()
    }

    /// expandDecapsulationKey: SHAKE256(seed) gives ML-KEM's d and z and the
    /// X25519 scalar, 32 bytes each.
    fn expand(seed: &[u8; 32]) -> Result<Self> {
        let mut expanded = Zeroizing::new([0u8; 96]);
        let mut shake = Shake256::default();
        shake.update(seed);
        shake.finalize_xof().read(expanded.as_mut());
        let part = |i: usize| -> Zeroizing<[u8; 32]> {
            Zeroizing::new(expanded[32 * i..32 * (i + 1)].try_into().expect("32 bytes"))
        };
        let (d, z, x25519_secret) = (part(0), part(1), part(2));
        let ml_kem = kem::KeyPair::from_seeds(&d, &z, MlKem768)?;
        let mut bytes = ml_kem.public_key().as_bytes().to_vec();
        bytes.extend_from_slice(&x25519(&x25519_secret, &BASEPOINT));
        Ok(Self {
            seed: Zeroizing::new(*seed),
            ml_kem: ml_kem.private_key(),
            x25519: x25519_secret,
            public: PublicKey { bytes },
        })
    }
}

/// An X-Wing key pair.
#[derive(Clone, Debug)]
pub struct KeyPair {
    private: PrivateKey,
}

impl KeyPair {
    /// Generate a key pair from a fresh random seed.
    ///
    /// # Errors
    ///
    /// `Error::RandomnessError` if the system random number generator fails.
    #[cfg(feature = "getrandom")]
    #[cfg_attr(docsrs, doc(cfg(feature = "getrandom")))]
    pub fn generate() -> Result<Self> {
        Self::generate_with_rng(&mut getrandom::SysRng)
    }

    /// Generate a key pair from a seed drawn from `rng`.
    ///
    /// # Errors
    ///
    /// `Error::RandomnessError` if `rng` fails.
    pub fn generate_with_rng<R: TryCryptoRng + ?Sized>(rng: &mut R) -> Result<Self> {
        let mut seed = Zeroizing::new([0u8; 32]);
        rng.try_fill_bytes(seed.as_mut())
            .map_err(|_| Error::RandomnessError)?;
        Self::from_seed(&seed)
    }

    /// The key pair for a 32-byte seed (GenerateKeyPairDerand).
    pub fn from_seed(seed: &[u8; 32]) -> Result<Self> {
        Ok(Self {
            private: PrivateKey::expand(seed)?,
        })
    }

    /// The public key.
    pub fn public_key(&self) -> PublicKey {
        self.private.public_key()
    }

    /// The private key.
    pub fn private_key(&self) -> PrivateKey {
        self.private.clone()
    }
}

/// An X-Wing ciphertext.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Ciphertext {
    bytes: Vec<u8>,
}

impl Ciphertext {
    /// Wrap an encoded ciphertext.
    ///
    /// # Errors
    ///
    /// `Error::InvalidCiphertext` if the length is wrong.
    pub fn new(bytes: Vec<u8>) -> Result<Self> {
        if bytes.len() != CIPHERTEXT_SIZE {
            return Err(Error::InvalidCiphertext);
        }
        Ok(Self { bytes })
    }

    /// The encoded ciphertext.
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }
}

/// SHA3-256(ss_M || ss_X || ct_X || pk_X || label).
fn combiner(ss_m: &SharedSecret, ss_x: &[u8; 32], ct_x: &[u8], pk_x: &[u8]) -> SharedSecret {
    let mut hash = Sha3_256::new();
    for part in [&ss_m.as_bytes()[..], ss_x, ct_x, pk_x, LABEL] {
        Digest::update(&mut hash, part);
    }
    let mut out = Zeroizing::new([0u8; 32]);
    out.copy_from_slice(&hash.finalize());
    SharedSecret::new(*out)
}

/// Encapsulate a fresh shared secret to `public_key`.
///
/// # Errors
///
/// `Error::RandomnessError` if the system random number generator fails.
#[cfg(feature = "getrandom")]
#[cfg_attr(docsrs, doc(cfg(feature = "getrandom")))]
pub fn encapsulate(public_key: &PublicKey) -> Result<(Ciphertext, SharedSecret)> {
    encapsulate_with_rng(public_key, &mut getrandom::SysRng)
}

/// Encapsulate a fresh shared secret to `public_key`, with randomness from
/// `rng`.
///
/// # Errors
///
/// `Error::RandomnessError` if `rng` fails.
pub fn encapsulate_with_rng<R: TryCryptoRng + ?Sized>(
    public_key: &PublicKey,
    rng: &mut R,
) -> Result<(Ciphertext, SharedSecret)> {
    let mut seed = Zeroizing::new([0u8; ENCAPSULATION_SEED_SIZE]);
    rng.try_fill_bytes(seed.as_mut())
        .map_err(|_| Error::RandomnessError)?;
    encapsulate_deterministic(public_key, &seed)
}

/// Encapsulate with caller-supplied randomness (EncapsulateDerand): the
/// ML-KEM message, then the ephemeral X25519 scalar. For test vectors; use
/// `encapsulate` or [`encapsulate_with_rng`] otherwise.
pub fn encapsulate_deterministic(
    public_key: &PublicKey,
    seed: &[u8; ENCAPSULATION_SEED_SIZE],
) -> Result<(Ciphertext, SharedSecret)> {
    let message: &[u8; 32] = seed[..32].try_into().expect("32 bytes");
    let ephemeral: Zeroizing<[u8; 32]> = Zeroizing::new(seed[32..].try_into().expect("32 bytes"));
    let pk_x = public_key.x25519();
    let (ct_m, ss_m) = kem::encapsulate_deterministic(&public_key.ml_kem()?, message)?;
    let ct_x = x25519(&ephemeral, &BASEPOINT);
    let ss_x = Zeroizing::new(x25519(&ephemeral, &pk_x));
    let shared = combiner(&ss_m, &ss_x, &ct_x, &pk_x);
    let mut bytes = ct_m.as_bytes().to_vec();
    bytes.extend_from_slice(&ct_x);
    Ok((Ciphertext { bytes }, shared))
}

/// Recover the shared secret from a ciphertext. A ciphertext that was not
/// made for this key gives an unrelated secret, not an error (ML-KEM's
/// implicit rejection).
pub fn decapsulate(private_key: &PrivateKey, ciphertext: &Ciphertext) -> Result<SharedSecret> {
    let (ct_m, ct_x) = ciphertext.bytes.split_at(ML_KEM_CT);
    let ct_m = kem::Ciphertext::new(ct_m.to_vec(), MlKem768)?;
    let ss_m = kem::decapsulate(&private_key.ml_kem, &ct_m)?;
    let ct_x: [u8; 32] = ct_x.try_into().expect("length checked");
    let ss_x = Zeroizing::new(x25519(&private_key.x25519, &ct_x));
    Ok(combiner(
        &ss_m,
        &ss_x,
        &ct_x,
        &private_key.public.bytes[ML_KEM_PK..],
    ))
}
