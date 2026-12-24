//! P-384 (secp384r1) key agreement: key generation, SEC 1 public key
//! encoding with full validation, and elliptic-curve Diffie–Hellman.
//!
//! P-384 is the elliptic curve of FIPS 186-5 / SP 800-186. This module does
//! ECDH as SP 800-56A Rev. 3 §5.7.1.2 defines it (the cofactor is 1): the
//! shared secret is the x-coordinate of d·Q, 48 bytes. It is what TLS 1.3
//! needs for `secp384r1` and for the classical half of the
//! `SecP384r1MLKEM1024` hybrid. It is behind the `p384` cargo feature.
//!
//! ```
//! use turtl::p384::SecretKey;
//! # fn main() -> turtl::Result<()> {
//! let alice = SecretKey::generate()?;
//! let bob = SecretKey::generate()?;
//! // Each side sends its public key, 97 bytes uncompressed.
//! let alice_public = alice.public_key().to_uncompressed();
//! let bob_public = bob.public_key().to_uncompressed();
//! // Each side checks the other's key while parsing it.
//! let alice_secret = alice.diffie_hellman(&turtl::p384::PublicKey::from_sec1_bytes(&bob_public)?)?;
//! let bob_secret = bob.diffie_hellman(&turtl::p384::PublicKey::from_sec1_bytes(&alice_public)?)?;
//! assert_eq!(alice_secret, bob_secret);
//! # Ok(())
//! # }
//! ```
//!
//! # Security notes
//!
//! - Scalar multiplication is constant-time: a fixed 4-bit window whose
//!   table entries are read under masks, with the complete
//!   Renes–Costello–Batina formulas, over branch-free Montgomery arithmetic.
//!   Valgrind checks this in CI (`tests/ctgrind.rs`).
//! - A public key is fully validated when parsed (SP 800-56A §5.6.2.3.3):
//!   canonical coordinates below p, on the curve, and not the identity. As
//!   the cofactor is 1, that also puts it in the prime-order group, so
//!   invalid-curve and small-subgroup points are refused.
//! - Secret keys are drawn by rejection sampling (FIPS 186-5 A.4.2), and
//!   wiped on drop, as are shared secrets.
//! - ECDSA and P-256 are not implemented.

mod field;
mod point;

use crate::security::declassify::{declassify, declassify_slice};
use crate::{Error, Result};
use field::{borrow_of_sub, limbs_from_be, mask_from_bit, mask_is_zero, Fe, N};
use point::{Affine, Point};
use rand_core::TryCryptoRng;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

/// Size of a secret key (the scalar) in bytes.
pub const SECRET_KEY_SIZE: usize = 48;
/// Size of an uncompressed SEC 1 public key: `0x04 || x || y`.
pub const PUBLIC_KEY_SIZE: usize = 97;
/// Size of a compressed SEC 1 public key: `0x02` or `0x03`, then x.
pub const COMPRESSED_PUBLIC_KEY_SIZE: usize = 49;
/// Size of a shared secret (the x-coordinate) in bytes.
pub const SHARED_SECRET_SIZE: usize = 48;

/// The number of 48-byte draws `generate` makes before giving up. A draw is
/// refused with probability about 2^−190, so reaching this means the
/// generator is broken.
const MAX_DRAWS: usize = 16;

/// A P-384 public key: a point on the curve, other than the identity.
#[derive(Clone, PartialEq, Eq)]
pub struct PublicKey {
    x: [u8; 48],
    y: [u8; 48],
}

impl core::fmt::Debug for PublicKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("p384::PublicKey(04")?;
        for byte in self.x.iter().chain(self.y.iter()) {
            write!(f, "{byte:02x}")?;
        }
        f.write_str(")")
    }
}

impl PublicKey {
    /// Parse and validate a SEC 1 encoded point: uncompressed
    /// (`0x04 || x || y`, 97 bytes) or compressed (`0x02`/`0x03 || x`, 49
    /// bytes).
    ///
    /// # Errors
    ///
    /// `Error::InvalidPublicKey` for any other length or prefix (the hybrid
    /// forms `0x06`/`0x07` and the one-byte identity included), a
    /// coordinate that is not below p, or a point that is not on the curve.
    pub fn from_sec1_bytes(bytes: &[u8]) -> Result<Self> {
        let affine = match (bytes.len(), bytes.first()) {
            (PUBLIC_KEY_SIZE, Some(0x04)) => {
                let (x, x_ok) = Fe::from_be_bytes(bytes[1..49].try_into().expect("48 bytes"));
                let (y, y_ok) = Fe::from_be_bytes(bytes[49..].try_into().expect("48 bytes"));
                let point = Affine { x, y };
                (x_ok & y_ok & point.is_on_curve() != 0).then_some(point)
            }
            (COMPRESSED_PUBLIC_KEY_SIZE, Some(&prefix @ (0x02 | 0x03))) => {
                let (x, x_ok) = Fe::from_be_bytes(bytes[1..].try_into().expect("48 bytes"));
                let (y, y_ok) = Affine::rhs(&x).sqrt();
                // Take the root whose parity the prefix names. y = 0 would
                // have no odd twin, but a point with y = 0 has order 2, and
                // the group's order n is odd, so no such point exists.
                let flip = mask_from_bit(y.is_odd() ^ u64::from(prefix & 1));
                let y = Fe::select(&y, &y.neg(), flip);
                (x_ok & y_ok != 0).then_some(Affine { x, y })
            }
            _ => None,
        };
        affine
            .map(|p| Self::from_affine(&p))
            .ok_or(Error::InvalidPublicKey)
    }

    fn from_affine(p: &Affine) -> Self {
        Self {
            x: p.x.to_be_bytes(),
            y: p.y.to_be_bytes(),
        }
    }

    fn to_point(&self) -> Point {
        // Both coordinates were checked when the key was made.
        let (x, _) = Fe::from_be_bytes(&self.x);
        let (y, _) = Fe::from_be_bytes(&self.y);
        Point::from_affine(&Affine { x, y })
    }

    /// The uncompressed SEC 1 encoding, `0x04 || x || y`: what TLS sends.
    pub fn to_uncompressed(&self) -> [u8; PUBLIC_KEY_SIZE] {
        let mut out = [0u8; PUBLIC_KEY_SIZE];
        out[0] = 0x04;
        out[1..49].copy_from_slice(&self.x);
        out[49..].copy_from_slice(&self.y);
        out
    }

    /// The compressed SEC 1 encoding: `0x02` (y even) or `0x03` (y odd),
    /// then x.
    pub fn to_compressed(&self) -> [u8; COMPRESSED_PUBLIC_KEY_SIZE] {
        let mut out = [0u8; COMPRESSED_PUBLIC_KEY_SIZE];
        out[0] = 0x02 | (self.y[47] & 1);
        out[1..].copy_from_slice(&self.x);
        out
    }
}

/// A P-384 secret key: a scalar d with 1 ≤ d < n. Wiped on drop.
#[derive(Clone)]
pub struct SecretKey {
    scalar: Zeroizing<[u8; SECRET_KEY_SIZE]>,
}

impl Zeroize for SecretKey {
    fn zeroize(&mut self) {
        self.scalar.zeroize();
    }
}

impl ZeroizeOnDrop for SecretKey {}

impl core::fmt::Debug for SecretKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("p384::SecretKey([REDACTED])")
    }
}

/// All ones if the big-endian scalar is in [1, n − 1], zero if not.
fn scalar_in_range(bytes: &[u8; 48]) -> u64 {
    let limbs = limbs_from_be(bytes);
    let below_n = mask_from_bit(borrow_of_sub(&limbs, &N));
    let zero = mask_is_zero(limbs.iter().fold(0, |acc, limb| acc | limb));
    below_n & !zero
}

impl SecretKey {
    /// Generate a key from the operating system's random number generator.
    ///
    /// # Errors
    ///
    /// `Error::RandomnessError` if the generator fails.
    #[cfg(feature = "getrandom")]
    #[cfg_attr(docsrs, doc(cfg(feature = "getrandom")))]
    pub fn generate() -> Result<Self> {
        Self::generate_with_rng(&mut getrandom::SysRng)
    }

    /// Generate a key with randomness from `rng`, by rejection sampling
    /// (FIPS 186-5 A.4.2): draw 384 bits until they are a valid scalar.
    ///
    /// # Errors
    ///
    /// `Error::RandomnessError` if `rng` fails, or if sixteen draws in a row
    /// are refused, which a working generator does with probability about
    /// 2^−3000.
    pub fn generate_with_rng<R: TryCryptoRng + ?Sized>(rng: &mut R) -> Result<Self> {
        let mut candidate = Zeroizing::new([0u8; SECRET_KEY_SIZE]);
        for _ in 0..MAX_DRAWS {
            rng.try_fill_bytes(candidate.as_mut())
                .map_err(|_| Error::RandomnessError)?;
            // Whether a draw was refused reveals nothing about the key that
            // is finally accepted.
            if declassify(scalar_in_range(&candidate)) != 0 {
                return Ok(Self { scalar: candidate });
            }
        }
        Err(Error::RandomnessError)
    }

    /// A key from its 48-byte big-endian scalar.
    ///
    /// # Errors
    ///
    /// `Error::InvalidPrivateKey` if `bytes` is not 48 bytes long, or is
    /// zero or not below the group order n.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        let bytes: &[u8; SECRET_KEY_SIZE] =
            bytes.try_into().map_err(|_| Error::InvalidPrivateKey)?;
        let scalar = Zeroizing::new(*bytes);
        // Whether a key is valid is not secret.
        if declassify(scalar_in_range(&scalar)) == 0 {
            return Err(Error::InvalidPrivateKey);
        }
        Ok(Self { scalar })
    }

    /// The 48-byte big-endian scalar. Handle with care: it is the key.
    pub fn as_bytes(&self) -> &[u8; SECRET_KEY_SIZE] {
        &self.scalar
    }

    /// The matching public key, d·G.
    pub fn public_key(&self) -> PublicKey {
        let mut point = Point::GENERATOR.mul(&self.scalar);
        let affine = point
            .to_affine()
            .expect("d·G is not the identity for 1 ≤ d < n");
        point.zeroize();
        let mut public = PublicKey::from_affine(&affine);
        declassify_slice(&mut public.x);
        declassify_slice(&mut public.y);
        public
    }

    /// ECDH with a peer's public key: the x-coordinate of d·Q
    /// (SP 800-56A Rev. 3 §5.7.1.2).
    ///
    /// # Errors
    ///
    /// None for a key made by [`PublicKey::from_sec1_bytes`], whose
    /// validation rules out the identity. The `Result` is kept so a check
    /// can never be skipped silently.
    pub fn diffie_hellman(&self, peer: &PublicKey) -> Result<SharedSecret> {
        let mut point = peer.to_point().mul(&self.scalar);
        let affine = point.to_affine();
        point.zeroize();
        let mut affine = affine.ok_or(Error::InvalidPublicKey)?;
        let secret = SharedSecret(Zeroizing::new(affine.x.to_be_bytes()));
        affine.x.0.zeroize();
        affine.y.0.zeroize();
        Ok(secret)
    }
}

/// A P-384 ECDH shared secret: the 48-byte x-coordinate. Feed it to a key
/// derivation function; do not use it as a key directly. Wiped on drop, and
/// compared in constant time.
#[derive(Clone)]
pub struct SharedSecret(Zeroizing<[u8; SHARED_SECRET_SIZE]>);

impl SharedSecret {
    /// The secret's bytes.
    pub fn as_bytes(&self) -> &[u8; SHARED_SECRET_SIZE] {
        &self.0
    }
}

impl PartialEq for SharedSecret {
    fn eq(&self, other: &Self) -> bool {
        crate::security::constant_time::ct_eq(&self.0[..], &other.0[..])
    }
}

impl Eq for SharedSecret {}

impl core::fmt::Debug for SharedSecret {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("p384::SharedSecret([REDACTED])")
    }
}

impl Zeroize for SharedSecret {
    fn zeroize(&mut self) {
        self.0.zeroize();
    }
}

impl ZeroizeOnDrop for SharedSecret {}
