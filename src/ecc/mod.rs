//! Classical elliptic-curve Diffie–Hellman on the NIST prime curves P-256
//! and P-384 and on Curve25519 (X25519), written in turtl with no outside
//! dependency.
//!
//! None of them is post-quantum safe on its own. turtl has them for the
//! classical half of hybrid key exchange with ML-KEM, and for talking to peers
//! that offer nothing else.
//!
//! - [`field`]: constant-time Montgomery arithmetic, generic over the number
//!   of 64-bit limbs.
//! - [`point`]: the complete Renes–Costello–Batina formulas for a = −3 and a
//!   fixed-window scalar multiplication.
//! - `p256`, `p384`: each curve's constants and its key types, made by
//!   [`nist_ecdh!`].
//! - `x25519`: the Montgomery ladder of RFC 7748 on the same field
//!   arithmetic. X-Wing uses it, so it is built with either the `ecdh` or the
//!   `xwing` feature.

// With only `xwing`, X25519 needs part of the field code and none of the rest.
#![cfg_attr(not(feature = "ecdh"), allow(dead_code, unused_macros, unused_imports))]

pub(crate) mod field;
#[cfg(feature = "ecdh")]
pub(crate) mod point;

#[cfg(feature = "ecdh")]
pub mod p256;
#[cfg(feature = "ecdh")]
pub mod p384;
pub mod x25519;

/// The number of draws key generation makes before giving up: a draw is
/// refused with probability at most 2^−32 (P-256) or about 2^−190 (P-384),
/// so reaching this means the generator is broken.
pub(crate) const MAX_DRAWS: usize = 16;

/// Defines `SecretKey`, `PublicKey` and `SharedSecret` for a curve, with SEC 1
/// encodings and SP 800-56A ECDH. `$n` is the number of limbs and `$len` the
/// field size in bytes (8 × `$n`).
macro_rules! nist_ecdh {
    ($curve:ty, $n:literal, $len:literal, $name:literal) => {
        use crate::ecc::field::{borrow_of_sub, limbs_from_be, mask_from_bit, mask_is_zero, Fe};
        use crate::ecc::point::{Affine, Curve, Point};
        use crate::security::declassify::{declassify, declassify_slice};
        use crate::{Error, Result};
        use rand_core::TryCryptoRng;
        use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

        type Field = Fe<$n, <$curve as Curve<$n>>::F>;

        #[doc = concat!("Size of a secret key (the scalar) in bytes: ", $len, ".")]
        pub const SECRET_KEY_SIZE: usize = $len;
        #[doc = concat!("Size of an uncompressed SEC 1 public key, `0x04 || x || y`: ", $len, " × 2 + 1 bytes.")]
        pub const PUBLIC_KEY_SIZE: usize = 2 * $len + 1;
        #[doc = concat!("Size of a compressed SEC 1 public key, `0x02` or `0x03` then x: ", $len, " + 1 bytes.")]
        pub const COMPRESSED_PUBLIC_KEY_SIZE: usize = $len + 1;
        #[doc = concat!("Size of a shared secret (the x-coordinate) in bytes: ", $len, ".")]
        pub const SHARED_SECRET_SIZE: usize = $len;

        #[doc = concat!("A ", $name, " public key: a point on the curve, other than the identity.")]
        #[derive(Clone, PartialEq, Eq)]
        pub struct PublicKey {
            x: [u8; $len],
            y: [u8; $len],
        }

        impl core::fmt::Debug for PublicKey {
            fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
                write!(f, "{}::PublicKey(04", module_path!().rsplit("::").next().unwrap_or(""))?;
                for byte in self.x.iter().chain(self.y.iter()) {
                    write!(f, "{byte:02x}")?;
                }
                f.write_str(")")
            }
        }

        impl PublicKey {
            /// Parse and validate a SEC 1 encoded point, uncompressed
            /// (`0x04 || x || y`) or compressed (`0x02`/`0x03 || x`), with the
            /// full public key validation of SP 800-56A Rev. 3 §5.6.2.3.3:
            /// both coordinates below p, on the curve, and not the identity.
            /// The cofactor is 1, so that also rules out small-subgroup
            /// points.
            ///
            /// # Errors
            ///
            /// `Error::InvalidPublicKey` for any other length or prefix (the
            /// hybrid forms `0x06`/`0x07` and the one-byte identity included),
            /// a coordinate that is not below p, or a point off the curve.
            pub fn from_sec1_bytes(bytes: &[u8]) -> Result<Self> {
                let affine = match (bytes.len(), bytes.first()) {
                    (PUBLIC_KEY_SIZE, Some(0x04)) => {
                        let (x, x_ok) = Field::from_be_bytes(&bytes[1..=$len]);
                        let (y, y_ok) = Field::from_be_bytes(&bytes[$len + 1..]);
                        let point = Affine { x, y };
                        (x_ok & y_ok & point.is_on_curve() != 0).then_some(point)
                    }
                    (COMPRESSED_PUBLIC_KEY_SIZE, Some(&prefix @ (0x02 | 0x03))) => {
                        let (x, x_ok) = Field::from_be_bytes(&bytes[1..]);
                        let (y, y_ok) = Affine::<$n, $curve>::rhs(&x).sqrt();
                        // Take the root whose parity the prefix names. y = 0
                        // would have no odd twin, but a point with y = 0 has
                        // order 2, and the group's order n is odd.
                        let flip = mask_from_bit(y.is_odd() ^ u64::from(prefix & 1));
                        let y = Field::select(&y, &y.neg(), flip);
                        (x_ok & y_ok != 0).then_some(Affine { x, y })
                    }
                    _ => None,
                };
                affine
                    .map(|p| Self::from_affine(&p))
                    .ok_or(Error::InvalidPublicKey)
            }

            fn from_affine(p: &Affine<$n, $curve>) -> Self {
                let mut key = Self {
                    x: [0; $len],
                    y: [0; $len],
                };
                p.x.write_be_bytes(&mut key.x);
                p.y.write_be_bytes(&mut key.y);
                key
            }

            fn to_point(&self) -> Point<$n, $curve> {
                // Both coordinates were checked when the key was made.
                let (x, _) = Field::from_be_bytes(&self.x);
                let (y, _) = Field::from_be_bytes(&self.y);
                Point::from_affine(&Affine { x, y })
            }

            /// The uncompressed SEC 1 encoding, `0x04 || x || y`: what TLS
            /// sends.
            pub fn to_uncompressed(&self) -> [u8; PUBLIC_KEY_SIZE] {
                let mut out = [0u8; PUBLIC_KEY_SIZE];
                out[0] = 0x04;
                out[1..=$len].copy_from_slice(&self.x);
                out[$len + 1..].copy_from_slice(&self.y);
                out
            }

            /// The compressed SEC 1 encoding: `0x02` (y even) or `0x03`
            /// (y odd), then x.
            pub fn to_compressed(&self) -> [u8; COMPRESSED_PUBLIC_KEY_SIZE] {
                let mut out = [0u8; COMPRESSED_PUBLIC_KEY_SIZE];
                out[0] = 0x02 | (self.y[$len - 1] & 1);
                out[1..].copy_from_slice(&self.x);
                out
            }
        }

        #[doc = concat!("A ", $name, " secret key: a scalar d with 1 ≤ d < n. Wiped on drop.")]
        #[derive(Clone)]
        pub struct SecretKey {
            scalar: Zeroizing<[u8; $len]>,
        }

        impl Zeroize for SecretKey {
            fn zeroize(&mut self) {
                self.scalar.zeroize();
            }
        }

        impl ZeroizeOnDrop for SecretKey {}

        impl core::fmt::Debug for SecretKey {
            fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
                write!(f, "{}::SecretKey([REDACTED])", module_path!().rsplit("::").next().unwrap_or(""))
            }
        }

        /// All ones if the big-endian scalar is in [1, n − 1], zero if not.
        fn scalar_in_range(bytes: &[u8; $len]) -> u64 {
            let limbs = limbs_from_be::<$n>(bytes);
            let below_n = mask_from_bit(borrow_of_sub(&limbs, &<$curve as Curve<$n>>::ORDER));
            let zero = mask_is_zero(limbs.iter().fold(0, |acc, limb| acc | limb));
            below_n & !zero
        }

        impl SecretKey {
            /// Generate a key from the operating system's random number
            /// generator.
            ///
            /// # Errors
            ///
            /// `Error::RandomnessError` if the generator fails.
            #[cfg(feature = "getrandom")]
            #[cfg_attr(docsrs, doc(cfg(feature = "getrandom")))]
            pub fn generate() -> Result<Self> {
                Self::generate_with_rng(&mut getrandom::SysRng)
            }

            /// Generate a key with randomness from `rng`, by rejection
            /// sampling as in FIPS 186-5 A.4.2: draw a field-sized string
            /// until it is a valid scalar, so that every scalar in [1, n − 1]
            /// is equally likely.
            ///
            /// # Errors
            ///
            /// `Error::RandomnessError` if `rng` fails, or if sixteen draws in
            /// a row are refused, which a working generator does with
            /// probability below 2^−500.
            pub fn generate_with_rng<R: TryCryptoRng + ?Sized>(rng: &mut R) -> Result<Self> {
                let mut candidate = Zeroizing::new([0u8; $len]);
                for _ in 0..crate::ecc::MAX_DRAWS {
                    rng.try_fill_bytes(candidate.as_mut())
                        .map_err(|_| Error::RandomnessError)?;
                    // Whether a draw was refused reveals nothing about the key
                    // that is finally accepted.
                    if declassify(scalar_in_range(&candidate)) != 0 {
                        return Ok(Self { scalar: candidate });
                    }
                }
                Err(Error::RandomnessError)
            }

            #[doc = concat!("A key from its ", $len, "-byte big-endian scalar.")]
            ///
            /// # Errors
            ///
            #[doc = concat!("`Error::InvalidPrivateKey` if `bytes` is not ", $len, " bytes long, or is")]
            /// zero or not below the group order n.
            pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
                let bytes: &[u8; $len] = bytes.try_into().map_err(|_| Error::InvalidPrivateKey)?;
                let scalar = Zeroizing::new(*bytes);
                // Whether a key is valid is not secret.
                if declassify(scalar_in_range(&scalar)) == 0 {
                    return Err(Error::InvalidPrivateKey);
                }
                Ok(Self { scalar })
            }

            /// The big-endian scalar. Handle with care: it is the key.
            pub fn as_bytes(&self) -> &[u8; $len] {
                &self.scalar
            }

            /// The matching public key, d·G.
            pub fn public_key(&self) -> PublicKey {
                let mut point = Point::<$n, $curve>::GENERATOR.mul(self.scalar.as_ref());
                let affine = point.to_affine().expect("d·G is not the identity for 1 ≤ d < n");
                point.wipe();
                let mut public = PublicKey::from_affine(&affine);
                declassify_slice(&mut public.x);
                declassify_slice(&mut public.y);
                public
            }

            /// ECDH with a peer's public key: the x-coordinate of d·Q
            /// (SP 800-56A Rev. 3 §5.7.1.2; the cofactor is 1).
            ///
            /// # Errors
            ///
            /// None for a key made by [`PublicKey::from_sec1_bytes`], whose
            /// validation rules out the identity. The `Result` is kept so that
            /// the check can never be skipped silently.
            pub fn diffie_hellman(&self, peer: &PublicKey) -> Result<SharedSecret> {
                let mut point = peer.to_point().mul(self.scalar.as_ref());
                let affine = point.to_affine();
                point.wipe();
                let mut affine = affine.ok_or(Error::InvalidPublicKey)?;
                let mut secret = SharedSecret(Zeroizing::new([0u8; $len]));
                affine.x.write_be_bytes(secret.0.as_mut());
                affine.wipe();
                Ok(secret)
            }
        }

        #[doc = concat!("A ", $name, " ECDH shared secret: the ", $len, "-byte x-coordinate. Feed it to")]
        /// a key derivation function; do not use it as a key directly. Wiped on
        /// drop, and compared in constant time.
        #[derive(Clone)]
        pub struct SharedSecret(Zeroizing<[u8; $len]>);

        impl SharedSecret {
            /// The secret's bytes.
            pub fn as_bytes(&self) -> &[u8; $len] {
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
                write!(f, "{}::SharedSecret([REDACTED])", module_path!().rsplit("::").next().unwrap_or(""))
            }
        }

        impl Zeroize for SharedSecret {
            fn zeroize(&mut self) {
                self.0.zeroize();
            }
        }

        impl ZeroizeOnDrop for SharedSecret {}
    };
}

pub(crate) use nist_ecdh;
