//! X25519 (RFC 7748 §5): Diffie–Hellman on Curve25519's Montgomery form.
//!
//! **Not post-quantum safe on its own.** A quantum computer running Shor's
//! algorithm recovers the secret key from the public key. Use it as the
//! classical half of a hybrid with ML-KEM-768 (X-Wing, or TLS 1.3's
//! `X25519MLKEM768`), or where a peer offers nothing else.
//!
//! ```
//! # #[cfg(feature = "ecdh")]
//! # fn main() -> turtl::Result<()> {
//! use turtl::ecdh::x25519::{PublicKey, SecretKey};
//! let alice = SecretKey::generate()?;
//! let bob = SecretKey::generate()?;
//! // Each side sends its 32-byte public key.
//! let from_alice = alice.public_key().to_bytes();
//! let from_bob = bob.public_key().to_bytes();
//! let alice_secret = alice.diffie_hellman(&PublicKey::from_bytes(&from_bob)?)?;
//! let bob_secret = bob.diffie_hellman(&PublicKey::from_bytes(&from_alice)?)?;
//! assert_eq!(alice_secret, bob_secret);
//! # Ok(())
//! # }
//! # #[cfg(not(feature = "ecdh"))]
//! # fn main() {}
//! ```
//!
//! # Security notes
//!
//! - Constant-time: the Montgomery ladder of RFC 7748 with masked swaps, on
//!   the same branch-free Montgomery field arithmetic as P-256 and P-384.
//!   Valgrind checks this in CI.
//! - As RFC 7748 requires, every 32-byte string is a public key: the top bit
//!   is ignored and values from p to 2^255 − 1 are reduced. Points of small
//!   order are not refused when parsed; instead
//!   [`SecretKey::diffie_hellman`] refuses the all-zero result they give, the
//!   check of RFC 7748 §6.1 that TLS 1.3 (RFC 8446 §7.4.2) makes mandatory.
//! - Secret keys and shared secrets are wiped on drop.

use crate::ecc::field::{limbs_from_be, Fe, Modulus};
use crate::security::declassify::declassify;
use crate::{Error, Result};
use rand_core::TryCryptoRng;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

/// p = 2^255 − 19.
#[derive(Clone, Copy)]
pub(crate) struct Fp;

impl Modulus<4> for Fp {
    const P: [u64; 4] = [
        0xffff_ffff_ffff_ffed,
        0xffff_ffff_ffff_ffff,
        0xffff_ffff_ffff_ffff,
        0x7fff_ffff_ffff_ffff,
    ];
    const P_INV: u64 = 0x86bc_a1af_286b_ca1b;
    const R: [u64; 4] = [0x26, 0, 0, 0];
    const R2: [u64; 4] = [0x5a4, 0, 0, 0];
    const P_MINUS_2: [u64; 4] = [
        0xffff_ffff_ffff_ffeb,
        0xffff_ffff_ffff_ffff,
        0xffff_ffff_ffff_ffff,
        0x7fff_ffff_ffff_ffff,
    ];
}

type Field = Fe<4, Fp>;

/// (A − 2) / 4 = 121665, in Montgomery form.
const A24: Field = Field::from_montgomery([0x0046_8ba6, 0, 0, 0]);

/// Size of a secret key in bytes.
pub const SECRET_KEY_SIZE: usize = 32;
/// Size of a public key (a u-coordinate) in bytes.
pub const PUBLIC_KEY_SIZE: usize = 32;
/// Size of a shared secret in bytes.
pub const SHARED_SECRET_SIZE: usize = 32;

/// The base point, u = 9.
pub(crate) const BASEPOINT: [u8; 32] = {
    let mut u = [0u8; 32];
    u[0] = 9;
    u
};

/// decodeUCoordinate: little-endian, top bit masked. A value from p to
/// 2^255 − 1 is reduced, as RFC 7748 requires.
fn decode_u(u: &[u8; 32]) -> Field {
    let mut be = [0u8; 32];
    for (dst, src) in be.iter_mut().zip(u.iter().rev()) {
        *dst = *src;
    }
    be[0] &= 0x7f;
    // The value is below 2^255 < 2p, and Montgomery multiplication by R² is
    // exact (and fully reduced) for any first factor below R·p/p = R, so this
    // also reduces a non-canonical value.
    let limbs = limbs_from_be::<4>(&be);
    Field::from_montgomery(limbs).mul(&Field::from_montgomery(Fp::R2))
}

/// encodeUCoordinate: the canonical value, little-endian.
fn encode_u(u: &Field) -> [u8; 32] {
    let mut out = [0u8; 32];
    u.write_be_bytes(&mut out);
    out.reverse();
    out
}

/// The X25519 function of RFC 7748 §5: the clamped scalar `k` times the
/// point with u-coordinate `u`. No check for an all-zero result; X-Wing
/// leaves it out by design, and [`SecretKey::diffie_hellman`] adds it.
pub(crate) fn x25519(k: &[u8; 32], u: &[u8; 32]) -> [u8; 32] {
    let mut k = Zeroizing::new(*k);
    k[0] &= 248;
    k[31] &= 127;
    k[31] |= 64;

    let x1 = decode_u(u);
    let mut x2 = Field::ONE;
    let mut z2 = Field::ZERO;
    let mut x3 = x1;
    let mut z3 = Field::ONE;
    let mut swap = 0u64;
    for t in (0..255).rev() {
        let bit = u64::from((k[t / 8] >> (t % 8)) & 1);
        swap ^= bit;
        let mask = swap.wrapping_neg();
        (x2, x3) = (Field::select(&x2, &x3, mask), Field::select(&x3, &x2, mask));
        (z2, z3) = (Field::select(&z2, &z3, mask), Field::select(&z3, &z2, mask));
        swap = bit;

        let a = x2.add(&z2);
        let aa = a.square();
        let b = x2.sub(&z2);
        let bb = b.square();
        let e = aa.sub(&bb);
        let c = x3.add(&z3);
        let d = x3.sub(&z3);
        let da = d.mul(&a);
        let cb = c.mul(&b);
        x3 = da.add(&cb).square();
        z3 = x1.mul(&da.sub(&cb).square());
        x2 = aa.mul(&bb);
        z2 = e.mul(&aa.add(&A24.mul(&e)));
    }
    let mask = swap.wrapping_neg();
    let x2 = Field::select(&x2, &x3, mask);
    let z2 = Field::select(&z2, &z3, mask);
    // z = 0 (a small-order input) gives 0, as 0^(p−2) = 0.
    let mut result = x2.mul(&z2.invert());
    let out = encode_u(&result);
    for mut fe in [x2, z2, x3, z3] {
        fe.wipe();
    }
    result.wipe();
    out
}

/// An X25519 public key: a 32-byte u-coordinate.
#[derive(Clone, PartialEq, Eq)]
pub struct PublicKey([u8; 32]);

impl core::fmt::Debug for PublicKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("x25519::PublicKey(")?;
        for byte in &self.0 {
            write!(f, "{byte:02x}")?;
        }
        f.write_str(")")
    }
}

impl PublicKey {
    /// A public key from its 32 bytes. Every 32-byte string is accepted, as
    /// RFC 7748 requires; see the module's security notes for small-order
    /// points.
    ///
    /// # Errors
    ///
    /// `Error::InvalidPublicKey` if `bytes` is not 32 bytes long.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        bytes
            .try_into()
            .map(Self)
            .map_err(|_| Error::InvalidPublicKey)
    }

    /// The key's 32 bytes, as given.
    pub fn to_bytes(&self) -> [u8; 32] {
        self.0
    }
}

/// An X25519 secret key: 32 random bytes, clamped when used. Wiped on drop.
#[derive(Clone)]
pub struct SecretKey(Zeroizing<[u8; 32]>);

impl Zeroize for SecretKey {
    fn zeroize(&mut self) {
        self.0.zeroize();
    }
}

impl ZeroizeOnDrop for SecretKey {}

impl core::fmt::Debug for SecretKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("x25519::SecretKey([REDACTED])")
    }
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

    /// Generate a key with 32 bytes from `rng`.
    ///
    /// # Errors
    ///
    /// `Error::RandomnessError` if `rng` fails.
    pub fn generate_with_rng<R: TryCryptoRng + ?Sized>(rng: &mut R) -> Result<Self> {
        let mut key = Zeroizing::new([0u8; 32]);
        rng.try_fill_bytes(key.as_mut())
            .map_err(|_| Error::RandomnessError)?;
        Ok(Self(key))
    }

    /// A key from its 32 bytes. Every 32-byte string is a valid key; it is
    /// clamped when used.
    ///
    /// # Errors
    ///
    /// `Error::InvalidPrivateKey` if `bytes` is not 32 bytes long.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        let bytes: &[u8; 32] = bytes.try_into().map_err(|_| Error::InvalidPrivateKey)?;
        Ok(Self(Zeroizing::new(*bytes)))
    }

    /// The key's 32 bytes, as given (not clamped). Handle with care: it is
    /// the key.
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// The matching public key: the key times the base point.
    pub fn public_key(&self) -> PublicKey {
        let mut public = x25519(&self.0, &BASEPOINT);
        crate::security::declassify::declassify_slice(&mut public);
        PublicKey(public)
    }

    /// X25519 with a peer's public key.
    ///
    /// # Errors
    ///
    /// `Error::InvalidPublicKey` if the result is all zeros, which happens
    /// exactly when the peer's key is a point of small order (RFC 7748 §6.1).
    pub fn diffie_hellman(&self, peer: &PublicKey) -> Result<SharedSecret> {
        let secret = SharedSecret(Zeroizing::new(x25519(&self.0, &peer.0)));
        let zero = secret.0.iter().fold(0u8, |acc, byte| acc | byte);
        // Whether the exchange failed is not secret.
        if declassify(u64::from(zero)) == 0 {
            return Err(Error::InvalidPublicKey);
        }
        Ok(secret)
    }
}

/// An X25519 shared secret. Feed it to a key derivation function; do not use
/// it as a key directly. Wiped on drop, and compared in constant time.
#[derive(Clone)]
pub struct SharedSecret(Zeroizing<[u8; 32]>);

impl SharedSecret {
    /// The secret's bytes.
    pub fn as_bytes(&self) -> &[u8; 32] {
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
        f.write_str("x25519::SharedSecret([REDACTED])")
    }
}

impl Zeroize for SharedSecret {
    fn zeroize(&mut self) {
        self.0.zeroize();
    }
}

impl ZeroizeOnDrop for SharedSecret {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn constants() {
        crate::ecc::field::tests::check_constants::<4, Fp>();
        assert_eq!(encode_u(&A24)[..3], [0x41, 0xdb, 0x01]); // 121665
    }

    #[test]
    fn field_agrees_with_bigint() {
        crate::ecc::field::tests::check_against_bigint::<4, Fp>();
        crate::ecc::field::tests::check_canonical_encoding::<4, Fp>();
    }

    /// A u-coordinate from p to 2^255 − 1 means the same as its value mod p,
    /// and the top bit is ignored.
    #[test]
    fn non_canonical_u_is_reduced() {
        for k in 0u8..19 {
            let mut big = [0xffu8; 32];
            big[0] = 0xed + k; // p + k
            big[31] = 0x7f;
            let mut small = [0u8; 32];
            small[0] = k;
            assert_eq!(encode_u(&decode_u(&big)), small);
            big[31] = 0xff;
            assert_eq!(encode_u(&decode_u(&big)), small);
        }
    }
}
