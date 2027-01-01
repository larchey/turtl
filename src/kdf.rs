//! HMAC (RFC 2104, FIPS 198-1) and HKDF (RFC 5869, SP 800-56C) with SHA-256,
//! SHA-384 and SHA-512.
//!
//! HKDF turns a shared secret, such as the one an ML-KEM encapsulation agrees
//! on, into as many keys as a protocol needs, each bound to a label (`info`).
//! The SHA-2 hashes are turtl's own, the same code as ML-DSA's and SLH-DSA's.
//! Behind the off-by-default `kdf` feature.
//!
//! ```
//! use turtl::kdf::{hkdf, Sha2};
//! use turtl::kem::{encapsulate, KeyPair, ParameterSet};
//!
//! # fn main() -> turtl::Result<()> {
//! let keypair = KeyPair::generate(ParameterSet::MlKem1024)?;
//! let (_ciphertext, secret) = encapsulate(&keypair.public_key())?;
//!
//! // Two independent 32-byte keys, one for each direction.
//! let to_server = hkdf(Sha2::Sha384, b"protocol salt", secret.as_bytes(), b"client to server", 32)?;
//! let to_client = hkdf(Sha2::Sha384, b"protocol salt", secret.as_bytes(), b"server to client", 32)?;
//! assert_ne!(to_server, to_client);
//! # Ok(())
//! # }
//! ```
//!
//! # Security notes
//!
//! - SHA-2 uses only additions, rotations and bitwise operations, so HMAC and
//!   HKDF take the same time whatever the key and the message; lengths are
//!   public. `tests/ctgrind.rs` checks this under Valgrind.
//! - [`verify_hmac`] compares tags in constant time. Compare tags with it, not
//!   with `==`.
//! - Keys, the pseudorandom key and the output are zeroized when dropped.
//! - Like SP 800-56C, turtl offers no SHA-1.

use crate::common::sha2;
use crate::security::constant_time::ct_eq;
use crate::{Error, Result};
use alloc::vec::Vec;
use zeroize::Zeroizing;

/// The hash HMAC and HKDF are built on.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Sha2 {
    /// SHA-256: 32-byte output, 128-bit security against quantum search.
    Sha256,
    /// SHA-384: 48-byte output; CNSA 2.0's choice.
    Sha384,
    /// SHA-512: 64-byte output.
    Sha512,
}

impl Sha2 {
    /// The output size of the hash, and of HMAC, in bytes.
    pub const fn output_size(self) -> usize {
        match self {
            Self::Sha256 => 32,
            Self::Sha384 => 48,
            Self::Sha512 => 64,
        }
    }

    /// The longest HKDF output: 255 blocks of the hash's output.
    pub const fn max_hkdf_output(self) -> usize {
        255 * self.output_size()
    }
}

/// HMAC of the message given in pieces, into `out` (the hash's output size).
fn hmac_parts(hash: Sha2, key: &[u8], message: &[&[u8]], out: &mut [u8]) {
    match hash {
        Sha2::Sha256 => sha2::hmac::<sha2::Sha256>(key, message, out),
        Sha2::Sha384 => sha2::hmac::<sha2::Sha384>(key, message, out),
        Sha2::Sha512 => sha2::hmac::<sha2::Sha512>(key, message, out),
    }
}

/// HMAC of `message` under `key`, of any length: a key longer than the
/// hash's block is hashed first (RFC 2104).
pub fn hmac(hash: Sha2, key: &[u8], message: &[u8]) -> Vec<u8> {
    let mut tag = alloc::vec![0u8; hash.output_size()];
    hmac_parts(hash, key, &[message], &mut tag);
    tag
}

/// Whether `tag` is the HMAC of `message` under `key`, compared in constant
/// time. The tag must be the full output of the hash; a shorter one is
/// refused.
pub fn verify_hmac(hash: Sha2, key: &[u8], message: &[u8], tag: &[u8]) -> bool {
    let expected = Zeroizing::new(hmac(hash, key, message));
    ct_eq(&expected, tag)
}

/// HKDF-Extract (RFC 5869 Section 2.2): the pseudorandom key for the input
/// keying material `ikm`. An empty `salt` means a salt of zeros, as the RFC
/// says.
pub fn hkdf_extract(hash: Sha2, salt: &[u8], ikm: &[u8]) -> Zeroizing<Vec<u8>> {
    // HMAC pads a key with zeros to the block, so an empty salt and HashLen
    // zeros give the same result.
    let mut prk = Zeroizing::new(alloc::vec![0u8; hash.output_size()]);
    hmac_parts(hash, salt, &[ikm], &mut prk);
    prk
}

/// HKDF-Expand (RFC 5869 Section 2.3): `length` bytes of output keying
/// material from the pseudorandom key `prk`, bound to `info`. `prk` should be
/// at least the hash's output size, as [`hkdf_extract`] makes it.
///
/// # Errors
///
/// `Error::InvalidParameterSet` if `length` is more than 255 times the hash's
/// output size ([`Sha2::max_hkdf_output`]).
pub fn hkdf_expand(
    hash: Sha2,
    prk: &[u8],
    info: &[u8],
    length: usize,
) -> Result<Zeroizing<Vec<u8>>> {
    if length > hash.max_hkdf_output() {
        return Err(Error::InvalidParameterSet);
    }
    let size = hash.output_size();
    let mut okm = Zeroizing::new(alloc::vec![0u8; length]);
    let mut block = Zeroizing::new([0u8; 64]);
    let mut previous = 0;
    for (i, chunk) in okm.chunks_mut(size).enumerate() {
        // T(i) = HMAC(PRK, T(i - 1) || info || i), with T(0) empty.
        let counter = [i as u8 + 1];
        let mut next = [0u8; 64];
        hmac_parts(
            hash,
            prk,
            &[&block[..previous], info, &counter],
            &mut next[..size],
        );
        block[..size].copy_from_slice(&next[..size]);
        zeroize::Zeroize::zeroize(&mut next);
        previous = size;
        chunk.copy_from_slice(&block[..chunk.len()]);
    }
    Ok(okm)
}

/// HKDF (RFC 5869): extract then expand, `length` bytes of keying material
/// from `ikm`, with `salt` and the label `info`.
///
/// # Errors
///
/// `Error::InvalidParameterSet` if `length` is more than 255 times the hash's
/// output size ([`Sha2::max_hkdf_output`]).
pub fn hkdf(
    hash: Sha2,
    salt: &[u8],
    ikm: &[u8],
    info: &[u8],
    length: usize,
) -> Result<Zeroizing<Vec<u8>>> {
    hkdf_expand(hash, &hkdf_extract(hash, salt, ikm), info, length)
}
