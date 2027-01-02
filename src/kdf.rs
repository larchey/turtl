//! HMAC (RFC 2104, FIPS 198-1), HKDF (RFC 5869, SP 800-56C) and PBKDF2
//! (RFC 8018, SP 800-132) with SHA-256, SHA-384 and SHA-512.
//!
//! HKDF turns a shared secret, such as the one an ML-KEM encapsulation agrees
//! on, into as many keys as a protocol needs, each bound to a label (`info`).
//! PBKDF2 turns a password into a key, slowly on purpose; it is what
//! encrypted PKCS #8 files use. The SHA-2 hashes are turtl's own, the same
//! code as ML-DSA's and SLH-DSA's.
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

/// The number of PBKDF2 iterations turtl uses when it picks one: OWASP's
/// recommendation for PBKDF2-HMAC-SHA256 (2023).
pub const PBKDF2_DEFAULT_ITERATIONS: u32 = 600_000;

/// PBKDF2 (RFC 8018 Section 5.2, SP 800-132): `length` bytes of key from
/// `password` and `salt`, with HMAC over `hash` as the PRF, run `iterations`
/// times per block. The salt should be at least 16 random bytes, and the
/// iteration count as high as can be borne
/// ([`PBKDF2_DEFAULT_ITERATIONS`]).
///
/// # Errors
///
/// `Error::InvalidParameterSet` if `iterations` is zero, or `length` is more
/// than 2^32 - 1 blocks of the hash's output (RFC 8018 Section 5.2 step 1).
pub fn pbkdf2(
    hash: Sha2,
    password: &[u8],
    salt: &[u8],
    iterations: u32,
    length: usize,
) -> Result<Zeroizing<Vec<u8>>> {
    let max_length = u64::from(u32::MAX) * hash.output_size() as u64;
    if iterations == 0 || length as u64 > max_length {
        return Err(Error::InvalidParameterSet);
    }
    let mut out = Zeroizing::new(alloc::vec![0u8; length]);
    match hash {
        Sha2::Sha256 => pbkdf2_with::<sha2::Sha256>(password, salt, iterations, &mut out),
        Sha2::Sha384 => pbkdf2_with::<sha2::Sha384>(password, salt, iterations, &mut out),
        Sha2::Sha512 => pbkdf2_with::<sha2::Sha512>(password, salt, iterations, &mut out),
    }
    Ok(out)
}

/// PBKDF2 with HMAC-`H`. The hash states after the inner and outer pads are
/// computed once and cloned for each of the `iterations` HMACs, which halves
/// the work of calling HMAC afresh.
fn pbkdf2_with<H: sha2::Hash>(password: &[u8], salt: &[u8], iterations: u32, out: &mut [u8]) {
    let mut pad = Zeroizing::new([0u8; 128]);
    if password.len() > H::BLOCK {
        let mut h = H::new();
        h.update(password);
        h.finalize_into(&mut pad[..H::OUTPUT]);
    } else {
        pad[..password.len()].copy_from_slice(password);
    }
    let pad = &mut pad[..H::BLOCK];
    pad.iter_mut().for_each(|b| *b ^= 0x36);
    let mut inner = H::new();
    inner.update(pad);
    pad.iter_mut().for_each(|b| *b ^= 0x36 ^ 0x5c);
    let mut outer = H::new();
    outer.update(pad);

    // HMAC(P, message), from the saved pad states, into `mac`.
    let prf = |message: &[&[u8]], mac: &mut [u8]| {
        let mut h = inner.clone();
        message.iter().for_each(|p| h.update(p));
        h.finalize_into(mac);
        let mut h = outer.clone();
        h.update(mac);
        h.finalize_into(mac);
    };
    let mut u = Zeroizing::new([0u8; 64]);
    let mut t = Zeroizing::new([0u8; 64]);
    let mut previous = Zeroizing::new([0u8; 64]);
    let n = H::OUTPUT;
    // U_1 = PRF(P, S || INT(i)); U_j = PRF(P, U_{j-1}); T_i = U_1 ^ ... ^ U_c.
    for (i, chunk) in out.chunks_mut(n).enumerate() {
        let index = u32::try_from(i + 1).expect("at most 2^32 - 1 blocks");
        prf(&[salt, &index.to_be_bytes()], &mut u[..n]);
        t[..n].copy_from_slice(&u[..n]);
        for _ in 1..iterations {
            previous[..n].copy_from_slice(&u[..n]);
            prf(&[&previous[..n]], &mut u[..n]);
            t[..n].iter_mut().zip(&u[..n]).for_each(|(t, u)| *t ^= u);
        }
        chunk.copy_from_slice(&t[..chunk.len()]);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    /// RFC 7914 Section 11: PBKDF2-HMAC-SHA256.
    #[test]
    fn pbkdf2_rfc7914() {
        let out = pbkdf2(Sha2::Sha256, b"passwd", b"salt", 1, 64).unwrap();
        assert_eq!(
            out[..],
            hex(
                "55ac046e56e3089fec1691c22544b605f94185216dde0465e68b9d57c20dacbc\
                 49ca9cccf179b645991664b39d77ef317c71b845b1e30bd509112041d3a19783"
            )[..]
        );
        let out = pbkdf2(Sha2::Sha256, b"Password", b"NaCl", 80000, 64).unwrap();
        assert_eq!(
            out[..],
            hex(
                "4ddcd8f60b98be21830cee5ef22701f9641a4418d04c0414aeff08876b34ab56\
                 a1d425a1225833549adb841b51c9b3176a272bdebba1d078478f62b397f33c8d"
            )[..]
        );
    }

    /// The optimized loop agrees with PBKDF2 written out with plain HMAC, for
    /// each hash, passwords on both sides of the block and partial blocks.
    /// Past 2^32 - 1 blocks, RFC 8018 says "derived key too long": refused
    /// before anything is allocated.
    #[test]
    #[cfg(target_pointer_width = "64")]
    fn pbkdf2_refuses_a_key_too_long() {
        for hash in [Sha2::Sha256, Sha2::Sha384, Sha2::Sha512] {
            let too_long = (u32::MAX as usize) * hash.output_size() + 1;
            assert_eq!(
                pbkdf2(hash, b"p", b"salt", 1, too_long).unwrap_err(),
                Error::InvalidParameterSet
            );
        }
        assert_eq!(
            pbkdf2(Sha2::Sha256, b"p", b"salt", 0, 32).unwrap_err(),
            Error::InvalidParameterSet
        );
    }

    #[test]
    fn pbkdf2_matches_the_definition() {
        for hash in [Sha2::Sha256, Sha2::Sha384, Sha2::Sha512] {
            for password in [&b"pw"[..], &[0x41; 200]] {
                let length = 2 * hash.output_size() + 5;
                let mut expected = Vec::new();
                for i in 1..=3u32 {
                    let mut u = hmac(hash, password, &[&b"salty"[..], &i.to_be_bytes()].concat());
                    let mut t = u.clone();
                    for _ in 1..3 {
                        u = hmac(hash, password, &u);
                        t.iter_mut().zip(&u).for_each(|(t, u)| *t ^= u);
                    }
                    expected.extend(t);
                }
                expected.truncate(length);
                let out = pbkdf2(hash, password, b"salty", 3, length).unwrap();
                assert_eq!(out[..], expected[..], "{hash:?}");
            }
        }
        assert_eq!(
            pbkdf2(Sha2::Sha256, b"pw", b"salt", 0, 32),
            Err(Error::InvalidParameterSet)
        );
    }
}
