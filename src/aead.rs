//! Authenticated encryption: ChaCha20-Poly1305, XChaCha20-Poly1305 and
//! AES-256-GCM.
//!
//! [`ChaCha20Poly1305`] is the AEAD of [RFC 8439], with a 12-byte nonce.
//! [`XChaCha20Poly1305`] is the same cipher with a 24-byte nonce, from
//! [draft-irtf-cfrg-xchacha-03]: a nonce that long can be chosen at random for
//! every message, so it is the one to use unless a protocol names the other.
//!
//! Both take a 256-bit key. A quantum computer speeds up a key search at most
//! quadratically (Grover's algorithm), which leaves 128 bits: these ciphers are
//! what the post-quantum KEMs in turtl are for, encrypting under the shared
//! secret they agree on. They sit behind the off-by-default `aead` feature.
//!
//! [`Aes256Gcm`] is AES-256 in Galois/Counter Mode ([NIST SP 800-38D]), with a
//! 12-byte nonce, for protocols and formats that call for it (TLS, SSH, CMS,
//! encrypted PKCS#8 files). Where there is a choice, prefer
//! [`XChaCha20Poly1305`]: its nonce can be random.
//!
//! [RFC 8439]: https://www.rfc-editor.org/rfc/rfc8439
//! [draft-irtf-cfrg-xchacha-03]: https://datatracker.ietf.org/doc/html/draft-irtf-cfrg-xchacha-03
//! [NIST SP 800-38D]: https://csrc.nist.gov/pubs/sp/800/38/d/final
//!
//! ```
//! use turtl::aead::XChaCha20Poly1305;
//! use turtl::kem::{decapsulate, encapsulate, KeyPair, ParameterSet};
//!
//! # fn main() -> turtl::Result<()> {
//! // The recipient publishes an ML-KEM public key.
//! let keypair = KeyPair::generate(ParameterSet::MlKem768)?;
//!
//! // The sender encapsulates to it and encrypts under the shared secret.
//! let (kem_ciphertext, secret) = encapsulate(&keypair.public_key())?;
//! let key: &[u8; 32] = secret.as_bytes().try_into().unwrap();
//! let nonce = XChaCha20Poly1305::generate_nonce()?;
//! let sealed = XChaCha20Poly1305::new(key).encrypt(&nonce, b"header", b"attack at dawn")?;
//!
//! // The recipient decapsulates and decrypts; any change to the nonce, the
//! // header or the sealed bytes makes decryption fail.
//! let secret = decapsulate(&keypair.private_key(), &kem_ciphertext)?;
//! let key: &[u8; 32] = secret.as_bytes().try_into().unwrap();
//! let opened = XChaCha20Poly1305::new(key).decrypt(&nonce, b"header", &sealed)?;
//! assert_eq!(&opened[..], b"attack at dawn");
//! # Ok(())
//! # }
//! ```
//!
//! # Security notes
//!
//! - Never encrypt two messages under one key with the same nonce: that
//!   reveals the XOR of the plaintexts and lets an attacker forge messages.
//!   With [`ChaCha20Poly1305`] use a counter, or random nonces for no more
//!   than about 2^32 messages per key; with [`XChaCha20Poly1305`] random nonces
//!   are safe for any practical number of messages. [`Aes256Gcm`] is like
//!   [`ChaCha20Poly1305`] here (SP 800-38D Section 8.3).
//! - ChaCha20 and Poly1305 here use only additions, rotations, XORs and
//!   multiplications, with no table lookups and no branches on the key, the
//!   plaintext or the one-time Poly1305 key. AES is bitsliced (its S-box is a
//!   Boolean circuit, not a table) and GHASH multiplies without tables or
//!   branches; `tests/ctgrind.rs` checks all three ciphers under Valgrind. The
//!   tag is compared in constant time.
//! - Decryption checks the tag before it decrypts anything, and on failure
//!   returns `Error::InvalidCiphertext` and leaves the buffer unchanged.
//! - Each cipher's `MAX_PLAINTEXT_SIZE` is as far as its 32-bit block
//!   counter goes: 2^32 - 1 blocks of 64 bytes for ChaCha20, 2^32 - 2 blocks
//!   of 16 for GCM.
//! - Only full 16-byte tags are made or accepted, and [`Aes256Gcm`] only
//!   12-byte nonces: SP 800-38D allows shorter tags and other nonce lengths,
//!   but both weaken it.
//! - The keys, the subkey, the one-time Poly1305 key, the expanded AES key,
//!   the GHASH key and the keystream are zeroized when dropped.

pub(crate) mod aes;
mod ghash;

use crate::security::constant_time::ct_eq;
use crate::security::declassify::declassify;
use crate::{Error, Result};
use alloc::vec::Vec;
use core::fmt;
use core::hint::black_box;
use rand_core::TryCryptoRng;
use zeroize::{Zeroize, Zeroizing};

/// The size of a key, in bytes.
pub const KEY_SIZE: usize = 32;

/// The size of the authentication tag, in bytes.
pub const TAG_SIZE: usize = 16;

/// The longest ChaCha20 plaintext, in bytes: 2^32 - 1 blocks of 64 (RFC 8439
/// Section 2.8).
const CHACHA_MAX_PLAINTEXT_SIZE: u64 = ((1 << 32) - 1) * 64;

/// ChaCha20-Poly1305 (RFC 8439), with a 12-byte nonce.
///
/// ```
/// use turtl::aead::ChaCha20Poly1305;
///
/// # fn main() -> turtl::Result<()> {
/// let cipher = ChaCha20Poly1305::new(&[0x42; 32]);
/// // A nonce must never repeat under one key: here, a message counter.
/// let mut nonce = [0u8; 12];
/// nonce[4..].copy_from_slice(&7u64.to_be_bytes());
/// let sealed = cipher.encrypt(&nonce, b"", b"hello")?;
/// assert_eq!(&cipher.decrypt(&nonce, b"", &sealed)?[..], b"hello");
/// # Ok(())
/// # }
/// ```
#[derive(Clone)]
pub struct ChaCha20Poly1305 {
    key: Zeroizing<[u8; KEY_SIZE]>,
}

/// XChaCha20-Poly1305 (draft-irtf-cfrg-xchacha-03), with a 24-byte nonce that
/// may be chosen at random.
///
/// See the [module documentation](self) for an example.
#[derive(Clone)]
pub struct XChaCha20Poly1305 {
    key: Zeroizing<[u8; KEY_SIZE]>,
}

impl fmt::Debug for ChaCha20Poly1305 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ChaCha20Poly1305 { .. }")
    }
}

impl fmt::Debug for XChaCha20Poly1305 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("XChaCha20Poly1305 { .. }")
    }
}

impl ChaCha20Poly1305 {
    /// The size of a nonce, in bytes.
    pub const NONCE_SIZE: usize = 12;

    /// The longest plaintext, in bytes: 2^32 - 1 blocks of 64 (RFC 8439
    /// Section 2.8).
    pub const MAX_PLAINTEXT_SIZE: u64 = CHACHA_MAX_PLAINTEXT_SIZE;

    /// A cipher with the 32-byte `key`.
    pub fn new(key: &[u8; KEY_SIZE]) -> Self {
        Self {
            key: Zeroizing::new(*key),
        }
    }

    /// `plaintext` encrypted, followed by the 16-byte tag that authenticates it
    /// and `aad`, additional data that is authenticated but not encrypted.
    ///
    /// # Errors
    ///
    /// `Error::MessageTooLong` if `plaintext` is longer than
    /// [`MAX_PLAINTEXT_SIZE`](Self::MAX_PLAINTEXT_SIZE).
    pub fn encrypt(&self, nonce: &[u8; 12], aad: &[u8], plaintext: &[u8]) -> Result<Vec<u8>> {
        encrypt(&self.key, nonce, aad, plaintext)
    }

    /// The plaintext of `ciphertext`, the output of [`encrypt`](Self::encrypt)
    /// with the same nonce and `aad`.
    ///
    /// # Errors
    ///
    /// `Error::InvalidCiphertext` if the tag does not match: the ciphertext,
    /// the nonce, `aad` or the key differs from those it was made with.
    pub fn decrypt(
        &self,
        nonce: &[u8; 12],
        aad: &[u8],
        ciphertext: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>> {
        decrypt(&self.key, nonce, aad, ciphertext)
    }

    /// Encrypts `buffer` in place and returns the tag.
    ///
    /// # Errors
    ///
    /// As [`encrypt`](Self::encrypt); on error `buffer` is unchanged.
    pub fn encrypt_in_place(
        &self,
        nonce: &[u8; 12],
        aad: &[u8],
        buffer: &mut [u8],
    ) -> Result<[u8; TAG_SIZE]> {
        seal(&self.key, nonce, aad, buffer)
    }

    /// Decrypts `buffer` in place if `tag` authenticates it.
    ///
    /// # Errors
    ///
    /// As [`decrypt`](Self::decrypt); on error `buffer` is unchanged.
    pub fn decrypt_in_place(
        &self,
        nonce: &[u8; 12],
        aad: &[u8],
        buffer: &mut [u8],
        tag: &[u8; TAG_SIZE],
    ) -> Result<()> {
        open(&self.key, nonce, aad, buffer, tag)
    }
}

impl XChaCha20Poly1305 {
    /// The size of a nonce, in bytes.
    pub const NONCE_SIZE: usize = 24;

    /// The longest plaintext, in bytes: 2^32 - 1 blocks of 64 (RFC 8439
    /// Section 2.8).
    pub const MAX_PLAINTEXT_SIZE: u64 = CHACHA_MAX_PLAINTEXT_SIZE;

    /// A cipher with the 32-byte `key`.
    pub fn new(key: &[u8; KEY_SIZE]) -> Self {
        Self {
            key: Zeroizing::new(*key),
        }
    }

    /// A random nonce from the operating system's generator.
    ///
    /// # Errors
    ///
    /// `Error::RandomnessError` if the system random number generator fails.
    #[cfg(feature = "getrandom")]
    #[cfg_attr(docsrs, doc(cfg(feature = "getrandom")))]
    pub fn generate_nonce() -> Result<[u8; 24]> {
        Self::generate_nonce_with_rng(&mut getrandom::SysRng)
    }

    /// A random nonce from `rng`.
    ///
    /// # Errors
    ///
    /// `Error::RandomnessError` if `rng` fails.
    pub fn generate_nonce_with_rng<R: TryCryptoRng + ?Sized>(rng: &mut R) -> Result<[u8; 24]> {
        let mut nonce = [0u8; 24];
        rng.try_fill_bytes(&mut nonce)
            .map_err(|_| Error::RandomnessError)?;
        Ok(nonce)
    }

    /// `plaintext` encrypted, followed by the 16-byte tag that authenticates it
    /// and `aad`, additional data that is authenticated but not encrypted.
    ///
    /// # Errors
    ///
    /// `Error::MessageTooLong` if `plaintext` is longer than
    /// [`MAX_PLAINTEXT_SIZE`](Self::MAX_PLAINTEXT_SIZE).
    pub fn encrypt(&self, nonce: &[u8; 24], aad: &[u8], plaintext: &[u8]) -> Result<Vec<u8>> {
        let (key, nonce) = xchacha_subkey(&self.key, nonce);
        encrypt(&key, &nonce, aad, plaintext)
    }

    /// The plaintext of `ciphertext`, the output of [`encrypt`](Self::encrypt)
    /// with the same nonce and `aad`.
    ///
    /// # Errors
    ///
    /// `Error::InvalidCiphertext` if the tag does not match: the ciphertext,
    /// the nonce, `aad` or the key differs from those it was made with.
    pub fn decrypt(
        &self,
        nonce: &[u8; 24],
        aad: &[u8],
        ciphertext: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>> {
        let (key, nonce) = xchacha_subkey(&self.key, nonce);
        decrypt(&key, &nonce, aad, ciphertext)
    }

    /// Encrypts `buffer` in place and returns the tag.
    ///
    /// # Errors
    ///
    /// As [`encrypt`](Self::encrypt); on error `buffer` is unchanged.
    pub fn encrypt_in_place(
        &self,
        nonce: &[u8; 24],
        aad: &[u8],
        buffer: &mut [u8],
    ) -> Result<[u8; TAG_SIZE]> {
        let (key, nonce) = xchacha_subkey(&self.key, nonce);
        seal(&key, &nonce, aad, buffer)
    }

    /// Decrypts `buffer` in place if `tag` authenticates it.
    ///
    /// # Errors
    ///
    /// As [`decrypt`](Self::decrypt); on error `buffer` is unchanged.
    pub fn decrypt_in_place(
        &self,
        nonce: &[u8; 24],
        aad: &[u8],
        buffer: &mut [u8],
        tag: &[u8; TAG_SIZE],
    ) -> Result<()> {
        let (key, nonce) = xchacha_subkey(&self.key, nonce);
        open(&key, &nonce, aad, buffer, tag)
    }
}

/// AES-256-GCM (NIST SP 800-38D), with a 12-byte nonce and a 16-byte tag.
///
/// ```
/// use turtl::aead::Aes256Gcm;
///
/// # fn main() -> turtl::Result<()> {
/// let cipher = Aes256Gcm::new(&[0x42; 32]);
/// // A nonce must never repeat under one key: here, a message counter.
/// let mut nonce = [0u8; 12];
/// nonce[4..].copy_from_slice(&7u64.to_be_bytes());
/// let sealed = cipher.encrypt(&nonce, b"header", b"hello")?;
/// assert_eq!(&cipher.decrypt(&nonce, b"header", &sealed)?[..], b"hello");
/// # Ok(())
/// # }
/// ```
#[derive(Clone)]
pub struct Aes256Gcm {
    aes: aes::Aes256,
    /// GHASH with the hash key `H = AES(0^128)`, nothing yet fed.
    ghash: ghash::Ghash,
}

impl fmt::Debug for Aes256Gcm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Aes256Gcm { .. }")
    }
}

impl Aes256Gcm {
    /// The size of a nonce, in bytes.
    pub const NONCE_SIZE: usize = 12;

    /// The longest plaintext, in bytes: 2^32 - 2 blocks of 16 (SP 800-38D
    /// Section 5.2.1.1, 2^39 - 256 bits).
    pub const MAX_PLAINTEXT_SIZE: u64 = ((1 << 32) - 2) * 16;

    /// A cipher with the 32-byte `key`.
    pub fn new(key: &[u8; KEY_SIZE]) -> Self {
        let aes = aes::Aes256::new(key);
        let mut h = Zeroizing::new([0u8; 16]);
        aes.encrypt(&mut h);
        Self {
            ghash: ghash::Ghash::new(&h),
            aes,
        }
    }

    /// `plaintext` encrypted, followed by the 16-byte tag that authenticates it
    /// and `aad`, additional data that is authenticated but not encrypted.
    ///
    /// # Errors
    ///
    /// `Error::MessageTooLong` if `plaintext` is longer than
    /// [`MAX_PLAINTEXT_SIZE`](Self::MAX_PLAINTEXT_SIZE).
    pub fn encrypt(&self, nonce: &[u8; 12], aad: &[u8], plaintext: &[u8]) -> Result<Vec<u8>> {
        gcm_check_length(plaintext.len(), Error::MessageTooLong)?;
        let mut out = Vec::with_capacity(plaintext.len() + TAG_SIZE);
        out.extend_from_slice(plaintext);
        let tag = self.encrypt_in_place(nonce, aad, &mut out)?;
        out.extend_from_slice(&tag);
        Ok(out)
    }

    /// The plaintext of `ciphertext`, the output of [`encrypt`](Self::encrypt)
    /// with the same nonce and `aad`.
    ///
    /// # Errors
    ///
    /// `Error::InvalidCiphertext` if the tag does not match: the ciphertext,
    /// the nonce, `aad` or the key differs from those it was made with.
    pub fn decrypt(
        &self,
        nonce: &[u8; 12],
        aad: &[u8],
        ciphertext: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>> {
        let Some(split) = ciphertext.len().checked_sub(TAG_SIZE) else {
            return Err(Error::InvalidCiphertext);
        };
        let (ciphertext, tag) = ciphertext.split_at(split);
        let mut out = Zeroizing::new(ciphertext.to_vec());
        self.decrypt_in_place(nonce, aad, &mut out, tag.try_into().unwrap())?;
        Ok(out)
    }

    /// Encrypts `buffer` in place and returns the tag.
    ///
    /// # Errors
    ///
    /// As [`encrypt`](Self::encrypt); on error `buffer` is unchanged.
    pub fn encrypt_in_place(
        &self,
        nonce: &[u8; 12],
        aad: &[u8],
        buffer: &mut [u8],
    ) -> Result<[u8; TAG_SIZE]> {
        gcm_check_length(buffer.len(), Error::MessageTooLong)?;
        self.ctr(nonce, buffer);
        Ok(self.tag(nonce, aad, buffer))
    }

    /// Decrypts `buffer` in place if `tag` authenticates it.
    ///
    /// # Errors
    ///
    /// As [`decrypt`](Self::decrypt); on error `buffer` is unchanged.
    pub fn decrypt_in_place(
        &self,
        nonce: &[u8; 12],
        aad: &[u8],
        buffer: &mut [u8],
        tag: &[u8; TAG_SIZE],
    ) -> Result<()> {
        gcm_check_length(buffer.len(), Error::InvalidCiphertext)?;
        let expected = self.tag(nonce, aad, buffer);
        // Whether the tag matches is public: it decides whether the message is
        // accepted. Nothing about the expected tag is revealed beyond that.
        if !declassify(ct_eq(&expected, tag)) {
            return Err(Error::InvalidCiphertext);
        }
        self.ctr(nonce, buffer);
        Ok(())
    }

    /// The counter block `nonce || counter` (SP 800-38D Section 7.1: `J0` is
    /// counter 1, and the plaintext starts at counter 2).
    fn counter_block(nonce: &[u8; 12], counter: u32) -> [u8; 16] {
        let mut block = [0u8; 16];
        block[..12].copy_from_slice(nonce);
        block[12..].copy_from_slice(&counter.to_be_bytes());
        block
    }

    /// GCTR from counter 2: XORs the keystream into `buffer`, four blocks of
    /// keystream at a time.
    fn ctr(&self, nonce: &[u8; 12], buffer: &mut [u8]) {
        let mut keystream = Zeroizing::new([[0u8; 16]; 4]);
        let mut counter = 2u32;
        for chunk in buffer.chunks_mut(64) {
            for block in keystream.iter_mut() {
                *block = Self::counter_block(nonce, counter);
                counter = counter.wrapping_add(1);
            }
            self.aes.encrypt4(&mut keystream);
            for (b, k) in chunk.iter_mut().zip(keystream.as_flattened()) {
                *b ^= k;
            }
        }
    }

    /// The tag: `GHASH(A || C || lengths) xor AES(J0)` (Section 7.1 steps 5-6).
    fn tag(&self, nonce: &[u8; 12], aad: &[u8], ciphertext: &[u8]) -> [u8; 16] {
        let mut ghash = self.ghash.clone();
        ghash.update_padded(aad);
        ghash.update_padded(ciphertext);
        let mut lengths = [0u8; 16];
        lengths[..8].copy_from_slice(&(aad.len() as u64 * 8).to_be_bytes());
        lengths[8..].copy_from_slice(&(ciphertext.len() as u64 * 8).to_be_bytes());
        ghash.block(&lengths);
        let mut tag = ghash.finish();
        let mut j0 = Self::counter_block(nonce, 1);
        self.aes.encrypt(&mut j0);
        for (t, k) in tag.iter_mut().zip(&j0) {
            *t ^= k;
        }
        j0.zeroize();
        tag
    }
}

fn gcm_check_length(len: usize, error: Error) -> Result<()> {
    if len as u64 > Aes256Gcm::MAX_PLAINTEXT_SIZE {
        return Err(error);
    }
    Ok(())
}

// The AEAD construction of RFC 8439 Section 2.8.

fn encrypt(key: &[u8; 32], nonce: &[u8; 12], aad: &[u8], plaintext: &[u8]) -> Result<Vec<u8>> {
    check_length(plaintext.len(), Error::MessageTooLong)?;
    let mut out = Vec::with_capacity(plaintext.len() + TAG_SIZE);
    out.extend_from_slice(plaintext);
    let tag = seal(key, nonce, aad, &mut out)?;
    out.extend_from_slice(&tag);
    Ok(out)
}

fn decrypt(
    key: &[u8; 32],
    nonce: &[u8; 12],
    aad: &[u8],
    ciphertext: &[u8],
) -> Result<Zeroizing<Vec<u8>>> {
    let Some(split) = ciphertext.len().checked_sub(TAG_SIZE) else {
        return Err(Error::InvalidCiphertext);
    };
    let (ciphertext, tag) = ciphertext.split_at(split);
    let mut out = Zeroizing::new(ciphertext.to_vec());
    open(key, nonce, aad, &mut out, tag.try_into().unwrap())?;
    Ok(out)
}

fn check_length(len: usize, error: Error) -> Result<()> {
    if len as u64 > CHACHA_MAX_PLAINTEXT_SIZE {
        return Err(error);
    }
    Ok(())
}

fn seal(key: &[u8; 32], nonce: &[u8; 12], aad: &[u8], buffer: &mut [u8]) -> Result<[u8; 16]> {
    check_length(buffer.len(), Error::MessageTooLong)?;
    let (key, nonce) = (Zeroizing::new(key_words(key)), nonce_words(nonce));
    let one_time_key = one_time_key(&key, &nonce);
    chacha20_xor(&key, 1, &nonce, buffer);
    Ok(aead_tag(&one_time_key, aad, buffer))
}

fn open(
    key: &[u8; 32],
    nonce: &[u8; 12],
    aad: &[u8],
    buffer: &mut [u8],
    tag: &[u8; 16],
) -> Result<()> {
    check_length(buffer.len(), Error::InvalidCiphertext)?;
    let (key, nonce) = (Zeroizing::new(key_words(key)), nonce_words(nonce));
    let one_time_key = one_time_key(&key, &nonce);
    let expected = aead_tag(&one_time_key, aad, buffer);
    // Whether the tag matches is public: it decides whether the message is
    // accepted. Nothing about the expected tag is revealed beyond that.
    if !declassify(ct_eq(&expected, tag)) {
        return Err(Error::InvalidCiphertext);
    }
    chacha20_xor(&key, 1, &nonce, buffer);
    Ok(())
}

/// The Poly1305 key: the first 32 bytes of block 0 (RFC 8439 Section 2.6).
fn one_time_key(key: &[u32; 8], nonce: &[u32; 3]) -> Zeroizing<[u8; 32]> {
    let mut block = Zeroizing::new([0u8; 64]);
    chacha20_block(key, 0, nonce, &mut block);
    let mut out = Zeroizing::new([0u8; 32]);
    out.copy_from_slice(&block[..32]);
    out
}

/// Poly1305 over `aad`, the ciphertext, each padded to 16 bytes, and their
/// lengths.
fn aead_tag(one_time_key: &[u8; 32], aad: &[u8], ciphertext: &[u8]) -> [u8; 16] {
    let mut mac = Poly1305::new(one_time_key);
    mac.update_padded(aad);
    mac.update_padded(ciphertext);
    let mut lengths = [0u8; 16];
    lengths[..8].copy_from_slice(&(aad.len() as u64).to_le_bytes());
    lengths[8..].copy_from_slice(&(ciphertext.len() as u64).to_le_bytes());
    mac.block(&lengths, HIBIT);
    mac.finish()
}

/// OpenSSH's `chacha20-poly1305@openssh.com` as it protects a private key
/// file (`cipher-chachapoly.c` at sequence number 0, with no length field):
/// ChaCha20 under `key` with an all-zero nonce, Poly1305 keyed from block 0
/// over the ciphertext alone, with no padding or lengths, and the data from
/// block 1. Decrypts `buffer` in place if `tag` authenticates it.
#[cfg(feature = "ssh-encryption")]
pub(crate) fn openssh_chacha20_poly1305_open(
    key: &[u8; 32],
    buffer: &mut [u8],
    tag: &[u8; 16],
) -> Result<()> {
    check_length(buffer.len(), Error::InvalidCiphertext)?;
    let (key, nonce) = (Zeroizing::new(key_words(key)), [0u32; 3]);
    let expected = poly1305(&one_time_key(&key, &nonce), buffer);
    // As in `open`: only whether the tag matches is made public.
    if !declassify(ct_eq(&expected, tag)) {
        return Err(Error::InvalidCiphertext);
    }
    chacha20_xor(&key, 1, &nonce, buffer);
    Ok(())
}

/// Poly1305 of a whole message, the last block padded with 1 then zeros.
#[cfg(any(test, feature = "ssh-encryption"))]
fn poly1305(key: &[u8; 32], message: &[u8]) -> [u8; 16] {
    let mut mac = Poly1305::new(key);
    for chunk in message.chunks(16) {
        let mut block = [0u8; 16];
        block[..chunk.len()].copy_from_slice(chunk);
        if chunk.len() == 16 {
            mac.block(&block, HIBIT);
        } else {
            block[chunk.len()] = 1;
            mac.block(&block, 0);
        }
        block.zeroize();
    }
    mac.finish()
}

// XChaCha20 (draft-irtf-cfrg-xchacha-03 Section 2.3): HChaCha20 makes a subkey
// from the key and the first 16 bytes of the nonce, and ChaCha20 runs under it
// with the nonce 0x00000000 || the last 8 bytes.

fn xchacha_subkey(key: &[u8; 32], nonce: &[u8; 24]) -> (Zeroizing<[u8; 32]>, [u8; 12]) {
    let subkey = hchacha20(key, nonce[..16].try_into().unwrap());
    let mut short = [0u8; 12];
    short[4..].copy_from_slice(&nonce[16..]);
    (subkey, short)
}

/// HChaCha20 (draft-irtf-cfrg-xchacha-03 Section 2.2).
fn hchacha20(key: &[u8; 32], nonce: &[u8; 16]) -> Zeroizing<[u8; 32]> {
    let mut state = Zeroizing::new([0u32; 16]);
    state[..4].copy_from_slice(&SIGMA);
    state[4..12].copy_from_slice(&key_words(key));
    for (word, bytes) in state[12..].iter_mut().zip(nonce.as_chunks::<4>().0) {
        *word = u32::from_le_bytes(*bytes);
    }
    rounds(&mut state);
    let mut out = Zeroizing::new([0u8; 32]);
    for (i, &word) in state[..4].iter().chain(&state[12..]).enumerate() {
        out[4 * i..4 * i + 4].copy_from_slice(&word.to_le_bytes());
    }
    out
}

// ChaCha20 (RFC 8439 Section 2.3).

const SIGMA: [u32; 4] = [0x6170_7865, 0x3320_646e, 0x7962_2d32, 0x6b20_6574];

fn key_words(key: &[u8; 32]) -> [u32; 8] {
    let mut words = [0u32; 8];
    for (word, bytes) in words.iter_mut().zip(key.as_chunks::<4>().0) {
        *word = u32::from_le_bytes(*bytes);
    }
    words
}

fn nonce_words(nonce: &[u8; 12]) -> [u32; 3] {
    let mut words = [0u32; 3];
    for (word, bytes) in words.iter_mut().zip(nonce.as_chunks::<4>().0) {
        *word = u32::from_le_bytes(*bytes);
    }
    words
}

#[inline(always)]
fn quarter_round(s: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize) {
    s[a] = s[a].wrapping_add(s[b]);
    s[d] = (s[d] ^ s[a]).rotate_left(16);
    s[c] = s[c].wrapping_add(s[d]);
    s[b] = (s[b] ^ s[c]).rotate_left(12);
    s[a] = s[a].wrapping_add(s[b]);
    s[d] = (s[d] ^ s[a]).rotate_left(8);
    s[c] = s[c].wrapping_add(s[d]);
    s[b] = (s[b] ^ s[c]).rotate_left(7);
}

/// The 20 rounds: ten column rounds, each followed by a diagonal round.
fn rounds(s: &mut [u32; 16]) {
    for _ in 0..10 {
        quarter_round(s, 0, 4, 8, 12);
        quarter_round(s, 1, 5, 9, 13);
        quarter_round(s, 2, 6, 10, 14);
        quarter_round(s, 3, 7, 11, 15);
        quarter_round(s, 0, 5, 10, 15);
        quarter_round(s, 1, 6, 11, 12);
        quarter_round(s, 2, 7, 8, 13);
        quarter_round(s, 3, 4, 9, 14);
    }
}

/// The ChaCha20 block function (RFC 8439 Section 2.3).
fn chacha20_block(key: &[u32; 8], counter: u32, nonce: &[u32; 3], out: &mut [u8; 64]) {
    let mut initial = Zeroizing::new([0u32; 16]);
    initial[..4].copy_from_slice(&SIGMA);
    initial[4..12].copy_from_slice(key);
    initial[12] = counter;
    initial[13..].copy_from_slice(nonce);
    let mut state = Zeroizing::new(*initial);
    rounds(&mut state);
    for (i, (word, first)) in state.iter().zip(initial.iter()).enumerate() {
        out[4 * i..4 * i + 4].copy_from_slice(&word.wrapping_add(*first).to_le_bytes());
    }
}

/// XORs the keystream, from block `counter` on, into `buffer` (RFC 8439
/// Section 2.4). The callers' length checks keep the counter from wrapping.
fn chacha20_xor(key: &[u32; 8], counter: u32, nonce: &[u32; 3], buffer: &mut [u8]) {
    let mut keystream = Zeroizing::new([0u8; 64]);
    for (i, chunk) in buffer.chunks_mut(64).enumerate() {
        chacha20_block(key, counter.wrapping_add(i as u32), nonce, &mut keystream);
        for (byte, key_byte) in chunk.iter_mut().zip(keystream.iter()) {
            *byte ^= key_byte;
        }
    }
}

// Poly1305 (RFC 8439 Section 2.5), in five 26-bit limbs as in poly1305-donna.
// Every step is the same whatever the key and the message.

const MASK26: u32 = 0x3ff_ffff;
/// 2^128, the bit added to every full 16-byte block, in the top limb.
const HIBIT: u32 = 1 << 24;

struct Poly1305 {
    r: [u32; 5],
    h: [u32; 5],
    s: [u32; 4],
}

impl Drop for Poly1305 {
    fn drop(&mut self) {
        self.r.zeroize();
        self.h.zeroize();
        self.s.zeroize();
    }
}

fn le32(bytes: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap())
}

impl Poly1305 {
    /// The accumulator for the one-time key `r || s`, with `r` clamped.
    fn new(key: &[u8; 32]) -> Self {
        Self {
            r: [
                le32(key, 0) & 0x3ff_ffff,
                (le32(key, 3) >> 2) & 0x3ff_ff03,
                (le32(key, 6) >> 4) & 0x3ff_c0ff,
                (le32(key, 9) >> 6) & 0x3f0_3fff,
                (le32(key, 12) >> 8) & 0x00f_ffff,
            ],
            h: [0; 5],
            s: [le32(key, 16), le32(key, 20), le32(key, 24), le32(key, 28)],
        }
    }

    /// h = (h + block + hibit * 2^128) * r, partly reduced mod 2^130 - 5.
    fn block(&mut self, m: &[u8; 16], hibit: u32) {
        let [r0, r1, r2, r3, r4] = self.r;
        let (s1, s2, s3, s4) = (r1 * 5, r2 * 5, r3 * 5, r4 * 5);
        let h0 = self.h[0] + (le32(m, 0) & MASK26);
        let h1 = self.h[1] + ((le32(m, 3) >> 2) & MASK26);
        let h2 = self.h[2] + ((le32(m, 6) >> 4) & MASK26);
        let h3 = self.h[3] + ((le32(m, 9) >> 6) & MASK26);
        let h4 = self.h[4] + ((le32(m, 12) >> 8) | hibit);

        let mul = |a: u32, b: u32| u64::from(a) * u64::from(b);
        let d0 = mul(h0, r0) + mul(h1, s4) + mul(h2, s3) + mul(h3, s2) + mul(h4, s1);
        let mut d1 = mul(h0, r1) + mul(h1, r0) + mul(h2, s4) + mul(h3, s3) + mul(h4, s2);
        let mut d2 = mul(h0, r2) + mul(h1, r1) + mul(h2, r0) + mul(h3, s4) + mul(h4, s3);
        let mut d3 = mul(h0, r3) + mul(h1, r2) + mul(h2, r1) + mul(h3, r0) + mul(h4, s4);
        let mut d4 = mul(h0, r4) + mul(h1, r3) + mul(h2, r2) + mul(h3, r1) + mul(h4, r0);

        d1 += d0 >> 26;
        d2 += d1 >> 26;
        d3 += d2 >> 26;
        d4 += d3 >> 26;
        let carry = (d4 >> 26) as u32;
        let mut h0 = (d0 as u32 & MASK26) + carry * 5;
        let h1 = (d1 as u32 & MASK26) + (h0 >> 26);
        h0 &= MASK26;
        self.h = [
            h0,
            h1,
            d2 as u32 & MASK26,
            d3 as u32 & MASK26,
            d4 as u32 & MASK26,
        ];
    }

    /// `data` in 16-byte blocks, the last padded with zeros (as the AEAD pads
    /// the additional data and the ciphertext).
    fn update_padded(&mut self, data: &[u8]) {
        for chunk in data.chunks(16) {
            let mut block = [0u8; 16];
            block[..chunk.len()].copy_from_slice(chunk);
            self.block(&block, HIBIT);
            block.zeroize();
        }
    }

    /// The tag: h fully reduced mod 2^130 - 5, plus s, mod 2^128.
    fn finish(self) -> [u8; 16] {
        let [mut h0, mut h1, mut h2, mut h3, mut h4] = self.h;
        let mut c = h1 >> 26;
        h1 &= MASK26;
        h2 += c;
        c = h2 >> 26;
        h2 &= MASK26;
        h3 += c;
        c = h3 >> 26;
        h3 &= MASK26;
        h4 += c;
        c = h4 >> 26;
        h4 &= MASK26;
        h0 += c * 5;
        c = h0 >> 26;
        h0 &= MASK26;
        h1 += c;

        // g = h + 5 - 2^130: its top bit is clear exactly when h >= p.
        let mut g0 = h0 + 5;
        c = g0 >> 26;
        g0 &= MASK26;
        let mut g1 = h1 + c;
        c = g1 >> 26;
        g1 &= MASK26;
        let mut g2 = h2 + c;
        c = g2 >> 26;
        g2 &= MASK26;
        let mut g3 = h3 + c;
        c = g3 >> 26;
        g3 &= MASK26;
        let g4 = (h4 + c).wrapping_sub(1 << 26);

        // All ones to take g, zero to keep h.
        let take_g = black_box(g4 >> 31).wrapping_sub(1);
        let keep_h = !take_g;
        h0 = (h0 & keep_h) | (g0 & take_g);
        h1 = (h1 & keep_h) | (g1 & take_g);
        h2 = (h2 & keep_h) | (g2 & take_g);
        h3 = (h3 & keep_h) | (g3 & take_g);
        h4 = (h4 & keep_h) | (g4 & take_g);

        // The 130-bit h as four 32-bit words (its top bits are zero mod 2^128).
        let words = [
            h0 | (h1 << 26),
            (h1 >> 6) | (h2 << 20),
            (h2 >> 12) | (h3 << 14),
            (h3 >> 18) | (h4 << 8),
        ];
        let mut tag = [0u8; 16];
        let mut carry = 0u64;
        for (i, (word, s)) in words.iter().zip(self.s.iter()).enumerate() {
            let sum = u64::from(*word) + u64::from(*s) + carry;
            tag[4 * i..4 * i + 4].copy_from_slice(&(sum as u32).to_le_bytes());
            carry = sum >> 32;
        }
        tag
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::Value;

    const RFC8439: &str = include_str!("../tests/data/chacha20poly1305/rfc8439.json");

    fn vectors(section: &str) -> Vec<Value> {
        let all: Value = serde_json::from_str(RFC8439).unwrap();
        all[section].as_array().unwrap().clone()
    }

    fn bytes(v: &Value, field: &str) -> Vec<u8> {
        hex::decode(v[field].as_str().unwrap()).unwrap()
    }

    fn key(v: &Value) -> [u32; 8] {
        key_words(&bytes(v, "key").try_into().unwrap())
    }

    fn nonce(v: &Value) -> [u32; 3] {
        nonce_words(&bytes(v, "nonce").try_into().unwrap())
    }

    #[test]
    fn rfc8439_block_function() {
        let cases = vectors("block");
        assert_eq!(cases.len(), 5);
        for v in cases {
            let mut out = [0u8; 64];
            chacha20_block(
                &key(&v),
                v["counter"].as_u64().unwrap() as u32,
                &nonce(&v),
                &mut out,
            );
            assert_eq!(out.to_vec(), bytes(&v, "keystream"));
        }
    }

    #[test]
    fn rfc8439_encryption() {
        let cases = vectors("encrypt");
        assert_eq!(cases.len(), 3);
        for v in cases {
            let mut buffer = bytes(&v, "plaintext");
            let counter = v["counter"].as_u64().unwrap() as u32;
            chacha20_xor(&key(&v), counter, &nonce(&v), &mut buffer);
            assert_eq!(buffer, bytes(&v, "ciphertext"));
        }
    }

    #[test]
    fn rfc8439_poly1305() {
        let cases = vectors("poly1305");
        assert_eq!(cases.len(), 11);
        for v in cases {
            let tag = poly1305(&bytes(&v, "key").try_into().unwrap(), &bytes(&v, "message"));
            assert_eq!(tag.to_vec(), bytes(&v, "tag"));
        }
    }

    #[test]
    fn rfc8439_poly1305_key_generation() {
        let cases = vectors("poly1305_key");
        assert_eq!(cases.len(), 3);
        for v in cases {
            assert_eq!(
                one_time_key(&key(&v), &nonce(&v)).to_vec(),
                bytes(&v, "one_time_key")
            );
        }
    }

    #[test]
    fn rfc8439_aead_decryption() {
        let v = &vectors("aead_decrypt")[0];
        let cipher = ChaCha20Poly1305::new(&bytes(v, "key").try_into().unwrap());
        let nonce: [u8; 12] = bytes(v, "nonce").try_into().unwrap();
        let mut sealed = bytes(v, "ciphertext");
        sealed.extend(bytes(v, "tag"));
        let opened = cipher.decrypt(&nonce, &bytes(v, "aad"), &sealed).unwrap();
        assert_eq!(opened.to_vec(), bytes(v, "plaintext"));
        assert_eq!(
            cipher.encrypt(&nonce, &bytes(v, "aad"), &opened).unwrap(),
            sealed
        );
    }

    /// draft-irtf-cfrg-xchacha-03 Section 2.2.1.
    #[test]
    fn hchacha20_draft_example() {
        let key: [u8; 32] = core::array::from_fn(|i| i as u8);
        let nonce = hex::decode("000000090000004a0000000031415927").unwrap();
        let subkey = hchacha20(&key, &nonce.try_into().unwrap());
        assert_eq!(
            hex::encode(&subkey[..]),
            "82413b4227b27bfed30e42508a877d73a0f9e4d58a74a853c12ec41326d3ecdc"
        );
    }

    /// draft-irtf-cfrg-xchacha-03 Appendix A.3.1.
    #[test]
    fn xchacha20_poly1305_draft_example() {
        let key: [u8; 32] = core::array::from_fn(|i| 0x80 + i as u8);
        let nonce: [u8; 24] = core::array::from_fn(|i| 0x40 + i as u8);
        let aad = hex::decode("50515253c0c1c2c3c4c5c6c7").unwrap();
        let plaintext = b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";
        let sealed = XChaCha20Poly1305::new(&key)
            .encrypt(&nonce, &aad, plaintext)
            .unwrap();
        assert_eq!(
            hex::encode(&sealed),
            concat!(
                "bd6d179d3e83d43b9576579493c0e939572a1700252bfaccbed2902c21396cbb",
                "731c7f1b0b4aa6440bf3a82f4eda7e39ae64c6708c54c216cb96b72e1213b452",
                "2f8c9ba40db5d945b11b69b982c1bb9e3f3fac2bc369488f76b2383565d3fff9",
                "21f9664c97637da9768812f615c68b13b52e",
                "c0875924c1c7987947deafd8780acf49"
            )
        );
    }

    /// The last allowed block number is 2^32 - 1: a message that ends there is
    /// accepted, and the length check stops one block past it.
    #[test]
    #[cfg(target_pointer_width = "64")]
    fn length_limit() {
        const MAX_PLAINTEXT_SIZE: u64 = ChaCha20Poly1305::MAX_PLAINTEXT_SIZE;
        assert_eq!(MAX_PLAINTEXT_SIZE, (1 << 38) - 64);
        assert!(check_length(MAX_PLAINTEXT_SIZE as usize, Error::MessageTooLong).is_ok());
        assert_eq!(
            check_length(MAX_PLAINTEXT_SIZE as usize + 1, Error::MessageTooLong),
            Err(Error::MessageTooLong)
        );
        // The keystream of the last block, at counter 2^32 - 1, is ChaCha20's.
        let (key, nonce) = ([7u32; 8], [9u32; 3]);
        let mut last = [0u8; 64];
        chacha20_block(&key, u32::MAX, &nonce, &mut last);
        let mut buffer = [0u8; 64];
        chacha20_xor(&key, u32::MAX, &nonce, &mut buffer);
        assert_eq!(buffer, last);
    }

    #[test]
    fn rejects_before_decrypting() {
        let cipher = ChaCha20Poly1305::new(&[1; 32]);
        let mut buffer = *b"sixteen byte msg";
        let tag = cipher
            .encrypt_in_place(&[2; 12], b"aad", &mut buffer)
            .unwrap();
        let sealed = buffer;
        for i in 0..16 {
            let mut bad = tag;
            bad[i] ^= 0x80;
            assert_eq!(
                cipher.decrypt_in_place(&[2; 12], b"aad", &mut buffer, &bad),
                Err(Error::InvalidCiphertext)
            );
            assert_eq!(buffer, sealed, "a rejected message is left as it was");
        }
        assert_eq!(
            cipher.decrypt(&[2; 12], b"aad", &[0; 15]),
            Err(Error::InvalidCiphertext)
        );
        cipher
            .decrypt_in_place(&[2; 12], b"aad", &mut buffer, &tag)
            .unwrap();
        assert_eq!(&buffer, b"sixteen byte msg");
    }
}
