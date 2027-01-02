//! OpenSSH's private key file (PROTOCOL.key, `sshkey.c`):
//!
//! ```text
//! "openssh-key-v1\0"
//! string ciphername, string kdfname, string kdfoptions
//! uint32 number of keys (1)
//! string public key
//! uint32 length, then the private section, encrypted; for an AEAD cipher,
//!        the 16-byte tag after it, outside the length
//! ```
//!
//! The private section is two equal 32-bit check values, the private key
//! (its type name first), a comment string, and padding 1, 2, 3, ... to the
//! cipher's block size. A wrong passphrase decrypts it to noise, so the check
//! values tell it apart. The key is derived with bcrypt_pbkdf: the KDF
//! options are `string salt, uint32 rounds`.

use super::wire::{put_string, Reader};
use crate::{Error, Result};
use alloc::vec::Vec;
use zeroize::Zeroizing;
#[cfg(feature = "ssh-encryption")]
use {super::bcrypt::bcrypt_pbkdf, crate::aead::aes::Aes256, zeroize::Zeroize};

const LABEL: &str = "OPENSSH PRIVATE KEY";
const MAGIC: &[u8] = b"openssh-key-v1\0";
/// The block size OpenSSH pads an unencrypted private section to.
const PLAIN_BLOCK: usize = 8;

/// The cipher a file is encrypted with.
#[cfg(feature = "ssh-encryption")]
#[derive(Clone, Copy, PartialEq, Eq)]
enum Cipher {
    /// `aes256-ctr`: AES-256 in counter mode, the 16-byte counter block
    /// incremented as one big-endian number. What `ssh-keygen` writes.
    Aes256Ctr,
    /// `aes256-gcm@openssh.com`: AES-256-GCM with a 12-byte nonce and no
    /// additional data.
    Aes256Gcm,
    /// `chacha20-poly1305@openssh.com` at sequence number 0: ChaCha20 under
    /// the first 32 bytes of the key, with Poly1305 over the ciphertext
    /// alone, keyed from block 0.
    ChaCha20Poly1305,
}

#[cfg(feature = "ssh-encryption")]
impl Cipher {
    fn from_name(name: &[u8]) -> Option<Self> {
        match name {
            b"aes256-ctr" => Some(Self::Aes256Ctr),
            b"aes256-gcm@openssh.com" => Some(Self::Aes256Gcm),
            b"chacha20-poly1305@openssh.com" => Some(Self::ChaCha20Poly1305),
            _ => None,
        }
    }

    fn name(self) -> &'static str {
        match self {
            Self::Aes256Ctr => "aes256-ctr",
            Self::Aes256Gcm => "aes256-gcm@openssh.com",
            Self::ChaCha20Poly1305 => "chacha20-poly1305@openssh.com",
        }
    }

    fn block_size(self) -> usize {
        match self {
            Self::Aes256Ctr | Self::Aes256Gcm => 16,
            Self::ChaCha20Poly1305 => 8,
        }
    }

    /// Key and IV bytes taken from bcrypt_pbkdf.
    fn key_size(self) -> usize {
        match self {
            Self::Aes256Ctr => 32 + 16,
            Self::Aes256Gcm => 32 + 12,
            Self::ChaCha20Poly1305 => 64,
        }
    }

    fn tag_size(self) -> usize {
        match self {
            Self::Aes256Ctr => 0,
            Self::Aes256Gcm | Self::ChaCha20Poly1305 => 16,
        }
    }

    /// Decrypt `data` in place under `key` (`key_size` bytes), after
    /// checking `tag` for an AEAD cipher.
    fn open(self, key: &[u8], data: &mut [u8], tag: &[u8]) -> Result<()> {
        match self {
            Self::Aes256Ctr => {
                aes256_ctr(key, data);
                Ok(())
            }
            Self::Aes256Gcm => {
                let gcm = crate::aead::Aes256Gcm::new(key[..32].try_into().expect("32 bytes"));
                let nonce = key[32..44].try_into().expect("12 bytes");
                gcm.decrypt_in_place(nonce, &[], data, tag.try_into().expect("16 bytes"))
                    .map_err(|_| Error::InvalidPrivateKey)
            }
            Self::ChaCha20Poly1305 => crate::aead::openssh_chacha20_poly1305_open(
                key[..32].try_into().expect("32 bytes"),
                data,
                tag.try_into().expect("16 bytes"),
            )
            .map_err(|_| Error::InvalidPrivateKey),
        }
    }
}

/// AES-256-CTR under `key` (32 bytes of key, then the 16-byte initial
/// counter block), XOR-ed into `data`.
#[cfg(feature = "ssh-encryption")]
fn aes256_ctr(key: &[u8], data: &mut [u8]) {
    let aes = Aes256::new(key[..32].try_into().expect("32 bytes"));
    let mut counter = u128::from_be_bytes(key[32..48].try_into().expect("16 bytes"));
    let mut blocks = Zeroizing::new([[0u8; 16]; 4]);
    for chunk in data.chunks_mut(64) {
        for block in blocks.iter_mut() {
            *block = counter.to_be_bytes();
            counter = counter.wrapping_add(1);
        }
        aes.encrypt4(&mut blocks);
        for (byte, key_byte) in chunk.iter_mut().zip(blocks.as_flattened()) {
            *byte ^= key_byte;
        }
    }
    counter.zeroize();
}

/// The most bcrypt_pbkdf rounds a file may ask for. Each round takes a few
/// milliseconds, so a file from elsewhere could otherwise stall the reader
/// (OpenSSH allows 2^20, several hours); `ssh-keygen` writes 32 unless told
/// otherwise with `-a`.
#[cfg(all(feature = "ssh-encryption", not(fuzzing)))]
pub const MAX_ROUNDS: u32 = 1024;
/// Under cargo-fuzz, a low limit, so that a mutated count cannot stall the
/// fuzzer.
#[cfg(all(feature = "ssh-encryption", fuzzing))]
pub const MAX_ROUNDS: u32 = 2;

/// The rounds `ssh-keygen` uses by default, and turtl writes.
#[cfg(feature = "ssh-encryption")]
pub const DEFAULT_ROUNDS: u32 = 32;

/// What a file is to be encrypted with. (Without `ssh-encryption`, only
/// `None` is passed.)
#[cfg_attr(not(feature = "ssh-encryption"), allow(dead_code))]
pub(super) struct Encryption<'a> {
    pub(super) passphrase: &'a [u8],
    pub(super) salt: [u8; 16],
    pub(super) rounds: u32,
}

/// A private key file holding `public` (the public key blob) and `private`
/// (the private key and the comment, as the private section has them after
/// the check values), with the check value `check`, encrypted with
/// `aes256-ctr` under `encryption` if it is given.
///
/// # Errors
///
/// `Error::InvalidParameterSet` for an empty passphrase, or rounds of 0 or
/// above `MAX_ROUNDS`.
pub(super) fn encode(
    public: &[u8],
    private: &[u8],
    check: u32,
    encryption: Option<Encryption<'_>>,
) -> Result<Zeroizing<alloc::string::String>> {
    let mut file = Zeroizing::new(Vec::with_capacity(private.len() + public.len() + 128));
    file.extend_from_slice(MAGIC);
    let mut section = Zeroizing::new(Vec::with_capacity(8 + private.len() + 16));
    section.extend_from_slice(&check.to_be_bytes());
    section.extend_from_slice(&check.to_be_bytes());
    section.extend_from_slice(private);
    let pad = |section: &mut Vec<u8>, block: usize| {
        let mut n = 1u8;
        while !section.len().is_multiple_of(block) {
            section.push(n);
            n += 1;
        }
    };
    match encryption {
        None => {
            put_string(&mut file, b"none");
            put_string(&mut file, b"none");
            put_string(&mut file, b"");
            pad(&mut section, PLAIN_BLOCK);
        }
        #[cfg(feature = "ssh-encryption")]
        Some(e) => {
            if e.passphrase.is_empty() || e.rounds == 0 || e.rounds > MAX_ROUNDS {
                return Err(Error::InvalidParameterSet);
            }
            let cipher = Cipher::Aes256Ctr;
            pad(&mut section, cipher.block_size());
            let mut key = Zeroizing::new([0u8; 48]);
            bcrypt_pbkdf(
                e.passphrase,
                &e.salt,
                e.rounds,
                &mut key[..cipher.key_size()],
            )
            .ok_or(Error::InvalidParameterSet)?;
            aes256_ctr(&key[..], &mut section);
            let mut options = Vec::with_capacity(4 + e.salt.len() + 4);
            put_string(&mut options, &e.salt);
            options.extend_from_slice(&e.rounds.to_be_bytes());
            put_string(&mut file, cipher.name().as_bytes());
            put_string(&mut file, b"bcrypt");
            put_string(&mut file, &options);
        }
        #[cfg(not(feature = "ssh-encryption"))]
        Some(_) => return Err(Error::InvalidParameterSet),
    }
    file.extend_from_slice(&1u32.to_be_bytes());
    put_string(&mut file, public);
    put_string(&mut file, &section);
    Ok(crate::common::base64::pem_encode(LABEL, &file, 70))
}

/// The parts of a private key file: the public key blob, and the private
/// section after the check values, with the block size its padding goes to.
pub(super) struct Decoded {
    pub(super) public: Vec<u8>,
    pub(super) private: Zeroizing<Vec<u8>>,
    pub(super) block_size: usize,
}

/// Read a private key file: an unencrypted one if `passphrase` is `None`,
/// an encrypted one under `passphrase` otherwise.
///
/// # Errors
///
/// `Error::InvalidEncoding` if it is not such a file (an encrypted file
/// without a passphrase, or the other way round, included);
/// `Error::InvalidParameterSet` for a cipher or KDF turtl does not read, or
/// too many rounds; `Error::InvalidPrivateKey` for a wrong passphrase.
pub(super) fn decode(pem: &str, passphrase: Option<&[u8]>) -> Result<Decoded> {
    let bad = || Error::InvalidEncoding;
    let body = pem
        .trim()
        .strip_prefix("-----BEGIN OPENSSH PRIVATE KEY-----")
        .and_then(|b| b.strip_suffix("-----END OPENSSH PRIVATE KEY-----"))
        .ok_or_else(bad)?;
    // Sized up front: a growing vector would leave copies of the text, the
    // key itself for an unencrypted file, in the memory it frees.
    let mut text = Zeroizing::new(Vec::with_capacity(body.len()));
    text.extend(body.bytes().filter(|c| !c.is_ascii_whitespace()));
    let file = crate::common::base64::decode(&text).ok_or_else(bad)?;
    let mut r = Reader(&file);
    if r.take(MAGIC.len()).ok_or_else(bad)? != MAGIC {
        return Err(bad());
    }
    let cipher_name = r.string().ok_or_else(bad)?;
    let kdf_name = r.string().ok_or_else(bad)?;
    let options = r.string().ok_or_else(bad)?;
    if r.u32() != Some(1) {
        return Err(bad());
    }
    let public = r.string().ok_or_else(bad)?.to_vec();
    let length = r.u32().ok_or_else(bad)? as usize;
    let plain = (cipher_name, kdf_name, options) == (&b"none"[..], &b"none"[..], &b""[..]);

    match passphrase {
        None => {
            if !plain {
                return Err(bad());
            }
            let section = r.take(length).ok_or_else(bad)?;
            r.end().ok_or_else(bad)?;
            let mut s = Reader(section);
            let (check1, check2) = (s.u32().ok_or_else(bad)?, s.u32().ok_or_else(bad)?);
            if check1 != check2 {
                return Err(bad());
            }
            Ok(Decoded {
                public,
                private: Zeroizing::new(s.0.to_vec()),
                block_size: PLAIN_BLOCK,
            })
        }
        #[cfg(feature = "ssh-encryption")]
        Some(passphrase) => {
            if plain {
                return Err(bad());
            }
            if kdf_name != b"bcrypt" {
                return Err(Error::InvalidParameterSet);
            }
            let cipher = Cipher::from_name(cipher_name).ok_or(Error::InvalidParameterSet)?;
            let mut o = Reader(options);
            let salt = o.string().ok_or_else(bad)?;
            let rounds = o.u32().ok_or_else(bad)?;
            o.end().ok_or_else(bad)?;
            if salt.is_empty() || salt.len() > 1024 {
                return Err(bad());
            }
            if rounds == 0 || rounds > MAX_ROUNDS {
                return Err(Error::InvalidParameterSet);
            }
            if length < cipher.block_size() || !length.is_multiple_of(cipher.block_size()) {
                return Err(bad());
            }
            let section = r.take(length).ok_or_else(bad)?;
            let tag = r.take(cipher.tag_size()).ok_or_else(bad)?;
            r.end().ok_or_else(bad)?;
            if passphrase.is_empty() {
                return Err(Error::InvalidPrivateKey);
            }

            let mut key = Zeroizing::new([0u8; 64]);
            let key = &mut key[..cipher.key_size()];
            bcrypt_pbkdf(passphrase, salt, rounds, key).ok_or_else(bad)?;
            let mut section = Zeroizing::new(section.to_vec());
            cipher.open(key, &mut section, tag)?;
            // The check values are random; whether they match says only
            // whether the passphrase was right.
            let mut s = Reader(&section);
            let (check1, check2) = (s.u32().ok_or_else(bad)?, s.u32().ok_or_else(bad)?);
            if check1 != check2 {
                return Err(Error::InvalidPrivateKey);
            }
            Ok(Decoded {
                public,
                private: Zeroizing::new(section[8..].to_vec()),
                block_size: cipher.block_size(),
            })
        }
        #[cfg(not(feature = "ssh-encryption"))]
        Some(_) => Err(Error::InvalidParameterSet),
    }
}
