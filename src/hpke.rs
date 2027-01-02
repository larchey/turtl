//! HPKE, Hybrid Public Key Encryption ([RFC 9180]), with the post-quantum KEMs
//! of [draft-ietf-hpke-pq-05]: ML-KEM-512, ML-KEM-768 and ML-KEM-1024, and
//! MLKEM768-X25519 (X-Wing) with the `xwing` feature.
//!
//! HPKE encrypts to a public key: the sender encapsulates to it, gets a
//! shared secret and a short `enc` to send along, and derives from the secret
//! an AEAD key and nonce for any number of messages, in order. It is what MLS,
//! TLS Encrypted Client Hello and Oblivious HTTP use. Only the base mode is
//! here: the PSK and authenticated modes are not (the PQ KEMs have no
//! authenticated mode).
//!
//! | Algorithm       | Identifier | Choices                                        |
//! |-----------------|------------|------------------------------------------------|
//! | [`Kem`]         | `kem_id`   | ML-KEM-512, -768, -1024; MLKEM768-X25519       |
//! | [`Kdf`]         | `kdf_id`   | HKDF-SHA256, HKDF-SHA384, HKDF-SHA512          |
//! | [`Aead`]        | `aead_id`  | AES-256-GCM, ChaCha20-Poly1305, export only    |
//!
//! AES-128-GCM is left out: its 128-bit key keeps 64 bits against Grover's
//! algorithm. The draft's SHAKE and TurboSHAKE KDFs are not here yet.
//!
//! [RFC 9180]: https://www.rfc-editor.org/rfc/rfc9180
//! [draft-ietf-hpke-pq-05]: https://datatracker.ietf.org/doc/draft-ietf-hpke-pq/05/
//!
//! ```
//! use turtl::hpke::{Aead, Kdf, Kem, Suite};
//!
//! # fn main() -> turtl::Result<()> {
//! let suite = Suite::new(Kem::MlKem768, Kdf::HkdfSha256, Aead::ChaCha20Poly1305);
//!
//! // The recipient publishes a public key.
//! let (private_key, public_key) = suite.generate_key_pair()?;
//!
//! // The sender sets up a context to it and seals messages in order.
//! let (enc, mut sender) = suite.setup_sender(&public_key, b"app v1")?;
//! let first = sender.seal(b"", b"hello")?;
//! let second = sender.seal(b"", b"again")?;
//!
//! // The recipient opens them, in the same order, with `enc`.
//! let mut receiver = suite.setup_receiver(&enc, &private_key, b"app v1")?;
//! assert_eq!(&receiver.open(b"", &first)?[..], b"hello");
//! assert_eq!(&receiver.open(b"", &second)?[..], b"again");
//! # Ok(())
//! # }
//! ```
//!
//! # Security notes
//!
//! - The private key is the KEM's seed: 64 bytes for ML-KEM (FIPS 203's `d`
//!   and `z`), 32 for X-Wing. [`PrivateKey`] zeroizes it when dropped, and the
//!   context zeroizes its key, nonce and exporter secret.
//! - Messages must be opened in the order they were sealed: each uses the next
//!   nonce. A message that fails to open does not advance the receiver.
//! - `info` binds the context to its use; give each protocol its own.
//! - [`Suite::derive_key_pair`] gives the same keys for the same `ikm`, so
//!   `ikm` must be secret; one shorter than [`MIN_IKM_SIZE`] is refused.
//! - Decapsulation, key derivation and the AEADs are turtl's own constant-time
//!   code; `tests/ctgrind.rs` runs a whole exchange under Valgrind with the
//!   secrets marked.

use crate::aead::{Aes256Gcm, ChaCha20Poly1305};
use crate::common::keccak::Shake256;
use crate::kdf::{hkdf_expand, hkdf_extract, Sha2};
use crate::{kem, Error, Result};
use alloc::boxed::Box;
use alloc::vec::Vec;
use core::fmt;
use rand_core::TryCryptoRng;
use zeroize::Zeroizing;

#[cfg(feature = "xwing")]
use crate::xwing;

/// The shortest `ikm` that [`Suite::derive_key_pair`] takes, in bytes:
/// draft-ietf-hpke-pq Section 4 asks for at least 32 for the hybrid KEM, and
/// turtl asks the same of ML-KEM.
pub const MIN_IKM_SIZE: usize = 32;

/// A KEM (RFC 9180 Section 7.1, draft-ietf-hpke-pq Section 8).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Kem {
    /// ML-KEM-512, `kem_id` 0x0040.
    MlKem512,
    /// ML-KEM-768, `kem_id` 0x0041.
    MlKem768,
    /// ML-KEM-1024, `kem_id` 0x0042.
    MlKem1024,
    /// MLKEM768-X25519, that is X-Wing, `kem_id` 0x647a.
    #[cfg(feature = "xwing")]
    #[cfg_attr(docsrs, doc(cfg(feature = "xwing")))]
    MlKem768X25519,
}

/// A KDF (RFC 9180 Section 7.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Kdf {
    /// HKDF-SHA256, `kdf_id` 0x0001.
    HkdfSha256,
    /// HKDF-SHA384, `kdf_id` 0x0002.
    HkdfSha384,
    /// HKDF-SHA512, `kdf_id` 0x0003.
    HkdfSha512,
}

/// An AEAD (RFC 9180 Section 7.3).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Aead {
    /// AES-256-GCM, `aead_id` 0x0002.
    Aes256Gcm,
    /// ChaCha20-Poly1305, `aead_id` 0x0003.
    ChaCha20Poly1305,
    /// Export only, `aead_id` 0xffff: the context derives secrets with
    /// `export` but seals and opens nothing.
    ExportOnly,
}

impl Kem {
    /// The `kem_id`.
    pub const fn id(self) -> u16 {
        match self {
            Self::MlKem512 => 0x0040,
            Self::MlKem768 => 0x0041,
            Self::MlKem1024 => 0x0042,
            #[cfg(feature = "xwing")]
            Self::MlKem768X25519 => 0x647a,
        }
    }

    /// The KEM for a `kem_id`, if turtl has it.
    pub const fn from_id(id: u16) -> Option<Self> {
        Some(match id {
            0x0040 => Self::MlKem512,
            0x0041 => Self::MlKem768,
            0x0042 => Self::MlKem1024,
            #[cfg(feature = "xwing")]
            0x647a => Self::MlKem768X25519,
            _ => return None,
        })
    }

    /// `Npk`, the size of a public key in bytes.
    pub fn public_key_size(self) -> usize {
        match self.ml_kem() {
            Some(p) => p.public_key_size(),
            None => 1216,
        }
    }

    /// `Nsk`, the size of a private key (the seed) in bytes.
    pub const fn private_key_size(self) -> usize {
        match self.ml_kem() {
            Some(_) => 64,
            None => 32,
        }
    }

    /// `Nenc`, the size of an encapsulated key in bytes.
    pub fn enc_size(self) -> usize {
        match self.ml_kem() {
            Some(p) => p.ciphertext_size(),
            None => 1120,
        }
    }

    const fn ml_kem(self) -> Option<kem::ParameterSet> {
        match self {
            Self::MlKem512 => Some(kem::ParameterSet::MlKem512),
            Self::MlKem768 => Some(kem::ParameterSet::MlKem768),
            Self::MlKem1024 => Some(kem::ParameterSet::MlKem1024),
            #[cfg(feature = "xwing")]
            Self::MlKem768X25519 => None,
        }
    }

    /// SHAKE256.LabeledDerive(ikm, label, context, L) with the KEM's suite_id
    /// `"KEM" || I2OSP(kem_id, 2)` (draft-ietf-hpke-pq Sections 3 and 5;
    /// draft-ietf-hpke-hpke Section 4.4).
    fn labeled_derive(self, ikm: &[u8], label: &[u8], context: &[u8], out: &mut [u8]) {
        let mut shake = Shake256::shake256();
        shake.absorb(ikm);
        shake.absorb(b"HPKE-v1");
        shake.absorb(b"KEM");
        shake.absorb(&self.id().to_be_bytes());
        shake.absorb(&(label.len() as u16).to_be_bytes());
        shake.absorb(label);
        shake.absorb(&(out.len() as u16).to_be_bytes());
        shake.absorb(context);
        shake.squeeze(out);
    }
}

impl Kdf {
    /// The `kdf_id`.
    pub const fn id(self) -> u16 {
        match self {
            Self::HkdfSha256 => 0x0001,
            Self::HkdfSha384 => 0x0002,
            Self::HkdfSha512 => 0x0003,
        }
    }

    /// The KDF for a `kdf_id`, if turtl has it.
    pub const fn from_id(id: u16) -> Option<Self> {
        Some(match id {
            0x0001 => Self::HkdfSha256,
            0x0002 => Self::HkdfSha384,
            0x0003 => Self::HkdfSha512,
            _ => return None,
        })
    }

    const fn hash(self) -> Sha2 {
        match self {
            Self::HkdfSha256 => Sha2::Sha256,
            Self::HkdfSha384 => Sha2::Sha384,
            Self::HkdfSha512 => Sha2::Sha512,
        }
    }
}

impl Aead {
    /// The `aead_id`.
    pub const fn id(self) -> u16 {
        match self {
            Self::Aes256Gcm => 0x0002,
            Self::ChaCha20Poly1305 => 0x0003,
            Self::ExportOnly => 0xffff,
        }
    }

    /// The AEAD for an `aead_id`, if turtl has it.
    pub const fn from_id(id: u16) -> Option<Self> {
        Some(match id {
            0x0002 => Self::Aes256Gcm,
            0x0003 => Self::ChaCha20Poly1305,
            0xffff => Self::ExportOnly,
            _ => return None,
        })
    }

    /// `Nk` and `Nn`: the key and nonce sizes, zero for export only.
    const fn sizes(self) -> (usize, usize) {
        match self {
            Self::ExportOnly => (0, 0),
            _ => (32, 12),
        }
    }
}

/// An HPKE private key: the KEM's seed.
#[derive(Clone)]
pub struct PrivateKey {
    kem: Kem,
    seed: Zeroizing<Vec<u8>>,
}

impl fmt::Debug for PrivateKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "PrivateKey {{ kem: {:?}, .. }}", self.kem)
    }
}

impl PrivateKey {
    /// A private key from its serialized form, the `Nsk`-byte seed.
    ///
    /// # Errors
    ///
    /// `Error::InvalidPrivateKey` if `bytes` is not `Nsk` bytes long.
    pub fn new(kem: Kem, bytes: &[u8]) -> Result<Self> {
        if bytes.len() != kem.private_key_size() {
            return Err(Error::InvalidPrivateKey);
        }
        Ok(Self {
            kem,
            seed: Zeroizing::new(bytes.to_vec()),
        })
    }

    /// The serialized private key. Handle with care: it is the whole key.
    pub fn as_bytes(&self) -> &[u8] {
        &self.seed
    }

    /// The KEM the key is for.
    pub fn kem(&self) -> Kem {
        self.kem
    }

    /// The serialized public key.
    pub fn public_key(&self) -> Vec<u8> {
        match self.expand() {
            Expanded::MlKem(pair) => pair.public_key().as_bytes().to_vec(),
            #[cfg(feature = "xwing")]
            Expanded::XWing(key) => key.public_key().as_bytes().to_vec(),
        }
    }

    fn expand(&self) -> Expanded {
        match self.kem.ml_kem() {
            Some(p) => {
                let d: &[u8; 32] = self.seed[..32].try_into().expect("64-byte seed");
                let z: &[u8; 32] = self.seed[32..].try_into().expect("64-byte seed");
                Expanded::MlKem(
                    kem::KeyPair::from_seeds(d, z, p).expect("any seed gives a key pair"),
                )
            }
            #[cfg(feature = "xwing")]
            None => Expanded::XWing(
                xwing::PrivateKey::new(&self.seed).expect("a 32-byte seed is a key"),
            ),
            #[cfg(not(feature = "xwing"))]
            None => unreachable!("every KEM without X-Wing is ML-KEM"),
        }
    }
}

enum Expanded {
    MlKem(kem::KeyPair),
    #[cfg(feature = "xwing")]
    XWing(xwing::PrivateKey),
}

/// A cipher suite: a KEM, a KDF and an AEAD.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Suite {
    /// The KEM.
    pub kem: Kem,
    /// The KDF of the key schedule.
    pub kdf: Kdf,
    /// The AEAD that seals messages.
    pub aead: Aead,
}

impl Suite {
    /// The suite of `kem`, `kdf` and `aead`.
    pub const fn new(kem: Kem, kdf: Kdf, aead: Aead) -> Self {
        Self { kem, kdf, aead }
    }

    /// A new key pair from the operating system's generator: the private key
    /// and the serialized public key.
    ///
    /// # Errors
    ///
    /// `Error::RandomnessError` if the system random number generator fails.
    #[cfg(feature = "getrandom")]
    #[cfg_attr(docsrs, doc(cfg(feature = "getrandom")))]
    pub fn generate_key_pair(&self) -> Result<(PrivateKey, Vec<u8>)> {
        self.generate_key_pair_with_rng(&mut getrandom::SysRng)
    }

    /// A new key pair from `rng`: the private key and the serialized public
    /// key.
    ///
    /// # Errors
    ///
    /// `Error::RandomnessError` if `rng` fails.
    pub fn generate_key_pair_with_rng<R: TryCryptoRng + ?Sized>(
        &self,
        rng: &mut R,
    ) -> Result<(PrivateKey, Vec<u8>)> {
        let mut seed = Zeroizing::new(alloc::vec![0u8; self.kem.private_key_size()]);
        rng.try_fill_bytes(&mut seed)
            .map_err(|_| Error::RandomnessError)?;
        let key = PrivateKey::new(self.kem, &seed)?;
        let public = key.public_key();
        Ok((key, public))
    }

    /// The key pair derived from `ikm` (DeriveKeyPair): the same `ikm` always
    /// gives the same keys, so it must be secret and should hold at least 32
    /// bytes of entropy.
    ///
    /// # Errors
    ///
    /// `Error::InvalidParameterSet` if `ikm` is shorter than 32 bytes
    /// ([`MIN_IKM_SIZE`]): an empty or short `ikm` gives a key pair anyone can
    /// derive.
    pub fn derive_key_pair(&self, ikm: &[u8]) -> Result<(PrivateKey, Vec<u8>)> {
        if ikm.len() < MIN_IKM_SIZE {
            return Err(Error::InvalidParameterSet);
        }
        let mut seed = Zeroizing::new(alloc::vec![0u8; self.kem.private_key_size()]);
        self.kem
            .labeled_derive(ikm, b"DeriveKeyPair", b"", &mut seed);
        let key = PrivateKey {
            kem: self.kem,
            seed,
        };
        let public = key.public_key();
        Ok((key, public))
    }

    /// As [`setup_sender_with_rng`](Self::setup_sender_with_rng), with
    /// randomness from the operating system.
    ///
    /// # Errors
    ///
    /// As [`setup_sender_with_rng`](Self::setup_sender_with_rng).
    #[cfg(feature = "getrandom")]
    #[cfg_attr(docsrs, doc(cfg(feature = "getrandom")))]
    pub fn setup_sender(&self, public_key: &[u8], info: &[u8]) -> Result<(Vec<u8>, Sender)> {
        self.setup_sender_with_rng(public_key, info, &mut getrandom::SysRng)
    }

    /// Sets up a sender to the serialized public key `public_key`
    /// (SetupBaseS), with randomness from `rng`. Returns `enc`, for the
    /// recipient, and the context that seals messages.
    ///
    /// # Errors
    ///
    /// `Error::InvalidPublicKey` if `public_key` is not a valid key for the
    /// suite's KEM; `Error::RandomnessError` if `rng` fails.
    pub fn setup_sender_with_rng<R: TryCryptoRng + ?Sized>(
        &self,
        public_key: &[u8],
        info: &[u8],
        rng: &mut R,
    ) -> Result<(Vec<u8>, Sender)> {
        let mut randomness = Zeroizing::new(alloc::vec![0u8; self.encap_randomness_size()]);
        rng.try_fill_bytes(&mut randomness)
            .map_err(|_| Error::RandomnessError)?;
        self.setup_sender_deterministic(public_key, info, &randomness)
    }

    /// As [`setup_sender_with_rng`](Self::setup_sender_with_rng), with the KEM's encapsulation
    /// randomness given (`ikmE` in the test vectors: 32 bytes for ML-KEM, 64
    /// for X-Wing). For test vectors only: reusing it reuses the shared secret.
    ///
    /// # Errors
    ///
    /// `Error::InvalidPublicKey` as above; `Error::InvalidParameterSet` if
    /// `randomness` is the wrong size.
    pub fn setup_sender_deterministic(
        &self,
        public_key: &[u8],
        info: &[u8],
        randomness: &[u8],
    ) -> Result<(Vec<u8>, Sender)> {
        if randomness.len() != self.encap_randomness_size() {
            return Err(Error::InvalidParameterSet);
        }
        let (enc, shared_secret) = match self.kem.ml_kem() {
            Some(p) => {
                let pk = kem::PublicKey::new(public_key.to_vec(), p)
                    .map_err(|_| Error::InvalidPublicKey)?;
                let m: &[u8; 32] = randomness.try_into().expect("checked above");
                let (ct, ss) = kem::encapsulate_deterministic(&pk, m)?;
                (ct.as_bytes().to_vec(), ss)
            }
            #[cfg(feature = "xwing")]
            None => {
                let pk = xwing::PublicKey::new(public_key.to_vec())
                    .map_err(|_| Error::InvalidPublicKey)?;
                let seed = randomness.try_into().expect("checked above");
                let (ct, ss) = xwing::encapsulate_deterministic(&pk, seed)?;
                (ct.as_bytes().to_vec(), ss)
            }
            #[cfg(not(feature = "xwing"))]
            None => unreachable!("every KEM without X-Wing is ML-KEM"),
        };
        let context = self
            .schedule()
            .key_schedule(shared_secret.as_bytes(), info)?;
        Ok((enc, Sender { context }))
    }

    /// Sets up a receiver of `enc` with `private_key` (SetupBaseR).
    ///
    /// # Errors
    ///
    /// `Error::InvalidPrivateKey` if `private_key` is for another KEM;
    /// `Error::InvalidCiphertext` if `enc` is not `Nenc` bytes long. An `enc`
    /// of the right length that was not made for this key is not an error
    /// here (ML-KEM's implicit rejection): the messages then fail to open.
    pub fn setup_receiver(
        &self,
        enc: &[u8],
        private_key: &PrivateKey,
        info: &[u8],
    ) -> Result<Receiver> {
        if private_key.kem != self.kem {
            return Err(Error::InvalidPrivateKey);
        }
        let shared_secret = match private_key.expand() {
            Expanded::MlKem(pair) => {
                let p = pair.parameter_set();
                let ct =
                    kem::Ciphertext::new(enc.to_vec(), p).map_err(|_| Error::InvalidCiphertext)?;
                kem::decapsulate(&pair.private_key(), &ct)?
            }
            #[cfg(feature = "xwing")]
            Expanded::XWing(key) => {
                let ct =
                    xwing::Ciphertext::new(enc.to_vec()).map_err(|_| Error::InvalidCiphertext)?;
                xwing::decapsulate(&key, &ct)?
            }
        };
        let context = self
            .schedule()
            .key_schedule(shared_secret.as_bytes(), info)?;
        Ok(Receiver { context })
    }

    /// Single-shot encryption: sets up a sender and seals one message.
    /// Returns `enc` and the ciphertext.
    ///
    /// # Errors
    ///
    /// As [`setup_sender_with_rng`](Self::setup_sender_with_rng) and
    /// [`Sender::seal`].
    #[cfg(feature = "getrandom")]
    #[cfg_attr(docsrs, doc(cfg(feature = "getrandom")))]
    pub fn seal(
        &self,
        public_key: &[u8],
        info: &[u8],
        aad: &[u8],
        plaintext: &[u8],
    ) -> Result<(Vec<u8>, Vec<u8>)> {
        let (enc, mut sender) = self.setup_sender(public_key, info)?;
        Ok((enc, sender.seal(aad, plaintext)?))
    }

    /// Single-shot decryption: sets up a receiver and opens one message, as
    /// `Suite::seal` makes them.
    ///
    /// # Errors
    ///
    /// As [`setup_receiver`](Self::setup_receiver) and [`Receiver::open`].
    pub fn open(
        &self,
        enc: &[u8],
        private_key: &PrivateKey,
        info: &[u8],
        aad: &[u8],
        ciphertext: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>> {
        self.setup_receiver(enc, private_key, info)?
            .open(aad, ciphertext)
    }

    fn encap_randomness_size(&self) -> usize {
        match self.kem.ml_kem() {
            Some(_) => 32,
            None => 64,
        }
    }

    /// `"HPKE" || I2OSP(kem_id, 2) || I2OSP(kdf_id, 2) || I2OSP(aead_id, 2)`.
    fn suite_id(&self) -> [u8; 10] {
        let mut id = *b"HPKE\0\0\0\0\0\0";
        id[4..6].copy_from_slice(&self.kem.id().to_be_bytes());
        id[6..8].copy_from_slice(&self.kdf.id().to_be_bytes());
        id[8..].copy_from_slice(&self.aead.id().to_be_bytes());
        id
    }

    fn schedule(&self) -> Schedule {
        Schedule {
            suite_id: self.suite_id(),
            kdf: self.kdf,
            aead: self.aead,
        }
    }
}

/// What the key schedule works from: the suite_id, the KDF and the AEAD.
#[derive(Clone, Copy, Debug)]
struct Schedule {
    suite_id: [u8; 10],
    kdf: Kdf,
    aead: Aead,
}

impl Schedule {
    fn labeled_extract(&self, salt: &[u8], label: &[u8], ikm: &[u8]) -> Zeroizing<Vec<u8>> {
        let mut labeled = Zeroizing::new(Vec::with_capacity(17 + label.len() + ikm.len()));
        labeled.extend_from_slice(b"HPKE-v1");
        labeled.extend_from_slice(&self.suite_id);
        labeled.extend_from_slice(label);
        labeled.extend_from_slice(ikm);
        hkdf_extract(self.kdf.hash(), salt, &labeled)
    }

    fn labeled_expand(
        &self,
        prk: &[u8],
        label: &[u8],
        info: &[u8],
        length: usize,
    ) -> Result<Zeroizing<Vec<u8>>> {
        let length16 = u16::try_from(length).map_err(|_| Error::InvalidParameterSet)?;
        let mut labeled = Vec::with_capacity(19 + label.len() + info.len());
        labeled.extend_from_slice(&length16.to_be_bytes());
        labeled.extend_from_slice(b"HPKE-v1");
        labeled.extend_from_slice(&self.suite_id);
        labeled.extend_from_slice(label);
        labeled.extend_from_slice(info);
        hkdf_expand(self.kdf.hash(), prk, &labeled, length)
    }

    /// KeySchedule for mode_base (RFC 9180 Section 5.1): no PSK.
    fn key_schedule(&self, shared_secret: &[u8], info: &[u8]) -> Result<Context> {
        let psk_id_hash = self.labeled_extract(b"", b"psk_id_hash", b"");
        let info_hash = self.labeled_extract(b"", b"info_hash", info);
        let mut context = Vec::with_capacity(1 + psk_id_hash.len() + info_hash.len());
        context.push(0x00);
        context.extend_from_slice(&psk_id_hash);
        context.extend_from_slice(&info_hash);
        let secret = self.labeled_extract(shared_secret, b"secret", b"");

        let (nk, nn) = self.aead.sizes();
        let mut key = Zeroizing::new([0u8; 32]);
        let mut base_nonce = Zeroizing::new([0u8; 12]);
        if nk > 0 {
            key.copy_from_slice(&self.labeled_expand(&secret, b"key", &context, nk)?);
            base_nonce.copy_from_slice(&self.labeled_expand(
                &secret,
                b"base_nonce",
                &context,
                nn,
            )?);
        }
        let exporter_secret =
            self.labeled_expand(&secret, b"exp", &context, self.kdf.hash().output_size())?;
        let cipher = match self.aead {
            Aead::Aes256Gcm => Cipher::Aes256Gcm(Box::new(Aes256Gcm::new(&key))),
            Aead::ChaCha20Poly1305 => Cipher::ChaCha20Poly1305(ChaCha20Poly1305::new(&key)),
            Aead::ExportOnly => Cipher::None,
        };
        Ok(Context {
            schedule: *self,
            cipher,
            base_nonce,
            sequence: 0,
            exporter_secret,
        })
    }
}

#[derive(Clone)]
enum Cipher {
    // Boxed: its expanded key is about a kilobyte.
    Aes256Gcm(Box<Aes256Gcm>),
    ChaCha20Poly1305(ChaCha20Poly1305),
    None,
}

/// The state both sides share (RFC 9180 Section 5.2).
#[derive(Clone)]
struct Context {
    schedule: Schedule,
    cipher: Cipher,
    base_nonce: Zeroizing<[u8; 12]>,
    sequence: u64,
    exporter_secret: Zeroizing<Vec<u8>>,
}

impl Context {
    /// `base_nonce xor I2OSP(seq, Nn)`.
    fn nonce(&self) -> [u8; 12] {
        let mut nonce = *self.base_nonce;
        for (n, s) in nonce[4..].iter_mut().zip(self.sequence.to_be_bytes()) {
            *n ^= s;
        }
        nonce
    }

    /// The next sequence number, or an error once they are used up.
    fn next_sequence(&self) -> Result<u64> {
        self.sequence.checked_add(1).ok_or(Error::MessageTooLong)
    }

    fn seal(&mut self, aad: &[u8], plaintext: &[u8]) -> Result<Vec<u8>> {
        let next = self.next_sequence()?;
        let nonce = self.nonce();
        let sealed = match &self.cipher {
            Cipher::Aes256Gcm(c) => c.encrypt(&nonce, aad, plaintext)?,
            Cipher::ChaCha20Poly1305(c) => c.encrypt(&nonce, aad, plaintext)?,
            Cipher::None => return Err(Error::InvalidParameterSet),
        };
        self.sequence = next;
        Ok(sealed)
    }

    fn open(&mut self, aad: &[u8], ciphertext: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        let next = self.next_sequence()?;
        let nonce = self.nonce();
        let opened = match &self.cipher {
            Cipher::Aes256Gcm(c) => c.decrypt(&nonce, aad, ciphertext)?,
            Cipher::ChaCha20Poly1305(c) => c.decrypt(&nonce, aad, ciphertext)?,
            Cipher::None => return Err(Error::InvalidParameterSet),
        };
        self.sequence = next;
        Ok(opened)
    }

    /// `LabeledExpand(exporter_secret, "sec", exporter_context, L)`.
    fn export(&self, exporter_context: &[u8], length: usize) -> Result<Zeroizing<Vec<u8>>> {
        self.schedule
            .labeled_expand(&self.exporter_secret, b"sec", exporter_context, length)
    }
}

/// The sender's side of an HPKE context: seals messages in order.
pub struct Sender {
    context: Context,
}

/// The recipient's side of an HPKE context: opens messages in the order they
/// were sealed.
pub struct Receiver {
    context: Context,
}

impl fmt::Debug for Sender {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Schedule { kdf, aead, .. } = self.context.schedule;
        write!(f, "Sender {{ kdf: {kdf:?}, aead: {aead:?}, .. }}")
    }
}

impl fmt::Debug for Receiver {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Schedule { kdf, aead, .. } = self.context.schedule;
        write!(f, "Receiver {{ kdf: {kdf:?}, aead: {aead:?}, .. }}")
    }
}

impl Sender {
    /// Seals the next message: `plaintext` encrypted, with `aad` authenticated
    /// alongside, followed by the 16-byte tag.
    ///
    /// # Errors
    ///
    /// `Error::InvalidParameterSet` for an export-only suite;
    /// `Error::MessageTooLong` if `plaintext` is too long for the AEAD, or
    /// after 2^64 - 1 messages.
    pub fn seal(&mut self, aad: &[u8], plaintext: &[u8]) -> Result<Vec<u8>> {
        self.context.seal(aad, plaintext)
    }

    /// A secret of `length` bytes derived from the context and
    /// `exporter_context` (RFC 9180 Section 5.3); the receiver derives the
    /// same.
    ///
    /// # Errors
    ///
    /// `Error::InvalidParameterSet` if `length` is more than 255 times the
    /// KDF's hash size.
    pub fn export(&self, exporter_context: &[u8], length: usize) -> Result<Zeroizing<Vec<u8>>> {
        self.context.export(exporter_context, length)
    }
}

impl Receiver {
    /// Opens the next message. A message that fails to open leaves the
    /// context where it was.
    ///
    /// # Errors
    ///
    /// `Error::InvalidCiphertext` if the message is not the next one sealed
    /// in this context, or was changed; `Error::InvalidParameterSet` for an
    /// export-only suite.
    pub fn open(&mut self, aad: &[u8], ciphertext: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        self.context.open(aad, ciphertext)
    }

    /// As [`Sender::export`].
    ///
    /// # Errors
    ///
    /// As [`Sender::export`].
    pub fn export(&self, exporter_context: &[u8], length: usize) -> Result<Zeroizing<Vec<u8>>> {
        self.context.export(exporter_context, length)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identifiers_round_trip() {
        for kem in [Kem::MlKem512, Kem::MlKem768, Kem::MlKem1024] {
            assert_eq!(Kem::from_id(kem.id()), Some(kem));
        }
        for kdf in [Kdf::HkdfSha256, Kdf::HkdfSha384, Kdf::HkdfSha512] {
            assert_eq!(Kdf::from_id(kdf.id()), Some(kdf));
        }
        for aead in [Aead::Aes256Gcm, Aead::ChaCha20Poly1305, Aead::ExportOnly] {
            assert_eq!(Aead::from_id(aead.id()), Some(aead));
        }
        // AES-128-GCM and the one-stage KDFs are not here.
        assert_eq!(Aead::from_id(0x0001), None);
        assert_eq!(Kdf::from_id(0x0011), None);
        let suite = Suite::new(Kem::MlKem768, Kdf::HkdfSha384, Aead::ChaCha20Poly1305);
        assert_eq!(&suite.suite_id(), b"HPKE\x00\x41\x00\x02\x00\x03");
    }

    #[test]
    fn nonce_is_base_nonce_xor_sequence() {
        let suite = Suite::new(Kem::MlKem512, Kdf::HkdfSha256, Aead::Aes256Gcm);
        let mut context = suite.schedule().key_schedule(&[7; 32], b"").unwrap();
        let base = *context.base_nonce;
        assert_eq!(context.nonce(), base);
        context.sequence = 0x0102;
        let nonce = context.nonce();
        assert_eq!(nonce[..10], base[..10]);
        assert_eq!(nonce[10..], [base[10] ^ 1, base[11] ^ 2]);
        // The last sequence number is refused, not wrapped.
        context.sequence = u64::MAX;
        assert_eq!(context.seal(b"", b"x"), Err(Error::MessageTooLong));
    }

    /// RFC 9180's base-mode vectors for the KDFs and AEADs here: from the
    /// shared secret on (their KEMs are DHKEMs), the key, nonce, exporter
    /// secret, messages (including number 256) and exports.
    #[test]
    fn rfc9180_key_schedule() {
        use serde_json::Value;
        let hex = |v: &Value, f: &str| -> Vec<u8> {
            let s = v[f].as_str().unwrap();
            (0..s.len())
                .step_by(2)
                .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
                .collect()
        };
        let vectors: Vec<Value> =
            serde_json::from_str(include_str!("../tests/data/hpke/rfc9180-base.json")).unwrap();
        assert_eq!(vectors.len(), 24);
        for v in &vectors {
            let id = |f: &str| u16::try_from(v[f].as_u64().unwrap()).unwrap();
            let (kdf, aead) = (
                Kdf::from_id(id("kdf_id")).unwrap(),
                Aead::from_id(id("aead_id")).unwrap(),
            );
            let mut suite_id = *b"HPKE\0\0\0\0\0\0";
            suite_id[4..6].copy_from_slice(&id("kem_id").to_be_bytes());
            suite_id[6..8].copy_from_slice(&kdf.id().to_be_bytes());
            suite_id[8..].copy_from_slice(&aead.id().to_be_bytes());
            let schedule = Schedule {
                suite_id,
                kdf,
                aead,
            };
            let mut context = schedule
                .key_schedule(&hex(v, "shared_secret"), &hex(v, "info"))
                .unwrap();
            assert_eq!(context.exporter_secret[..], hex(v, "exporter_secret")[..]);
            if aead != Aead::ExportOnly {
                assert_eq!(context.base_nonce[..], hex(v, "base_nonce")[..]);
                let mut receiver = context.clone();
                for e in v["encryptions"].as_array().unwrap() {
                    let sequence = e["seq"].as_u64().unwrap();
                    context.sequence = sequence;
                    receiver.sequence = sequence;
                    assert_eq!(context.nonce()[..], hex(e, "nonce")[..]);
                    let (aad, pt, ct) = (hex(e, "aad"), hex(e, "pt"), hex(e, "ct"));
                    assert_eq!(context.seal(&aad, &pt).unwrap(), ct, "{kdf:?} {aead:?}");
                    assert_eq!(receiver.open(&aad, &ct).unwrap()[..], pt[..]);
                }
            }
            for x in v["exports"].as_array().unwrap() {
                let length = x["L"].as_u64().unwrap() as usize;
                let out = context.export(&hex(x, "exporter_context"), length).unwrap();
                assert_eq!(out[..], hex(x, "exported_value")[..]);
            }
        }
    }
}
