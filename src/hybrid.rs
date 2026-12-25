//! Hybrid post-quantum key agreement for TLS 1.3 (RFC 10024): ML-KEM
//! combined with classical ECDH, as the groups `X25519MLKEM768`,
//! `SecP256r1MLKEM768` and `SecP384r1MLKEM1024`.
//!
//! The shared secret stays safe as long as either ML-KEM or the elliptic
//! curve holds. This module produces exactly the bytes TLS sends: the client's
//! `key_share` is a [`PublicKey`], the server's is a [`Ciphertext`], and the
//! [`SharedSecret`] goes into the TLS 1.3 key schedule as is.
//!
//! The roles map onto a KEM: the client generates a [`KeyPair`] and sends its
//! public key; the server calls `encapsulate` (or [`encapsulate_with_rng`])
//! and sends the ciphertext; the client calls [`decapsulate`].
//!
//! ```
//! use turtl::hybrid::{decapsulate, encapsulate, Ciphertext, Group, KeyPair, PublicKey};
//! # fn main() -> turtl::Result<()> {
//! let group = Group::X25519MlKem768;
//!
//! // Client: a fresh key pair; its public key is the key_share.
//! let client = KeyPair::generate(group)?;
//! let client_share = client.public_key().as_bytes().to_vec(); // 1216 bytes
//!
//! // Server: validate the client's share and answer with its own.
//! let (server_share, server_secret) = encapsulate(&PublicKey::new(client_share, group)?)?;
//!
//! // Client: the same 64-byte secret.
//! let ciphertext = Ciphertext::new(server_share.as_bytes().to_vec(), group)?;
//! let client_secret = decapsulate(&client.private_key(), &ciphertext)?;
//! assert_eq!(client_secret, server_secret);
//! # Ok(())
//! # }
//! ```
//!
//! # Wire formats (RFC 10024 §4)
//!
//! | Group                | Client share         | Server share          | Shared secret     |
//! |----------------------|----------------------|-----------------------|-------------------|
//! | `X25519MLKEM768`     | ML-KEM ek ‖ X25519   | ML-KEM ct ‖ X25519    | ML-KEM ‖ X25519   |
//! |                      | 1184 + 32 = 1216 B   | 1088 + 32 = 1120 B    | 32 + 32 = 64 B    |
//! | `SecP256r1MLKEM768`  | P-256 ‖ ML-KEM ek    | P-256 ‖ ML-KEM ct     | ECDH ‖ ML-KEM     |
//! |                      | 65 + 1184 = 1249 B   | 65 + 1088 = 1153 B    | 32 + 32 = 64 B    |
//! | `SecP384r1MLKEM1024` | P-384 ‖ ML-KEM ek    | P-384 ‖ ML-KEM ct     | ECDH ‖ ML-KEM     |
//! |                      | 97 + 1568 = 1665 B   | 97 + 1568 = 1665 B    | 48 + 32 = 80 B    |
//!
//! `X25519MLKEM768` puts ML-KEM first; the other two put the curve first.
//! P-256 and P-384 points are uncompressed SEC 1 encodings (`0x04 ‖ x ‖ y`).
//!
//! # Security notes
//!
//! - Every check RFC 10024 requires is made, as an error rather than a value
//!   to check: [`PublicKey::new`] runs the ML-KEM encapsulation key check of
//!   FIPS 203 §7.2 and full validation of a P-256 or P-384 point;
//!   [`Ciphertext::new`] checks the length; [`decapsulate`] validates the
//!   server's point; and both sides refuse an all-zero X25519 result. TLS
//!   answers any of these errors with an `illegal_parameter` alert.
//! - A ciphertext whose ML-KEM part was tampered with gives an unrelated
//!   secret, not an error (ML-KEM's implicit rejection). The two sides then
//!   derive different handshake keys, so the TLS handshake fails at the first
//!   encrypted handshake message, with a `bad_record_mac` alert.
//! - The keys are for one handshake. A private key cannot be exported, and
//!   it is wiped on drop, as are shared secrets.
//! - All three curves and ML-KEM are turtl's own, constant-time code.

use crate::ecc::{p256, p384, x25519};
use crate::kem::{self, ParameterSet};
use crate::{Error, Result};
use alloc::vec::Vec;
use rand_core::TryCryptoRng;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

/// A hybrid group of RFC 10024.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Group {
    /// `X25519MLKEM768`: ML-KEM-768 with X25519.
    X25519MlKem768,
    /// `SecP256r1MLKEM768`: P-256 with ML-KEM-768.
    SecP256r1MlKem768,
    /// `SecP384r1MLKEM1024`: P-384 with ML-KEM-1024.
    SecP384r1MlKem1024,
}

impl Group {
    /// The TLS `NamedGroup` code point.
    pub const fn code_point(self) -> u16 {
        match self {
            Group::SecP256r1MlKem768 => 0x11eb,
            Group::X25519MlKem768 => 0x11ec,
            Group::SecP384r1MlKem1024 => 0x11ed,
        }
    }

    /// The size of the client's key share, a [`PublicKey`], in bytes.
    pub const fn public_key_size(self) -> usize {
        match self {
            Group::X25519MlKem768 => 1216,
            Group::SecP256r1MlKem768 => 1249,
            Group::SecP384r1MlKem1024 => 1665,
        }
    }

    /// The size of the server's key share, a [`Ciphertext`], in bytes.
    pub const fn ciphertext_size(self) -> usize {
        match self {
            Group::X25519MlKem768 => 1120,
            Group::SecP256r1MlKem768 => 1153,
            Group::SecP384r1MlKem1024 => 1665,
        }
    }

    /// The size of the shared secret in bytes.
    pub const fn shared_secret_size(self) -> usize {
        self.ecdh_secret_size() + 32
    }

    const fn ml_kem(self) -> ParameterSet {
        match self {
            Group::X25519MlKem768 | Group::SecP256r1MlKem768 => ParameterSet::MlKem768,
            Group::SecP384r1MlKem1024 => ParameterSet::MlKem1024,
        }
    }

    const fn ecdh_share_size(self) -> usize {
        match self {
            Group::X25519MlKem768 => x25519::PUBLIC_KEY_SIZE,
            Group::SecP256r1MlKem768 => p256::PUBLIC_KEY_SIZE,
            Group::SecP384r1MlKem1024 => p384::PUBLIC_KEY_SIZE,
        }
    }

    const fn ecdh_secret_size(self) -> usize {
        match self {
            Group::X25519MlKem768 => x25519::SHARED_SECRET_SIZE,
            Group::SecP256r1MlKem768 => p256::SHARED_SECRET_SIZE,
            Group::SecP384r1MlKem1024 => p384::SHARED_SECRET_SIZE,
        }
    }

    /// Whether the classical part comes first on the wire.
    const fn ecdh_first(self) -> bool {
        !matches!(self, Group::X25519MlKem768)
    }

    /// Split a share into its (classical, ML-KEM) parts.
    fn split(self, bytes: &[u8]) -> (&[u8], &[u8]) {
        if self.ecdh_first() {
            bytes.split_at(self.ecdh_share_size())
        } else {
            let (ml_kem, ecdh) = bytes.split_at(bytes.len() - self.ecdh_share_size());
            (ecdh, ml_kem)
        }
    }

    /// Join the classical and ML-KEM parts in the group's order.
    fn join(self, ecdh: &[u8], ml_kem: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(ecdh.len() + ml_kem.len());
        if self.ecdh_first() {
            out.extend_from_slice(ecdh);
            out.extend_from_slice(ml_kem);
        } else {
            out.extend_from_slice(ml_kem);
            out.extend_from_slice(ecdh);
        }
        out
    }
}

/// A classical public key, validated.
#[derive(Clone)]
enum EcdhPublic {
    X25519(x25519::PublicKey),
    P256(p256::PublicKey),
    P384(p384::PublicKey),
}

/// A classical secret key, for one handshake.
#[derive(Clone)]
enum EcdhSecret {
    X25519(x25519::SecretKey),
    P256(p256::SecretKey),
    P384(p384::SecretKey),
}

impl EcdhPublic {
    /// Parse the classical part of a share. P-256 and P-384 points must be
    /// uncompressed, as TLS 1.3 requires, and pass full validation.
    fn parse(group: Group, bytes: &[u8]) -> Option<Self> {
        let uncompressed = bytes.first() == Some(&0x04);
        match group {
            Group::X25519MlKem768 => x25519::PublicKey::from_bytes(bytes).ok().map(Self::X25519),
            Group::SecP256r1MlKem768 => uncompressed
                .then(|| p256::PublicKey::from_sec1_bytes(bytes).ok().map(Self::P256))
                .flatten(),
            Group::SecP384r1MlKem1024 => uncompressed
                .then(|| p384::PublicKey::from_sec1_bytes(bytes).ok().map(Self::P384))
                .flatten(),
        }
    }
}

impl EcdhSecret {
    fn generate<R: TryCryptoRng + ?Sized>(group: Group, rng: &mut R) -> Result<Self> {
        Ok(match group {
            Group::X25519MlKem768 => Self::X25519(x25519::SecretKey::generate_with_rng(rng)?),
            Group::SecP256r1MlKem768 => Self::P256(p256::SecretKey::generate_with_rng(rng)?),
            Group::SecP384r1MlKem1024 => Self::P384(p384::SecretKey::generate_with_rng(rng)?),
        })
    }

    /// The public key, as sent.
    fn share(&self) -> Vec<u8> {
        match self {
            Self::X25519(k) => k.public_key().to_bytes().to_vec(),
            Self::P256(k) => k.public_key().to_uncompressed().to_vec(),
            Self::P384(k) => k.public_key().to_uncompressed().to_vec(),
        }
    }

    /// ECDH. `None` for an all-zero X25519 result (or a mismatched group,
    /// which cannot happen).
    fn agree(&self, peer: &EcdhPublic) -> Option<Zeroizing<Vec<u8>>> {
        let secret = |bytes: &[u8]| Zeroizing::new(bytes.to_vec());
        match (self, peer) {
            (Self::X25519(k), EcdhPublic::X25519(p)) => {
                k.diffie_hellman(p).ok().map(|s| secret(s.as_bytes()))
            }
            (Self::P256(k), EcdhPublic::P256(p)) => {
                k.diffie_hellman(p).ok().map(|s| secret(s.as_bytes()))
            }
            (Self::P384(k), EcdhPublic::P384(p)) => {
                k.diffie_hellman(p).ok().map(|s| secret(s.as_bytes()))
            }
            _ => None,
        }
    }
}

/// A client's key share: an ML-KEM encapsulation key and a classical public
/// key, both validated.
#[derive(Clone)]
pub struct PublicKey {
    group: Group,
    bytes: Vec<u8>,
    ml_kem: kem::PublicKey,
    ecdh: EcdhPublic,
}

impl PartialEq for PublicKey {
    fn eq(&self, other: &Self) -> bool {
        self.group == other.group && self.bytes == other.bytes
    }
}

impl Eq for PublicKey {}

impl core::fmt::Debug for PublicKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(
            f,
            "hybrid::PublicKey({:?}, {} bytes)",
            self.group,
            self.bytes.len()
        )
    }
}

impl PublicKey {
    /// Parse and validate a client's key share.
    ///
    /// # Errors
    ///
    /// `Error::InvalidPublicKey` if the length is wrong, the ML-KEM key fails
    /// the FIPS 203 §7.2 check, or a P-256 or P-384 point is compressed,
    /// malformed, off the curve or the identity.
    pub fn new(bytes: Vec<u8>, group: Group) -> Result<Self> {
        if bytes.len() != group.public_key_size() {
            return Err(Error::InvalidPublicKey);
        }
        let (ecdh, ml_kem) = group.split(&bytes);
        let ml_kem = kem::PublicKey::new(ml_kem.to_vec(), group.ml_kem())
            .map_err(|_| Error::InvalidPublicKey)?;
        let ecdh = EcdhPublic::parse(group, ecdh).ok_or(Error::InvalidPublicKey)?;
        Ok(Self {
            group,
            bytes,
            ml_kem,
            ecdh,
        })
    }

    /// The encoded key share.
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// The group.
    pub fn group(&self) -> Group {
        self.group
    }
}

/// A client's private key, for one handshake. It cannot be exported. Wiped
/// on drop.
#[derive(Clone)]
pub struct PrivateKey {
    group: Group,
    ml_kem: kem::PrivateKey,
    ecdh: EcdhSecret,
}

impl Zeroize for PrivateKey {
    fn zeroize(&mut self) {
        self.ml_kem.zeroize();
        match &mut self.ecdh {
            EcdhSecret::X25519(k) => k.zeroize(),
            EcdhSecret::P256(k) => k.zeroize(),
            EcdhSecret::P384(k) => k.zeroize(),
        }
    }
}

impl ZeroizeOnDrop for PrivateKey {}

impl core::fmt::Debug for PrivateKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "hybrid::PrivateKey({:?}, [REDACTED])", self.group)
    }
}

impl PrivateKey {
    /// The group.
    pub fn group(&self) -> Group {
        self.group
    }
}

/// A client's key pair.
#[derive(Clone, Debug)]
pub struct KeyPair {
    private: PrivateKey,
    public: PublicKey,
}

impl KeyPair {
    /// Generate a key pair from the operating system's random number
    /// generator.
    ///
    /// # Errors
    ///
    /// `Error::RandomnessError` if the generator fails.
    #[cfg(feature = "getrandom")]
    #[cfg_attr(docsrs, doc(cfg(feature = "getrandom")))]
    pub fn generate(group: Group) -> Result<Self> {
        Self::generate_with_rng(group, &mut getrandom::SysRng)
    }

    /// Generate a key pair with randomness from `rng`: the ML-KEM key pair
    /// first, then the classical one.
    ///
    /// # Errors
    ///
    /// `Error::RandomnessError` if `rng` fails.
    pub fn generate_with_rng<R: TryCryptoRng + ?Sized>(group: Group, rng: &mut R) -> Result<Self> {
        let ml_kem = kem::KeyPair::generate_with_rng(group.ml_kem(), rng)?;
        let ecdh = EcdhSecret::generate(group, rng)?;
        let bytes = group.join(&ecdh.share(), ml_kem.public_key().as_bytes());
        let public = PublicKey::new(bytes, group)?;
        Ok(Self {
            private: PrivateKey {
                group,
                ml_kem: ml_kem.private_key(),
                ecdh,
            },
            public,
        })
    }

    /// The public key: the client's key share.
    pub fn public_key(&self) -> PublicKey {
        self.public.clone()
    }

    /// The private key.
    pub fn private_key(&self) -> PrivateKey {
        self.private.clone()
    }
}

/// A server's key share: an ML-KEM ciphertext and a classical public key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Ciphertext {
    group: Group,
    bytes: Vec<u8>,
}

impl Ciphertext {
    /// Wrap a server's key share. Its classical part is validated by
    /// [`decapsulate`].
    ///
    /// # Errors
    ///
    /// `Error::InvalidCiphertext` if the length is wrong.
    pub fn new(bytes: Vec<u8>, group: Group) -> Result<Self> {
        if bytes.len() != group.ciphertext_size() {
            return Err(Error::InvalidCiphertext);
        }
        Ok(Self { group, bytes })
    }

    /// The encoded key share.
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// The group.
    pub fn group(&self) -> Group {
        self.group
    }
}

/// A hybrid shared secret: the ML-KEM and ECDH secrets concatenated in the
/// group's order, 64 or 80 bytes. It is the input to the TLS 1.3 key
/// schedule; do not use it as a key directly. Wiped on drop, and compared in
/// constant time.
#[derive(Clone)]
pub struct SharedSecret(Zeroizing<Vec<u8>>);

impl SharedSecret {
    /// The secret's bytes.
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

impl PartialEq for SharedSecret {
    fn eq(&self, other: &Self) -> bool {
        crate::security::constant_time::ct_eq(&self.0, &other.0)
    }
}

impl Eq for SharedSecret {}

impl core::fmt::Debug for SharedSecret {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("hybrid::SharedSecret([REDACTED])")
    }
}

impl Zeroize for SharedSecret {
    fn zeroize(&mut self) {
        self.0.zeroize();
    }
}

impl ZeroizeOnDrop for SharedSecret {}

/// Server side: answer a client's key share.
///
/// # Errors
///
/// `Error::InvalidPublicKey` if the X25519 result is all zeros (a client
/// key of small order); `Error::RandomnessError` if the system random number
/// generator fails.
#[cfg(feature = "getrandom")]
#[cfg_attr(docsrs, doc(cfg(feature = "getrandom")))]
pub fn encapsulate(public_key: &PublicKey) -> Result<(Ciphertext, SharedSecret)> {
    encapsulate_with_rng(public_key, &mut getrandom::SysRng)
}

/// Server side, with randomness from `rng`: the ML-KEM encapsulation first,
/// then the classical key.
///
/// # Errors
///
/// `Error::InvalidPublicKey` if the X25519 result is all zeros (a client
/// key of small order); `Error::RandomnessError` if `rng` fails.
pub fn encapsulate_with_rng<R: TryCryptoRng + ?Sized>(
    public_key: &PublicKey,
    rng: &mut R,
) -> Result<(Ciphertext, SharedSecret)> {
    let group = public_key.group;
    let (ml_kem_ct, ml_kem_ss) = kem::encapsulate_with_rng(&public_key.ml_kem, rng)?;
    let ephemeral = EcdhSecret::generate(group, rng)?;
    let ecdh_ss = ephemeral
        .agree(&public_key.ecdh)
        .ok_or(Error::InvalidPublicKey)?;
    let bytes = group.join(&ephemeral.share(), ml_kem_ct.as_bytes());
    let secret = SharedSecret(Zeroizing::new(group.join(&ecdh_ss, ml_kem_ss.as_bytes())));
    Ok((Ciphertext { group, bytes }, secret))
}

/// Client side: the shared secret from the server's key share.
///
/// # Errors
///
/// `Error::InvalidParameterSet` if the key and ciphertext are for different
/// groups; `Error::InvalidCiphertext` if the server's P-256 or P-384 point is
/// compressed, malformed, off the curve or the identity, or the X25519 result
/// is all zeros.
pub fn decapsulate(private_key: &PrivateKey, ciphertext: &Ciphertext) -> Result<SharedSecret> {
    let group = private_key.group;
    if ciphertext.group != group {
        return Err(Error::InvalidParameterSet);
    }
    let (ecdh, ml_kem) = group.split(&ciphertext.bytes);
    let peer = EcdhPublic::parse(group, ecdh).ok_or(Error::InvalidCiphertext)?;
    let ecdh_ss = private_key
        .ecdh
        .agree(&peer)
        .ok_or(Error::InvalidCiphertext)?;
    let ml_kem_ct = kem::Ciphertext::new(ml_kem.to_vec(), group.ml_kem())?;
    let ml_kem_ss = kem::decapsulate(&private_key.ml_kem, &ml_kem_ct)?;
    Ok(SharedSecret(Zeroizing::new(
        group.join(&ecdh_ss, ml_kem_ss.as_bytes()),
    )))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sizes_are_the_sum_of_the_parts() {
        for group in [
            Group::X25519MlKem768,
            Group::SecP256r1MlKem768,
            Group::SecP384r1MlKem1024,
        ] {
            let ps = group.ml_kem();
            assert_eq!(
                group.public_key_size(),
                group.ecdh_share_size() + ps.public_key_size()
            );
            assert_eq!(
                group.ciphertext_size(),
                group.ecdh_share_size() + ps.ciphertext_size()
            );
            assert_eq!(
                group.shared_secret_size(),
                group.ecdh_secret_size() + ps.shared_secret_size()
            );
        }
    }
}
