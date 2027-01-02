//! PKCS #8 and SubjectPublicKeyInfo key encodings, in DER or PEM.
//!
//! The formats are those of RFC 9935 (ML-KEM), RFC 9881 (ML-DSA) and RFC 9909
//! (SLH-DSA). All three leave the `parameters` of the AlgorithmIdentifier
//! absent and put the raw public key in the BIT STRING. They differ in the
//! private key: ML-KEM and ML-DSA wrap it in a CHOICE of seed, expanded key or
//! both, while SLH-DSA puts the raw key in the OCTET STRING.
//!
//! With the `ecdsa` feature, ECDSA P-384 keys use the forms OpenSSL reads and
//! writes: the AlgorithmIdentifier `id-ecPublicKey` with the named curve
//! secp384r1 as its parameters (RFC 5480), the uncompressed point in the BIT
//! STRING, and an RFC 5915 ECPrivateKey `{ 1, d, [1] point }` in the PKCS #8
//! OCTET STRING. Any public point given with a private key must be d·G, and
//! other curves and explicit curve parameters are refused.
//!
//! ```rust
//! # #[cfg(feature = "getrandom")]
//! # fn main() -> turtl::Result<()> {
//! use turtl::dsa;
//! use turtl::pkcs8::{DecodePrivateKey, EncodePrivateKey};
//!
//! let pair = dsa::KeyPair::generate(dsa::ParameterSet::MlDsa65)?;
//! let pem = pair.private_key().to_pkcs8_pem();
//! let again = dsa::KeyPair::from_pkcs8_pem(&pem)?;
//! assert_eq!(again.public_key().as_bytes(), pair.public_key().as_bytes());
//! # Ok(())
//! # }
//! # #[cfg(not(feature = "getrandom"))]
//! # fn main() {}
//! ```
//!
//! # Decoding
//!
//! The DER reader is strict: definite, minimal lengths, no bytes after the
//! end, and exactly the structures of the RFCs. A OneAsymmetricKey is
//! version 1 without the optional publicKey, or version 2 with it, which must match
//! the private key; attributes are skipped, as none of the RFCs uses any.
//! The PEM reader takes the label the RFC 7468 encoding uses (`PRIVATE KEY` or
//! `PUBLIC KEY`), LF or CRLF line endings, and canonical, padded base64.
//!
//! Malformed DER or PEM gives [`Error::InvalidEncoding`], an algorithm
//! identifier of another algorithm or parameter set
//! [`Error::InvalidParameterSet`], and a key that fails the checks of
//! `PublicKey::new`, `PrivateKey::new` or `KeyPair::from_keys`, or whose forms
//! disagree, [`Error::InvalidPublicKey`] or [`Error::InvalidPrivateKey`].
//!
//! # Encryption
//!
//! With the `pkcs8-encryption` feature, a private key can be written and read
//! encrypted under a password: an EncryptedPrivateKeyInfo (RFC 5958) under
//! PBES2 with PBKDF2-HMAC-SHA-2 and AES-256-CBC (RFC 8018), labelled
//! `ENCRYPTED PRIVATE KEY` in PEM. This is the format of
//! `openssl pkcs8 -topk8 -v2 aes-256-cbc -v2prf hmacWithSHA256`, and OpenSSL
//! reads what turtl writes. See [`encrypt_private_key_der`] and
//! [`decrypt_private_key_der`] for what is written and accepted.
//!
//! A wrong password gives [`Error::InvalidPrivateKey`] (or, about once in 256
//! tries, a decoding error): CBC has no tag, so the padding and the DER of the
//! key are all there is to check.
//!
//! # Secrets
//!
//! Private key encodings are returned in memory that is wiped on drop, and
//! every intermediate buffer is sized in advance so that no reallocation leaves
//! a copy behind. Base64 is encoded and decoded without branches or table
//! lookups that depend on the data.

use crate::common::base64::base64_char;
use crate::error::{Error, Result};
use alloc::{string::String, vec::Vec};
use zeroize::Zeroizing;

#[cfg(feature = "pkcs8-encryption")]
mod encrypted;
#[cfg(feature = "pkcs8-encryption")]
pub use encrypted::MAX_ITERATIONS;
#[cfg(feature = "pkcs8-encryption")]
use rand_core::TryCryptoRng;

/// Writes a key as a SubjectPublicKeyInfo.
pub trait EncodePublicKey {
    /// The DER encoding.
    fn to_public_key_der(&self) -> Vec<u8>;

    /// The PEM encoding, labelled `PUBLIC KEY`, with LF line endings.
    fn to_public_key_pem(&self) -> String {
        let pem = pem_encode(PUBLIC_LABEL, &self.to_public_key_der());
        String::clone(&pem)
    }
}

/// Reads a key from a SubjectPublicKeyInfo.
pub trait DecodePublicKey: Sized {
    /// Read the DER encoding.
    ///
    /// # Errors
    ///
    /// See the [module documentation](self).
    fn from_public_key_der(der: &[u8]) -> Result<Self>;

    /// Read the PEM encoding.
    ///
    /// # Errors
    ///
    /// See the [module documentation](self).
    fn from_public_key_pem(pem: &str) -> Result<Self> {
        Self::from_public_key_der(&pem_decode(PUBLIC_LABEL, pem)?)
    }
}

/// Writes a private key as a PKCS #8 OneAsymmetricKey.
pub trait EncodePrivateKey {
    /// The DER encoding, wiped on drop.
    fn to_pkcs8_der(&self) -> Zeroizing<Vec<u8>>;

    /// The PEM encoding, labelled `PRIVATE KEY`, with LF line endings, wiped
    /// on drop.
    fn to_pkcs8_pem(&self) -> Zeroizing<String> {
        pem_encode(PRIVATE_LABEL, &self.to_pkcs8_der())
    }

    /// The DER encoding encrypted under `password`, with
    /// [`PBKDF2_DEFAULT_ITERATIONS`](crate::kdf::PBKDF2_DEFAULT_ITERATIONS)
    /// and randomness from the operating system.
    ///
    /// # Errors
    ///
    /// `Error::RandomnessError` if the generator fails.
    #[cfg(all(feature = "pkcs8-encryption", feature = "getrandom"))]
    #[cfg_attr(
        docsrs,
        doc(cfg(all(feature = "pkcs8-encryption", feature = "getrandom")))
    )]
    fn to_encrypted_pkcs8_der(&self, password: &[u8]) -> Result<Vec<u8>> {
        encrypt_private_key_der(
            &self.to_pkcs8_der(),
            password,
            crate::kdf::PBKDF2_DEFAULT_ITERATIONS,
            &mut getrandom::SysRng,
        )
    }

    /// As [`to_encrypted_pkcs8_der`](Self::to_encrypted_pkcs8_der), in PEM
    /// labelled `ENCRYPTED PRIVATE KEY`.
    ///
    /// # Errors
    ///
    /// As [`to_encrypted_pkcs8_der`](Self::to_encrypted_pkcs8_der).
    #[cfg(all(feature = "pkcs8-encryption", feature = "getrandom"))]
    #[cfg_attr(
        docsrs,
        doc(cfg(all(feature = "pkcs8-encryption", feature = "getrandom")))
    )]
    fn to_encrypted_pkcs8_pem(&self, password: &[u8]) -> Result<String> {
        Ok(encrypted_private_key_pem(
            &self.to_encrypted_pkcs8_der(password)?,
        ))
    }
}

/// Reads a private key from a PKCS #8 OneAsymmetricKey.
pub trait DecodePrivateKey: Sized {
    /// Read the DER encoding.
    ///
    /// # Errors
    ///
    /// See the [module documentation](self).
    fn from_pkcs8_der(der: &[u8]) -> Result<Self>;

    /// Read the PEM encoding.
    ///
    /// # Errors
    ///
    /// See the [module documentation](self).
    fn from_pkcs8_pem(pem: &str) -> Result<Self> {
        Self::from_pkcs8_der(&pem_decode(PRIVATE_LABEL, pem)?)
    }

    /// Read the DER encoding of an EncryptedPrivateKeyInfo, decrypting it
    /// with `password`.
    ///
    /// # Errors
    ///
    /// As [`decrypt_private_key_der`], then as
    /// [`from_pkcs8_der`](Self::from_pkcs8_der).
    #[cfg(feature = "pkcs8-encryption")]
    #[cfg_attr(docsrs, doc(cfg(feature = "pkcs8-encryption")))]
    fn from_encrypted_pkcs8_der(der: &[u8], password: &[u8]) -> Result<Self> {
        Self::from_pkcs8_der(&decrypt_private_key_der(der, password)?)
    }

    /// Read the PEM encoding, labelled `ENCRYPTED PRIVATE KEY`, decrypting it
    /// with `password`.
    ///
    /// # Errors
    ///
    /// As [`from_encrypted_pkcs8_der`](Self::from_encrypted_pkcs8_der).
    #[cfg(feature = "pkcs8-encryption")]
    #[cfg_attr(docsrs, doc(cfg(feature = "pkcs8-encryption")))]
    fn from_encrypted_pkcs8_pem(pem: &str, password: &[u8]) -> Result<Self> {
        Self::from_encrypted_pkcs8_der(&pem_decode(encrypted::LABEL, pem)?, password)
    }
}

/// `der`, a PKCS #8 private key, encrypted under `password` as an
/// EncryptedPrivateKeyInfo: PBES2 with `iterations` of PBKDF2-HMAC-SHA256
/// over a 16-byte random salt, and AES-256-CBC with a random IV. Use
/// [`PBKDF2_DEFAULT_ITERATIONS`](crate::kdf::PBKDF2_DEFAULT_ITERATIONS)
/// unless there is a reason not to.
///
/// # Errors
///
/// `Error::InvalidParameterSet` if `iterations` is zero or more than
/// [`MAX_ITERATIONS`]; `Error::RandomnessError` if `rng` fails.
#[cfg(feature = "pkcs8-encryption")]
#[cfg_attr(docsrs, doc(cfg(feature = "pkcs8-encryption")))]
pub fn encrypt_private_key_der<R: TryCryptoRng + ?Sized>(
    der: &[u8],
    password: &[u8],
    iterations: u32,
    rng: &mut R,
) -> Result<Vec<u8>> {
    encrypted::encrypt(der, password, iterations, rng)
}

/// The PKCS #8 DER inside the EncryptedPrivateKeyInfo `der`, decrypted with
/// `password`, wiped on drop. It is not checked further: pass it to a
/// [`DecodePrivateKey`] type, or use
/// [`from_encrypted_pkcs8_der`](DecodePrivateKey::from_encrypted_pkcs8_der).
///
/// Accepted: PBES2 with PBKDF2 over HMAC-SHA256, -SHA384 or -SHA512, a salt
/// of at least 8 bytes, at most [`MAX_ITERATIONS`] iterations, and
/// AES-256-CBC.
///
/// # Errors
///
/// `Error::InvalidEncoding` for malformed DER; `Error::HashTooWeak` for
/// HMAC-SHA1 (PBKDF2's default) or -SHA224; `Error::InvalidParameterSet` for
/// any other scheme, cipher or parameter outside those above; and
/// `Error::InvalidPrivateKey` if the padding is wrong, as it almost always is
/// with a wrong password.
#[cfg(feature = "pkcs8-encryption")]
#[cfg_attr(docsrs, doc(cfg(feature = "pkcs8-encryption")))]
pub fn decrypt_private_key_der(der: &[u8], password: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    encrypted::decrypt(der, password)
}

/// The PEM encoding of an EncryptedPrivateKeyInfo, labelled
/// `ENCRYPTED PRIVATE KEY`, with LF line endings.
#[cfg(feature = "pkcs8-encryption")]
#[cfg_attr(docsrs, doc(cfg(feature = "pkcs8-encryption")))]
pub fn encrypted_private_key_pem(der: &[u8]) -> String {
    String::clone(&pem_encode(encrypted::LABEL, der))
}

/// The DER inside an `ENCRYPTED PRIVATE KEY` PEM document.
///
/// # Errors
///
/// `Error::InvalidEncoding` if `pem` is not such a document.
#[cfg(feature = "pkcs8-encryption")]
#[cfg_attr(docsrs, doc(cfg(feature = "pkcs8-encryption")))]
pub fn encrypted_private_key_der(pem: &str) -> Result<Vec<u8>> {
    Ok(pem_decode(encrypted::LABEL, pem)?.to_vec())
}

/// The PEM encoding of a PKCS #8 DER document, such as the seed forms of
/// `kem::encode_seed_pkcs8` and `dsa::encode_seed_pkcs8`: labelled
/// `PRIVATE KEY`, with LF line endings, wiped on drop.
pub fn private_key_pem(der: &[u8]) -> Zeroizing<String> {
    pem_encode(PRIVATE_LABEL, der)
}

const PUBLIC_LABEL: &str = "PUBLIC KEY";
const PRIVATE_LABEL: &str = "PRIVATE KEY";

const INTEGER: u8 = 0x02;
const BIT_STRING: u8 = 0x03;
const OCTET_STRING: u8 = 0x04;
const OID: u8 = 0x06;
const SEQUENCE: u8 = 0x30;
/// `[0] IMPLICIT OCTET STRING`: the seed of the private key CHOICE.
const SEED: u8 = 0x80;
/// `[0]` attributes of a OneAsymmetricKey (constructed).
const ATTRIBUTES: u8 = 0xa0;
/// `[1] IMPLICIT BIT STRING`: the publicKey of a OneAsymmetricKey.
const PUBLIC_KEY: u8 = 0x81;

/// The algorithm identifiers of the RFCs: `2.16.840.1.101.3.4.<family>.<n>`,
/// under NIST's `id-alg` arcs, with absent parameters.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Algorithm {
    /// 4 for KEMs, 3 for signatures.
    pub family: u8,
    pub number: u8,
}

impl Algorithm {
    /// The DER contents of the OBJECT IDENTIFIER.
    fn oid(self) -> [u8; 9] {
        [
            0x60,
            0x86,
            0x48,
            0x01,
            0x65,
            0x03,
            0x04,
            self.family,
            self.number,
        ]
    }

    /// The AlgorithmIdentifier SEQUENCE, 13 bytes.
    fn identifier(self) -> [u8; 13] {
        let mut out = [SEQUENCE, 11, OID, 9, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        out[4..].copy_from_slice(&self.oid());
        out
    }

    /// Parse an AlgorithmIdentifier with absent parameters under the NIST
    /// arcs. Which family and number it names is for the caller to check.
    fn parse(der: &[u8]) -> Result<Self> {
        let mut seq = Reader::new(der);
        let oid = seq.expect(OID)?;
        seq.finish()?; // parameters must be absent
        match oid {
            [0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, family, number] => Ok(Self {
                family: *family,
                number: *number,
            }),
            _ => Err(Error::InvalidParameterSet),
        }
    }
}

/// A reader of DER TLVs with single-byte tags, as all these structures have.
struct Reader<'a> {
    data: &'a [u8],
}

impl<'a> Reader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data }
    }

    /// The next tag and contents. Lengths must be definite and minimal.
    fn next(&mut self) -> Result<(u8, &'a [u8])> {
        let [tag, first, rest @ ..] = self.data else {
            return Err(Error::InvalidEncoding);
        };
        // Multi-byte tags (number 31) never occur here.
        if tag & 0x1f == 0x1f {
            return Err(Error::InvalidEncoding);
        }
        let (len, rest) = match *first {
            short @ 0..=0x7f => (usize::from(short), rest),
            0x81..=0x84 => {
                let n = usize::from(first & 0x7f);
                if rest.len() < n || rest[0] == 0 {
                    return Err(Error::InvalidEncoding);
                }
                let len = rest[..n]
                    .iter()
                    .fold(0usize, |acc, &b| acc << 8 | usize::from(b));
                if len < 0x80 {
                    return Err(Error::InvalidEncoding);
                }
                (len, &rest[n..])
            }
            // 0x80 is the indefinite form, which DER forbids.
            _ => return Err(Error::InvalidEncoding),
        };
        if rest.len() < len {
            return Err(Error::InvalidEncoding);
        }
        let (contents, rest) = rest.split_at(len);
        self.data = rest;
        Ok((*tag, contents))
    }

    /// The contents of the next TLV, which must have tag `tag`.
    fn expect(&mut self, tag: u8) -> Result<&'a [u8]> {
        match self.next()? {
            (t, contents) if t == tag => Ok(contents),
            _ => Err(Error::InvalidEncoding),
        }
    }

    /// The contents of the next TLV if it has tag `tag`.
    fn optional(&mut self, tag: u8) -> Result<Option<&'a [u8]>> {
        match self.data.first() {
            Some(&t) if t == tag => self.expect(tag).map(Some),
            _ => Ok(None),
        }
    }

    /// There must be nothing left.
    fn finish(self) -> Result<()> {
        if self.data.is_empty() {
            Ok(())
        } else {
            Err(Error::InvalidEncoding)
        }
    }
}

/// The contents of a BIT STRING with no unused bits.
fn bit_string(contents: &[u8]) -> Result<&[u8]> {
    match contents {
        [0, bits @ ..] => Ok(bits),
        _ => Err(Error::InvalidEncoding),
    }
}

/// The length of the length octets for `len` contents.
fn length_size(len: usize) -> usize {
    match len {
        0..=0x7f => 1,
        0x80..=0xff => 2,
        0x100..=0xffff => 3,
        0x1_0000..=0xff_ffff => 4,
        _ => 5,
    }
}

/// The size of a TLV with `len` bytes of contents.
fn tlv_size(len: usize) -> usize {
    1 + length_size(len) + len
}

/// Append a tag and the length octets for `len` contents.
fn push_header(out: &mut Vec<u8>, tag: u8, len: usize) {
    out.push(tag);
    let n = length_size(len);
    if n == 1 {
        out.push(len as u8);
    } else {
        out.push(0x80 | (n - 1) as u8);
        out.extend_from_slice(&(len as u32).to_be_bytes()[5 - n..]);
    }
}

/// A buffer for secret DER of exactly `capacity` bytes, so that it never
/// reallocates and leaves a copy behind.
fn secret_buffer(capacity: usize) -> Zeroizing<Vec<u8>> {
    Zeroizing::new(Vec::with_capacity(capacity))
}

/// A SubjectPublicKeyInfo with absent parameters.
pub(crate) fn encode_spki(algorithm: Algorithm, key: &[u8]) -> Vec<u8> {
    encode_spki_with(&algorithm.identifier(), key)
}

/// A SubjectPublicKeyInfo with the AlgorithmIdentifier DER `identifier`.
pub(crate) fn encode_spki_with(identifier: &[u8], key: &[u8]) -> Vec<u8> {
    let bits = 1 + key.len();
    let body = identifier.len() + tlv_size(bits);
    let mut out = Vec::with_capacity(tlv_size(body));
    push_header(&mut out, SEQUENCE, body);
    out.extend_from_slice(identifier);
    push_header(&mut out, BIT_STRING, bits);
    out.push(0);
    out.extend_from_slice(key);
    debug_assert_eq!(out.len(), out.capacity());
    out
}

/// The algorithm and raw key of a SubjectPublicKeyInfo.
pub(crate) fn decode_spki(der: &[u8]) -> Result<(Algorithm, &[u8])> {
    let (identifier, key) = split_spki(der)?;
    Ok((Algorithm::parse(identifier)?, key))
}

/// The AlgorithmIdentifier contents and raw key of a SubjectPublicKeyInfo.
pub(crate) fn split_spki(der: &[u8]) -> Result<(&[u8], &[u8])> {
    let mut outer = Reader::new(der);
    let mut spki = Reader::new(outer.expect(SEQUENCE)?);
    outer.finish()?;
    let identifier = spki.expect(SEQUENCE)?;
    let key = bit_string(spki.expect(BIT_STRING)?)?;
    spki.finish()?;
    Ok((identifier, key))
}

/// A version 1 OneAsymmetricKey (no publicKey field) around `private_key`, the
/// contents of the privateKey OCTET STRING.
pub(crate) fn encode_pkcs8(algorithm: Algorithm, private_key: &[u8]) -> Zeroizing<Vec<u8>> {
    encode_pkcs8_with(&algorithm.identifier(), private_key)
}

/// As [`encode_pkcs8`], with the AlgorithmIdentifier DER `identifier`.
pub(crate) fn encode_pkcs8_with(identifier: &[u8], private_key: &[u8]) -> Zeroizing<Vec<u8>> {
    let body = 3 + identifier.len() + tlv_size(private_key.len());
    let mut out = secret_buffer(tlv_size(body));
    push_header(&mut out, SEQUENCE, body);
    out.extend_from_slice(&[INTEGER, 1, 0]);
    out.extend_from_slice(identifier);
    push_header(&mut out, OCTET_STRING, private_key.len());
    out.extend_from_slice(private_key);
    debug_assert_eq!(out.len(), out.capacity());
    out
}

/// A parsed OneAsymmetricKey.
pub(crate) struct PrivateKeyInfo<'a> {
    pub algorithm: Algorithm,
    /// The contents of the privateKey OCTET STRING.
    pub private_key: &'a [u8],
    /// The raw public key, if the optional publicKey field is there.
    pub public_key: Option<&'a [u8]>,
}

/// Parse a OneAsymmetricKey (RFC 5958): version 1 without, or version 2 with, the
/// publicKey field. Attributes are skipped.
pub(crate) fn decode_pkcs8(der: &[u8]) -> Result<PrivateKeyInfo<'_>> {
    let (identifier, private_key, public_key) = split_pkcs8(der)?;
    Ok(PrivateKeyInfo {
        algorithm: Algorithm::parse(identifier)?,
        private_key,
        public_key,
    })
}

/// The AlgorithmIdentifier contents, privateKey contents and raw publicKey, if
/// any, of a OneAsymmetricKey.
#[allow(clippy::type_complexity)]
pub(crate) fn split_pkcs8(der: &[u8]) -> Result<(&[u8], &[u8], Option<&[u8]>)> {
    let mut outer = Reader::new(der);
    let mut info = Reader::new(outer.expect(SEQUENCE)?);
    outer.finish()?;
    let version = match info.expect(INTEGER)? {
        [0] => 1,
        [1] => 2,
        _ => return Err(Error::InvalidEncoding),
    };
    let identifier = info.expect(SEQUENCE)?;
    let private_key = info.expect(OCTET_STRING)?;
    // RFC 5958 allows attributes; none of the three RFCs uses them.
    info.optional(ATTRIBUTES)?;
    let public_key = info.optional(PUBLIC_KEY)?.map(bit_string).transpose()?;
    info.finish()?;
    // RFC 5958 §2: version 2 exactly when publicKey is present.
    if public_key.is_some() != (version == 2) {
        return Err(Error::InvalidEncoding);
    }
    Ok((identifier, private_key, public_key))
}

/// Elliptic-curve keys: SubjectPublicKeyInfo as RFC 5480 gives it, and PKCS #8
/// around the ECPrivateKey of RFC 5915, as OpenSSL writes them.
#[cfg(any(feature = "ecdsa", feature = "composite-kem"))]
pub(crate) mod ec {
    // composite-kem alone uses only the ECPrivateKey part.
    #![cfg_attr(not(feature = "ecdsa"), allow(dead_code))]
    use super::{
        bit_string, encode_pkcs8_with, encode_spki_with, push_header, secret_buffer, split_pkcs8,
        split_spki, tlv_size, Reader, BIT_STRING, INTEGER, OCTET_STRING, OID, SEQUENCE,
    };
    use crate::error::{Error, Result};
    use alloc::vec::Vec;
    use zeroize::Zeroizing;

    /// `[0] EXPLICIT ECParameters` of an ECPrivateKey.
    const PARAMETERS: u8 = 0xa0;
    /// `[1] EXPLICIT BIT STRING`, the public key of an ECPrivateKey.
    const PUBLIC: u8 = 0xa1;

    /// A named curve: the DER of its OBJECT IDENTIFIER, and its scalar size.
    pub(crate) struct Curve {
        pub oid: &'static [u8],
        pub scalar_size: usize,
    }

    /// secp384r1, `1.3.132.0.34` (RFC 5480).
    pub(crate) const P384: Curve = Curve {
        oid: &[OID, 5, 0x2b, 0x81, 0x04, 0x00, 0x22],
        scalar_size: 48,
    };

    /// `id-ecPublicKey`, `1.2.840.10045.2.1` (RFC 5480).
    const EC_PUBLIC_KEY: [u8; 9] = [OID, 7, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01];

    impl Curve {
        /// The AlgorithmIdentifier: `id-ecPublicKey` with the named curve as
        /// its parameters. RFC 5480 allows no other form in certificates, and
        /// neither does turtl.
        fn identifier(&self) -> Vec<u8> {
            let body = EC_PUBLIC_KEY.len() + self.oid.len();
            let mut out = Vec::with_capacity(tlv_size(body));
            push_header(&mut out, SEQUENCE, body);
            out.extend_from_slice(&EC_PUBLIC_KEY);
            out.extend_from_slice(self.oid);
            out
        }

        /// Whether AlgorithmIdentifier contents name this curve. Anything
        /// else (another curve, explicit parameters) is not this algorithm.
        fn check(&self, identifier: &[u8]) -> Result<()> {
            let ours = self.identifier();
            if identifier == &ours[2..] {
                Ok(())
            } else {
                Err(Error::InvalidParameterSet)
            }
        }

        /// A SubjectPublicKeyInfo around a SEC 1 point.
        pub fn encode_spki(&self, point: &[u8]) -> Vec<u8> {
            encode_spki_with(&self.identifier(), point)
        }

        /// The SEC 1 point of a SubjectPublicKeyInfo for this curve.
        pub fn decode_spki<'a>(&self, der: &'a [u8]) -> Result<&'a [u8]> {
            let (identifier, point) = split_spki(der)?;
            self.check(identifier)?;
            Ok(point)
        }

        /// A version 1 PKCS #8 key around the ECPrivateKey
        /// `{ 1, scalar, [1] point }`, the form OpenSSL writes: the curve is
        /// in the AlgorithmIdentifier only.
        pub fn encode_pkcs8(&self, scalar: &[u8], point: &[u8]) -> Zeroizing<Vec<u8>> {
            encode_pkcs8_with(
                &self.identifier(),
                &self.encode_private_key(scalar, false, Some(point)),
            )
        }

        /// The ECPrivateKey `{ 1, scalar, [0] curve, [1] point }` of RFC 5915,
        /// with the curve only if `named` and the point only if given.
        pub fn encode_private_key(
            &self,
            scalar: &[u8],
            named: bool,
            point: Option<&[u8]>,
        ) -> Zeroizing<Vec<u8>> {
            debug_assert_eq!(scalar.len(), self.scalar_size);
            let curve = if named { tlv_size(self.oid.len()) } else { 0 };
            let bits = point.map_or(0, |point| tlv_size(tlv_size(1 + point.len())));
            let body = 3 + tlv_size(scalar.len()) + curve + bits;
            let mut key = secret_buffer(tlv_size(body));
            push_header(&mut key, SEQUENCE, body);
            key.extend_from_slice(&[INTEGER, 1, 1]);
            push_header(&mut key, OCTET_STRING, scalar.len());
            key.extend_from_slice(scalar);
            if named {
                push_header(&mut key, PARAMETERS, self.oid.len());
                key.extend_from_slice(self.oid);
            }
            if let Some(point) = point {
                push_header(&mut key, PUBLIC, tlv_size(1 + point.len()));
                push_header(&mut key, BIT_STRING, 1 + point.len());
                key.push(0);
                key.extend_from_slice(point);
            }
            debug_assert_eq!(key.len(), key.capacity());
            key
        }

        /// The scalar and the SEC 1 points given with it, if any, of a PKCS #8
        /// key for this curve. The points are those of the ECPrivateKey and of
        /// the OneAsymmetricKey; the caller checks they match the scalar.
        ///
        /// The scalar must be exactly `scalar_size` bytes, as RFC 5915
        /// requires. ECParameters inside the ECPrivateKey, if there, must name
        /// the same curve.
        #[allow(clippy::type_complexity)]
        pub fn decode_pkcs8<'a>(&self, der: &'a [u8]) -> Result<(&'a [u8], [Option<&'a [u8]>; 2])> {
            let (identifier, private_key, outer_point) = split_pkcs8(der)?;
            self.check(identifier)?;
            let (scalar, _, point) = self.decode_private_key(private_key)?;
            Ok((scalar, [point, outer_point]))
        }

        /// The scalar, whether the curve is named, and the SEC 1 point, if
        /// given, of an RFC 5915 ECPrivateKey for this curve, with the checks
        /// of [`decode_pkcs8`](Self::decode_pkcs8).
        #[allow(clippy::type_complexity)]
        pub fn decode_private_key<'a>(
            &self,
            der: &'a [u8],
        ) -> Result<(&'a [u8], bool, Option<&'a [u8]>)> {
            let mut outer = Reader::new(der);
            let mut key = Reader::new(outer.expect(SEQUENCE)?);
            outer.finish()?;
            if key.expect(INTEGER)? != [1] {
                return Err(Error::InvalidEncoding);
            }
            let scalar = key.expect(OCTET_STRING)?;
            if scalar.len() != self.scalar_size {
                return Err(Error::InvalidPrivateKey);
            }
            let parameters = key.optional(PARAMETERS)?;
            if parameters.is_some_and(|p| p != self.oid) {
                return Err(Error::InvalidParameterSet);
            }
            let point = match key.optional(PUBLIC)? {
                Some(public) => {
                    let mut public = Reader::new(public);
                    let bits = bit_string(public.expect(BIT_STRING)?)?;
                    public.finish()?;
                    Some(bits)
                }
                None => None,
            };
            key.finish()?;
            Ok((scalar, parameters.is_some(), point))
        }
    }
}

/// The private key CHOICE of RFC 9881 and RFC 9935.
pub(crate) enum Choice<'a> {
    Seed(&'a [u8]),
    Expanded(&'a [u8]),
    Both { seed: &'a [u8], expanded: &'a [u8] },
}

impl<'a> Choice<'a> {
    /// Parse by tag, as the RFCs require, then check the lengths.
    pub fn decode(der: &'a [u8], seed_len: usize, expanded_len: usize) -> Result<Self> {
        let mut reader = Reader::new(der);
        let choice = match reader.next()? {
            (SEED, seed) => Choice::Seed(seed),
            (OCTET_STRING, expanded) => Choice::Expanded(expanded),
            (SEQUENCE, both) => {
                let mut both = Reader::new(both);
                let seed = both.expect(OCTET_STRING)?;
                let expanded = both.expect(OCTET_STRING)?;
                both.finish()?;
                Choice::Both { seed, expanded }
            }
            _ => return Err(Error::InvalidEncoding),
        };
        reader.finish()?;
        let lengths_ok = match choice {
            Choice::Seed(seed) => seed.len() == seed_len,
            Choice::Expanded(expanded) => expanded.len() == expanded_len,
            Choice::Both { seed, expanded } => {
                seed.len() == seed_len && expanded.len() == expanded_len
            }
        };
        if !lengths_ok {
            return Err(Error::InvalidPrivateKey);
        }
        Ok(choice)
    }

    /// The DER encoding, in memory that is wiped on drop.
    pub fn encode(&self) -> Zeroizing<Vec<u8>> {
        let mut out;
        match *self {
            Choice::Seed(seed) => {
                out = secret_buffer(tlv_size(seed.len()));
                push_header(&mut out, SEED, seed.len());
                out.extend_from_slice(seed);
            }
            Choice::Expanded(expanded) => {
                out = secret_buffer(tlv_size(expanded.len()));
                push_header(&mut out, OCTET_STRING, expanded.len());
                out.extend_from_slice(expanded);
            }
            Choice::Both { seed, expanded } => {
                let body = tlv_size(seed.len()) + tlv_size(expanded.len());
                out = secret_buffer(tlv_size(body));
                push_header(&mut out, SEQUENCE, body);
                push_header(&mut out, OCTET_STRING, seed.len());
                out.extend_from_slice(seed);
                push_header(&mut out, OCTET_STRING, expanded.len());
                out.extend_from_slice(expanded);
            }
        }
        debug_assert_eq!(out.len(), out.capacity());
        out
    }
}

/// PEM (RFC 7468) with 64-character lines and LF line endings.
fn pem_encode(label: &str, der: &[u8]) -> Zeroizing<String> {
    let chars = der.len().div_ceil(3) * 4;
    let lines = chars.div_ceil(64);
    // "-----BEGIN " label "-----\n", the body, "-----END " label "-----\n".
    let size = (17 + label.len()) + chars + lines + (15 + label.len());
    let mut out = Zeroizing::new(String::with_capacity(size));
    out.push_str("-----BEGIN ");
    out.push_str(label);
    out.push_str("-----\n");
    let mut written = 0;
    for group in der.chunks(3) {
        let mut b = [0u8; 3];
        b[..group.len()].copy_from_slice(group);
        let n = u32::from(b[0]) << 16 | u32::from(b[1]) << 8 | u32::from(b[2]);
        let mut quad = [b'='; 4];
        for (i, q) in quad.iter_mut().enumerate().take(group.len() + 1) {
            *q = base64_char((n >> (18 - 6 * i)) as u8 & 0x3f);
        }
        for q in quad {
            // Every character is ASCII; the mask says so to the compiler, so
            // that `push` does not branch on the UTF-8 length of a secret.
            out.push(char::from(q & 0x7f));
            written += 1;
            if written % 64 == 0 {
                out.push('\n');
            }
        }
    }
    if written % 64 != 0 {
        out.push('\n');
    }
    out.push_str("-----END ");
    out.push_str(label);
    out.push_str("-----\n");
    debug_assert_eq!(out.len(), size);
    out
}

/// The DER inside a PEM document with label `label`, wiped on drop.
///
/// The body must be wrapped as RFC 7468 §2 says: lines of 64 characters, the
/// last one possibly shorter, with LF or CRLF line endings throughout, and at
/// most one line break after the END line. So the
/// line breaks are found by position, and no character of the body decides a
/// branch: whether the document is valid, and how much padding it has (which
/// follows from the length of the DER), are the only things made public.
fn pem_decode(label: &str, pem: &str) -> Result<Zeroizing<Vec<u8>>> {
    // One line break may follow the END line, and nothing else.
    let pem = pem.as_bytes();
    let pem = pem
        .strip_suffix(b"\r\n")
        .or_else(|| pem.strip_suffix(b"\n"))
        .unwrap_or(pem);
    let mut begin = Vec::with_capacity(16 + label.len());
    begin.extend_from_slice(b"-----BEGIN ");
    begin.extend_from_slice(label.as_bytes());
    begin.extend_from_slice(b"-----");
    let mut end = Vec::with_capacity(14 + label.len());
    end.extend_from_slice(b"-----END ");
    end.extend_from_slice(label.as_bytes());
    end.extend_from_slice(b"-----");
    let rest = pem
        .strip_prefix(begin.as_slice())
        .ok_or(Error::InvalidEncoding)?;
    let newline: &[u8] = match rest {
        [b'\r', b'\n', ..] => b"\r\n",
        [b'\n', ..] => b"\n",
        _ => return Err(Error::InvalidEncoding),
    };
    let body = rest[newline.len()..]
        .strip_suffix(end.as_slice())
        .and_then(|b| b.strip_suffix(newline))
        .ok_or(Error::InvalidEncoding)?;

    // Lines of 64 characters, each followed by a line ending, then the last.
    let line = 64 + newline.len();
    let full = body.len() / line;
    let last = body.len() % line;
    if last == 0 || last > 64 {
        return Err(Error::InvalidEncoding);
    }
    let chars = 64 * full + last;
    if !chars.is_multiple_of(4) {
        return Err(Error::InvalidEncoding);
    }
    let mut text = Zeroizing::new(Vec::with_capacity(chars));
    for i in 0..full {
        let at = i * line;
        if &body[at + 64..at + line] != newline {
            return Err(Error::InvalidEncoding);
        }
        text.extend_from_slice(&body[at..at + 64]);
    }
    text.extend_from_slice(&body[full * line..]);

    crate::common::base64::decode(&text).ok_or(Error::InvalidEncoding)
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::{format, vec};

    #[test]
    fn pem_round_trip() {
        for len in 0..200 {
            let der: Vec<u8> = (0..len).map(|i| (i * 7 + 3) as u8).collect();
            let pem = pem_encode("PUBLIC KEY", &der);
            if len > 0 {
                assert_eq!(*pem_decode("PUBLIC KEY", &pem).unwrap(), der, "{len}");
                let crlf = pem.replace('\n', "\r\n");
                assert_eq!(*pem_decode("PUBLIC KEY", &crlf).unwrap(), der, "{len}");
                assert!(pem_decode("PRIVATE KEY", &pem).is_err());
            }
        }
    }

    #[test]
    fn pem_rejects_non_canonical_base64() {
        // "AQ==" is 0x01; "AR==" has non-zero spare bits.
        let pem =
            |body: &str| format!("-----BEGIN PUBLIC KEY-----\n{body}\n-----END PUBLIC KEY-----\n");
        assert_eq!(*pem_decode("PUBLIC KEY", &pem("AQ==")).unwrap(), [1]);
        for body in [
            "AR==", "AQ=", "AQ", "A===", "AQ=A", "AQ==AQ==", "A Q==", "AQ*=", "",
        ] {
            assert!(pem_decode("PUBLIC KEY", &pem(body)).is_err(), "{body}");
        }
    }

    #[test]
    fn lengths_are_minimal() {
        for len in [0, 1, 0x7f, 0x80, 0xff, 0x100, 0xffff, 0x1_0000] {
            let mut der = Vec::new();
            push_header(&mut der, OCTET_STRING, len);
            assert_eq!(der.len(), 1 + length_size(len));
            der.resize(der.len() + len, 0);
            let mut r = Reader::new(&der);
            assert_eq!(r.expect(OCTET_STRING).unwrap().len(), len);
            r.finish().unwrap();
        }
        // Long form for a short length, a leading zero, indefinite, truncated.
        for bad in [
            &[4, 0x81, 0x05, 0, 0, 0, 0, 0][..],
            &[4, 0x82, 0, 0x80],
            &[4, 0x80, 0, 0],
            &[4, 2, 0],
        ] {
            assert!(Reader::new(bad).next().is_err(), "{bad:02x?}");
        }
        // A leading zero in a long-form length, with all the contents there.
        let mut padded = vec![4, 0x82, 0, 0x80];
        padded.resize(4 + 0x80, 0);
        assert!(Reader::new(&padded).next().is_err());
    }

    #[test]
    fn choice_rejects_trailing_data() {
        let both = Choice::Both {
            seed: &[1, 2],
            expanded: &[3, 4, 5],
        }
        .encode();
        assert!(Choice::decode(&both, 2, 3).is_ok());
        // A third element inside the SEQUENCE, with the length fixed up.
        let mut extra = both.to_vec();
        extra[1] += 2;
        extra.extend_from_slice(&[OCTET_STRING, 0]);
        assert!(Choice::decode(&extra, 2, 3).is_err());
        // And trailing data after it.
        let mut after = both.to_vec();
        after.push(0);
        assert!(Choice::decode(&after, 2, 3).is_err());
    }

    #[test]
    fn pem_line_breaks_are_checked() {
        let der = [7u8; 100];
        let pem = pem_encode("PUBLIC KEY", &der);
        let crlf = pem.replace('\n', "\r\n");
        // The break after the first body line, swapped for another character
        // of the same length, so only the break check can reject it.
        let at = "-----BEGIN PUBLIC KEY-----\n".len() + 64;
        let mut bad = pem.as_bytes().to_vec();
        assert_eq!(bad[at], b'\n');
        bad[at] = b'A';
        let bad = String::from_utf8(bad).unwrap();
        assert!(pem_decode("PUBLIC KEY", &bad).is_err());
        let at = "-----BEGIN PUBLIC KEY-----\r\n".len() + 64;
        let mut bad = crlf.as_bytes().to_vec();
        assert_eq!(&bad[at..at + 2], b"\r\n");
        bad[at] = b'\n';
        let bad = String::from_utf8(bad).unwrap();
        assert!(pem_decode("PUBLIC KEY", &bad).is_err());
    }
}
