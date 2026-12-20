//! Shared code for the PKCS #8 and SubjectPublicKeyInfo encodings of RFC 9881
//! (ML-DSA), RFC 9909 (SLH-DSA) and RFC 9935 (ML-KEM).
//!
//! All three RFCs leave the `parameters` of the AlgorithmIdentifier absent and
//! put the raw public key in the BIT STRING. They differ in the private key:
//! ML-KEM and ML-DSA wrap it in a CHOICE of seed, expanded key or both, while
//! SLH-DSA puts the raw key in the OCTET STRING.

use alloc::vec::Vec;
use pkcs8::der::asn1::{AnyRef, BitStringRef, OctetStringRef};
use pkcs8::der::{Decode, Encode, Reader, SliceReader, Tag, TagNumber, Tagged};
use pkcs8::spki::{AlgorithmIdentifierRef, SubjectPublicKeyInfoRef};
use pkcs8::{Document, ObjectIdentifier, PrivateKeyInfoRef, SecretDocument};
use zeroize::Zeroizing;

/// The error for a malformed or inconsistent private key.
pub(crate) const MALFORMED: pkcs8::Error = pkcs8::Error::KeyMalformed(pkcs8::KeyError::Invalid);

/// The error for a key whose OID belongs to another algorithm.
pub(crate) fn unknown_oid(oid: ObjectIdentifier) -> pkcs8::spki::Error {
    pkcs8::spki::Error::OidUnknown { oid }
}

/// The RFCs require the parameters to be absent.
fn parameters_absent(algorithm: &AlgorithmIdentifierRef<'_>) -> bool {
    algorithm.parameters.is_none()
}

/// A SubjectPublicKeyInfo with absent parameters.
pub(crate) fn encode_spki(oid: ObjectIdentifier, key: &[u8]) -> pkcs8::spki::Result<Document> {
    let spki = SubjectPublicKeyInfoRef {
        algorithm: AlgorithmIdentifierRef {
            oid,
            parameters: None,
        },
        subject_public_key: BitStringRef::from_bytes(key)?,
    };
    Ok(Document::encode_msg(&spki)?)
}

/// The raw key of a SubjectPublicKeyInfo, after checking the parameters.
pub(crate) fn spki_key<'a>(spki: &SubjectPublicKeyInfoRef<'a>) -> pkcs8::spki::Result<&'a [u8]> {
    if !parameters_absent(&spki.algorithm) {
        return Err(pkcs8::spki::Error::KeyMalformed);
    }
    spki.subject_public_key
        .as_bytes()
        .ok_or(pkcs8::spki::Error::KeyMalformed)
}

/// The contents of the privateKey OCTET STRING and the raw public key, if
/// the optional publicKey field is there.
pub(crate) fn pkcs8_keys<'a>(
    info: &PrivateKeyInfoRef<'a>,
) -> pkcs8::Result<(&'a [u8], Option<&'a [u8]>)> {
    if !parameters_absent(&info.algorithm) {
        return Err(MALFORMED);
    }
    let public_key = match info.public_key {
        Some(bits) => Some(bits.as_bytes().ok_or(MALFORMED)?),
        None => None,
    };
    Ok((info.private_key.as_bytes(), public_key))
}

/// A version 1 OneAsymmetricKey (no publicKey field) around `private_key`,
/// the contents of the privateKey OCTET STRING.
pub(crate) fn encode_pkcs8(
    oid: ObjectIdentifier,
    private_key: &[u8],
) -> pkcs8::Result<SecretDocument> {
    let info = PrivateKeyInfoRef::new(
        AlgorithmIdentifierRef {
            oid,
            parameters: None,
        },
        OctetStringRef::new(private_key)?,
    );
    Ok(SecretDocument::encode_msg(&info)?)
}

/// The private key CHOICE of RFC 9881 and RFC 9935.
pub(crate) enum Choice<'a> {
    Seed(&'a [u8]),
    Expanded(&'a [u8]),
    Both { seed: &'a [u8], expanded: &'a [u8] },
}

const SEED_TAG: Tag = Tag::ContextSpecific {
    constructed: false,
    number: TagNumber(0),
};

impl<'a> Choice<'a> {
    /// Parse by tag, as the RFCs require, then check the lengths.
    pub fn decode(der: &'a [u8], seed_len: usize, expanded_len: usize) -> pkcs8::Result<Self> {
        let any = AnyRef::from_der(der)?;
        let choice = match any.tag() {
            SEED_TAG => Choice::Seed(any.value()),
            Tag::OctetString => Choice::Expanded(any.value()),
            Tag::Sequence => {
                let mut reader = SliceReader::new(any.value())?;
                let seed = <&OctetStringRef>::decode(&mut reader)?.as_bytes();
                let expanded = <&OctetStringRef>::decode(&mut reader)?.as_bytes();
                reader.finish()?;
                Choice::Both { seed, expanded }
            }
            _ => return Err(MALFORMED),
        };
        let lengths_ok = match choice {
            Choice::Seed(seed) => seed.len() == seed_len,
            Choice::Expanded(expanded) => expanded.len() == expanded_len,
            Choice::Both { seed, expanded } => {
                seed.len() == seed_len && expanded.len() == expanded_len
            }
        };
        if !lengths_ok {
            return Err(MALFORMED);
        }
        Ok(choice)
    }

    /// The DER encoding, in memory that is wiped on drop.
    pub fn encode(&self) -> pkcs8::Result<Zeroizing<Vec<u8>>> {
        let mut out = Zeroizing::new(Vec::new());
        match *self {
            Choice::Seed(seed) => push(&mut out, &AnyRef::new(SEED_TAG, seed)?)?,
            Choice::Expanded(expanded) => push(&mut out, &OctetStringRef::new(expanded)?)?,
            Choice::Both { seed, expanded } => {
                let mut inner = Zeroizing::new(Vec::new());
                push(&mut inner, &OctetStringRef::new(seed)?)?;
                push(&mut inner, &OctetStringRef::new(expanded)?)?;
                push(&mut out, &AnyRef::new(Tag::Sequence, &inner)?)?;
            }
        }
        Ok(out)
    }
}

/// Append the encoding of `value` to `out`, reserving the exact space first so
/// that no reallocation leaves a copy behind.
fn push(out: &mut Zeroizing<Vec<u8>>, value: &impl Encode) -> pkcs8::Result<()> {
    let len = usize::try_from(value.encoded_len()?)?;
    let mut buf = Zeroizing::new(Vec::with_capacity(out.len() + len));
    buf.extend_from_slice(out);
    value.encode_to_vec(&mut buf)?;
    *out = buf;
    Ok(())
}
