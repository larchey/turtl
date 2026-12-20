//! SLH-DSA keys in PKCS #8 and SubjectPublicKeyInfo, as RFC 9909 defines
//! them: the raw keys, with no inner ASN.1.

use super::{KeyPair, ParameterSet, PrivateKey, PublicKey};
use crate::encoding::{encode_pkcs8, encode_spki, pkcs8_keys, spki_key, unknown_oid, MALFORMED};
use pkcs8::spki::{self, EncodePublicKey, SubjectPublicKeyInfoRef};
use pkcs8::{Document, EncodePrivateKey, ObjectIdentifier, PrivateKeyInfoRef, SecretDocument};

const ALL: [ParameterSet; 12] = [
    ParameterSet::SlhDsaSha2_128s,
    ParameterSet::SlhDsaSha2_128f,
    ParameterSet::SlhDsaSha2_192s,
    ParameterSet::SlhDsaSha2_192f,
    ParameterSet::SlhDsaSha2_256s,
    ParameterSet::SlhDsaSha2_256f,
    ParameterSet::SlhDsaShake128s,
    ParameterSet::SlhDsaShake128f,
    ParameterSet::SlhDsaShake192s,
    ParameterSet::SlhDsaShake192f,
    ParameterSet::SlhDsaShake256s,
    ParameterSet::SlhDsaShake256f,
];

impl ParameterSet {
    /// The algorithm identifier of RFC 9909, `id-slh-dsa-*`. Keys use these
    /// identifiers whether they sign pure or pre-hashed messages.
    pub const fn oid(&self) -> ObjectIdentifier {
        match self {
            Self::SlhDsaSha2_128s => ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.3.20"),
            Self::SlhDsaSha2_128f => ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.3.21"),
            Self::SlhDsaSha2_192s => ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.3.22"),
            Self::SlhDsaSha2_192f => ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.3.23"),
            Self::SlhDsaSha2_256s => ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.3.24"),
            Self::SlhDsaSha2_256f => ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.3.25"),
            Self::SlhDsaShake128s => ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.3.26"),
            Self::SlhDsaShake128f => ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.3.27"),
            Self::SlhDsaShake192s => ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.3.28"),
            Self::SlhDsaShake192f => ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.3.29"),
            Self::SlhDsaShake256s => ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.3.30"),
            Self::SlhDsaShake256f => ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.3.31"),
        }
    }

    /// The parameter set for an RFC 9909 key algorithm identifier.
    pub fn from_oid(oid: ObjectIdentifier) -> Option<Self> {
        ALL.into_iter().find(|ps| ps.oid() == oid)
    }
}

impl EncodePublicKey for PublicKey {
    fn to_public_key_der(&self) -> spki::Result<Document> {
        encode_spki(self.parameter_set.oid(), &self.bytes)
    }
}

impl TryFrom<SubjectPublicKeyInfoRef<'_>> for PublicKey {
    type Error = spki::Error;

    fn try_from(spki: SubjectPublicKeyInfoRef<'_>) -> spki::Result<Self> {
        let oid = spki.algorithm.oid;
        let ps = ParameterSet::from_oid(oid).ok_or_else(|| unknown_oid(oid))?;
        PublicKey::new(spki_key(&spki)?.to_vec(), ps).map_err(|_| spki::Error::KeyMalformed)
    }
}

impl EncodePrivateKey for PrivateKey {
    fn to_pkcs8_der(&self) -> pkcs8::Result<SecretDocument> {
        encode_pkcs8(self.parameter_set.oid(), &self.bytes)
    }
}

/// Computes PK.root again from SK.seed and PK.seed, which takes as long as
/// key generation, and rejects a key whose stored root differs. A publicKey
/// field, if present, must match.
impl TryFrom<PrivateKeyInfoRef<'_>> for KeyPair {
    type Error = pkcs8::Error;

    fn try_from(info: PrivateKeyInfoRef<'_>) -> pkcs8::Result<Self> {
        let oid = info.algorithm.oid;
        let ps = ParameterSet::from_oid(oid).ok_or_else(|| unknown_oid(oid))?;
        let (private_key, public_key) = pkcs8_keys(&info)?;
        let malformed = |_| MALFORMED;
        let private = PrivateKey::new(private_key.to_vec(), ps).map_err(malformed)?;
        let public = private.public_key().map_err(malformed)?;
        if public_key.is_some_and(|pk| pk != public.as_bytes()) {
            return Err(MALFORMED);
        }
        KeyPair::from_keys(public, private).map_err(malformed)
    }
}

/// As for [`KeyPair`], keeping only the private key.
impl TryFrom<PrivateKeyInfoRef<'_>> for PrivateKey {
    type Error = pkcs8::Error;

    fn try_from(info: PrivateKeyInfoRef<'_>) -> pkcs8::Result<Self> {
        Ok(KeyPair::try_from(info)?.private_key())
    }
}
