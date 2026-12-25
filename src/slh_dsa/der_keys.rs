//! SLH-DSA keys in PKCS #8 and SubjectPublicKeyInfo, as RFC 9909 defines
//! them: the raw keys, with no CHOICE.

use super::{KeyPair, ParameterSet, PrivateKey, PublicKey};
use crate::error::{Error, Result};
use crate::pkcs8::{
    decode_pkcs8, decode_spki, encode_pkcs8, encode_spki, Algorithm, DecodePrivateKey,
    DecodePublicKey, EncodePrivateKey, EncodePublicKey,
};
use alloc::vec::Vec;
use zeroize::Zeroizing;

/// In the order of their algorithm identifiers, 20 to 31.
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
    /// The algorithm identifier of RFC 9909, `id-slh-dsa-*`, in dotted form.
    /// Keys use these identifiers whether they sign pure or pre-hashed
    /// messages.
    pub const fn oid(&self) -> &'static str {
        match self {
            Self::SlhDsaSha2_128s => "2.16.840.1.101.3.4.3.20",
            Self::SlhDsaSha2_128f => "2.16.840.1.101.3.4.3.21",
            Self::SlhDsaSha2_192s => "2.16.840.1.101.3.4.3.22",
            Self::SlhDsaSha2_192f => "2.16.840.1.101.3.4.3.23",
            Self::SlhDsaSha2_256s => "2.16.840.1.101.3.4.3.24",
            Self::SlhDsaSha2_256f => "2.16.840.1.101.3.4.3.25",
            Self::SlhDsaShake128s => "2.16.840.1.101.3.4.3.26",
            Self::SlhDsaShake128f => "2.16.840.1.101.3.4.3.27",
            Self::SlhDsaShake192s => "2.16.840.1.101.3.4.3.28",
            Self::SlhDsaShake192f => "2.16.840.1.101.3.4.3.29",
            Self::SlhDsaShake256s => "2.16.840.1.101.3.4.3.30",
            Self::SlhDsaShake256f => "2.16.840.1.101.3.4.3.31",
        }
    }

    /// The parameter set for an RFC 9909 key algorithm identifier in dotted
    /// form.
    pub fn from_oid(oid: &str) -> Option<Self> {
        ALL.into_iter().find(|ps| ps.oid() == oid)
    }

    fn algorithm(&self) -> Algorithm {
        let index = ALL.iter().position(|ps| ps == self).expect("listed");
        Algorithm {
            family: 3,
            number: 20 + index as u8,
        }
    }

    fn from_algorithm(algorithm: Algorithm) -> Result<Self> {
        ALL.into_iter()
            .find(|ps| ps.algorithm() == algorithm)
            .ok_or(Error::InvalidParameterSet)
    }
}

impl EncodePublicKey for PublicKey {
    fn to_public_key_der(&self) -> Vec<u8> {
        encode_spki(self.parameter_set.algorithm(), &self.bytes)
    }
}

/// Checks the length, as [`PublicKey::new`] does.
impl DecodePublicKey for PublicKey {
    fn from_public_key_der(der: &[u8]) -> Result<Self> {
        let (algorithm, key) = decode_spki(der)?;
        PublicKey::new(key.to_vec(), ParameterSet::from_algorithm(algorithm)?)
    }
}

impl EncodePrivateKey for PrivateKey {
    fn to_pkcs8_der(&self) -> Zeroizing<Vec<u8>> {
        encode_pkcs8(self.parameter_set.algorithm(), &self.bytes)
    }
}

/// Computes PK.root again from SK.seed and PK.seed, which takes as long as
/// key generation, and rejects a key whose stored root differs. A publicKey
/// field, if present, must match.
impl DecodePrivateKey for KeyPair {
    fn from_pkcs8_der(der: &[u8]) -> Result<Self> {
        let info = decode_pkcs8(der)?;
        let ps = ParameterSet::from_algorithm(info.algorithm)?;
        let invalid = |_| Error::InvalidPrivateKey;
        let private = PrivateKey::new(info.private_key.to_vec(), ps).map_err(invalid)?;
        let public = private.public_key().map_err(invalid)?;
        if info.public_key.is_some_and(|pk| pk != public.as_bytes()) {
            return Err(Error::InvalidPrivateKey);
        }
        KeyPair::from_keys(public, private).map_err(invalid)
    }
}

/// As for [`KeyPair`], keeping only the private key.
impl DecodePrivateKey for PrivateKey {
    fn from_pkcs8_der(der: &[u8]) -> Result<Self> {
        Ok(KeyPair::from_pkcs8_der(der)?.private_key())
    }
}
