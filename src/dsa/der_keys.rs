//! ML-DSA keys in PKCS #8 and SubjectPublicKeyInfo, as RFC 9881 defines them.

use super::{internal, KeyPair, ParameterSet, PrivateKey, PublicKey};
use crate::error::{Error, Result};
use crate::pkcs8::{
    decode_pkcs8, decode_spki, encode_pkcs8, encode_spki, Algorithm, Choice, DecodePrivateKey,
    DecodePublicKey, EncodePrivateKey, EncodePublicKey,
};
use crate::security::constant_time::ct_eq;
use crate::security::declassify::declassify;
use alloc::vec::Vec;
use zeroize::Zeroizing;

const SEED_SIZE: usize = 32;
const ALL: [ParameterSet; 3] = [
    ParameterSet::MlDsa44,
    ParameterSet::MlDsa65,
    ParameterSet::MlDsa87,
];

impl ParameterSet {
    /// The algorithm identifier of RFC 9881, `id-ml-dsa-*`, in dotted form.
    pub const fn oid(&self) -> &'static str {
        match self {
            ParameterSet::MlDsa44 => "2.16.840.1.101.3.4.3.17",
            ParameterSet::MlDsa65 => "2.16.840.1.101.3.4.3.18",
            ParameterSet::MlDsa87 => "2.16.840.1.101.3.4.3.19",
        }
    }

    /// The parameter set for an RFC 9881 algorithm identifier in dotted form.
    pub fn from_oid(oid: &str) -> Option<Self> {
        ALL.into_iter().find(|ps| ps.oid() == oid)
    }

    const fn algorithm(&self) -> Algorithm {
        let number = match self {
            ParameterSet::MlDsa44 => 17,
            ParameterSet::MlDsa65 => 18,
            ParameterSet::MlDsa87 => 19,
        };
        Algorithm { family: 3, number }
    }

    fn from_algorithm(algorithm: Algorithm) -> Result<Self> {
        ALL.into_iter()
            .find(|ps| ps.algorithm() == algorithm)
            .ok_or(Error::InvalidParameterSet)
    }
}

impl EncodePublicKey for PublicKey {
    fn to_public_key_der(&self) -> Vec<u8> {
        encode_spki(self.parameter_set().algorithm(), self.as_bytes())
    }
}

/// Also checks the key as [`PublicKey::new`] does.
impl DecodePublicKey for PublicKey {
    fn from_public_key_der(der: &[u8]) -> Result<Self> {
        let (algorithm, key) = decode_spki(der)?;
        PublicKey::new(key.to_vec(), ParameterSet::from_algorithm(algorithm)?)
    }
}

/// The expandedKey form. turtl keys do not keep their seed: to write the
/// seed form that RFC 9881 recommends, keep the seed and use
/// [`encode_seed_pkcs8`].
impl EncodePrivateKey for PrivateKey {
    fn to_pkcs8_der(&self) -> Zeroizing<Vec<u8>> {
        let choice = Choice::Expanded(self.as_bytes()).encode();
        encode_pkcs8(self.parameter_set().algorithm(), &choice)
    }
}

/// The seed form of RFC 9881 in DER, for the key that [`KeyPair::from_seed`]
/// makes from the same seed. For PEM, pass it to
/// [`private_key_pem`](crate::pkcs8::private_key_pem).
pub fn encode_seed_pkcs8(seed: &[u8; 32], parameter_set: ParameterSet) -> Zeroizing<Vec<u8>> {
    let choice = Choice::Seed(seed).encode();
    encode_pkcs8(parameter_set.algorithm(), &choice)
}

/// Reads all three forms and checks them:
///
/// - a seed is expanded with `ML-DSA.KeyGen_internal`;
/// - an expanded key must have s1 and s2 in range, and its tr and t0 must
///   agree with the public key its ρ, s1 and s2 give;
/// - with both, the expanded key must equal the one the seed gives;
/// - a publicKey field, if present, must match.
impl DecodePrivateKey for KeyPair {
    fn from_pkcs8_der(der: &[u8]) -> Result<Self> {
        let info = decode_pkcs8(der)?;
        let ps = ParameterSet::from_algorithm(info.algorithm)?;
        let invalid = |_| Error::InvalidPrivateKey;
        // Choice::decode has checked the seed's length.
        let from_seed = |seed: &[u8]| {
            let seed = seed.try_into().map_err(|_| Error::InvalidPrivateKey)?;
            KeyPair::from_seed(seed, ps).map_err(invalid)
        };
        let pair = match Choice::decode(info.private_key, SEED_SIZE, ps.private_key_size())? {
            Choice::Seed(seed) => from_seed(seed)?,
            Choice::Expanded(expanded) => {
                let private = PrivateKey::new(expanded.to_vec(), ps).map_err(invalid)?;
                let public = internal::public_key_of(&private).map_err(invalid)?;
                let public = PublicKey::new(public, ps).map_err(invalid)?;
                KeyPair::from_matching_keys(public, private)
            }
            Choice::Both { seed, expanded } => {
                let pair = from_seed(seed)?;
                // The outcome is public: the error says it.
                if !declassify(ct_eq(pair.private_key().as_bytes(), expanded)) {
                    return Err(Error::InvalidPrivateKey);
                }
                pair
            }
        };
        if info
            .public_key
            .is_some_and(|pk| pk != pair.public_key().as_bytes())
        {
            return Err(Error::InvalidPrivateKey);
        }
        Ok(pair)
    }
}

/// As for [`KeyPair`], keeping only the private key.
impl DecodePrivateKey for PrivateKey {
    fn from_pkcs8_der(der: &[u8]) -> Result<Self> {
        Ok(KeyPair::from_pkcs8_der(der)?.private_key())
    }
}
