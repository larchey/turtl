//! ML-KEM keys in PKCS #8 and SubjectPublicKeyInfo, as RFC 9935 defines them.

use super::{KeyPair, ParameterSet, PrivateKey, PublicKey};
use crate::error::{Error, Result};
use crate::pkcs8::{
    decode_pkcs8, decode_spki, encode_pkcs8, encode_spki, Algorithm, Choice, DecodePrivateKey,
    DecodePublicKey, EncodePrivateKey, EncodePublicKey,
};
use crate::security::constant_time::ct_eq;
use crate::security::declassify::declassify;
use alloc::vec::Vec;
use zeroize::Zeroizing;

const SEED_SIZE: usize = 64;
const ALL: [ParameterSet; 3] = [
    ParameterSet::MlKem512,
    ParameterSet::MlKem768,
    ParameterSet::MlKem1024,
];

impl ParameterSet {
    /// The algorithm identifier of RFC 9935, `id-alg-ml-kem-*`, in dotted
    /// form.
    pub const fn oid(&self) -> &'static str {
        match self {
            ParameterSet::MlKem512 => "2.16.840.1.101.3.4.4.1",
            ParameterSet::MlKem768 => "2.16.840.1.101.3.4.4.2",
            ParameterSet::MlKem1024 => "2.16.840.1.101.3.4.4.3",
        }
    }

    /// The parameter set for an RFC 9935 algorithm identifier in dotted form.
    pub fn from_oid(oid: &str) -> Option<Self> {
        ALL.into_iter().find(|ps| ps.oid() == oid)
    }

    const fn algorithm(&self) -> Algorithm {
        let number = match self {
            ParameterSet::MlKem512 => 1,
            ParameterSet::MlKem768 => 2,
            ParameterSet::MlKem1024 => 3,
        };
        Algorithm { family: 4, number }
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

/// Also checks the key as [`PublicKey::new`] does.
impl DecodePublicKey for PublicKey {
    fn from_public_key_der(der: &[u8]) -> Result<Self> {
        let (algorithm, key) = decode_spki(der)?;
        PublicKey::new(key.to_vec(), ParameterSet::from_algorithm(algorithm)?)
    }
}

/// The expandedKey form. turtl keys do not keep their seed: to write the
/// seed form that RFC 9935 recommends, keep the seed and use
/// [`encode_seed_pkcs8`].
impl EncodePrivateKey for PrivateKey {
    fn to_pkcs8_der(&self) -> Zeroizing<Vec<u8>> {
        let choice = Choice::Expanded(&self.bytes).encode();
        encode_pkcs8(self.parameter_set.algorithm(), &choice)
    }
}

/// The seed form of RFC 9935, `d || z`, in DER, for the key that
/// [`KeyPair::from_seeds`] makes from the same seeds. For PEM, pass it to
/// [`private_key_pem`](crate::pkcs8::private_key_pem).
pub fn encode_seed_pkcs8(
    d: &[u8; 32],
    z: &[u8; 32],
    parameter_set: ParameterSet,
) -> Zeroizing<Vec<u8>> {
    let mut seed = Zeroizing::new([0u8; SEED_SIZE]);
    seed[..32].copy_from_slice(d);
    seed[32..].copy_from_slice(z);
    let choice = Choice::Seed(seed.as_slice()).encode();
    encode_pkcs8(parameter_set.algorithm(), &choice)
}

/// Reads all three forms and checks them:
///
/// - a seed is expanded with `ML-KEM.KeyGen_internal`;
/// - an expanded key must pass the FIPS 203 §7.3 checks and a pairwise
///   encapsulation test, which catches a damaged secret vector;
/// - with both, the expanded key must equal the one the seed gives;
/// - a publicKey field, if present, must match.
impl DecodePrivateKey for KeyPair {
    fn from_pkcs8_der(der: &[u8]) -> Result<Self> {
        let info = decode_pkcs8(der)?;
        let ps = ParameterSet::from_algorithm(info.algorithm)?;
        let invalid = |_| Error::InvalidPrivateKey;
        let from_seed = |seed: &[u8]| {
            let d: &[u8; 32] = seed[..32].try_into().expect("64-byte seed");
            let z: &[u8; 32] = seed[32..].try_into().expect("64-byte seed");
            KeyPair::from_seeds(d, z, ps).map_err(invalid)
        };
        let pair = match Choice::decode(info.private_key, SEED_SIZE, ps.private_key_size())? {
            Choice::Seed(seed) => from_seed(seed)?,
            Choice::Expanded(expanded) => {
                let private = PrivateKey::new(expanded.to_vec(), ps).map_err(invalid)?;
                let public = private.extract_public_key().map_err(invalid)?;
                KeyPair::from_keys(public, private).map_err(invalid)?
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
