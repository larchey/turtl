//! ML-KEM keys in PKCS #8 and SubjectPublicKeyInfo, as RFC 9935 defines them.

use super::{KeyPair, ParameterSet, PrivateKey, PublicKey};
use crate::encoding::{
    encode_pkcs8, encode_spki, pkcs8_keys, spki_key, unknown_oid, Choice, MALFORMED,
};
use crate::security::constant_time::ct_eq;
use crate::security::declassify::declassify;
use pkcs8::spki::{self, EncodePublicKey, SubjectPublicKeyInfoRef};
use pkcs8::{Document, EncodePrivateKey, ObjectIdentifier, PrivateKeyInfoRef, SecretDocument};
use zeroize::Zeroizing;

const SEED_SIZE: usize = 64;

impl ParameterSet {
    /// The algorithm identifier of RFC 9935, `id-alg-ml-kem-*`.
    pub const fn oid(&self) -> ObjectIdentifier {
        match self {
            ParameterSet::MlKem512 => ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.4.1"),
            ParameterSet::MlKem768 => ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.4.2"),
            ParameterSet::MlKem1024 => ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.4.3"),
        }
    }

    /// The parameter set for an RFC 9935 algorithm identifier.
    pub fn from_oid(oid: ObjectIdentifier) -> Option<Self> {
        [Self::MlKem512, Self::MlKem768, Self::MlKem1024]
            .into_iter()
            .find(|ps| ps.oid() == oid)
    }
}

impl EncodePublicKey for PublicKey {
    fn to_public_key_der(&self) -> spki::Result<Document> {
        encode_spki(self.parameter_set.oid(), &self.bytes)
    }
}

/// Also checks the key as [`PublicKey::new`] does.
impl TryFrom<SubjectPublicKeyInfoRef<'_>> for PublicKey {
    type Error = spki::Error;

    fn try_from(spki: SubjectPublicKeyInfoRef<'_>) -> spki::Result<Self> {
        let oid = spki.algorithm.oid;
        let ps = ParameterSet::from_oid(oid).ok_or_else(|| unknown_oid(oid))?;
        PublicKey::new(spki_key(&spki)?.to_vec(), ps).map_err(|_| spki::Error::KeyMalformed)
    }
}

/// The expandedKey form. turtl keys do not keep their seed: to write the
/// seed form that RFC 9935 recommends, keep the seed and use
/// [`encode_seed_pkcs8`].
impl EncodePrivateKey for PrivateKey {
    fn to_pkcs8_der(&self) -> pkcs8::Result<SecretDocument> {
        let choice = Choice::Expanded(&self.bytes).encode()?;
        encode_pkcs8(self.parameter_set.oid(), &choice)
    }
}

/// The seed form of RFC 9935, `d || z`, for the key that
/// [`KeyPair::from_seeds`] makes from the same seeds.
pub fn encode_seed_pkcs8(
    d: &[u8; 32],
    z: &[u8; 32],
    parameter_set: ParameterSet,
) -> pkcs8::Result<SecretDocument> {
    let mut seed = Zeroizing::new([0u8; SEED_SIZE]);
    seed[..32].copy_from_slice(d);
    seed[32..].copy_from_slice(z);
    let choice = Choice::Seed(seed.as_slice()).encode()?;
    encode_pkcs8(parameter_set.oid(), &choice)
}

/// Reads all three forms and checks them:
///
/// - a seed is expanded with `ML-KEM.KeyGen_internal`;
/// - an expanded key must pass the FIPS 203 §7.3 checks and a pairwise
///   encapsulation test, which catches a damaged secret vector;
/// - with both, the expanded key must equal the one the seed gives;
/// - a publicKey field, if present, must match.
impl TryFrom<PrivateKeyInfoRef<'_>> for KeyPair {
    type Error = pkcs8::Error;

    fn try_from(info: PrivateKeyInfoRef<'_>) -> pkcs8::Result<Self> {
        let oid = info.algorithm.oid;
        let ps = ParameterSet::from_oid(oid).ok_or_else(|| unknown_oid(oid))?;
        let (private_key, public_key) = pkcs8_keys(&info)?;
        let malformed = |_| MALFORMED;
        let from_seed = |seed: &[u8]| {
            let d: &[u8; 32] = seed[..32].try_into().expect("64-byte seed");
            let z: &[u8; 32] = seed[32..].try_into().expect("64-byte seed");
            KeyPair::from_seeds(d, z, ps).map_err(malformed)
        };
        let pair = match Choice::decode(private_key, SEED_SIZE, ps.private_key_size())? {
            Choice::Seed(seed) => from_seed(seed)?,
            Choice::Expanded(expanded) => {
                let private = PrivateKey::new(expanded.to_vec(), ps).map_err(malformed)?;
                let public = private.extract_public_key().map_err(malformed)?;
                KeyPair::from_keys(public, private).map_err(malformed)?
            }
            Choice::Both { seed, expanded } => {
                let pair = from_seed(seed)?;
                // The outcome is public: the error says it.
                if !declassify(ct_eq(pair.private_key().as_bytes(), expanded)) {
                    return Err(MALFORMED);
                }
                pair
            }
        };
        if public_key.is_some_and(|pk| pk != pair.public_key().as_bytes()) {
            return Err(MALFORMED);
        }
        Ok(pair)
    }
}

/// As for [`KeyPair`], keeping only the private key.
impl TryFrom<PrivateKeyInfoRef<'_>> for PrivateKey {
    type Error = pkcs8::Error;

    fn try_from(info: PrivateKeyInfoRef<'_>) -> pkcs8::Result<Self> {
        Ok(KeyPair::try_from(info)?.private_key())
    }
}
