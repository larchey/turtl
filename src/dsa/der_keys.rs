//! ML-DSA keys in PKCS #8 and SubjectPublicKeyInfo, as RFC 9881 defines them.

use super::{internal, KeyPair, ParameterSet, PrivateKey, PublicKey};
use crate::encoding::{
    encode_pkcs8, encode_spki, pkcs8_keys, spki_key, unknown_oid, Choice, MALFORMED,
};
use crate::security::constant_time::ct_eq;
use crate::security::declassify::declassify;
use pkcs8::spki::{self, EncodePublicKey, SubjectPublicKeyInfoRef};
use pkcs8::{Document, EncodePrivateKey, ObjectIdentifier, PrivateKeyInfoRef, SecretDocument};

const SEED_SIZE: usize = 32;

impl ParameterSet {
    /// The algorithm identifier of RFC 9881, `id-ml-dsa-*`.
    pub const fn oid(&self) -> ObjectIdentifier {
        match self {
            ParameterSet::MlDsa44 => ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.3.17"),
            ParameterSet::MlDsa65 => ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.3.18"),
            ParameterSet::MlDsa87 => ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.3.19"),
        }
    }

    /// The parameter set for an RFC 9881 algorithm identifier.
    pub fn from_oid(oid: ObjectIdentifier) -> Option<Self> {
        [Self::MlDsa44, Self::MlDsa65, Self::MlDsa87]
            .into_iter()
            .find(|ps| ps.oid() == oid)
    }
}

impl EncodePublicKey for PublicKey {
    fn to_public_key_der(&self) -> spki::Result<Document> {
        encode_spki(self.parameter_set().oid(), self.as_bytes())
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

/// The expandedKey form. turtl keys do not keep their seed: to write the
/// seed form that RFC 9881 recommends, keep the seed and use
/// [`encode_seed_pkcs8`].
impl EncodePrivateKey for PrivateKey {
    fn to_pkcs8_der(&self) -> pkcs8::Result<SecretDocument> {
        let choice = Choice::Expanded(self.as_bytes()).encode()?;
        encode_pkcs8(self.parameter_set().oid(), &choice)
    }
}

/// The seed form of RFC 9881, ξ, for the key that [`KeyPair::from_seed`]
/// makes from the same seed.
pub fn encode_seed_pkcs8(
    seed: &[u8; 32],
    parameter_set: ParameterSet,
) -> pkcs8::Result<SecretDocument> {
    let choice = Choice::Seed(seed).encode()?;
    encode_pkcs8(parameter_set.oid(), &choice)
}

/// Reads all three forms and checks them:
///
/// - a seed is expanded with `ML-DSA.KeyGen_internal`;
/// - an expanded key must have s1 and s2 in range, and its tr and t0 must
///   agree with the public key its ρ, s1 and s2 give;
/// - with both, the expanded key must equal the one the seed gives;
/// - a publicKey field, if present, must match.
impl TryFrom<PrivateKeyInfoRef<'_>> for KeyPair {
    type Error = pkcs8::Error;

    fn try_from(info: PrivateKeyInfoRef<'_>) -> pkcs8::Result<Self> {
        let oid = info.algorithm.oid;
        let ps = ParameterSet::from_oid(oid).ok_or_else(|| unknown_oid(oid))?;
        let (private_key, public_key) = pkcs8_keys(&info)?;
        let malformed = |_| MALFORMED;
        let pair = match Choice::decode(private_key, SEED_SIZE, ps.private_key_size())? {
            Choice::Seed(seed) => KeyPair::from_seed(seed, ps).map_err(malformed)?,
            Choice::Expanded(expanded) => {
                let private = PrivateKey::new(expanded.to_vec(), ps).map_err(malformed)?;
                let public = internal::public_key_of(&private).map_err(malformed)?;
                let public = PublicKey::new(public, ps).map_err(malformed)?;
                KeyPair::from_matching_keys(public, private)
            }
            Choice::Both { seed, expanded } => {
                let pair = KeyPair::from_seed(seed, ps).map_err(malformed)?;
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
