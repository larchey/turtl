//! Known-answer self-tests, of the kind FIPS 140-3 asks a module to run when it
//! starts (conditional algorithm self-tests, ISO/IEC 19790 Section 7.10).
//!
//! [`run`] checks each algorithm against fixed inputs and outputs: SHA-256,
//! SHA-512, SHA3-256 and SHAKE256, then ML-KEM-1024, ML-DSA-87 and
//! SLH-DSA-SHAKE-128f, each through key generation, its main operation and
//! its check of a damaged input. A failure means the code or the platform is
//! not computing what it should (a miscompilation, a broken CPU feature, a
//! damaged binary): stop using the library.
//!
//! The expected values come from NIST's examples for the hashes and from the
//! `fips203`, `fips204` and `fips205` reference implementations for the rest;
//! a unit test recomputes them from the references.
//!
//! **turtl is not a validated module.** These tests do what a validated module's
//! self-tests do, so that an application that needs them can run them, but they
//! are not evidence of validation. The pairwise checks that follow key
//! generation are `KeyPair::pairwise_check` in [`kem`],
//! [`dsa`] and [`slh_dsa`].
//!
//! ```
//! turtl::self_test::run().expect("turtl self-test failed");
//! ```

use crate::common::hash::{sha3_256, shake256};
use crate::common::sha2::{digest, Sha256, Sha512};
use crate::{dsa, kem, slh_dsa};
use core::fmt;

/// The algorithm whose self-test failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Failure {
    /// SHA-256 or SHA-512.
    Sha2,
    /// SHA3-256 or SHAKE256.
    Sha3,
    /// ML-KEM-1024 key generation, encapsulation or decapsulation.
    MlKem,
    /// ML-DSA-87 key generation, signing or verification.
    MlDsa,
    /// SLH-DSA-SHAKE-128f key generation, signing or verification.
    SlhDsa,
}

impl fmt::Display for Failure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let name = match self {
            Failure::Sha2 => "SHA-2",
            Failure::Sha3 => "SHA-3",
            Failure::MlKem => "ML-KEM",
            Failure::MlDsa => "ML-DSA",
            Failure::SlhDsa => "SLH-DSA",
        };
        write!(f, "{name} self-test failed")
    }
}

impl core::error::Error for Failure {}

// NIST's examples for "abc" (FIPS 180-4 and FIPS 202 example values).
const SHA256_ABC: [u8; 32] = [
    0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea, 0x41, 0x41, 0x40, 0xde, 0x5d, 0xae, 0x22, 0x23,
    0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c, 0xb4, 0x10, 0xff, 0x61, 0xf2, 0x00, 0x15, 0xad,
];
const SHA512_ABC: [u8; 64] = [
    0xdd, 0xaf, 0x35, 0xa1, 0x93, 0x61, 0x7a, 0xba, 0xcc, 0x41, 0x73, 0x49, 0xae, 0x20, 0x41, 0x31,
    0x12, 0xe6, 0xfa, 0x4e, 0x89, 0xa9, 0x7e, 0xa2, 0x0a, 0x9e, 0xee, 0xe6, 0x4b, 0x55, 0xd3, 0x9a,
    0x21, 0x92, 0x99, 0x2a, 0x27, 0x4f, 0xc1, 0xa8, 0x36, 0xba, 0x3c, 0x23, 0xa3, 0xfe, 0xeb, 0xbd,
    0x45, 0x4d, 0x44, 0x23, 0x64, 0x3c, 0xe8, 0x0e, 0x2a, 0x9a, 0xc9, 0x4f, 0xa5, 0x4c, 0xa4, 0x9f,
];
const SHA3_256_ABC: [u8; 32] = [
    0x3a, 0x98, 0x5d, 0xa7, 0x4f, 0xe2, 0x25, 0xb2, 0x04, 0x5c, 0x17, 0x2d, 0x6b, 0xd3, 0x90, 0xbd,
    0x85, 0x5f, 0x08, 0x6e, 0x3e, 0x9d, 0x52, 0x5b, 0x46, 0xbf, 0xe2, 0x45, 0x11, 0x43, 0x15, 0x32,
];
const SHAKE256_ABC: [u8; 32] = [
    0x48, 0x33, 0x66, 0x60, 0x13, 0x60, 0xa8, 0x77, 0x1c, 0x68, 0x63, 0x08, 0x0c, 0xc4, 0x11, 0x4d,
    0x8d, 0xb4, 0x45, 0x30, 0xf8, 0xf1, 0xe1, 0xee, 0x4f, 0x94, 0xea, 0x37, 0xe7, 0x8b, 0x57, 0x39,
];

// SHA3-256 digests of the reference implementations' outputs.
const ML_KEM_EK: [u8; 32] = [
    0xd8, 0xe7, 0x45, 0xe9, 0x7e, 0xec, 0x46, 0x7a, 0x8b, 0x52, 0x21, 0xe9, 0xe3, 0xbc, 0x61, 0xa7,
    0x99, 0x01, 0x84, 0x76, 0x8e, 0xe8, 0xea, 0xc1, 0x71, 0x6a, 0x12, 0x22, 0x21, 0x59, 0x12, 0xbf,
];
const ML_KEM_CT: [u8; 32] = [
    0x5b, 0x22, 0xbf, 0xfe, 0x64, 0xdb, 0xfb, 0x24, 0x84, 0x7c, 0x83, 0xd7, 0x07, 0x4d, 0xd1, 0x77,
    0x70, 0x05, 0x85, 0x24, 0xbc, 0x34, 0xe3, 0x27, 0xeb, 0x70, 0x9a, 0xb2, 0xde, 0xb7, 0x95, 0x92,
];
const ML_KEM_K: [u8; 32] = [
    0x47, 0x80, 0xf9, 0x3d, 0x2a, 0xfd, 0x0c, 0xd8, 0x02, 0x7e, 0x03, 0x2a, 0xe7, 0xc3, 0xb8, 0xf7,
    0xa2, 0x44, 0x64, 0xcd, 0x96, 0x33, 0x24, 0x72, 0x85, 0x19, 0x41, 0x55, 0x36, 0x9c, 0x73, 0xa4,
];
const ML_KEM_K_REJECT: [u8; 32] = [
    0x3e, 0x75, 0x74, 0x7f, 0x3d, 0xe4, 0x51, 0x45, 0xb2, 0xa8, 0x92, 0x3b, 0xce, 0x0b, 0xc1, 0x7c,
    0xa5, 0x31, 0x42, 0x2f, 0xa4, 0x7e, 0x57, 0x79, 0x12, 0xc1, 0xb3, 0x92, 0xfc, 0x61, 0x27, 0x6e,
];
const ML_DSA_PK: [u8; 32] = [
    0x59, 0x72, 0x47, 0x38, 0x47, 0xde, 0xca, 0xa5, 0x67, 0xcc, 0x3d, 0x64, 0x8e, 0xa1, 0x38, 0xf4,
    0x3d, 0xcf, 0xf5, 0x44, 0xd3, 0x77, 0x3c, 0x2b, 0xea, 0x81, 0xa9, 0xa7, 0x52, 0xe8, 0xcd, 0x9a,
];
const ML_DSA_SIG: [u8; 32] = [
    0x06, 0x39, 0x80, 0x7f, 0xd1, 0x2d, 0x6b, 0x58, 0x4c, 0x06, 0x55, 0xa3, 0x79, 0xf8, 0x90, 0xff,
    0x06, 0xa4, 0xf5, 0x60, 0x1b, 0x8f, 0x03, 0xde, 0xa9, 0x0f, 0x68, 0xb9, 0xd0, 0xe9, 0x01, 0x91,
];
const SLH_DSA_PK: [u8; 32] = [
    0x18, 0x24, 0xf3, 0x34, 0xff, 0xa9, 0x6d, 0x96, 0x47, 0xf8, 0xa5, 0x6d, 0xb3, 0x49, 0xfc, 0x49,
    0x4d, 0x05, 0xf3, 0xd3, 0x93, 0x40, 0x23, 0xc6, 0x79, 0x58, 0x62, 0x13, 0x6b, 0xbb, 0x63, 0x4b,
];
const SLH_DSA_SIG: [u8; 32] = [
    0xdb, 0x06, 0x7c, 0x02, 0x2a, 0xe5, 0x0c, 0x60, 0x18, 0xe7, 0x52, 0xb2, 0x54, 0x90, 0x56, 0xf1,
    0xeb, 0xaf, 0xc5, 0x96, 0x27, 0x53, 0xd2, 0x46, 0x54, 0xd1, 0x30, 0xd4, 0x08, 0x5c, 0x92, 0xc8,
];

const MESSAGE: &[u8] = b"turtl self-test";
const CONTEXT: &[u8] = b"self-test";

/// Run every known-answer self-test.
///
/// Takes about a tenth of a second in a release build on a desktop x86-64 core,
/// nearly all of it SLH-DSA signing. Run it once, at start-up.
///
/// # Errors
///
/// The first algorithm whose output differs from the expected one.
pub fn run() -> Result<(), Failure> {
    run_with(None)
}

/// [`run`], with the input of one test changed so that it must fail. Only the
/// unit tests change one.
fn run_with(break_one: Option<Failure>) -> Result<(), Failure> {
    let input = |failure: Failure| -> &'static [u8] {
        if break_one == Some(failure) {
            b"abd"
        } else {
            b"abc"
        }
    };
    let seed = |failure: Failure, byte: u8| -> [u8; 32] {
        let mut seed = [byte; 32];
        if break_one == Some(failure) {
            seed[0] ^= 1;
        }
        seed
    };
    check(Failure::Sha2, || {
        digest::<Sha256>(&[input(Failure::Sha2)]) == SHA256_ABC
            && digest::<Sha512>(&[input(Failure::Sha2)]) == SHA512_ABC
    })?;
    check(Failure::Sha3, || {
        sha3_256(input(Failure::Sha3)) == SHA3_256_ABC
            && shake256(input(Failure::Sha3), 32) == SHAKE256_ABC
    })?;
    check(Failure::MlKem, || ml_kem(seed(Failure::MlKem, 1)))?;
    check(Failure::MlDsa, || ml_dsa(seed(Failure::MlDsa, 4)))?;
    check(Failure::SlhDsa, || slh_dsa_test(seed(Failure::SlhDsa, 6)))
}

fn check(failure: Failure, test: impl FnOnce() -> bool) -> Result<(), Failure> {
    if test() {
        Ok(())
    } else {
        Err(failure)
    }
}

fn ml_kem(d: [u8; 32]) -> bool {
    let ps = kem::ParameterSet::MlKem1024;
    let Ok(pair) = kem::KeyPair::from_seeds(&d, &[2; 32], ps) else {
        return false;
    };
    let Ok((ct, k)) = kem::encapsulate_deterministic(&pair.public_key(), &[3; 32]) else {
        return false;
    };
    let mut damaged = ct.as_bytes().to_vec();
    damaged[0] ^= 1;
    let decapsulated = kem::decapsulate(&pair.private_key(), &ct);
    let rejected = kem::Ciphertext::new(damaged, ps)
        .and_then(|damaged| kem::decapsulate(&pair.private_key(), &damaged));
    sha3_256(pair.public_key().as_bytes()) == ML_KEM_EK
        && sha3_256(ct.as_bytes()) == ML_KEM_CT
        && sha3_256(k.as_bytes()) == ML_KEM_K
        && decapsulated.is_ok_and(|k2| k2.as_bytes() == k.as_bytes())
        && rejected.is_ok_and(|k3| sha3_256(k3.as_bytes()) == ML_KEM_K_REJECT)
}

fn ml_dsa(xi: [u8; 32]) -> bool {
    let ps = dsa::ParameterSet::MlDsa87;
    let Ok(pair) = dsa::KeyPair::from_seed(&xi, ps) else {
        return false;
    };
    let mode = dsa::SigningMode::Deterministic;
    let Ok(sig) = dsa::sign(&pair.private_key(), MESSAGE, CONTEXT, mode) else {
        return false;
    };
    let mut damaged = sig.as_bytes().to_vec();
    damaged[0] ^= 1;
    let damaged = dsa::Signature::new(damaged, ps)
        .and_then(|d| dsa::verify(&pair.public_key(), MESSAGE, &d, CONTEXT));
    sha3_256(pair.public_key().as_bytes()) == ML_DSA_PK
        && sha3_256(sig.as_bytes()) == ML_DSA_SIG
        && dsa::verify(&pair.public_key(), MESSAGE, &sig, CONTEXT) == Ok(true)
        && damaged == Ok(false)
}

fn slh_dsa_test(seed: [u8; 32]) -> bool {
    let ps = slh_dsa::ParameterSet::SlhDsaShake128f;
    let Ok(pair) = slh_dsa::KeyPair::from_seeds(&seed[..16], &[7; 16], &[8; 16], ps) else {
        return false;
    };
    let mode = slh_dsa::SigningMode::Deterministic;
    let Ok(sig) = slh_dsa::sign(&pair.private_key(), MESSAGE, CONTEXT, mode) else {
        return false;
    };
    let mut damaged = sig.as_bytes().to_vec();
    damaged[0] ^= 1;
    let damaged = slh_dsa::Signature::new(damaged, ps)
        .and_then(|d| slh_dsa::verify(&pair.public_key(), MESSAGE, &d, CONTEXT));
    sha3_256(pair.public_key().as_bytes()) == SLH_DSA_PK
        && sha3_256(sig.as_bytes()) == SLH_DSA_SIG
        && slh_dsa::verify(&pair.public_key(), MESSAGE, &sig, CONTEXT) == Ok(true)
        && damaged == Ok(false)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::vec::Vec;

    fn h(bytes: &[u8]) -> [u8; 32] {
        sha3_256(bytes)
    }

    #[test]
    fn passes() {
        assert_eq!(run(), Ok(()));
    }

    #[test]
    fn each_test_can_fail() {
        for failure in [
            Failure::Sha2,
            Failure::Sha3,
            Failure::MlKem,
            Failure::MlDsa,
            Failure::SlhDsa,
        ] {
            assert_eq!(run_with(Some(failure)), Err(failure));
        }
    }

    /// The expected values, from outside turtl.
    #[test]
    fn expected_values_come_from_the_references() {
        let hex = |s: &str| -> Vec<u8> {
            (0..s.len())
                .step_by(2)
                .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
                .collect()
        };
        // FIPS 180-4 and FIPS 202 example values.
        assert_eq!(
            SHA256_ABC[..],
            hex("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
        );
        assert_eq!(
            SHA512_ABC[..],
            hex(concat!(
                "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a",
                "2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f"
            ))
        );
        assert_eq!(
            SHA3_256_ABC[..],
            hex("3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532")
        );
        assert_eq!(
            SHAKE256_ABC[..],
            hex("483366601360a8771c6863080cc4114d8db44530f8f1e1ee4f94ea37e78b5739")
        );

        {
            use fips203::ml_kem_1024 as r;
            use fips203::traits::{Decaps as _, Encaps as _, KeyGen as _, SerDes as _};
            let (ek, dk) = r::KG::keygen_from_seed([1; 32], [2; 32]);
            let (k, ct) = ek.encaps_from_seed(&[3; 32]);
            let mut damaged = ct.clone().into_bytes();
            damaged[0] ^= 1;
            let reject = dk
                .try_decaps(&r::CipherText::try_from_bytes(damaged).unwrap())
                .unwrap();
            assert_eq!(ML_KEM_EK, h(&ek.into_bytes()), "ML_KEM_EK");
            assert_eq!(ML_KEM_CT, h(&ct.into_bytes()), "ML_KEM_CT");
            assert_eq!(ML_KEM_K, h(&k.into_bytes()), "ML_KEM_K");
            assert_eq!(ML_KEM_K_REJECT, h(&reject.into_bytes()), "ML_KEM_K_REJECT");
        }
        {
            use fips204::ml_dsa_87 as r;
            use fips204::traits::{KeyGen as _, SerDes as _, Signer as _};
            let (pk, sk) = r::KG::keygen_from_seed(&[4; 32]);
            let sig = sk.try_sign_with_seed(&[0; 32], MESSAGE, CONTEXT).unwrap();
            assert_eq!(ML_DSA_PK, h(&pk.into_bytes()), "ML_DSA_PK");
            assert_eq!(ML_DSA_SIG, h(&sig), "ML_DSA_SIG");
        }
        {
            use fips205::slh_dsa_shake_128f as r;
            use fips205::traits::{KeyGen as _, SerDes as _, Signer as _};
            let (pk, sk) = r::KG::keygen_from_seed(&[6; 16], &[7; 16], &[8; 16]);
            let mut rng = <rand_chacha_06::ChaCha20Rng as rand_chacha_06::rand_core::SeedableRng>::seed_from_u64(0);
            let sig = sk
                .try_sign_with_rng(&mut rng, MESSAGE, CONTEXT, false)
                .unwrap();
            assert_eq!(SLH_DSA_PK, h(&pk.into_bytes()), "SLH_DSA_PK");
            assert_eq!(SLH_DSA_SIG, h(&sig), "SLH_DSA_SIG");
        }
    }
}
