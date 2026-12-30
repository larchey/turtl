//! External mu (FIPS 204 Section 6.2): `MuHasher`, `sign_mu` and `verify_mu`.
//!
//! NIST's ACVP vectors for the internal interface with external mu are in
//! `tests/acvp.rs`. These tests check the streaming against the whole-message
//! API, and against the `fips204` reference crate, which has no external-mu
//! interface: the signature turtl makes from streamed mu must be the one the
//! reference makes for the whole message.

use fips204::traits::{KeyGen as _, SerDes as _, Signer as _, Verifier as _};
use turtl::dsa::{self, Mu, MuHasher, ParameterSet, SigningMode};
use turtl::Error;

const SETS: [ParameterSet; 3] = [
    ParameterSet::MlDsa44,
    ParameterSet::MlDsa65,
    ParameterSet::MlDsa87,
];

/// A message, cut at the given lengths.
fn message() -> Vec<u8> {
    (0..10_000u32).map(|i| (i * 31 + 7) as u8).collect()
}

fn streamed(pk: &dsa::PublicKey, ctx: &[u8], pieces: &[usize]) -> Mu {
    let msg = message();
    let mut hasher = MuHasher::new(pk, ctx).unwrap();
    let mut at = 0;
    for &len in pieces {
        hasher.update(&msg[at..at + len]);
        at += len;
    }
    hasher.update(&msg[at..]);
    hasher.finalize()
}

#[test]
fn streaming_in_any_pieces_gives_the_same_mu() {
    for ps in SETS {
        let pk = dsa::KeyPair::from_seed(&[1; 32], ps).unwrap().public_key();
        let whole = Mu::new(&pk, &message(), b"ctx").unwrap();
        for pieces in [&[][..], &[0, 0, 1], &[135, 136, 137], &[1; 300], &[9_999]] {
            assert_eq!(streamed(&pk, b"ctx", pieces), whole, "{ps:?} {pieces:?}");
        }
        assert_ne!(Mu::new(&pk, &message(), b"ctx2").unwrap(), whole);
        let other = dsa::KeyPair::from_seed(&[2; 32], ps).unwrap().public_key();
        assert_ne!(Mu::new(&other, &message(), b"ctx").unwrap(), whole);
    }
}

#[test]
fn sign_mu_is_sign_and_verify_mu_is_verify() {
    let msg = message();
    for ps in SETS {
        let pair = dsa::KeyPair::from_seed(&[3; 32], ps).unwrap();
        let (pk, sk) = (pair.public_key(), pair.private_key());
        let mu = streamed(&pk, b"bundle", &[4096, 4096]);

        let by_mu = dsa::sign_mu(&sk, &mu, SigningMode::Deterministic).unwrap();
        let whole = dsa::sign(&sk, &msg, b"bundle", SigningMode::Deterministic).unwrap();
        assert_eq!(by_mu.as_bytes(), whole.as_bytes(), "{ps:?}");

        let hedged = dsa::sign_mu(&sk, &mu, SigningMode::Hedged).unwrap();
        assert!(dsa::verify(&pk, &msg, &hedged, b"bundle").unwrap());
        assert!(dsa::verify_mu(&pk, &mu, &hedged).unwrap());
        let hedged_whole = dsa::sign(&sk, &msg, b"bundle", SigningMode::Hedged).unwrap();
        assert!(dsa::verify_mu(&pk, &mu, &hedged_whole).unwrap());

        // Any other mu, context or key fails.
        let mut bad = *mu.as_bytes();
        bad[63] ^= 1;
        assert!(!dsa::verify_mu(&pk, &Mu::from_bytes(bad), &hedged).unwrap());
        assert!(!dsa::verify(&pk, &msg, &hedged, b"bundle2").unwrap());
        let other = dsa::KeyPair::from_seed(&[4; 32], ps).unwrap().public_key();
        assert!(!dsa::verify_mu(&other, &mu, &hedged).unwrap());
    }
}

#[test]
fn errors() {
    let pair = dsa::KeyPair::from_seed(&[5; 32], ParameterSet::MlDsa87).unwrap();
    let long = [0u8; 256];
    assert_eq!(
        MuHasher::new(&pair.public_key(), &long).err(),
        Some(Error::ContextTooLong)
    );
    assert_eq!(
        Mu::new(&pair.public_key(), b"", &long).err(),
        Some(Error::ContextTooLong)
    );
    assert!(MuHasher::new(&pair.public_key(), &long[..255]).is_ok());

    // A key and a signature of different sets.
    let mu = Mu::new(&pair.public_key(), b"m", b"").unwrap();
    let sig = dsa::sign_mu(&pair.private_key(), &mu, SigningMode::Deterministic).unwrap();
    let small = dsa::KeyPair::from_seed(&[5; 32], ParameterSet::MlDsa44).unwrap();
    assert_eq!(
        dsa::verify_mu(&small.public_key(), &mu, &sig),
        Err(Error::InvalidParameterSet)
    );
}

macro_rules! against_reference {
    ($name:ident, $r:path, $ps:expr) => {
        #[test]
        fn $name() {
            use $r as r;
            let msg = message();
            let xi = [0x42u8; 32];
            let (ref_pk, ref_sk) = r::KG::keygen_from_seed(&xi);
            let pair = dsa::KeyPair::from_seed(&xi, $ps).unwrap();
            let mu = streamed(&pair.public_key(), b"ref", &[1000, 3000, 17]);

            let ours = dsa::sign_mu(&pair.private_key(), &mu, SigningMode::Deterministic).unwrap();
            let theirs = ref_sk.try_sign_with_seed(&[0; 32], &msg, b"ref").unwrap();
            assert_eq!(ours.as_bytes(), theirs.as_slice());

            let hedged = dsa::sign_mu(&pair.private_key(), &mu, SigningMode::Hedged).unwrap();
            let sig: [u8; r::SIG_LEN] = hedged.as_bytes().try_into().unwrap();
            assert!(ref_pk.verify(&msg, &sig, b"ref"));
            assert_eq!(ref_pk.into_bytes().as_slice(), pair.public_key().as_bytes());
        }
    };
}

against_reference!(reference_44, fips204::ml_dsa_44, ParameterSet::MlDsa44);
against_reference!(reference_65, fips204::ml_dsa_65, ParameterSet::MlDsa65);
against_reference!(reference_87, fips204::ml_dsa_87, ParameterSet::MlDsa87);
