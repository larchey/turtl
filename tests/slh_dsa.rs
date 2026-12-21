//! SLH-DSA: agreement with the `fips205` reference crate, rejection of damaged
//! input, and the promises of the API. The NIST vectors are in `acvp.rs`.

use fips205::traits::{SerDes as _, Signer as _, Verifier as _};
use rand::rngs::ChaCha20Rng;
use rand::{RngExt, SeedableRng};
use turtl::error::Error;
use turtl::slh_dsa::{
    hash_sign, hash_verify, sign, verify, HashFunction, KeyPair, ParameterSet, PrivateKey,
    PublicKey, Signature, SigningMode,
};
use zeroize::Zeroize;

const FAST: ParameterSet = ParameterSet::SlhDsaShake128f;

fn key_pair(ps: ParameterSet, seed: u8) -> KeyPair {
    let n = ps.seed_size();
    let part = |i| vec![seed.wrapping_add(i); n];
    KeyPair::from_seeds(&part(0), &part(1), &part(2), ps).unwrap()
}

fn verifies(pk: &PublicKey, message: &[u8], bytes: Vec<u8>) -> bool {
    let signature = Signature::new(bytes, pk.parameter_set()).unwrap();
    verify(pk, message, &signature, b"").unwrap()
}

macro_rules! interop {
    ($(#[$attribute:meta])* $name:ident, $reference:path, $ps:expr) => {
        /// Same signatures as the reference, each verifies the other's, and
        /// both agree on damaged ones.
        #[test]
        $(#[$attribute])*
        fn $name() {
            use $reference as reference;
            let mut rng = ChaCha20Rng::seed_from_u64(1);
            // The reference takes a rand_core 0.6 generator.
            let mut ref_rng =
                <rand_chacha_06::ChaCha20Rng as rand_chacha_06::rand_core::SeedableRng>::seed_from_u64(1);
            let kp = key_pair($ps, 7);
            let (pk, sk) = (kp.public_key(), kp.private_key());
            let their_sk =
                reference::PrivateKey::try_from_bytes(sk.as_bytes().try_into().unwrap()).unwrap();
            let their_pk =
                reference::PublicKey::try_from_bytes(pk.as_bytes().try_into().unwrap()).unwrap();

            let ours = sign(&sk, b"message", b"ctx", SigningMode::Deterministic).unwrap();
            let theirs = their_sk
                .try_sign_with_rng(&mut ref_rng, b"message", b"ctx", false)
                .unwrap();
            assert!(ours.as_bytes() == &theirs[..], "signatures differ");

            let ours = sign(&sk, b"message", b"ctx", SigningMode::Hedged).unwrap();
            assert!(their_pk.verify(b"message", ours.as_bytes().try_into().unwrap(), b"ctx"));
            let theirs = their_sk
                .try_sign_with_rng(&mut ref_rng, b"message", b"ctx", true)
                .unwrap();
            let theirs = Signature::new(theirs.to_vec(), $ps).unwrap();
            assert_eq!(verify(&pk, b"message", &theirs, b"ctx"), Ok(true));

            for _ in 0..20 {
                let mut bytes = ours.as_bytes().to_vec();
                let i = rng.random_range(0..bytes.len());
                bytes[i] ^= 1 << rng.random_range(0..8);
                let expected =
                    their_pk.verify(b"message", bytes.as_slice().try_into().unwrap(), b"ctx");
                let signature = Signature::new(bytes, $ps).unwrap();
                assert!(!expected);
                assert_eq!(verify(&pk, b"message", &signature, b"ctx"), Ok(expected));
            }
        }
    };
}

interop!(
    #[cfg_attr(debug_assertions, ignore = "slow without optimization")]
    interop_128s,
    fips205::slh_dsa_shake_128s,
    ParameterSet::SlhDsaShake128s
);
interop!(interop_128f, fips205::slh_dsa_shake_128f, FAST);
interop!(
    #[cfg_attr(debug_assertions, ignore = "slow without optimization")]
    interop_192s,
    fips205::slh_dsa_shake_192s,
    ParameterSet::SlhDsaShake192s
);
interop!(
    interop_192f,
    fips205::slh_dsa_shake_192f,
    ParameterSet::SlhDsaShake192f
);
interop!(
    #[cfg_attr(debug_assertions, ignore = "slow without optimization")]
    interop_256s,
    fips205::slh_dsa_shake_256s,
    ParameterSet::SlhDsaShake256s
);
interop!(
    interop_256f,
    fips205::slh_dsa_shake_256f,
    ParameterSet::SlhDsaShake256f
);

interop!(
    #[cfg_attr(debug_assertions, ignore = "slow without optimization")]
    interop_sha2_128s,
    fips205::slh_dsa_sha2_128s,
    ParameterSet::SlhDsaSha2_128s
);
interop!(
    interop_sha2_128f,
    fips205::slh_dsa_sha2_128f,
    ParameterSet::SlhDsaSha2_128f
);
interop!(
    #[cfg_attr(debug_assertions, ignore = "slow without optimization")]
    interop_sha2_192s,
    fips205::slh_dsa_sha2_192s,
    ParameterSet::SlhDsaSha2_192s
);
interop!(
    interop_sha2_192f,
    fips205::slh_dsa_sha2_192f,
    ParameterSet::SlhDsaSha2_192f
);
interop!(
    #[cfg_attr(debug_assertions, ignore = "slow without optimization")]
    interop_sha2_256s,
    fips205::slh_dsa_sha2_256s,
    ParameterSet::SlhDsaSha2_256s
);
interop!(
    interop_sha2_256f,
    fips205::slh_dsa_sha2_256f,
    ParameterSet::SlhDsaSha2_256f
);

/// FIPS 205 Table 2.
#[test]
fn published_sizes() {
    for (ps, n, signature, category) in [
        (ParameterSet::SlhDsaShake128s, 16, 7856, 1),
        (ParameterSet::SlhDsaShake128f, 16, 17088, 1),
        (ParameterSet::SlhDsaShake192s, 24, 16224, 3),
        (ParameterSet::SlhDsaShake192f, 24, 35664, 3),
        (ParameterSet::SlhDsaShake256s, 32, 29792, 5),
        (ParameterSet::SlhDsaShake256f, 32, 49856, 5),
        (ParameterSet::SlhDsaSha2_128s, 16, 7856, 1),
        (ParameterSet::SlhDsaSha2_128f, 16, 17088, 1),
        (ParameterSet::SlhDsaSha2_192s, 24, 16224, 3),
        (ParameterSet::SlhDsaSha2_192f, 24, 35664, 3),
        (ParameterSet::SlhDsaSha2_256s, 32, 29792, 5),
        (ParameterSet::SlhDsaSha2_256f, 32, 49856, 5),
    ] {
        assert_eq!(ps.seed_size(), n);
        assert_eq!(ps.public_key_size(), 2 * n);
        assert_eq!(ps.private_key_size(), 4 * n);
        assert_eq!(ps.signature_size(), signature);
        assert_eq!(ps.security_category(), category);
        for wrong in [signature - 1, signature + 1, 0] {
            let result = Signature::new(vec![0; wrong], ps);
            assert_eq!(result.unwrap_err(), Error::InvalidSignature);
        }
        for wrong in [2 * n - 1, 2 * n + 1, 0] {
            let result = PublicKey::new(vec![0; wrong], ps);
            assert_eq!(result.unwrap_err(), Error::InvalidPublicKey);
        }
        for wrong in [4 * n - 1, 4 * n + 1, 0] {
            let result = PrivateKey::new(vec![0; wrong], ps);
            assert_eq!(result.unwrap_err(), Error::InvalidPrivateKey);
        }
    }
}

/// Changing any hash value of the signature, either half of the public key, or
/// the message must make verification fail.
#[test]
fn every_part_of_a_signature_is_checked() {
    let kp = key_pair(FAST, 1);
    let pk = kp.public_key();
    let mode = SigningMode::Deterministic;
    let good = sign(&kp.private_key(), b"message", b"", mode).unwrap();
    let good = good.as_bytes();
    assert!(verifies(&pk, b"message", good.to_vec()));
    assert!(!verifies(&pk, b"massage", good.to_vec()));
    // All of them in release builds, a sample in slow debug builds.
    let step = if cfg!(debug_assertions) { 17 } else { 1 };
    for start in (0..good.len()).step_by(16 * step) {
        let mut bad = good.to_vec();
        bad[start + start / 16 % 16] ^= 0x10;
        assert!(!verifies(&pk, b"message", bad), "byte block {start}");
    }
    for i in 0..32 {
        let mut bad = pk.as_bytes().to_vec();
        bad[i] ^= 1;
        let bad = PublicKey::new(bad, FAST).unwrap();
        assert!(!verifies(&bad, b"message", good.to_vec()), "key byte {i}");
    }
}

/// The context, its length limit, and the separation of pure from pre-hash
/// signatures.
#[test]
fn contexts_and_modes_are_separate() {
    let kp = key_pair(FAST, 1);
    let (pk, sk) = (kp.public_key(), kp.private_key());
    let mode = SigningMode::Deterministic;

    let longest = [3; 255];
    let pure = sign(&sk, b"message", &longest, mode).unwrap();
    assert_eq!(verify(&pk, b"message", &pure, &longest), Ok(true));
    assert_eq!(verify(&pk, b"message", &pure, &longest[1..]), Ok(false));
    let too_long = [3; 256];
    let error = Error::ContextTooLong;
    assert_eq!(sign(&sk, b"message", &too_long, mode).unwrap_err(), error);
    assert_eq!(verify(&pk, b"message", &pure, &too_long), Err(error));

    let (h, other) = (HashFunction::SHA3_512, HashFunction::SHAKE256);
    let hashed = hash_sign(&sk, b"message", b"a", h, mode).unwrap();
    assert_eq!(hash_verify(&pk, b"message", &hashed, b"a", h), Ok(true));
    assert_eq!(hash_verify(&pk, b"message", &hashed, b"b", h), Ok(false));
    assert_eq!(
        hash_verify(&pk, b"message", &hashed, b"a", other),
        Ok(false)
    );
    assert_eq!(verify(&pk, b"message", &hashed, b"a"), Ok(false));
}

#[test]
fn hedged_signatures_and_generated_keys_are_fresh() {
    let [a, b] = [(); 2].map(|()| KeyPair::generate(FAST).unwrap().private_key());
    for part in [0..16, 16..32, 32..48] {
        assert_ne!(a.as_bytes()[part.clone()], b.as_bytes()[part]);
    }
    let sign = |mode| sign(&a, b"message", b"", mode).unwrap();
    assert!(sign(SigningMode::Hedged) != sign(SigningMode::Hedged));
    assert!(sign(SigningMode::Hedged) != sign(SigningMode::Deterministic));
    assert!(sign(SigningMode::Deterministic) == sign(SigningMode::Deterministic));
}

#[test]
fn damaged_and_mismatched_keys_are_rejected() {
    let (a, b) = (key_pair(FAST, 1), key_pair(FAST, 2));
    assert!(KeyPair::from_keys(a.public_key(), a.private_key()).is_ok());
    let result = KeyPair::from_keys(a.public_key(), b.private_key());
    assert_eq!(result.unwrap_err(), Error::InvalidPublicKey);

    let other = PublicKey::new(vec![0; 48], ParameterSet::SlhDsaShake192f).unwrap();
    let result = KeyPair::from_keys(other.clone(), a.private_key());
    assert_eq!(result.unwrap_err(), Error::InvalidParameterSet);
    let signature = sign(&a.private_key(), b"m", b"", SigningMode::Hedged).unwrap();
    let result = verify(&other, b"m", &signature, b"");
    assert_eq!(result, Err(Error::InvalidParameterSet));

    // SK.seed, PK.seed and PK.root
    for i in [0, 32, 48] {
        let mut bytes = a.private_key().as_bytes().to_vec();
        bytes[i] ^= 1;
        let sk = PrivateKey::new(bytes, FAST).unwrap();
        let result = sign(&sk, b"m", b"", SigningMode::Hedged);
        assert_eq!(result.unwrap_err(), Error::InvalidPrivateKey, "byte {i}");
        let result = KeyPair::from_keys(sk.public_key().unwrap(), sk);
        assert_eq!(result.unwrap_err(), Error::InvalidPublicKey, "byte {i}");
    }

    for (d, f, p) in [(15, 16, 16), (16, 17, 16), (16, 16, 0)] {
        let result = KeyPair::from_seeds(&vec![0; d], &vec![0; f], &vec![0; p], FAST);
        assert!(matches!(result, Err(Error::InvalidParameter(_))));
    }
}

#[test]
fn private_keys_are_redacted_and_wiped() {
    let kp = key_pair(FAST, 0xAB);
    let mut sk = kp.private_key();
    assert!(format!("{kp:?} {sk:?}").contains("<redacted>"));
    assert!(!format!("{sk:?}").contains("171")); // 0xAB
    sk.zeroize();
    assert!(sk.as_bytes().is_empty());
    assert_eq!(sk.public_key().unwrap_err(), Error::InvalidPrivateKey);
    let result = sign(&sk, b"m", b"", SigningMode::Hedged);
    assert_eq!(result.unwrap_err(), Error::InvalidPrivateKey);
}
