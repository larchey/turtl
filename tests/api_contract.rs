//! Promises of the public API that no test vector covers: fresh randomness,
//! length limits, accessors and published constants.

use turtl::dsa::{self, HashFunction, SigningMode};
use turtl::error::Error;
use turtl::kem;
use zeroize::Zeroize;

const KEM: [kem::ParameterSet; 3] = [
    kem::ParameterSet::MlKem512,
    kem::ParameterSet::MlKem768,
    kem::ParameterSet::MlKem1024,
];
const DSA: [dsa::ParameterSet; 3] = [
    dsa::ParameterSet::MlDsa44,
    dsa::ParameterSet::MlDsa65,
    dsa::ParameterSet::MlDsa87,
];

/// Deterministic output here would still verify, so nothing else notices.
#[test]
fn randomized_operations_use_fresh_randomness() {
    for ps in KEM {
        let [a, b] = [(); 2].map(|()| kem::KeyPair::generate(ps).unwrap());
        let (a_sk, b_sk) = (a.private_key(), b.private_key());
        let z = ps.private_key_size() - 32;
        assert_ne!(a_sk.as_bytes()[..32], b_sk.as_bytes()[..32], "s-hat");
        assert_ne!(a_sk.as_bytes()[z..], b_sk.as_bytes()[z..], "z");
        let [c, d] = [(); 2].map(|()| kem::encapsulate(&a.public_key()).unwrap());
        assert_ne!(c.0.as_bytes(), d.0.as_bytes());
        assert!(c.1 != d.1);
    }
    for ps in DSA {
        let [a, b] = [(); 2].map(|()| dsa::KeyPair::generate(ps).unwrap());
        assert_ne!(a.public_key().as_bytes(), b.public_key().as_bytes());
        let sk = a.private_key();
        let sign = |mode| dsa::sign(&sk, b"m", b"", mode).unwrap().as_bytes().to_vec();
        assert_ne!(sign(SigningMode::Hedged), sign(SigningMode::Hedged));
        assert_ne!(sign(SigningMode::Hedged), sign(SigningMode::Deterministic));
        assert_eq!(
            sign(SigningMode::Deterministic),
            sign(SigningMode::Deterministic)
        );
        let [a, b] = [(); 2].map(|()| {
            dsa::hash_sign(&sk, b"m", b"", HashFunction::SHA3_512, SigningMode::Hedged).unwrap()
        });
        assert_ne!(a.as_bytes(), b.as_bytes());
    }
}

#[allow(deprecated)] // Shell::derive_key_for_context
#[test]
fn context_limits_are_inclusive() {
    let sk = dsa::KeyPair::generate(DSA[0]).unwrap().private_key();
    let stamp = |n| dsa::stamp::Stamp::new(sk.clone()).with_context(&vec![1; n]);
    assert!(stamp(255).is_ok());
    assert_eq!(stamp(256).unwrap_err(), Error::ContextTooLong);

    let shell = kem::shell::Shell::new(kem::SharedSecret::new([5; 32]));
    assert!(shell.derive_key_for_context(&[1; 64]).is_ok());
    assert!(shell.derive_key_for_context(&[1; 65]).is_err());
}

#[test]
fn shared_secret_zeroize() {
    let mut secret = kem::SharedSecret::new([5; 32]);
    secret.zeroize();
    assert_eq!(secret.as_bytes(), &[0; 32]);
}

#[test]
fn polynomial_zeroize() {
    let mut p = turtl::common::poly::Polynomial::new();
    p.coeffs.fill(7);
    p.zeroize();
    assert_eq!(p.coeffs, [0; 256]);
}

#[test]
fn ntt_moduli() {
    use turtl::common::ntt::{NTTContext, NTTType};
    assert_eq!(NTTContext::new(NTTType::MLKEM).get_modulus(), 3329);
    assert_eq!(NTTContext::new(NTTType::MLDSA).get_modulus(), 8_380_417);
}

/// FIPS 203 tables 2 and 3, FIPS 204 tables 1 and 2.
#[test]
fn published_constants() {
    for (ps, category, strength) in [(KEM[0], 1, 128), (KEM[1], 3, 192), (KEM[2], 5, 256)] {
        assert_eq!((ps.n(), ps.q(), ps.shared_secret_size()), (256, 3329, 32));
        assert_eq!(ps.security_category(), category);
        assert_eq!(ps.required_rbg_strength(), strength);
        assert_eq!(kem::KeyPair::generate(ps).unwrap().parameter_set(), ps);
    }
    for (ps, category, strength) in [(DSA[0], 2, 192), (DSA[1], 3, 192), (DSA[2], 5, 256)] {
        assert_eq!(ps.q(), 8_380_417);
        assert_eq!(ps.security_category(), category);
        assert_eq!(ps.required_rbg_strength(), strength);
        let kp = dsa::KeyPair::generate(ps).unwrap();
        assert_eq!(kp.parameter_set(), ps);
        let stamp = dsa::stamp::Stamp::new(kp.private_key());
        assert_eq!(stamp.parameter_set(), ps);
    }
}

#[test]
fn errors_have_messages() {
    assert_eq!(Error::InvalidPublicKey.to_string(), "invalid public key");
    let e = Error::InvalidParameter("why".into()).to_string();
    assert_eq!(e, "invalid parameter: why");
}

/// Every pre-hash turtl offers, with its collision strength in bits.
const HASHES: [(HashFunction, usize); 9] = [
    (HashFunction::SHA2_256, 128),
    (HashFunction::SHA2_512_256, 128),
    (HashFunction::SHA3_256, 128),
    (HashFunction::SHAKE128, 128),
    (HashFunction::SHA2_384, 192),
    (HashFunction::SHA3_384, 192),
    (HashFunction::SHA2_512, 256),
    (HashFunction::SHA3_512, 256),
    (HashFunction::SHAKE256, 256),
];

/// FIPS 204 Section 5.4: HashML-DSA needs a hash with λ bits of collision
/// strength. Weaker ones fail in every entry point, signing and verifying;
/// strong enough ones work.
#[test]
fn hash_ml_dsa_rejects_weak_hashes() {
    let (msg, ctx) = (&b"message"[..], &b"ctx"[..]);
    for (ps, lambda) in DSA.into_iter().zip([128, 192, 256]) {
        assert_eq!(ps.lambda(), lambda);
        let pair = dsa::KeyPair::from_seed(&[3; 32], ps).unwrap();
        let (pk, sk) = (pair.public_key(), pair.private_key());
        let any_sig = dsa::sign(&sk, msg, ctx, SigningMode::Deterministic).unwrap();
        for (hash, strength) in HASHES {
            assert_eq!(hash.collision_strength(), strength, "{hash:?}");
            let signed = dsa::hash_sign(&sk, msg, ctx, hash, SigningMode::Deterministic);
            let hedged = dsa::hash_sign(&sk, msg, ctx, hash, SigningMode::Hedged);
            let stamped = dsa::stamp::Stamp::new(sk.clone()).stamp_document_with_hash(msg, hash);
            if strength >= lambda {
                let sig = signed.unwrap();
                assert_eq!(dsa::hash_verify(&pk, msg, &sig, ctx, hash), Ok(true));
                assert!(hedged.is_ok() && stamped.is_ok(), "{ps:?} {hash:?}");
            } else {
                for result in [signed, hedged, stamped] {
                    assert_eq!(result.unwrap_err(), Error::HashTooWeak, "{ps:?} {hash:?}");
                }
                assert_eq!(
                    dsa::hash_verify(&pk, msg, &any_sig, ctx, hash),
                    Err(Error::HashTooWeak),
                    "{ps:?} {hash:?}"
                );
            }
        }
    }
}

/// FIPS 205 Section 10.2.2: the same for HashSLH-DSA, with λ = 8n.
#[test]
fn hash_slh_dsa_rejects_weak_hashes() {
    use turtl::slh_dsa::{self, ParameterSet as P};
    let (msg, ctx) = (&b"message"[..], &b"ctx"[..]);
    for (ps, lambda) in [
        (P::SlhDsaShake128f, 128),
        (P::SlhDsaSha2_192f, 192),
        (P::SlhDsaShake256f, 256),
    ] {
        assert_eq!(ps.lambda(), lambda);
        let n = ps.seed_size();
        let pair =
            slh_dsa::KeyPair::from_seeds(&[1; 32][..n], &[2; 32][..n], &[3; 32][..n], ps).unwrap();
        let (pk, sk) = (pair.public_key(), pair.private_key());
        let any_sig = slh_dsa::sign(&sk, msg, ctx, SigningMode::Deterministic).unwrap();
        for (hash, strength) in HASHES {
            let signed = slh_dsa::hash_sign(&sk, msg, ctx, hash, SigningMode::Deterministic);
            if strength >= lambda {
                let sig = signed.unwrap();
                assert_eq!(
                    slh_dsa::hash_verify(&pk, msg, &sig, ctx, hash),
                    Ok(true),
                    "{ps:?} {hash:?}"
                );
            } else {
                assert_eq!(signed.unwrap_err(), Error::HashTooWeak, "{ps:?} {hash:?}");
                assert_eq!(
                    slh_dsa::hash_sign(&sk, msg, ctx, hash, SigningMode::Hedged).unwrap_err(),
                    Error::HashTooWeak
                );
                assert_eq!(
                    slh_dsa::hash_verify(&pk, msg, &any_sig, ctx, hash),
                    Err(Error::HashTooWeak),
                    "{ps:?} {hash:?}"
                );
            }
        }
    }
}
