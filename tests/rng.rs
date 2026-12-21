//! The `*_with_rng` functions, which work without the `getrandom` feature.
//!
//! With the same seeded generator, each must give exactly what the reference
//! crate gives, which also fixes the order in which it draws its random bytes.
//! CI runs this file with and without default features.

use rand::SeedableRng;
use rand_chacha::ChaCha20Rng;
use turtl::{dsa, kem, slh_dsa};

fn rng(seed: u64) -> ChaCha20Rng {
    ChaCha20Rng::seed_from_u64(seed)
}

#[test]
fn ml_kem_matches_the_reference() {
    use fips203::ml_kem_768 as r;
    use fips203::traits::{Encaps as _, KeyGen as _, SerDes as _};
    let ps = kem::ParameterSet::MlKem768;

    let pair = kem::KeyPair::generate_with_rng(ps, &mut rng(1)).unwrap();
    let (ek, dk) = r::KG::try_keygen_with_rng(&mut rng(1)).unwrap();
    assert_eq!(pair.public_key().as_bytes(), ek.into_bytes());
    assert_eq!(pair.private_key().as_bytes(), dk.into_bytes());
    let same = kem::keypair::generate_with_rng(ps, &mut rng(1)).unwrap();
    assert_eq!(same.private_key().as_bytes(), pair.private_key().as_bytes());

    let pk = pair.public_key();
    let (ct, ss) = kem::encapsulate_with_rng(&pk, &mut rng(2)).unwrap();
    let ek = r::EncapsKey::try_from_bytes(pk.as_bytes().try_into().unwrap()).unwrap();
    let (ref_ss, ref_ct) = ek.try_encaps_with_rng(&mut rng(2)).unwrap();
    assert_eq!(ct.as_bytes(), ref_ct.into_bytes());
    assert_eq!(ss.as_bytes(), &ref_ss.into_bytes());
    assert_eq!(kem::decapsulate(&pair.private_key(), &ct).unwrap(), ss);
}

#[test]
fn ml_dsa_matches_the_reference() {
    use fips204::ml_dsa_65 as r;
    use fips204::traits::{KeyGen as _, SerDes as _, Signer as _};
    let ps = dsa::ParameterSet::MlDsa65;

    let pair = dsa::KeyPair::generate_with_rng(ps, &mut rng(3)).unwrap();
    let (rpk, rsk) = r::KG::try_keygen_with_rng(&mut rng(3)).unwrap();
    assert_eq!(pair.public_key().as_bytes(), rpk.into_bytes());
    assert_eq!(pair.private_key().as_bytes(), rsk.clone().into_bytes());

    let (msg, ctx) = (b"message".as_slice(), b"context".as_slice());
    let sk = pair.private_key();
    let sig = dsa::sign_with_rng(&sk, msg, ctx, &mut rng(4)).unwrap();
    let ref_sig = rsk.try_sign_with_rng(&mut rng(4), msg, ctx).unwrap();
    assert_eq!(sig.as_bytes(), ref_sig);
    assert!(dsa::verify(&pair.public_key(), msg, &sig, ctx).unwrap());
    // Hedged: another draw, another signature.
    let other = dsa::sign_with_rng(&sk, msg, ctx, &mut rng(5)).unwrap();
    assert_ne!(other.as_bytes(), sig.as_bytes());

    // HashML-DSA with SHAKE128: the reference takes the 32-byte digest.
    let mut digest = [0u8; 32];
    {
        use sha3::digest::{ExtendableOutput, Update, XofReader};
        let mut shake = sha3::Shake128::default();
        shake.update(msg);
        shake.finalize_xof().read(&mut digest);
    }
    let hash = dsa::HashFunction::SHAKE128;
    let sig = dsa::hash_sign_with_rng(&sk, msg, ctx, hash, &mut rng(6)).unwrap();
    let ref_sig = rsk
        .try_hash_sign_with_rng(&mut rng(6), &digest, ctx, &fips204::pre_hash::SHAKE_128)
        .unwrap();
    assert_eq!(sig.as_bytes(), ref_sig);
    assert!(dsa::hash_verify(&pair.public_key(), msg, &sig, ctx, hash).unwrap());
}

#[test]
fn slh_dsa_matches_the_reference() {
    use fips205::slh_dsa_sha2_128f as r;
    use fips205::traits::{SerDes as _, Signer as _};
    let ps = slh_dsa::ParameterSet::SlhDsaSha2_128f;

    let pair = slh_dsa::KeyPair::generate_with_rng(ps, &mut rng(7)).unwrap();
    let (rpk, rsk) = r::try_keygen_with_rng(&mut rng(7)).unwrap();
    assert_eq!(pair.public_key().as_bytes(), rpk.into_bytes());
    assert_eq!(pair.private_key().as_bytes(), rsk.clone().into_bytes());

    let (msg, ctx) = (b"message".as_slice(), b"context".as_slice());
    let sk = pair.private_key();
    let sig = slh_dsa::sign_with_rng(&sk, msg, ctx, &mut rng(8)).unwrap();
    let ref_sig = rsk.try_sign_with_rng(&mut rng(8), msg, ctx, true).unwrap();
    assert_eq!(sig.as_bytes(), ref_sig);
    assert!(slh_dsa::verify(&pair.public_key(), msg, &sig, ctx).unwrap());

    let hash = dsa::HashFunction::SHAKE128;
    let sig = slh_dsa::hash_sign_with_rng(&sk, msg, ctx, hash, &mut rng(9)).unwrap();
    assert!(slh_dsa::hash_verify(&pair.public_key(), msg, &sig, ctx, hash).unwrap());
    let other = slh_dsa::hash_sign_with_rng(&sk, msg, ctx, hash, &mut rng(10)).unwrap();
    assert_ne!(other.as_bytes(), sig.as_bytes());
}

#[cfg(feature = "xwing")]
#[test]
fn xwing_draws_the_seeds_it_documents() {
    use rand::RngCore;
    use turtl::xwing;
    let pair = xwing::KeyPair::generate_with_rng(&mut rng(11)).unwrap();
    let mut seed = [0u8; 32];
    rng(11).fill_bytes(&mut seed);
    let expected = xwing::KeyPair::from_seed(&seed).unwrap();
    assert_eq!(
        pair.public_key().as_bytes(),
        expected.public_key().as_bytes()
    );

    let pk = pair.public_key();
    let (ct, ss) = xwing::encapsulate_with_rng(&pk, &mut rng(12)).unwrap();
    let mut eseed = [0u8; 64];
    rng(12).fill_bytes(&mut eseed);
    let (ct2, ss2) = xwing::encapsulate_deterministic(&pk, &eseed).unwrap();
    assert_eq!(ct.as_bytes(), ct2.as_bytes());
    assert_eq!(ss.as_bytes(), ss2.as_bytes());
    assert_eq!(xwing::decapsulate(&pair.private_key(), &ct).unwrap(), ss);
}

/// Without the operating system's generator, hedged signing has no randomness
/// and must fail rather than sign deterministically. Deterministic signing works.
#[cfg(not(feature = "getrandom"))]
#[test]
fn hedged_signing_needs_getrandom() {
    let pair = dsa::KeyPair::generate_with_rng(dsa::ParameterSet::MlDsa44, &mut rng(13)).unwrap();
    let sk = pair.private_key();
    let hedged = dsa::sign(&sk, b"m", b"", dsa::SigningMode::Hedged);
    assert_eq!(hedged.unwrap_err(), turtl::error::Error::RandomnessError);
    assert!(dsa::sign(&sk, b"m", b"", dsa::SigningMode::Deterministic).is_ok());
    let hash = dsa::HashFunction::SHA3_256;
    let hedged = dsa::hash_sign(&sk, b"m", b"", hash, dsa::SigningMode::Hedged);
    assert_eq!(hedged.unwrap_err(), turtl::error::Error::RandomnessError);

    let ps = slh_dsa::ParameterSet::SlhDsaShake128f;
    let sk = slh_dsa::KeyPair::generate_with_rng(ps, &mut rng(14))
        .unwrap()
        .private_key();
    let hedged = slh_dsa::sign(&sk, b"m", b"", dsa::SigningMode::Hedged);
    assert_eq!(hedged.unwrap_err(), turtl::error::Error::RandomnessError);
    assert!(slh_dsa::sign(&sk, b"m", b"", dsa::SigningMode::Deterministic).is_ok());
}

/// HashML-DSA and HashSLH-DSA with every pre-hash turtl offers: with the same
/// randomness, the reference crates must give the same signature, which
/// checks each OID and digest length.
#[test]
fn every_pre_hash_matches_the_reference() {
    use dsa::HashFunction as H;
    use sha2::Digest as _;
    use sha3::digest::{Digest, ExtendableOutput, Update, XofReader};
    let msg = b"pre-hashed message".as_slice();
    let ctx = b"ctx".as_slice();
    let xof = |mut reader: Box<dyn XofReader>, n: usize| {
        let mut out = vec![0u8; n];
        reader.read(&mut out);
        out
    };
    // The hash, the digest the references sign, and their name for its OID.
    type Case = (H, Vec<u8>, [u8; 11], [u8; 11]);
    let cases: Vec<Case> = vec![
        (
            H::SHA3_256,
            sha3::Sha3_256::digest(msg).to_vec(),
            fips204::pre_hash::SHA3_256,
            fips205::pre_hash::SHA3_256,
        ),
        (
            H::SHA3_512,
            sha3::Sha3_512::digest(msg).to_vec(),
            fips204::pre_hash::SHA3_512,
            fips205::pre_hash::SHA3_512,
        ),
        (
            H::SHAKE128,
            xof(
                Box::new(sha3::Shake128::default().chain(msg).finalize_xof()),
                32,
            ),
            fips204::pre_hash::SHAKE_128,
            fips205::pre_hash::SHAKE_128,
        ),
        (
            H::SHAKE256,
            xof(
                Box::new(sha3::Shake256::default().chain(msg).finalize_xof()),
                64,
            ),
            fips204::pre_hash::SHAKE_256,
            fips205::pre_hash::SHAKE_256,
        ),
        (
            H::SHA3_224,
            sha3::Sha3_224::digest(msg).to_vec(),
            fips204::pre_hash::SHA3_224,
            fips205::pre_hash::SHA3_224,
        ),
        (
            H::SHA3_384,
            sha3::Sha3_384::digest(msg).to_vec(),
            fips204::pre_hash::SHA3_384,
            fips205::pre_hash::SHA3_384,
        ),
        (
            H::SHA2_224,
            sha2::Sha224::digest(msg).to_vec(),
            fips204::pre_hash::SHA2_224,
            fips205::pre_hash::SHA2_224,
        ),
        (
            H::SHA2_256,
            sha2::Sha256::digest(msg).to_vec(),
            fips204::pre_hash::SHA2_256,
            fips205::pre_hash::SHA2_256,
        ),
        (
            H::SHA2_384,
            sha2::Sha384::digest(msg).to_vec(),
            fips204::pre_hash::SHA2_384,
            fips205::pre_hash::SHA2_384,
        ),
        (
            H::SHA2_512,
            sha2::Sha512::digest(msg).to_vec(),
            fips204::pre_hash::SHA2_512,
            fips205::pre_hash::SHA2_512,
        ),
        (
            H::SHA2_512_224,
            sha2::Sha512_224::digest(msg).to_vec(),
            fips204::pre_hash::SHA2_512_224,
            fips205::pre_hash::SHA2_512_224,
        ),
        (
            H::SHA2_512_256,
            sha2::Sha512_256::digest(msg).to_vec(),
            fips204::pre_hash::SHA2_512_256,
            fips205::pre_hash::SHA2_512_256,
        ),
    ];

    use fips204::traits::{KeyGen as _, Signer as _};
    let pair = dsa::KeyPair::generate_with_rng(dsa::ParameterSet::MlDsa44, &mut rng(20)).unwrap();
    let (_, rsk) = fips204::ml_dsa_44::KG::try_keygen_with_rng(&mut rng(20)).unwrap();
    let slh = slh_dsa::ParameterSet::SlhDsaShake128f;
    let spair = slh_dsa::KeyPair::generate_with_rng(slh, &mut rng(21)).unwrap();
    let (_, rssk) = fips205::slh_dsa_shake_128f::try_keygen_with_rng(&mut rng(21)).unwrap();
    for (i, (hash, digest, oid204, oid205)) in cases.into_iter().enumerate() {
        let seed = 30 + i as u64;
        let sk = pair.private_key();
        let sig = dsa::hash_sign_with_rng(&sk, msg, ctx, hash, &mut rng(seed)).unwrap();
        let expected = rsk
            .try_hash_sign_with_rng(&mut rng(seed), &digest, ctx, &oid204)
            .unwrap();
        assert_eq!(sig.as_bytes(), expected, "HashML-DSA {hash:?}");

        let sk = spair.private_key();
        let sig = slh_dsa::hash_sign_with_rng(&sk, msg, ctx, hash, &mut rng(seed)).unwrap();
        let expected = fips205::traits::Signer::try_hash_sign_with_rng(
            &rssk,
            &mut rng(seed),
            &digest,
            ctx,
            &oid205,
            true,
        )
        .unwrap();
        assert_eq!(sig.as_bytes(), expected, "HashSLH-DSA {hash:?}");
    }
}
