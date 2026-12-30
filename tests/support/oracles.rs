//! Adversarial differential oracles: turtl vs. the `fips203` / `fips204` / `fips205`
//! reference implementations on attacker-controlled bytes.
//!
//! Every oracle takes raw input bytes, interprets the first byte as a parameter
//! set selector, and panics (= finding) whenever turtl and the reference
//! disagree, or turtl panics / returns an error where the standard says the
//! operation must succeed or return `false`. It returns whether the input got
//! past length/validity checks and actually exercised the algorithm.
//!
//! Shared by the libFuzzer targets in `fuzz/fuzz_targets/` (coverage-guided,
//! nightly) and by `tests/adversarial.rs` (seeded random inputs, stable CI).

#![allow(dead_code)]

use fips203::traits::{Decaps as _, Encaps as _, KeyGen as _, SerDes as _};
use fips204::traits::{KeyGen as _, SerDes as _, Signer as _, Verifier as _};
use fips205::traits::{SerDes as _, Signer as _, Verifier as _};
use std::sync::OnceLock;
use turtl::{dsa, kem, slh_dsa};

const KEM_D: [u8; 32] = [0x5a; 32];
const KEM_Z: [u8; 32] = [0xa5; 32];
const DSA_XI: [u8; 32] = [0x3c; 32];
const FIXED_MSG: &[u8] = b"adversarial oracle message";

/// Split `data` into (selector, rest).
fn split(data: &[u8]) -> Option<(u8, &[u8])> {
    data.split_first().map(|(s, r)| (*s % 3, r))
}

// ---------------------------------------------------------------- ML-KEM ----

macro_rules! kem_oracles {
    ($refmod:path, $ps:expr, $decaps:ident, $encaps:ident, $dk:ident) => {
        /// Decapsulate attacker ciphertexts under a fixed key: turtl must return
        /// exactly the reference's shared secret (including the implicit-rejection
        /// value for invalid ciphertexts).
        fn $decaps(ct: &[u8]) -> bool {
            use $refmod as r;
            let turtl_ct = kem::Ciphertext::new(ct.to_vec(), $ps);
            let Ok(ct_arr) = <[u8; r::CT_LEN]>::try_from(ct) else {
                assert!(
                    turtl_ct.is_err(),
                    "turtl accepted a {}-byte ciphertext",
                    ct.len()
                );
                return false;
            };
            let turtl_ct = turtl_ct.expect("turtl rejected a correctly sized ciphertext");

            static KEYS: OnceLock<(r::DecapsKey, kem::PrivateKey)> = OnceLock::new();
            let (ref_dk, sk) = KEYS.get_or_init(|| {
                let kp = kem::KeyPair::from_seeds(&KEM_D, &KEM_Z, $ps).unwrap();
                (r::KG::keygen_from_seed(KEM_D, KEM_Z).1, kp.private_key())
            });
            let ref_ss = ref_dk
                .try_decaps(&r::CipherText::try_from_bytes(ct_arr).unwrap())
                .unwrap()
                .into_bytes();

            let ss = kem::decapsulate(sk, &turtl_ct).expect("decaps errored");
            assert_eq!(
                ss.as_bytes(),
                &ref_ss,
                "decaps shared secret differs from reference"
            );
            true
        }

        /// Attacker-chosen encapsulation key: turtl must accept exactly the keys
        /// the reference accepts, and encapsulate identically to them.
        fn $encaps(data: &[u8]) -> bool {
            use $refmod as r;
            if data.len() < 32 {
                return false;
            }
            let (m, ek) = data.split_at(32);
            let m: [u8; 32] = m.try_into().unwrap();
            let turtl_pk = kem::PublicKey::new(ek.to_vec(), $ps);
            let Ok(ek_arr) = <[u8; r::EK_LEN]>::try_from(ek) else {
                assert!(turtl_pk.is_err(), "turtl accepted a {}-byte ek", ek.len());
                return false;
            };
            let ref_ek = r::EncapsKey::try_from_bytes(ek_arr);
            assert_eq!(
                turtl_pk.is_ok(),
                ref_ek.is_ok(),
                "ek acceptance differs (turtl {:?})",
                turtl_pk.as_ref().err()
            );
            let (Ok(pk), Ok(ref_ek)) = (turtl_pk, ref_ek) else {
                return false;
            };

            let (ref_ss, ref_ct) = ref_ek.encaps_from_seed(&m);
            let (ct, ss) = kem::encapsulate_deterministic(&pk, &m).expect("encaps errored");
            assert_eq!(
                ct.as_bytes(),
                &ref_ct.into_bytes()[..],
                "ciphertext differs"
            );
            assert_eq!(ss.as_bytes(), &ref_ss.into_bytes(), "shared secret differs");
            true
        }

        /// Attacker-chosen decapsulation key: acceptance must match the reference,
        /// and an accepted key must decapsulate a fixed ciphertext identically.
        fn $dk(dk: &[u8]) -> bool {
            use $refmod as r;
            let turtl_sk = kem::PrivateKey::new(dk.to_vec(), $ps);
            let Ok(dk_arr) = <[u8; r::DK_LEN]>::try_from(dk) else {
                assert!(turtl_sk.is_err(), "turtl accepted a {}-byte dk", dk.len());
                return false;
            };
            // turtl rejects a malformed key up front; the reference rejects some
            // only on use. Compare the overall outcome, and require that a key
            // turtl accepts can always be used.
            let ct_bytes = [0x11u8; r::CT_LEN];
            let ref_ss = r::DecapsKey::try_from_bytes(dk_arr).and_then(|dk| {
                dk.try_decaps(&r::CipherText::try_from_bytes(ct_bytes).unwrap())
                    .map(|k| k.into_bytes())
            });
            let ct = kem::Ciphertext::new(ct_bytes.to_vec(), $ps).unwrap();
            let ss = turtl_sk.map(|sk| {
                *kem::decapsulate(&sk, &ct)
                    .expect("accepted dk failed")
                    .as_bytes()
            });
            match (ss, ref_ss) {
                (Ok(a), Ok(b)) => {
                    assert_eq!(a, b, "decaps under attacker dk differs");
                    true
                }
                (Err(_), Err(_)) => false,
                (a, b) => panic!("decaps outcome differs: turtl {a:?}, ref {b:?}"),
            }
        }
    };
}

kem_oracles!(
    fips203::ml_kem_512,
    kem::ParameterSet::MlKem512,
    kem_decaps_512,
    kem_encaps_512,
    kem_dk_512
);
kem_oracles!(
    fips203::ml_kem_768,
    kem::ParameterSet::MlKem768,
    kem_decaps_768,
    kem_encaps_768,
    kem_dk_768
);
kem_oracles!(
    fips203::ml_kem_1024,
    kem::ParameterSet::MlKem1024,
    kem_decaps_1024,
    kem_encaps_1024,
    kem_dk_1024
);

pub fn kem_decaps(data: &[u8]) -> bool {
    let Some((sel, rest)) = split(data) else {
        return false;
    };
    [kem_decaps_512, kem_decaps_768, kem_decaps_1024][sel as usize](rest)
}

pub fn kem_encaps(data: &[u8]) -> bool {
    let Some((sel, rest)) = split(data) else {
        return false;
    };
    [kem_encaps_512, kem_encaps_768, kem_encaps_1024][sel as usize](rest)
}

pub fn kem_dk(data: &[u8]) -> bool {
    let Some((sel, rest)) = split(data) else {
        return false;
    };
    [kem_dk_512, kem_dk_768, kem_dk_1024][sel as usize](rest)
}

// ---------------------------------------------------------------- ML-DSA ----

/// Apply sparse `(position, xor)` edits to `base`.
fn apply_edits(base: &mut [u8], edits: &[u8]) {
    for e in edits.as_chunks::<3>().0 {
        let pos = u16::from_le_bytes([e[0], e[1]]) as usize % base.len();
        base[pos] ^= e[2];
    }
}

macro_rules! dsa_oracles {
    ($refmod:path, $ps:expr, $verify:ident, $pk:ident, $sk:ident) => {
        /// Verify attacker signatures (raw bytes, or sparse edits of a valid
        /// signature to reach deep decode paths): turtl's verdict must equal the
        /// reference's, and a well-sized signature must never produce `Err`.
        fn $verify(data: &[u8]) -> bool {
            use $refmod as r;
            let (Some(&mode), Some(&ctx_len)) = (data.first(), data.get(1)) else {
                return false;
            };
            let rest = &data[2..];
            let ctx_len = (ctx_len as usize).min(rest.len());
            let (ctx, payload) = rest.split_at(ctx_len);

            static KEYS: OnceLock<(r::PublicKey, r::PrivateKey, dsa::PublicKey)> = OnceLock::new();
            static SIG: OnceLock<Vec<u8>> = OnceLock::new();
            let (ref_pk, ref_sk, turtl_pk) = KEYS.get_or_init(|| {
                let (pk, sk) = r::KG::keygen_from_seed(&DSA_XI);
                let kp = dsa::KeyPair::from_seed(&DSA_XI, $ps).unwrap();
                (pk, sk, kp.public_key())
            });

            let sig_bytes: Vec<u8> = if mode & 1 == 0 {
                payload.to_vec()
            } else {
                // Start from a genuine signature over FIXED_MSG with this context.
                let sign = || {
                    ref_sk
                        .try_sign_with_seed(&[0u8; 32], FIXED_MSG, ctx)
                        .map(|s| s.to_vec())
                        .unwrap_or_else(|_| vec![0u8; r::SIG_LEN])
                };
                let mut sig = if ctx.is_empty() {
                    SIG.get_or_init(sign).clone()
                } else {
                    sign()
                };
                apply_edits(&mut sig, payload);
                sig
            };
            let msg: &[u8] = if mode & 1 == 0 { b"" } else { FIXED_MSG };

            let turtl_sig = dsa::Signature::new(sig_bytes.clone(), $ps);
            let Ok(sig_arr) = <[u8; r::SIG_LEN]>::try_from(&sig_bytes[..]) else {
                assert!(
                    turtl_sig.is_err(),
                    "turtl accepted a {}-byte signature",
                    sig_bytes.len()
                );
                return false;
            };
            let turtl_sig = turtl_sig.expect("turtl rejected a correctly sized signature");

            let ref_ok = ref_pk.verify(msg, &sig_arr, ctx);
            match dsa::verify(turtl_pk, msg, &turtl_sig, ctx) {
                Ok(ok) => assert_eq!(ok, ref_ok, "verify verdict differs from reference"),
                Err(turtl::Error::ContextTooLong) => assert!(ctx.len() > 255),
                Err(e) => panic!("verify returned Err({e:?}) for a well-sized signature"),
            }
            // External mu must reach the same verdict.
            if let Ok(mu) = dsa::Mu::new(turtl_pk, msg, ctx) {
                let by_mu = dsa::verify_mu(turtl_pk, &mu, &turtl_sig);
                assert_eq!(
                    by_mu,
                    Ok(ref_ok),
                    "verify_mu verdict differs from reference"
                );
            }
            true
        }

        /// Attacker-chosen public key against a genuine signature.
        fn $pk(pk: &[u8]) -> bool {
            use $refmod as r;
            let turtl_pk = dsa::PublicKey::new(pk.to_vec(), $ps);
            let Ok(pk_arr) = <[u8; r::PK_LEN]>::try_from(pk) else {
                assert!(
                    turtl_pk.is_err(),
                    "turtl accepted a {}-byte public key",
                    pk.len()
                );
                return false;
            };
            let ref_pk = r::PublicKey::try_from_bytes(pk_arr);
            assert_eq!(
                turtl_pk.is_ok(),
                ref_pk.is_ok(),
                "public key acceptance differs"
            );
            let (Ok(turtl_pk), Ok(ref_pk)) = (turtl_pk, ref_pk) else {
                return false;
            };

            static SIG: OnceLock<[u8; r::SIG_LEN]> = OnceLock::new();
            let sig = SIG.get_or_init(|| {
                let (_, ref_sk) = r::KG::keygen_from_seed(&DSA_XI);
                ref_sk
                    .try_sign_with_seed(&[0u8; 32], FIXED_MSG, b"")
                    .unwrap()
            });
            let turtl_sig = dsa::Signature::new(sig.to_vec(), $ps).unwrap();
            let ref_ok = ref_pk.verify(FIXED_MSG, sig, b"");
            let ok = dsa::verify(&turtl_pk, FIXED_MSG, &turtl_sig, b"")
                .expect("verify errored under an accepted public key");
            assert_eq!(ok, ref_ok, "verify verdict under attacker pk differs");
            true
        }

        /// Attacker-chosen private key: acceptance must match the reference, and
        /// an accepted key must sign deterministically to the same bytes.
        fn $sk(sk: &[u8]) -> bool {
            use $refmod as r;
            let turtl_sk = dsa::PrivateKey::new(sk.to_vec(), $ps);
            let Ok(sk_arr) = <[u8; r::SK_LEN]>::try_from(sk) else {
                assert!(
                    turtl_sk.is_err(),
                    "turtl accepted a {}-byte private key",
                    sk.len()
                );
                return false;
            };
            let ref_sk = r::PrivateKey::try_from_bytes(sk_arr);
            let turtl_sig = turtl_sk
                .as_ref()
                .ok()
                .map(|k| dsa::sign(k, FIXED_MSG, b"", dsa::SigningMode::Deterministic));
            match (ref_sk, turtl_sig) {
                (Ok(ref_sk), Some(Ok(sig))) => {
                    let ref_sig = ref_sk
                        .try_sign_with_seed(&[0u8; 32], FIXED_MSG, b"")
                        .unwrap();
                    assert_eq!(
                        sig.as_bytes(),
                        &ref_sig[..],
                        "signature under attacker sk differs"
                    );
                }
                (Ok(_), None) => panic!("turtl rejected a private key the reference accepts"),
                (Ok(_), other) => panic!("turtl accepted this sk but signing gave {other:?}"),
                (Err(_), Some(Ok(_))) => {
                    panic!("turtl signed with a private key the reference rejects")
                }
                (Err(_), _) => {}
            }
            turtl_sk.is_ok()
        }
    };
}

dsa_oracles!(
    fips204::ml_dsa_44,
    dsa::ParameterSet::MlDsa44,
    dsa_verify_44,
    dsa_pk_44,
    dsa_sk_44
);
dsa_oracles!(
    fips204::ml_dsa_65,
    dsa::ParameterSet::MlDsa65,
    dsa_verify_65,
    dsa_pk_65,
    dsa_sk_65
);
dsa_oracles!(
    fips204::ml_dsa_87,
    dsa::ParameterSet::MlDsa87,
    dsa_verify_87,
    dsa_pk_87,
    dsa_sk_87
);

pub fn dsa_verify(data: &[u8]) -> bool {
    let Some((sel, rest)) = split(data) else {
        return false;
    };
    [dsa_verify_44, dsa_verify_65, dsa_verify_87][sel as usize](rest)
}

pub fn dsa_pk(data: &[u8]) -> bool {
    let Some((sel, rest)) = split(data) else {
        return false;
    };
    [dsa_pk_44, dsa_pk_65, dsa_pk_87][sel as usize](rest)
}

pub fn dsa_sk(data: &[u8]) -> bool {
    let Some((sel, rest)) = split(data) else {
        return false;
    };
    [dsa_sk_44, dsa_sk_65, dsa_sk_87][sel as usize](rest)
}

// --------------------------------------------------------------- SLH-DSA ----

/// The context of the genuine SLH-DSA signatures.
const SLH_CTX: &[u8] = b"ctx";

macro_rules! slh_oracle {
    ($refmod:path, $ps:expr, $verify:ident) => {
        /// Edit the signature, public key, message or context of a genuine
        /// signature, or supply all of the signature. turtl's verdict must equal
        /// the reference's, and nothing but the genuine input may verify.
        fn $verify(data: &[u8]) -> bool {
            use $refmod as r;
            let Some((&mode, payload)) = data.split_first() else {
                return false;
            };
            static GENUINE: OnceLock<([u8; r::PK_LEN], Vec<u8>)> = OnceLock::new();
            let (good_pk, good_sig) = GENUINE.get_or_init(|| {
                let n = r::PK_LEN / 2;
                // PK.root from turtl: `tests/slh_dsa.rs` checks it.
                let kp = slh_dsa::KeyPair::from_seeds(&vec![1; n], &vec![2; n], &vec![3; n], $ps)
                    .unwrap();
                let sk = kp.private_key().as_bytes().try_into().unwrap();
                let sig = r::PrivateKey::try_from_bytes(sk)
                    .unwrap()
                    .try_sign_with_rng(
                        // Deterministic signing (`false`) draws nothing from it.
                        &mut <rand_chacha_06::ChaCha20Rng as rand_chacha_06::rand_core::SeedableRng>::from_seed([0; 32]),
                        FIXED_MSG,
                        SLH_CTX,
                        false,
                    )
                    .unwrap();
                (kp.public_key().as_bytes().try_into().unwrap(), sig.to_vec())
            });

            let (mut pk, mut sig) = (*good_pk, good_sig.clone());
            let (mut msg, mut ctx) = (FIXED_MSG, SLH_CTX);
            match mode % 8 {
                0 => sig = payload.to_vec(),
                1 => apply_edits(&mut pk, payload),
                2 => msg = payload,
                3 => ctx = payload,
                _ => apply_edits(&mut sig, payload),
            }
            let turtl_sig = slh_dsa::Signature::new(sig.clone(), $ps);
            let Ok(sig_arr) = <[u8; r::SIG_LEN]>::try_from(&sig[..]) else {
                assert!(turtl_sig.is_err(), "turtl accepted {} bytes", sig.len());
                return false;
            };
            let turtl_sig = turtl_sig.expect("turtl rejected a correctly sized signature");
            let turtl_pk = slh_dsa::PublicKey::new(pk.to_vec(), $ps).unwrap();
            let ref_pk = r::PublicKey::try_from_bytes(pk).unwrap();

            // A pure signature must never pass as a pre-hash one.
            let hashed = mode & 0x80 != 0;
            let (verdict, ref_ok) = if hashed {
                let hash = slh_dsa::HashFunction::SHAKE256;
                (
                    slh_dsa::hash_verify(&turtl_pk, msg, &turtl_sig, ctx, hash),
                    ref_pk.hash_verify(
                        &turtl::common::hash::shake256(msg, 64),
                        &sig_arr,
                        ctx,
                        &fips205::pre_hash::SHAKE_256,
                    ),
                )
            } else {
                (
                    slh_dsa::verify(&turtl_pk, msg, &turtl_sig, ctx),
                    ref_pk.verify(msg, &sig_arr, ctx),
                )
            };
            if ctx.len() > 255 {
                assert_eq!(verdict, Err(turtl::Error::ContextTooLong));
                return false;
            }
            let genuine = pk == *good_pk && sig == *good_sig && msg == FIXED_MSG && ctx == SLH_CTX;
            assert_eq!(verdict, Ok(ref_ok), "verdict differs from reference");
            assert_eq!(ref_ok, genuine && !hashed, "forgery");
            true
        }
    };
}

slh_oracle!(
    fips205::slh_dsa_shake_128f,
    slh_dsa::ParameterSet::SlhDsaShake128f,
    slh_verify_128f
);
slh_oracle!(
    fips205::slh_dsa_shake_192f,
    slh_dsa::ParameterSet::SlhDsaShake192f,
    slh_verify_192f
);
slh_oracle!(
    fips205::slh_dsa_shake_256f,
    slh_dsa::ParameterSet::SlhDsaShake256f,
    slh_verify_256f
);
slh_oracle!(
    fips205::slh_dsa_shake_128s,
    slh_dsa::ParameterSet::SlhDsaShake128s,
    slh_verify_128s
);
slh_oracle!(
    fips205::slh_dsa_shake_192s,
    slh_dsa::ParameterSet::SlhDsaShake192s,
    slh_verify_192s
);
slh_oracle!(
    fips205::slh_dsa_shake_256s,
    slh_dsa::ParameterSet::SlhDsaShake256s,
    slh_verify_256s
);

slh_oracle!(
    fips205::slh_dsa_sha2_128f,
    slh_dsa::ParameterSet::SlhDsaSha2_128f,
    slh_verify_sha2_128f
);
slh_oracle!(
    fips205::slh_dsa_sha2_192f,
    slh_dsa::ParameterSet::SlhDsaSha2_192f,
    slh_verify_sha2_192f
);
slh_oracle!(
    fips205::slh_dsa_sha2_256f,
    slh_dsa::ParameterSet::SlhDsaSha2_256f,
    slh_verify_sha2_256f
);
slh_oracle!(
    fips205::slh_dsa_sha2_128s,
    slh_dsa::ParameterSet::SlhDsaSha2_128s,
    slh_verify_sha2_128s
);
slh_oracle!(
    fips205::slh_dsa_sha2_192s,
    slh_dsa::ParameterSet::SlhDsaSha2_192s,
    slh_verify_sha2_192s
);
slh_oracle!(
    fips205::slh_dsa_sha2_256s,
    slh_dsa::ParameterSet::SlhDsaSha2_256s,
    slh_verify_sha2_256s
);

/// The selector counts the SHAKE sets, `f` then `s`, then the SHA-2 sets in
/// the same order.
pub fn slh_verify(data: &[u8]) -> bool {
    let Some((sel, rest)) = data.split_first() else {
        return false;
    };
    [
        slh_verify_128f,
        slh_verify_192f,
        slh_verify_256f,
        slh_verify_128s,
        slh_verify_192s,
        slh_verify_256s,
        slh_verify_sha2_128f,
        slh_verify_sha2_192f,
        slh_verify_sha2_256f,
        slh_verify_sha2_128s,
        slh_verify_sha2_192s,
        slh_verify_sha2_256s,
    ][*sel as usize % 12](rest)
}

// ------------------------------------------------------- libFuzzer entry ----
//
// Raw fuzzer bytes almost never have the exact length an oracle needs, so fed
// directly they stop at the length check and test nothing. These entry points
// reshape them into correctly sized variations of a genuine object. Layout:
// [parameter set, mode, payload...].

/// Genuine (ek, dk, ct) and (pk, sk) encodings per parameter set.
struct Bases {
    kem: [[Vec<u8>; 3]; 3],
    dsa: [[Vec<u8>; 2]; 3],
}

fn bases() -> &'static Bases {
    static B: OnceLock<Bases> = OnceLock::new();
    B.get_or_init(|| {
        use dsa::ParameterSet as D;
        use kem::ParameterSet as K;
        Bases {
            kem: [K::MlKem512, K::MlKem768, K::MlKem1024].map(|ps| {
                let kp = kem::KeyPair::from_seeds(&KEM_D, &KEM_Z, ps).unwrap();
                let (pk, sk) = (kp.public_key(), kp.private_key());
                let (ct, _) = kem::encapsulate_deterministic(&pk, &[0x33; 32]).unwrap();
                [pk.as_bytes(), sk.as_bytes(), ct.as_bytes()].map(<[u8]>::to_vec)
            }),
            dsa: [D::MlDsa44, D::MlDsa65, D::MlDsa87].map(|ps| {
                let kp = dsa::KeyPair::from_seed(&DSA_XI, ps).unwrap();
                [
                    kp.public_key().as_bytes().to_vec(),
                    kp.private_key().as_bytes().to_vec(),
                ]
            }),
        }
    })
}

/// Turn fuzzer bytes into a variation of `base`.
fn reshape(mode: u8, payload: &[u8], base: &[u8]) -> Vec<u8> {
    let mut v = base.to_vec();
    match mode % 8 {
        // the bytes as they are: exercises length checks
        0 => return payload.to_vec(),
        // payload repeated to the full length
        1 if !payload.is_empty() => {
            for (d, s) in v.iter_mut().zip(payload.iter().cycle()) {
                *d = *s;
            }
        }
        // payload written over the base at an offset
        2 | 3 if payload.len() > 2 => {
            let off = u16::from_le_bytes([payload[0], payload[1]]) as usize % v.len();
            for (d, s) in v[off..].iter_mut().zip(&payload[2..]) {
                *d = *s;
            }
        }
        // sparse (position, xor) edits
        _ => apply_edits(&mut v, payload),
    }
    v
}

/// Reduce packed 12-bit ML-KEM coefficients below q, so edited keys are valid.
fn repair_coeffs(bytes: &mut [u8]) {
    for c in bytes.as_chunks_mut::<3>().0 {
        let a = (c[0] as u16 | (c[1] as u16 & 0x0F) << 8) % 3329;
        let b = ((c[1] as u16) >> 4 | (c[2] as u16) << 4) % 3329;
        *c = [a as u8, (a >> 8 | b << 4) as u8, (b >> 4) as u8];
    }
}

fn fuzz_parts(data: &[u8]) -> Option<(u8, u8, &[u8])> {
    match data {
        [sel, mode, payload @ ..] => Some((sel % 3, *mode, payload)),
        _ => None,
    }
}

fn tagged(sel: u8, body: &[u8]) -> Vec<u8> {
    [&[sel], body].concat()
}

pub fn fuzz_kem_decaps(data: &[u8]) -> bool {
    let Some((sel, mode, payload)) = fuzz_parts(data) else {
        return false;
    };
    let ct = reshape(mode, payload, &bases().kem[sel as usize][2]);
    kem_decaps(&tagged(sel, &ct))
}

pub fn fuzz_kem_encaps(data: &[u8]) -> bool {
    let Some((sel, mode, payload)) = fuzz_parts(data) else {
        return false;
    };
    let base = &bases().kem[sel as usize][0];
    let mut ek = reshape(mode, payload, base);
    if mode & 0x40 == 0 && ek.len() == base.len() {
        repair_coeffs(&mut ek[..base.len() - 32]);
    }
    kem_encaps(&[&[sel][..], &[mode; 32], &ek].concat())
}

pub fn fuzz_kem_dk(data: &[u8]) -> bool {
    let Some((sel, mode, payload)) = fuzz_parts(data) else {
        return false;
    };
    let base = &bases().kem[sel as usize][1];
    let mut dk = reshape(mode, payload, base);
    // Usually repair H(ek), so that an edited ek gets past the hash check.
    if mode & 0x80 == 0 && dk.len() == base.len() {
        let k = sel as usize + 2;
        if mode & 0x40 == 0 {
            repair_coeffs(&mut dk[..768 * k]);
        }
        let h = turtl::common::hash::sha3_256(&dk[384 * k..768 * k + 32]);
        dk[768 * k + 32..768 * k + 64].copy_from_slice(&h);
    }
    kem_dk(&tagged(sel, &dk))
}

pub fn fuzz_dsa_verify(data: &[u8]) -> bool {
    let Some((sel, mode, payload)) = fuzz_parts(data) else {
        return false;
    };
    if mode & 1 == 1 {
        // sparse edits of a genuine signature
        return dsa_verify(&[&[sel, 1], payload].concat());
    }
    let len = [2420, 3309, 4627][sel as usize];
    let sig = reshape(mode >> 1, payload, &vec![0u8; len]);
    dsa_verify(&[&[sel, 0, 0], &sig[..]].concat())
}

pub fn fuzz_dsa_pk(data: &[u8]) -> bool {
    let Some((sel, mode, payload)) = fuzz_parts(data) else {
        return false;
    };
    let pk = reshape(mode, payload, &bases().dsa[sel as usize][0]);
    dsa_pk(&tagged(sel, &pk))
}

pub fn fuzz_dsa_sk(data: &[u8]) -> bool {
    let Some((sel, mode, payload)) = fuzz_parts(data) else {
        return false;
    };
    let sk = reshape(mode, payload, &bases().dsa[sel as usize][1]);
    dsa_sk(&tagged(sel, &sk))
}

pub fn fuzz_slh_verify(data: &[u8]) -> bool {
    // Every mode but 0 already yields a signature of the right length.
    match data {
        [sel, mode, payload @ ..] if mode % 8 == 0 => {
            let len = [17088, 35664, 49856, 7856, 16224, 29792][*sel as usize % 12 % 6];
            let sig = reshape(mode >> 3, payload, &vec![0u8; len]);
            slh_verify(&[&[*sel, *mode], &sig[..]].concat())
        }
        _ => slh_verify(data),
    }
}
