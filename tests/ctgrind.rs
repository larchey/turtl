//! Secret-independence check under Valgrind (the "ctgrind" technique).
//!
//! Secret bytes are marked as undefined, and memcheck then reports every branch
//! and every memory index that depends on them. Unlike the t-tests in
//! `timing_leakage.rs` this involves no measurement, so it has no noise and
//! looks at the code as the optimizer left it.
//!
//! Some values computed from secrets are meant to be revealed: the public key,
//! the signature, and whether ML-DSA rejects a sample or a signing attempt. The
//! library marks those with `declassify`, which does something only under
//! `--cfg turtl_ctgrind`. To run it:
//!
//! ```text
//! export RUSTFLAGS="--cfg turtl_ctgrind"
//! cargo test --release --test ctgrind --no-run   # prints the path of <binary>
//! valgrind --expensive-definedness-checks=yes <binary> --ignored --test-threads=1
//! ```
#![cfg(all(
    turtl_ctgrind,
    any(target_arch = "x86_64", target_arch = "aarch64"),
    target_os = "linux"
))]

use std::hint::black_box;
use turtl::security::declassify::HOOK;
use turtl::{dsa, kem, slh_dsa};

/// Valgrind client request (`valgrind.h`). Does nothing outside Valgrind.
#[cfg(target_arch = "x86_64")]
fn request(args: [usize; 6]) -> usize {
    let mut result = 0usize;
    // SAFETY: the rotations add up to 128 bits and `xchg rbx, rbx` is a no-op,
    // so on a real CPU this only moves `result` to itself.
    unsafe {
        std::arch::asm!(
            "rol rdi, 3", "rol rdi, 13", "rol rdi, 61", "rol rdi, 51",
            "xchg rbx, rbx",
            in("rax") args.as_ptr(),
            inout("rdx") result,
            inout("rdi") 0usize => _,
        );
    }
    result
}

/// Valgrind client request (`valgrind.h`). Does nothing outside Valgrind.
#[cfg(target_arch = "aarch64")]
fn request(args: [usize; 6]) -> usize {
    let mut result = 0usize;
    // SAFETY: the rotations add up to 128 bits and `orr x10, x10, x10` is a
    // no-op, so on a real CPU this only moves `result` to itself.
    unsafe {
        std::arch::asm!(
            "ror x12, x12, #3", "ror x12, x12, #13", "ror x12, x12, #51", "ror x12, x12, #61",
            "orr x10, x10, x10",
            in("x4") args.as_ptr(),
            inout("x3") result,
            inout("x12") 0usize => _,
        );
    }
    result
}

const RUNNING_ON_VALGRIND: usize = 0x1001;
const MAKE_MEM_UNDEFINED: usize = 0x4d43_0001;
const MAKE_MEM_DEFINED: usize = 0x4d43_0002;
const COUNT_ERRORS: usize = 0x1201;

fn secret(bytes: &[u8]) {
    let (ptr, len) = (bytes.as_ptr() as usize, bytes.len());
    request([MAKE_MEM_UNDEFINED, ptr, len, 0, 0, 0]);
}

fn mark_public(ptr: *const u8, len: usize) {
    request([MAKE_MEM_DEFINED, ptr as usize, len, 0, 0, 0]);
}

fn public(bytes: &[u8]) {
    mark_public(bytes.as_ptr(), bytes.len());
}

/// Memcheck errors raised while running `f`.
fn errors(f: impl FnOnce()) -> usize {
    assert_ne!(
        request([RUNNING_ON_VALGRIND, 0, 0, 0, 0, 0]),
        0,
        "run this under valgrind"
    );
    HOOK.get_or_init(|| mark_public);
    let before = request([COUNT_ERRORS, 0, 0, 0, 0, 0]);
    f();
    request([COUNT_ERRORS, 0, 0, 0, 0, 0]) - before
}

#[test]
#[ignore = "run under valgrind"]
fn ml_kem_has_no_secret_dependent_branch_or_index() {
    for (ps, k) in [
        (kem::ParameterSet::MlKem512, 2),
        (kem::ParameterSet::MlKem768, 3),
        (kem::ParameterSet::MlKem1024, 4),
    ] {
        let (d, z) = ([1; 32], [2; 32]);
        let keygen = errors(|| {
            secret(&d);
            secret(&z);
            black_box(kem::KeyPair::from_seeds(&d, &z, ps).unwrap());
            public(&d);
            public(&z);
        });
        assert_eq!(keygen, 0, "{ps:?} key generation");

        let kp = kem::KeyPair::from_seeds(&d, &z, ps).unwrap();
        let (pk, sk) = (kp.public_key(), kp.private_key());
        let m = [3; 32];
        let (good, _) = kem::encapsulate_deterministic(&pk, &m).unwrap();
        let mut bad = good.as_bytes().to_vec();
        bad[0] ^= 1;
        let bad = kem::Ciphertext::new(bad, ps).unwrap();

        let encaps = errors(|| {
            secret(&m);
            black_box(kem::encapsulate_deterministic(&pk, &m).unwrap());
            public(&m);
        });
        assert_eq!(encaps, 0, "{ps:?} encapsulation");

        // The secret parts of the key: s-hat, and the implicit-rejection value z.
        let key = sk.as_bytes();
        let mark_key = || {
            secret(&key[..384 * k]);
            secret(&key[key.len() - 32..]);
        };
        let load = errors(|| {
            mark_key();
            black_box(kem::PrivateKey::new(key.to_vec(), ps).unwrap());
            public(key);
        });
        assert_eq!(load, 0, "{ps:?} loading a private key");
        for (name, ct) in [("valid", &good), ("rejected", &bad)] {
            let decaps = errors(|| {
                mark_key();
                black_box(kem::decapsulate(&sk, ct).unwrap());
                public(key);
            });
            assert_eq!(decaps, 0, "{ps:?} decapsulation, {name} ciphertext");
        }
    }
}

#[test]
#[ignore = "run under valgrind"]
fn ml_dsa_has_no_secret_dependent_branch_or_index() {
    for ps in [
        dsa::ParameterSet::MlDsa44,
        dsa::ParameterSet::MlDsa65,
        dsa::ParameterSet::MlDsa87,
    ] {
        let xi = [4; 32];
        let keygen = errors(|| {
            secret(&xi);
            black_box(dsa::KeyPair::from_seed(&xi, ps).unwrap());
            public(&xi);
        });
        assert_eq!(keygen, 0, "{ps:?} key generation");

        let sk = dsa::KeyPair::from_seed(&xi, ps).unwrap().private_key();
        let key = sk.as_bytes();
        // The secret parts of the key: K, then s1, s2 and t0.
        let mark_key = || {
            secret(&key[32..64]);
            secret(&key[128..]);
        };
        let load = errors(|| {
            mark_key();
            black_box(dsa::PrivateKey::new(key.to_vec(), ps).unwrap());
            public(key);
        });
        assert_eq!(load, 0, "{ps:?} loading a private key");

        // Enough messages to go through every kind of rejection.
        let sign = errors(|| {
            mark_key();
            for i in 0..20 {
                black_box(dsa::sign(&sk, &[i], b"", dsa::SigningMode::Deterministic).unwrap());
            }
            public(key);
        });
        assert_eq!(sign, 0, "{ps:?} signing");

        let pk = dsa::KeyPair::from_seed(&xi, ps).unwrap().public_key();
        let sign_mu = errors(|| {
            mark_key();
            for i in 0..20 {
                let mu = dsa::Mu::new(&pk, &[i], b"").unwrap();
                black_box(dsa::sign_mu(&sk, &mu, dsa::SigningMode::Deterministic).unwrap());
            }
            public(key);
        });
        assert_eq!(sign_mu, 0, "{ps:?} signing mu");
    }
}

#[test]
#[ignore = "run under valgrind"]
fn slh_dsa_has_no_secret_dependent_branch_or_index() {
    // The code is the same for every set of a hash family, and slow under
    // Valgrind. `hashes_have_no_secret_dependent_branch_or_index` covers
    // SHA-512, which only the larger SHA-2 sets use.
    for ps in [
        slh_dsa::ParameterSet::SlhDsaShake128f,
        slh_dsa::ParameterSet::SlhDsaSha2_128f,
    ] {
        let n = ps.seed_size();
        let (sk_seed, sk_prf, pk_seed) = (vec![5; n], vec![6; n], vec![7; n]);
        let keygen = errors(|| {
            secret(&sk_seed);
            secret(&sk_prf);
            black_box(slh_dsa::KeyPair::from_seeds(&sk_seed, &sk_prf, &pk_seed, ps).unwrap());
            public(&sk_seed);
            public(&sk_prf);
        });
        assert_eq!(keygen, 0, "{ps:?} key generation");

        let kp = slh_dsa::KeyPair::from_seeds(&sk_seed, &sk_prf, &pk_seed, ps).unwrap();
        let sk = kp.private_key();
        let key = sk.as_bytes();
        let sign = errors(|| {
            secret(&key[..2 * n]);
            black_box(slh_dsa::sign(&sk, b"m", b"", dsa::SigningMode::Deterministic).unwrap());
            public(key);
        });
        assert_eq!(sign, 0, "{ps:?} signing");
    }
}

#[test]
#[ignore = "run under valgrind"]
fn hashes_have_no_secret_dependent_branch_or_index() {
    use turtl::common::keccak::{Sha3_256, Sha3_384, Sha3_512, Shake128, Shake256};
    use turtl::common::sha2::{self as t2, Hash};
    // Lengths across a block boundary for every rate, fed in uneven pieces.
    let key = [9u8; 100];
    let msg: Vec<u8> = (0..300).map(|i| i as u8).collect();
    fn sha2<H: Hash>(key: &[u8], msg: &[u8]) {
        let mut out = [0u8; 64];
        let mut h = H::new();
        msg.chunks(37).for_each(|p| h.update(p));
        h.finalize_into(&mut out[..H::OUTPUT]);
        t2::hmac::<H>(key, &[msg], &mut out[..H::OUTPUT]);
        t2::mgf1::<H>(&[key, msg], &mut out);
        black_box(out);
    }
    let errs = errors(|| {
        secret(&key);
        sha2::<t2::Sha256>(&key[..64], &msg);
        sha2::<t2::Sha384>(&key, &msg);
        sha2::<t2::Sha512>(&key, &msg);
        sha2::<t2::Sha512_256>(&key, &msg);
        public(&key);
    });
    assert_eq!(errs, 0, "SHA-2");
    let errs = errors(|| {
        secret(&key);
        black_box(Sha3_256::digest(&key));
        black_box(Sha3_384::digest(&key));
        black_box(Sha3_512::digest(&key));
        let mut out = [0u8; 400];
        let mut x = Shake128::shake128();
        x.absorb(&key);
        x.absorb(&msg);
        x.squeeze(&mut out[..1]);
        x.squeeze(&mut out[1..]);
        let mut x = Shake256::shake256();
        x.absorb(&msg[..3]);
        x.absorb(&key);
        x.squeeze(&mut out);
        turtl::common::hash::kmac256(&key, &msg, b"custom", &mut out[..64]);
        black_box(out);
        public(&key);
    });
    assert_eq!(errs, 0, "Keccak");
}

/// Control: a branch on a secret must be reported, otherwise a passing result
/// above means nothing.
#[test]
#[ignore = "run under valgrind"]
fn harness_detects_a_secret_branch() {
    let key = [1u8; 32];
    let n = errors(|| {
        secret(&key);
        if black_box(&key)[0] == 1 {
            black_box(0);
        }
        public(&key);
    });
    assert!(n > 0, "harness failed to detect a known leak");
}

#[cfg(feature = "xwing")]
#[test]
#[ignore = "run under valgrind"]
fn xwing_has_no_secret_dependent_branch_or_index() {
    use turtl::xwing;
    let seed = [4; 32];
    let keygen = errors(|| {
        secret(&seed);
        black_box(xwing::KeyPair::from_seed(&seed).unwrap());
        public(&seed);
    });
    assert_eq!(keygen, 0, "X-Wing key generation");

    let kp = xwing::KeyPair::from_seed(&seed).unwrap();
    let (pk, sk) = (kp.public_key(), kp.private_key());
    let eseed = [5; 64];
    let encaps = errors(|| {
        secret(&eseed);
        black_box(xwing::encapsulate_deterministic(&pk, &eseed).unwrap());
        public(&eseed);
    });
    assert_eq!(encaps, 0, "X-Wing encapsulation");

    let (good, _) = xwing::encapsulate_deterministic(&pk, &eseed).unwrap();
    let mut bad = good.as_bytes().to_vec();
    bad[0] ^= 1;
    let bad = xwing::Ciphertext::new(bad).unwrap();
    for (name, ct) in [("valid", &good), ("rejected", &bad)] {
        let decaps = errors(|| {
            // Only the seed can be marked from outside: mark it and derive
            // the key again, so that every derived secret is marked too.
            let seed = *sk.as_bytes();
            secret(&seed);
            let key = xwing::PrivateKey::new(&seed).unwrap();
            black_box(xwing::decapsulate(&key, ct).unwrap());
            public(&seed);
        });
        assert_eq!(decaps, 0, "X-Wing decapsulation, {name} ciphertext");
    }
}

/// A generator whose output is marked secret as it is handed out, so that
/// everything derived from it is tracked.
struct SecretRng(u8);

impl rand::TryRng for SecretRng {
    type Error = core::convert::Infallible;
    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        let mut b = [0; 4];
        self.try_fill_bytes(&mut b)?;
        Ok(u32::from_le_bytes(b))
    }
    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        let mut b = [0; 8];
        self.try_fill_bytes(&mut b)?;
        Ok(u64::from_le_bytes(b))
    }
    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), Self::Error> {
        for byte in dest.iter_mut() {
            self.0 = self.0.wrapping_mul(29).wrapping_add(11);
            *byte = self.0;
        }
        secret(dest);
        Ok(())
    }
}

impl rand::TryCryptoRng for SecretRng {}

#[test]
#[ignore = "run under valgrind"]
fn hybrid_has_no_secret_dependent_branch_or_index() {
    use turtl::hybrid::{self, Ciphertext, Group, KeyPair};
    for group in [
        Group::X25519MlKem768,
        Group::SecP256r1MlKem768,
        Group::SecP384r1MlKem1024,
    ] {
        let keygen = errors(|| {
            black_box(KeyPair::generate_with_rng(group, &mut SecretRng(1)).unwrap());
        });
        assert_eq!(keygen, 0, "{group:?} key generation");

        let pk = KeyPair::generate_with_rng(group, &mut SecretRng(1))
            .unwrap()
            .public_key();
        let encaps = errors(|| {
            black_box(hybrid::encapsulate_with_rng(&pk, &mut SecretRng(2)).unwrap());
        });
        assert_eq!(encaps, 0, "{group:?} encapsulation");

        let (good, _) = hybrid::encapsulate_with_rng(&pk, &mut SecretRng(2)).unwrap();
        let mut bad = good.as_bytes().to_vec();
        // A byte of the ML-KEM ciphertext: implicit rejection.
        let at = if group == Group::X25519MlKem768 {
            0
        } else {
            100
        };
        bad[at] ^= 1;
        let bad = Ciphertext::new(bad, group).unwrap();
        for (name, ct) in [("valid", &good), ("rejected", &bad)] {
            let decaps = errors(|| {
                let key = KeyPair::generate_with_rng(group, &mut SecretRng(1)).unwrap();
                black_box(hybrid::decapsulate(&key.private_key(), ct).unwrap());
            });
            assert_eq!(decaps, 0, "{group:?} decapsulation, {name} ciphertext");
        }
    }
}

#[cfg(feature = "ecdh")]
macro_rules! ecdh_ctgrind {
    ($test:ident, $curve:path, $len:literal, $name:literal) => {
        #[test]
        #[ignore = "run under valgrind"]
        fn $test() {
            use $curve::{PublicKey, SecretKey};
            // Scalars whose nibbles cover every table entry.
            let mut scalars = [[0u8; $len]; 3];
            for (i, b) in scalars[0].iter_mut().enumerate() {
                *b = (i * 0x11) as u8 & 0x7f;
            }
            scalars[1] = [0x3c; $len];
            scalars[2][$len - 1] = 1;
            let peer = SecretKey::from_bytes(&[0x2a; $len]).unwrap().public_key();
            let peer = PublicKey::from_sec1_bytes(&peer.to_uncompressed()).unwrap();
            for scalar in &scalars {
                let keygen = errors(|| {
                    secret(scalar);
                    let key = SecretKey::from_bytes(scalar).unwrap();
                    black_box(key.public_key());
                    public(scalar);
                });
                assert_eq!(keygen, 0, concat!($name, " public key"));
                let ecdh = errors(|| {
                    secret(scalar);
                    let key = SecretKey::from_bytes(scalar).unwrap();
                    black_box(key.diffie_hellman(&peer).unwrap());
                    public(scalar);
                });
                assert_eq!(ecdh, 0, concat!($name, " ECDH"));
            }
        }
    };
}

#[cfg(feature = "ecdh")]
ecdh_ctgrind!(
    p256_has_no_secret_dependent_branch_or_index,
    turtl::ecdh::p256,
    32,
    "P-256"
);
#[cfg(feature = "ecdh")]
ecdh_ctgrind!(
    p384_has_no_secret_dependent_branch_or_index,
    turtl::ecdh::p384,
    48,
    "P-384"
);

#[cfg(feature = "pkcs8-encryption")]
#[test]
#[ignore = "run under valgrind"]
fn encrypted_pkcs8_has_no_secret_dependent_branch_or_index() {
    use turtl::pkcs8::{decrypt_private_key_der, encrypt_private_key_der};
    let password = *b"turtl-test-password";
    // Four CBC blocks and a partial one, so both paths are taken, and the
    // padding is not a whole block.
    let key = [0x30u8; 75];
    // A salt and IV marked secret too: nothing may branch on them either.
    let sealed = encrypt_private_key_der(&key, &password, 3, &mut SecretRng(5)).unwrap();
    public(&sealed);
    let wrong = *b"turtl-test-passwore";
    let pbes2 = errors(|| {
        secret(&password);
        secret(&key);
        let out = encrypt_private_key_der(&key, &password, 3, &mut SecretRng(5)).unwrap();
        public(&out);
        black_box(out);
        let opened = decrypt_private_key_der(&sealed, &password).unwrap();
        black_box(opened);
        // Whether the padding is good is public; nothing else about it is.
        secret(&wrong);
        assert!(decrypt_private_key_der(&sealed, &wrong).is_err());
        public(&wrong);
        public(&password);
        public(&key);
    });
    assert_eq!(pbes2, 0, "PBES2 with AES-256-CBC");
}

#[cfg(feature = "kdf")]
#[test]
#[ignore = "run under valgrind"]
fn kdf_has_no_secret_dependent_branch_or_index() {
    use turtl::kdf::{hkdf, hkdf_expand, hmac, verify_hmac, Sha2};
    // Keys on both sides of the block, where HMAC hashes the key first.
    let short = [0x42u8; 32];
    let long = [0x43u8; 200];
    let message = [0x17u8; 150];
    for hash in [Sha2::Sha256, Sha2::Sha384, Sha2::Sha512] {
        let tag = hmac(hash, &short, &message);
        let kdf = errors(|| {
            secret(&short);
            secret(&long);
            secret(&message);
            for key in [&short[..], &long[..]] {
                black_box(hmac(hash, key, &message));
                black_box(verify_hmac(hash, key, &message, &tag));
                let okm = hkdf(hash, b"salt", key, b"info", 3 * hash.output_size() + 1).unwrap();
                black_box(hkdf_expand(hash, &okm, b"more", 40).unwrap());
                black_box(okm);
            }
            public(&short);
            public(&long);
            public(&message);
        });
        assert_eq!(kdf, 0, "HMAC and HKDF with {hash:?}");
    }
}

#[cfg(feature = "aead")]
#[test]
#[ignore = "run under valgrind"]
fn aead_has_no_secret_dependent_branch_or_index() {
    use turtl::aead::{ChaCha20Poly1305, XChaCha20Poly1305};
    let key = [0x42u8; 32];
    // Lengths that end mid-block, for both Poly1305 and ChaCha20.
    let message = [0x17u8; 200];
    let (nonce, xnonce) = ([1u8; 12], [2u8; 24]);
    let sealed = ChaCha20Poly1305::new(&key)
        .encrypt(&nonce, b"ad", &message)
        .unwrap();
    let xsealed = XChaCha20Poly1305::new(&key)
        .encrypt(&xnonce, b"ad", &message)
        .unwrap();
    let mut tampered = xsealed.clone();
    tampered[3] ^= 1;
    let aead = errors(|| {
        secret(&key);
        secret(&message);
        let cipher = ChaCha20Poly1305::new(&key);
        let xcipher = XChaCha20Poly1305::new(&key);
        // The ciphertext is public: it is what is sent.
        for out in [
            cipher.encrypt(&nonce, b"ad", &message).unwrap(),
            xcipher.encrypt(&xnonce, b"ad", &message).unwrap(),
        ] {
            public(&out);
            black_box(out);
        }
        black_box(cipher.decrypt(&nonce, b"ad", &sealed).unwrap());
        black_box(xcipher.decrypt(&xnonce, b"ad", &xsealed).unwrap());
        // Whether a message is refused is public; nothing else about it is.
        assert!(xcipher.decrypt(&xnonce, b"ad", &tampered).is_err());
        public(&key);
        public(&message);
    });
    assert_eq!(aead, 0, "ChaCha20-Poly1305 and XChaCha20-Poly1305");
}

/// AES-256-GCM: the key (and so the AES round keys and the GHASH key `H`)
/// and the plaintext are secret, through the key schedule, the bitsliced
/// rounds, GHASH and the tag comparison.
#[cfg(feature = "aead")]
#[test]
#[ignore = "run under valgrind"]
fn aes_gcm_has_no_secret_dependent_branch_or_index() {
    use turtl::aead::Aes256Gcm;
    let key = [0x42u8; 32];
    // Four blocks and a partial one: both the four-wide and the partial path.
    let message = [0x17u8; 75];
    let nonce = [1u8; 12];
    let sealed = Aes256Gcm::new(&key)
        .encrypt(&nonce, b"ad", &message)
        .unwrap();
    let mut tampered = sealed.clone();
    tampered[3] ^= 1;
    let gcm = errors(|| {
        secret(&key);
        secret(&message);
        let cipher = Aes256Gcm::new(&key);
        let out = cipher.encrypt(&nonce, b"ad", &message).unwrap();
        public(&out);
        black_box(out);
        black_box(cipher.decrypt(&nonce, b"ad", &sealed).unwrap());
        // Whether a message is refused is public; nothing else about it is.
        assert!(cipher.decrypt(&nonce, b"ad", &tampered).is_err());
        public(&key);
        public(&message);
    });
    assert_eq!(gcm, 0, "AES-256-GCM");
}

/// ECDSA P-384 signing: the key, and the nonce derived from it, must not
/// steer a branch or an index, deterministic or hedged.
#[cfg(feature = "ecdsa")]
#[test]
#[ignore = "run under valgrind"]
fn ecdsa_p384_has_no_secret_dependent_branch_or_index() {
    use turtl::ecdsa::p384::SigningKey;
    let mut scalars = [[0u8; 48]; 3];
    for (i, b) in scalars[0].iter_mut().enumerate() {
        *b = (i * 0x11) as u8 & 0x7f;
    }
    scalars[1] = [0x3c; 48];
    scalars[2][47] = 1;
    for scalar in &scalars {
        let sign = errors(|| {
            secret(scalar);
            let key = SigningKey::from_bytes(scalar).unwrap();
            black_box(key.sign(b"message"));
            black_box(key.verifying_key());
            public(scalar);
        });
        assert_eq!(sign, 0, "ECDSA P-384 signing");
        let hedged = errors(|| {
            secret(scalar);
            let key = SigningKey::from_bytes(scalar).unwrap();
            let mut rng = <rand::rngs::ChaCha20Rng as rand::SeedableRng>::seed_from_u64(1);
            black_box(key.sign_with_rng(b"message", &mut rng).unwrap());
            public(scalar);
        });
        assert_eq!(hedged, 0, "ECDSA P-384 hedged signing");
    }
}

#[cfg(feature = "composite")]
#[test]
#[ignore = "run under valgrind"]
fn composite_has_no_secret_dependent_branch_or_index() {
    use turtl::composite::{Algorithm, SigningKey};
    use turtl::pkcs8::EncodePrivateKey;
    for a in [Algorithm::MlDsa65EcdsaP384, Algorithm::MlDsa87EcdsaP384] {
        let ecdsa = turtl::ecdsa::p384::SigningKey::from_bytes(&[0x3c; 48]).unwrap();
        let raw = SigningKey::from_parts(a, &[0x5a; 32], ecdsa)
            .unwrap()
            .to_bytes();
        // The ML-DSA seed and the P-384 scalar are secret; the DER around the
        // scalar is structure, as public as the key's length.
        let mark = |secret_or_public: fn(&[u8])| {
            secret_or_public(&raw[..32]);
            secret_or_public(&raw[32 + 7..32 + 7 + 48]);
        };
        let read_and_sign = errors(|| {
            mark(secret);
            let key = SigningKey::from_bytes(a, &raw).unwrap();
            black_box(key.sign_deterministic(b"message", b"context").unwrap());
            let mut rng = <rand::rngs::ChaCha20Rng as rand::SeedableRng>::seed_from_u64(1);
            black_box(key.sign_with_rng(b"message", b"", &mut rng).unwrap());
            black_box(key.to_pkcs8_der());
            mark(public);
        });
        assert_eq!(read_and_sign, 0, "{a:?} reading the key and signing");
    }
}

#[cfg(feature = "composite-kem")]
#[test]
#[ignore = "run under valgrind"]
fn composite_kem_has_no_secret_dependent_branch_or_index() {
    use turtl::composite_kem::{Algorithm, PrivateKey};
    use turtl::pkcs8::EncodePrivateKey;
    for a in [Algorithm::MlKem768EcdhP384, Algorithm::MlKem1024EcdhP384] {
        let ecdh = turtl::ecdh::p384::SecretKey::from_bytes(&[0x3c; 48]).unwrap();
        let raw = PrivateKey::from_parts(a, &[0x5a; 64], ecdh)
            .unwrap()
            .to_bytes();
        // ECPrivateKey: SEQUENCE, version, then the 48-byte OCTET STRING.
        assert_eq!(raw[64 + 5..64 + 7], [0x04, 48]);
        let (ciphertext, _) = PrivateKey::from_bytes(a, &raw)
            .unwrap()
            .public_key()
            .encapsulate()
            .unwrap();
        let mut tampered = ciphertext.clone();
        tampered[0] ^= 1;
        // The ML-KEM seed and the P-384 scalar are secret.
        let mark = |secret_or_public: fn(&[u8])| {
            secret_or_public(&raw[..64]);
            secret_or_public(&raw[64 + 7..64 + 7 + 48]);
        };
        let decapsulate = errors(|| {
            mark(secret);
            let key = PrivateKey::from_bytes(a, &raw).unwrap();
            // A tampered ciphertext takes the same path as a good one.
            for c in [&ciphertext, &tampered] {
                let ss = key.decapsulate(c).unwrap();
                public(ss.as_bytes());
                black_box(ss);
            }
            black_box(key.to_pkcs8_der());
            mark(public);
        });
        assert_eq!(decapsulate, 0, "{a:?} reading the key and decapsulating");
    }
}

#[cfg(feature = "ecdh")]
#[test]
#[ignore = "run under valgrind"]
fn x25519_has_no_secret_dependent_branch_or_index() {
    use turtl::ecdh::x25519::{PublicKey, SecretKey};
    let peer = SecretKey::from_bytes(&[0x2a; 32]).unwrap().public_key();
    let peer = PublicKey::from_bytes(&peer.to_bytes()).unwrap();
    let mut alternating = [0u8; 32];
    for (i, b) in alternating.iter_mut().enumerate() {
        *b = (i * 0x5b) as u8;
    }
    for scalar in [[0u8; 32], [0xff; 32], alternating] {
        let keygen = errors(|| {
            secret(&scalar);
            let key = SecretKey::from_bytes(&scalar).unwrap();
            black_box(key.public_key());
            public(&scalar);
        });
        assert_eq!(keygen, 0, "X25519 public key");
        let ecdh = errors(|| {
            secret(&scalar);
            let key = SecretKey::from_bytes(&scalar).unwrap();
            black_box(key.diffie_hellman(&peer).unwrap());
            public(&scalar);
        });
        assert_eq!(ecdh, 0, "X25519");
    }
}

#[cfg(feature = "pkcs8")]
#[test]
#[ignore = "run under valgrind"]
fn pkcs8_import_has_no_secret_dependent_branch_or_index() {
    use turtl::pkcs8::{DecodePrivateKey, EncodePrivateKey};
    /// Where `part` lies in `der`.
    fn find(der: &[u8], part: &[u8]) -> std::ops::Range<usize> {
        let at = der.windows(part.len()).position(|w| w == part).unwrap();
        at..at + part.len()
    }
    /// The "both" form, made from the other two: the library writes only those.
    fn both(seed_der: &[u8], expanded_der: &[u8]) -> Vec<u8> {
        use pkcs8::der::asn1::{AnyRef, OctetStringRef};
        use pkcs8::der::{Decode, Encode, Tag};
        use pkcs8::PrivateKeyInfoRef;
        // seed [0] IMPLICIT OCTET STRING becomes a plain OCTET STRING, and the
        // expandedKey is one already.
        let mut inner = PrivateKeyInfoRef::from_der(seed_der)
            .unwrap()
            .private_key
            .as_bytes()
            .to_vec();
        inner[0] = 0x04;
        let mut info = PrivateKeyInfoRef::from_der(expanded_der).unwrap();
        inner.extend_from_slice(info.private_key.as_bytes());
        let sequence = AnyRef::new(Tag::Sequence, &inner)
            .unwrap()
            .to_der()
            .unwrap();
        info.private_key = OctetStringRef::new(&sequence).unwrap();
        info.to_der().unwrap()
    }

    for (ps, k) in [
        (kem::ParameterSet::MlKem512, 2),
        (kem::ParameterSet::MlKem768, 3),
        (kem::ParameterSet::MlKem1024, 4),
    ] {
        let (d, z) = ([1; 32], [2; 32]);
        let sk = kem::KeyPair::from_seeds(&d, &z, ps).unwrap().private_key();
        let key = sk.as_bytes();
        let seed_der = kem::encode_seed_pkcs8(&d, &z, ps);
        let expanded_der = sk.to_pkcs8_der();
        let both_der = both(&seed_der, &expanded_der);
        for (form, der) in [
            ("seed", seed_der.as_slice()),
            ("expanded", expanded_der.as_slice()),
            ("both", both_der.as_slice()),
        ] {
            // The seed, and s-hat and z of the expanded key. Found before
            // they are marked, as the search branches on them.
            let mut parts = vec![];
            if form != "expanded" {
                parts.push(find(der, &[d, z].concat()));
            }
            if form != "seed" {
                let at = find(der, key).start;
                parts.push(at..at + 384 * k);
                parts.push(at + key.len() - 32..at + key.len());
            }
            let n = errors(|| {
                parts.iter().for_each(|part| secret(&der[part.clone()]));
                black_box(kem::KeyPair::from_pkcs8_der(der).unwrap());
                public(der);
            });
            assert_eq!(n, 0, "{ps:?} importing the {form} form");
        }
    }

    for ps in [
        dsa::ParameterSet::MlDsa44,
        dsa::ParameterSet::MlDsa65,
        dsa::ParameterSet::MlDsa87,
    ] {
        let xi = [4; 32];
        let sk = dsa::KeyPair::from_seed(&xi, ps).unwrap().private_key();
        let key = sk.as_bytes();
        let seed_der = dsa::encode_seed_pkcs8(&xi, ps);
        let expanded_der = sk.to_pkcs8_der();
        let both_der = both(&seed_der, &expanded_der);
        for (form, der) in [
            ("seed", seed_der.as_slice()),
            ("expanded", expanded_der.as_slice()),
            ("both", both_der.as_slice()),
        ] {
            // The seed, and K, s1, s2 and t0 of the expanded key.
            let mut parts = vec![];
            if form != "expanded" {
                parts.push(find(der, &xi));
            }
            if form != "seed" {
                let at = find(der, key).start;
                parts.push(at + 32..at + 64);
                parts.push(at + 128..at + key.len());
            }
            let n = errors(|| {
                parts.iter().for_each(|part| secret(&der[part.clone()]));
                black_box(dsa::KeyPair::from_pkcs8_der(der).unwrap());
                public(der);
            });
            assert_eq!(n, 0, "{ps:?} importing the {form} form");
        }
    }

    // Importing recomputes PK.root, which is key generation: one fast set.
    let ps = slh_dsa::ParameterSet::SlhDsaSha2_128f;
    let (sk_seed, sk_prf, pk_seed) = (vec![5; 16], vec![6; 16], vec![7; 16]);
    let sk = slh_dsa::KeyPair::from_seeds(&sk_seed, &sk_prf, &pk_seed, ps)
        .unwrap()
        .private_key();
    let der = sk.to_pkcs8_der();
    let der = der.as_slice();
    let part = find(der, &[sk_seed.as_slice(), &sk_prf].concat());
    let n = errors(|| {
        secret(&der[part]);
        black_box(slh_dsa::KeyPair::from_pkcs8_der(der).unwrap());
        public(der);
    });
    assert_eq!(n, 0, "{ps:?} importing a private key");
}

/// PEM adds base64 on top of the DER: writing and reading it must not branch
/// on the key either.
#[cfg(feature = "pkcs8")]
#[test]
#[ignore = "run under valgrind"]
fn pkcs8_pem_has_no_secret_dependent_branch_or_index() {
    use turtl::pkcs8::{DecodePrivateKey, EncodePrivateKey};
    let sk = dsa::KeyPair::from_seed(&[4; 32], dsa::ParameterSet::MlDsa65)
        .unwrap()
        .private_key();
    let key = sk.as_bytes();

    let n = errors(|| {
        secret(key);
        black_box(sk.to_pkcs8_pem());
        public(key);
    });
    assert_eq!(n, 0, "writing PEM");

    // The base64 characters that encode only bytes of K (bytes 32 to 64 of
    // the expanded key) or s1, s2 and t0 (from byte 128 on); ρ and tr are
    // public. Each group of four characters encodes three bytes; lines have
    // 64 characters.
    let pem = sk.to_pkcs8_pem();
    let der = sk.to_pkcs8_der();
    let at = der.windows(key.len()).position(|w| w == key).unwrap();
    let secret_parts = [at + 32..at + 64, at + 128..at + key.len()];
    let body = pem.find('\n').unwrap() + 1;
    let mut chars = vec![];
    for group in 0..der.len().div_ceil(3) {
        let bytes = 3 * group..3 * group + 3;
        let inside = |part: &std::ops::Range<usize>| {
            part.contains(&bytes.start) && part.contains(&(bytes.end - 1))
        };
        if secret_parts.iter().any(inside) {
            for c in 4 * group..4 * group + 4 {
                chars.push(body + c + c / 64);
            }
        }
    }
    let n = errors(|| {
        chars
            .iter()
            .for_each(|&c| secret(&pem.as_bytes()[c..c + 1]));
        black_box(dsa::KeyPair::from_pkcs8_pem(&pem).unwrap());
        public(pem.as_bytes());
    });
    assert_eq!(n, 0, "reading PEM");
}

/// HPKE: a whole exchange with the recipient's key material, the sender's
/// encapsulation randomness and the plaintexts secret, for each KEM, through
/// key derivation, encapsulation, decapsulation, the key schedule, sealing,
/// opening (and refusing) and exporting.
#[cfg(feature = "hpke")]
#[test]
#[ignore = "run under valgrind"]
fn hpke_has_no_secret_dependent_branch_or_index() {
    use turtl::hpke::{Aead, Kdf, Kem, PrivateKey, Suite};
    let mut kems = vec![(Kem::MlKem768, 32), (Kem::MlKem1024, 32)];
    #[cfg(feature = "xwing")]
    kems.push((Kem::MlKem768X25519, 64));
    for (kem, randomness_size) in kems {
        for (kdf, aead) in [
            (Kdf::HkdfSha256, Aead::ChaCha20Poly1305),
            (Kdf::HkdfSha512, Aead::Aes256Gcm),
        ] {
            let suite = Suite::new(kem, kdf, aead);
            let ikm = [0x42u8; 48];
            let randomness = vec![0x17u8; randomness_size];
            let message = [0x33u8; 70];
            let hpke = errors(|| {
                secret(&ikm);
                secret(&randomness);
                secret(&message);
                let (private_key, public_key) = suite.derive_key_pair(&ikm).unwrap();
                // The public key is published.
                public(&public_key);
                let (enc, mut sender) = suite
                    .setup_sender_deterministic(&public_key, b"info", &randomness)
                    .unwrap();
                public(&enc);
                let sealed = sender.seal(b"aad", &message).unwrap();
                public(&sealed);
                let mut tampered = sealed.clone();
                tampered[0] ^= 1;
                // A receiver from the serialized key, as one loaded from storage.
                let key = PrivateKey::new(kem, private_key.as_bytes()).unwrap();
                let mut receiver = suite.setup_receiver(&enc, &key, b"info").unwrap();
                // Whether a message is refused is public; nothing else about it is.
                assert!(receiver.open(b"aad", &tampered).is_err());
                black_box(receiver.open(b"aad", &sealed).unwrap());
                black_box(receiver.export(b"context", 100).unwrap());
                black_box(sender.export(b"context", 100).unwrap());
                public(&ikm);
                public(&randomness);
                public(&message);
            });
            assert_eq!(hpke, 0, "HPKE {kem:?} {kdf:?} {aead:?}");
        }
    }
}
