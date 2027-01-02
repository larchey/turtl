//! Scans every heap block at the moment it is freed for known secrets.
//!
//! A counting allocator looks for 16-byte secret prefixes in freed memory, which
//! also catches the stale copies a growing `Vec` leaves behind. Covers the heap
//! only: copies left on the stack or in registers are not visible to it.

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering::SeqCst};
use std::sync::Mutex;
use turtl::{dsa, kem, slh_dsa};

const LEN: usize = 16;
const MAX: usize = 4;

struct Scanner;
static ON: AtomicBool = AtomicBool::new(false);
// Needles as atomics, so the allocator takes no locks.
static NEEDLES: [[AtomicUsize; LEN]; MAX] = [const { [const { AtomicUsize::new(0) }; LEN] }; MAX];
static COUNT: AtomicUsize = AtomicUsize::new(0);
static HITS: [AtomicUsize; MAX] = [const { AtomicUsize::new(0) }; MAX];
static SERIAL: Mutex<()> = Mutex::new(());

unsafe impl GlobalAlloc for Scanner {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        // Zeroed, so dealloc never reads uninitialised memory.
        unsafe { System.alloc_zeroed(l) }
    }
    // The default realloc is alloc + copy + dealloc, so growth is scanned too.
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        if ON.load(SeqCst) && l.size() >= LEN {
            let block = unsafe { std::slice::from_raw_parts(p, l.size()) };
            for n in 0..COUNT.load(SeqCst) {
                let needle: [u8; LEN] = std::array::from_fn(|i| NEEDLES[n][i].load(SeqCst) as u8);
                if block.windows(LEN).any(|w| w == needle) {
                    HITS[n].fetch_add(1, SeqCst);
                }
            }
        }
        unsafe { System.dealloc(p, l) }
    }
}

#[global_allocator]
static ALLOCATOR: Scanner = Scanner;

/// Number of freed blocks containing each secret while `f` runs.
fn leaks(secrets: &[&[u8]], f: impl FnOnce()) -> Vec<usize> {
    for (n, s) in secrets.iter().enumerate() {
        for i in 0..LEN {
            NEEDLES[n][i].store(s[i] as usize, SeqCst);
        }
        HITS[n].store(0, SeqCst);
    }
    COUNT.store(secrets.len(), SeqCst);
    ON.store(true, SeqCst);
    f();
    ON.store(false, SeqCst);
    (0..secrets.len()).map(|n| HITS[n].load(SeqCst)).collect()
}

fn pattern(mul: u8, add: u8) -> [u8; 32] {
    std::array::from_fn(|i| (i as u8).wrapping_mul(mul).wrapping_add(add))
}

/// The first four of the packed `bits`-bit values, mapped by `f`, as they lie
/// in memory in a `Polynomial`.
fn coefficients(packed: &[u8], bits: u32, f: impl Fn(i32) -> i32) -> Vec<u8> {
    let word = u64::from_le_bytes(packed[..8].try_into().unwrap());
    (0..4)
        .map(|i| (word >> (i * bits)) as i32 & ((1 << bits) - 1))
        .flat_map(|v| f(v).to_le_bytes())
        .collect()
}

#[test]
fn kem_leaves_no_secrets_in_freed_memory() {
    let _guard = SERIAL.lock().unwrap();
    let (d, z, m) = (pattern(7, 3), pattern(11, 5), pattern(13, 9));
    for ps in [
        kem::ParameterSet::MlKem512,
        kem::ParameterSet::MlKem768,
        kem::ParameterSet::MlKem1024,
    ] {
        let kp = kem::KeyPair::from_seeds(&d, &z, ps).unwrap();
        let sk = kp.private_key();
        let (ct, ss) = kem::encapsulate_deterministic(&kp.public_key(), &m).unwrap();
        let s_hat = sk.as_bytes()[..LEN].to_vec();
        let key = ss.as_bytes().to_vec();
        let s_poly = coefficients(sk.as_bytes(), 12, |v| v);

        let boxed = Box::new(ss.clone());
        assert_eq!(leaks(&[&key], || drop(boxed)), [0], "SharedSecret [K]");

        // Control: the scanner must see an ordinary copy being freed.
        let copy = sk.as_bytes().to_vec();
        assert_eq!(leaks(&[&s_hat], || drop(copy)), [1], "scanner is blind");

        let hits = leaks(&[&s_hat, &d, &z, &s_poly], || {
            kem::KeyPair::from_seeds(&d, &z, ps).unwrap();
        });
        assert_eq!(hits, [0; 4], "{ps:?} keygen [s-hat, d, z, s-hat poly]");
        let hits = leaks(&[&s_poly], || {
            kem::decapsulate(&sk, &ct).unwrap();
        });
        assert_eq!(hits, [0], "{ps:?} decapsulate [s-hat poly]");

        let hits = leaks(&[&s_hat, &z, &m, &key], || {
            kem::decapsulate(&sk, &ct).unwrap();
        });
        assert_eq!(hits, [0, 0, 0, 0], "{ps:?} decapsulate [s-hat, z, m, K]");

        let hits = leaks(&[&m, &key], || {
            kem::encapsulate_deterministic(&kp.public_key(), &m).unwrap();
        });
        assert_eq!(hits, [0, 0], "{ps:?} encapsulate [m, K]");

        let mut bad = sk.as_bytes().to_vec();
        *bad.last_mut().unwrap() ^= 1; // z: still valid
        let k = (ps.public_key_size() - 32) / 384;
        bad[k * 768 + 32] ^= 1; // H(ek): rejected
        let hits = leaks(
            &[&s_hat],
            || assert!(kem::PrivateKey::new(bad, ps).is_err()),
        );
        assert_eq!(hits, [0], "{ps:?} rejected private key [s-hat]");

        let hits = leaks(&[&key], || {
            ss.derive_key::<64>(b"app", b"session");
        });
        assert_eq!(hits, [0], "{ps:?} derive_key [K]");
    }
}

#[test]
fn dsa_leaves_no_secrets_in_freed_memory() {
    let _guard = SERIAL.lock().unwrap();
    let xi = pattern(7, 3);
    for ps in [
        dsa::ParameterSet::MlDsa44,
        dsa::ParameterSet::MlDsa65,
        dsa::ParameterSet::MlDsa87,
    ] {
        let sk = dsa::KeyPair::from_seed(&xi, ps).unwrap().private_key();
        let b = sk.as_bytes();
        let k = b[32..32 + LEN].to_vec();
        let s1 = b[128..128 + LEN].to_vec();
        let t0 = b[b.len() - 300..][..LEN].to_vec();
        // k, the number of rows of A (FIPS 204 Table 1).
        let rows = match ps {
            dsa::ParameterSet::MlDsa44 => 4,
            dsa::ParameterSet::MlDsa65 => 6,
            _ => 8,
        };
        let t0_start = b.len() - rows * 416;
        let t0_poly = coefficients(&b[t0_start..], 13, |v| 4096 - v);

        let hits = leaks(&[&k, &s1, &t0, &xi], || {
            dsa::KeyPair::from_seed(&xi, ps).unwrap();
        });
        assert_eq!(hits, [0, 0, 0, 0], "{ps:?} keygen [K, s1, t0, xi]");

        let copy = b.to_vec();
        let hits = leaks(&[&k, &s1, &t0], || {
            dsa::PrivateKey::new(copy, ps).unwrap();
        });
        assert_eq!(hits, [0, 0, 0], "{ps:?} PrivateKey::new [K, s1, t0]");

        for mode in [dsa::SigningMode::Deterministic, dsa::SigningMode::Hedged] {
            let hits = leaks(&[&k, &s1, &t0, &t0_poly], || {
                dsa::sign(&sk, b"message", b"ctx", mode).unwrap();
            });
            assert_eq!(hits, [0; 4], "{ps:?} sign {mode:?} [K, s1, t0, t0 poly]");
        }

        // A message may be confidential, and large: it must not be copied.
        let message = pattern(13, 9);
        let pk = dsa::KeyPair::from_seed(&xi, ps).unwrap().public_key();
        let hits = leaks(&[&message], || {
            let sig = dsa::sign(&sk, &message, b"", dsa::SigningMode::Hedged).unwrap();
            assert!(dsa::verify(&pk, &message, &sig, b"").unwrap());
        });
        assert_eq!(hits, [0], "{ps:?} sign and verify [message]");
    }
}

#[test]
fn slh_dsa_leaves_no_secrets_in_freed_memory() {
    let _guard = SERIAL.lock().unwrap();
    let (sk_seed, sk_prf, pk_seed) = (pattern(7, 3), pattern(11, 5), pattern(13, 9));
    for ps in [
        slh_dsa::ParameterSet::SlhDsaShake128f,
        slh_dsa::ParameterSet::SlhDsaShake192f,
        slh_dsa::ParameterSet::SlhDsaShake256f,
        slh_dsa::ParameterSet::SlhDsaSha2_128f,
        slh_dsa::ParameterSet::SlhDsaSha2_192f,
        slh_dsa::ParameterSet::SlhDsaSha2_256f,
    ] {
        let n = ps.seed_size();
        let generate =
            || slh_dsa::KeyPair::from_seeds(&sk_seed[..n], &sk_prf[..n], &pk_seed[..n], ps);
        let hits = leaks(&[&sk_seed, &sk_prf], || {
            generate().unwrap();
        });
        assert_eq!(hits, [0, 0], "{ps:?} keygen [SK.seed, SK.prf]");
        let sk = generate().unwrap().private_key();
        let message = pattern(17, 1);
        let hits = leaks(&[&sk_seed, &sk_prf, &message], || {
            slh_dsa::sign(&sk, &message, b"", dsa::SigningMode::Hedged).unwrap();
        });
        assert_eq!(hits, [0, 0, 0], "{ps:?} sign [SK.seed, SK.prf, message]");
        let copy = sk.as_bytes()[1..].to_vec();
        let hits = leaks(&[&sk_prf], || {
            assert!(slh_dsa::PrivateKey::new(copy, ps).is_err())
        });
        assert_eq!(hits, [0], "{ps:?} rejected private key [SK.prf]");
    }
}

#[cfg(feature = "xwing")]
#[test]
fn xwing_leaves_no_secrets_in_freed_memory() {
    use sha3::digest::{ExtendableOutput, Update, XofReader};
    use turtl::xwing;
    let _guard = SERIAL.lock().unwrap();
    let seed = pattern(19, 7);
    // d, z and the X25519 scalar, as the key derives them.
    let mut expanded = [0u8; 96];
    let mut shake = sha3::Shake256::default();
    shake.update(&seed);
    shake.finalize_xof().read(&mut expanded);
    let (d, z, sk_x) = (&expanded[..32], &expanded[32..64], &expanded[64..]);

    let hits = leaks(&[&seed, d, z, sk_x], || {
        xwing::KeyPair::from_seed(&seed).unwrap();
    });
    assert_eq!(hits, [0, 0, 0, 0], "keygen [seed, d, z, X25519 scalar]");
    let kp = xwing::KeyPair::from_seed(&seed).unwrap();
    let (pk, sk) = (kp.public_key(), kp.private_key());

    let mut eseed = [0u8; 64];
    eseed[..32].copy_from_slice(&pattern(23, 3));
    eseed[32..].copy_from_slice(&pattern(29, 1));
    let (ct, ss) = xwing::encapsulate_deterministic(&pk, &eseed).unwrap();
    let secret = *ss.as_bytes();
    let hits = leaks(&[&eseed[..32], &eseed[32..], &secret], || {
        xwing::encapsulate_deterministic(&pk, &eseed).unwrap();
    });
    assert_eq!(
        hits,
        [0, 0, 0],
        "encapsulate [m, X25519 scalar, shared secret]"
    );
    // At most four secrets per scan.
    let hits = leaks(&[&seed, d, z, sk_x], || {
        xwing::decapsulate(&sk, &ct).unwrap();
    });
    assert_eq!(
        hits,
        [0, 0, 0, 0],
        "decapsulate [seed, d, z, X25519 scalar]"
    );
    let hits = leaks(&[&secret], || {
        xwing::decapsulate(&sk, &ct).unwrap();
    });
    assert_eq!(hits, [0], "decapsulate [shared secret]");
    let hits = leaks(&[&seed, d, z, sk_x], || {
        xwing::PrivateKey::new(&seed).unwrap();
    });
    assert_eq!(hits, [0, 0, 0, 0], "loading a private key");
}

#[cfg(feature = "pkcs8")]
#[test]
fn pkcs8_leaves_no_secrets_in_freed_memory() {
    use turtl::pkcs8::{DecodePrivateKey, EncodePrivateKey};
    let _guard = SERIAL.lock().unwrap();
    let file = |name: &str| {
        let path = format!("{}/tests/data/pkcs8/{name}.der", env!("CARGO_MANIFEST_DIR"));
        std::fs::read(path).unwrap()
    };
    // The RFC examples use the seed 00 01 02 ...
    let seed: [u8; 64] = std::array::from_fn(|i| i as u8);

    let (d, z): ([u8; 32], [u8; 32]) = (
        seed[..32].try_into().unwrap(),
        seed[32..].try_into().unwrap(),
    );
    for (ps, name) in [
        (kem::ParameterSet::MlKem512, "ml-kem-512"),
        (kem::ParameterSet::MlKem768, "ml-kem-768"),
        (kem::ParameterSet::MlKem1024, "ml-kem-1024"),
    ] {
        let sk = kem::KeyPair::from_seeds(&d, &z, ps).unwrap().private_key();
        let s_hat = sk.as_bytes()[..LEN].to_vec();
        let s_poly = coefficients(sk.as_bytes(), 12, |v| v);
        let secrets: [&[u8]; 4] = [&d, &z, &s_hat, &s_poly];
        let hits = leaks(&secrets, || {
            kem::encode_seed_pkcs8(&d, &z, ps);
            sk.to_pkcs8_der();
            sk.to_pkcs8_pem();
        });
        assert_eq!(hits, [0; 4], "{ps:?} encode [d, z, s-hat, s-hat poly]");
        for form in ["seed", "expanded", "both"] {
            let der = file(&format!("{name}-{form}"));
            let pem = turtl::pkcs8::private_key_pem(&der);
            let hits = leaks(&secrets, || {
                kem::KeyPair::from_pkcs8_der(&der).unwrap();
                kem::PrivateKey::from_pkcs8_der(&der).unwrap();
                kem::KeyPair::from_pkcs8_pem(&pem).unwrap();
            });
            assert_eq!(
                hits, [0; 4],
                "{ps:?} decode {form} [d, z, s-hat, s-hat poly]"
            );
        }
        let der = file(&format!("{name}-both"));
        let mut bad = der.clone();
        *bad.last_mut().unwrap() ^= 1; // z of the expanded key: inconsistent
        let hits = leaks(&secrets, || {
            assert!(kem::KeyPair::from_pkcs8_der(&bad).is_err());
        });
        assert_eq!(hits, [0; 4], "{ps:?} rejected [d, z, s-hat, s-hat poly]");
    }

    let xi: [u8; 32] = seed[..32].try_into().unwrap();
    for (ps, name) in [
        (dsa::ParameterSet::MlDsa44, "ml-dsa-44"),
        (dsa::ParameterSet::MlDsa65, "ml-dsa-65"),
        (dsa::ParameterSet::MlDsa87, "ml-dsa-87"),
    ] {
        let sk = dsa::KeyPair::from_seed(&xi, ps).unwrap().private_key();
        let b = sk.as_bytes();
        let k = b[32..32 + LEN].to_vec();
        let s1 = b[128..128 + LEN].to_vec();
        let t0 = b[b.len() - 300..][..LEN].to_vec();
        let secrets: [&[u8]; 4] = [&xi, &k, &s1, &t0];
        let hits = leaks(&secrets, || {
            dsa::encode_seed_pkcs8(&xi, ps);
            sk.to_pkcs8_der();
            sk.to_pkcs8_pem();
        });
        assert_eq!(hits, [0; 4], "{ps:?} encode [xi, K, s1, t0]");
        for form in ["seed", "expanded", "both"] {
            let der = file(&format!("{name}-{form}"));
            let pem = turtl::pkcs8::private_key_pem(&der);
            let hits = leaks(&secrets, || {
                dsa::KeyPair::from_pkcs8_der(&der).unwrap();
                dsa::PrivateKey::from_pkcs8_der(&der).unwrap();
                dsa::KeyPair::from_pkcs8_pem(&pem).unwrap();
            });
            assert_eq!(hits, [0; 4], "{ps:?} decode {form} [xi, K, s1, t0]");
        }
    }

    let der = file("slh-dsa-sha2-128s-private");
    let pair = slh_dsa::KeyPair::from_pkcs8_der(&der).unwrap();
    let sk = pair.private_key();
    let (sk_seed, sk_prf) = (&sk.as_bytes()[..16], &sk.as_bytes()[16..32]);
    let hits = leaks(&[sk_seed, sk_prf], || {
        sk.to_pkcs8_der();
        slh_dsa::KeyPair::from_pkcs8_der(&der).unwrap();
    });
    assert_eq!(hits, [0, 0], "SLH-DSA encode and decode [SK.seed, SK.prf]");
}

#[cfg(feature = "ssh")]
#[test]
fn ssh_key_files_leave_no_secrets_in_freed_memory() {
    use turtl::ssh::mldsa87_p384::SigningKey;
    let _guard = SERIAL.lock().unwrap();
    let seed = pattern(29, 3);
    // A scalar below the group order whose `mpint` is the bytes themselves.
    let scalar: [u8; 48] = std::array::from_fn(|i| if i == 0 { 0x42 } else { (i as u8) ^ 0x5a });
    let ecdsa = turtl::ecdsa::p384::SigningKey::from_bytes(&scalar).unwrap();
    let key = SigningKey::from_parts(&seed, &ecdsa).unwrap();
    let pem = key.to_openssh("heap");

    let hits = leaks(&[&seed, &scalar], || {
        drop(key.to_openssh("heap"));
    });
    assert_eq!(hits, [0, 0], "writing a key file [seed, scalar]");
    let hits = leaks(&[&seed, &scalar], || {
        drop(SigningKey::from_openssh(&pem).unwrap());
    });
    assert_eq!(hits, [0, 0], "reading a key file [seed, scalar]");

    #[cfg(feature = "ssh-encryption")]
    {
        struct Fixed;
        impl turtl::rand_core::TryRng for Fixed {
            type Error = core::convert::Infallible;
            fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
                Ok(7)
            }
            fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
                Ok(7)
            }
            fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), Self::Error> {
                dest.fill(7);
                Ok(())
            }
        }
        impl turtl::rand_core::TryCryptoRng for Fixed {}
        let passphrase = pattern(31, 9);
        let mut encrypted = String::new();
        let hits = leaks(&[&seed, &scalar, &passphrase], || {
            encrypted = key
                .to_openssh_encrypted_with_rng("heap", &passphrase, 1, &mut Fixed)
                .unwrap();
        });
        assert_eq!(
            hits,
            [0, 0, 0],
            "writing an encrypted key file [seed, scalar, passphrase]"
        );
        let hits = leaks(&[&seed, &scalar, &passphrase], || {
            drop(SigningKey::from_openssh_encrypted(&encrypted, &passphrase).unwrap());
        });
        assert_eq!(
            hits,
            [0, 0, 0],
            "reading an encrypted key file [seed, scalar, passphrase]"
        );
    }
}
