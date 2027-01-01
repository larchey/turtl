//! Project Wycheproof vectors: edge cases and known attack inputs, such as
//! malformed hints, norm violations, long rejection loops and bad key lengths.
//!
//! The files are too large to keep here, so the test is ignored by default and
//! CI checks them out at a pinned commit. To run it locally:
//!
//! ```text
//! git clone https://github.com/C2SP/wycheproof
//! TURTL_WYCHEPROOF_DIR=$PWD/wycheproof/testvectors_v1 \
//!     cargo test --release --test wycheproof -- --ignored --nocapture
//! ```

use serde_json::Value;
use std::path::PathBuf;
use turtl::{dsa, kem, Result};

fn load(name: &str) -> Value {
    let dir = std::env::var_os("TURTL_WYCHEPROOF_DIR")
        .expect("set TURTL_WYCHEPROOF_DIR to Wycheproof's testvectors_v1 directory");
    let path = PathBuf::from(dir).join(name);
    let text = std::fs::read(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    serde_json::from_slice(&text).unwrap()
}

fn bytes(v: &Value, field: &str) -> Vec<u8> {
    let s = v[field].as_str().unwrap_or_else(|| panic!("no {field}"));
    hex::decode(s).unwrap()
}

fn has(v: &Value, field: &str) -> bool {
    v[field].is_string()
}

/// Runs `case` on every vector in the file. It returns whether turtl accepted
/// the input with the expected output, or `None` if the public API cannot
/// express the case.
fn run(name: &str, case: impl Fn(&Value, &Value) -> Option<bool>) {
    let file = load(name);
    let (mut ran, mut skips, mut wrong) = (0, 0, vec![]);
    for group in file["testGroups"].as_array().unwrap() {
        for test in group["tests"].as_array().unwrap() {
            // "acceptable" inputs may be accepted or refused.
            let expected = match test["result"].as_str().unwrap() {
                "valid" => Some(true),
                "invalid" => Some(false),
                "acceptable" => None,
                other => panic!("{name}: unknown result {other}"),
            };
            match case(group, test) {
                None => skips += 1,
                Some(ok) => {
                    ran += 1;
                    if expected.is_some_and(|expected| ok != expected) {
                        wrong.push(format!(
                            "#{} {} {}: expected {expected:?}",
                            test["tcId"], test["comment"], test["flags"]
                        ));
                    }
                }
            }
        }
    }
    println!("{name}: {ran} run, {skips} skipped");
    assert!(wrong.is_empty(), "{name}:\n{}", wrong.join("\n"));
    assert_eq!(ran + skips, file["numberOfTests"].as_u64().unwrap());
}

const KEM: [(&str, kem::ParameterSet); 3] = [
    ("512", kem::ParameterSet::MlKem512),
    ("768", kem::ParameterSet::MlKem768),
    ("1024", kem::ParameterSet::MlKem1024),
];

/// From the standard 64-byte seed d || z.
fn kem_key(seed: &[u8], ps: kem::ParameterSet) -> Result<kem::KeyPair> {
    let wrong_length = || turtl::Error::InvalidPrivateKey;
    let (d, z) = seed.split_at_checked(32).ok_or_else(wrong_length)?;
    let z = z.try_into().map_err(|_| wrong_length())?;
    kem::KeyPair::from_seeds(d.try_into().unwrap(), z, ps)
}

const DSA: [(&str, dsa::ParameterSet); 3] = [
    ("44", dsa::ParameterSet::MlDsa44),
    ("65", dsa::ParameterSet::MlDsa65),
    ("87", dsa::ParameterSet::MlDsa87),
];

#[test]
#[ignore = "needs the Wycheproof vectors"]
fn ml_kem() {
    for (n, ps) in KEM {
        run(&format!("mlkem_{n}_keygen_seed_test.json"), |_, t| {
            let key = kem_key(&bytes(t, "seed"), ps);
            Some(key.is_ok_and(|k| {
                k.public_key().as_bytes() == bytes(t, "ek")
                    && k.private_key().as_bytes() == bytes(t, "dk")
            }))
        });
        run(&format!("mlkem_{n}_encaps_test.json"), |_, t| {
            let m = bytes(t, "m").try_into().unwrap();
            let out = kem::PublicKey::new(bytes(t, "ek"), ps)
                .and_then(|ek| kem::encapsulate_deterministic(&ek, &m));
            Some(out.is_ok_and(|(c, k)| {
                c.as_bytes() == bytes(t, "c") && k.as_bytes()[..] == bytes(t, "K")
            }))
        });
        run(&format!("mlkem_{n}_test.json"), |_, t| {
            let out = || -> Result<bool> {
                let key = kem_key(&bytes(t, "seed"), ps)?;
                if has(t, "ek") {
                    assert_eq!(key.public_key().as_bytes(), bytes(t, "ek"));
                }
                let c = kem::Ciphertext::new(bytes(t, "c"), ps)?;
                let k = kem::decapsulate(&key.private_key(), &c)?;
                Ok(k.as_bytes()[..] == bytes(t, "K"))
            };
            Some(out().unwrap_or(false))
        });
        let name = format!("mlkem_{n}_semi_expanded_decaps_test.json");
        run(&name, |_, t| {
            let out = || -> Result<bool> {
                let dk = kem::PrivateKey::new(bytes(t, "dk"), ps)?;
                let c = kem::Ciphertext::new(bytes(t, "c"), ps)?;
                let k = kem::decapsulate(&dk, &c)?;
                Ok(!has(t, "K") || k.as_bytes()[..] == bytes(t, "K"))
            };
            Some(out().unwrap_or(false))
        });
    }
}

#[test]
#[ignore = "needs the Wycheproof vectors"]
fn ml_dsa_verify() {
    for (n, ps) in DSA {
        run(&format!("mldsa_{n}_verify_test.json"), |g, t| {
            let ctx = if has(t, "ctx") {
                bytes(t, "ctx")
            } else {
                vec![]
            };
            let out = || -> Result<bool> {
                let pk = dsa::PublicKey::new(bytes(g, "publicKey"), ps)?;
                let sig = dsa::Signature::new(bytes(t, "sig"), ps)?;
                dsa::verify(&pk, &bytes(t, "msg"), &sig, &ctx)
            };
            Some(out().unwrap_or(false))
        });
    }
}

/// A generator that gives out exactly the bytes it was made with, once.
struct Fixed(Vec<u8>);

impl rand::TryRng for Fixed {
    type Error = core::convert::Infallible;
    fn try_next_u32(&mut self) -> core::result::Result<u32, Self::Error> {
        unimplemented!("signing draws bytes")
    }
    fn try_next_u64(&mut self) -> core::result::Result<u64, Self::Error> {
        unimplemented!("signing draws bytes")
    }
    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> core::result::Result<(), Self::Error> {
        assert_eq!(dest.len(), self.0.len(), "rnd is 32 bytes");
        dest.copy_from_slice(&self.0);
        self.0.clear();
        Ok(())
    }
}

impl rand::TryCryptoRng for Fixed {}

/// Signing must give the expected signature: deterministic, or hedged with the
/// case's randomness. Cases that supply only mu (flagged `Internal`) go
/// through `dsa::sign_mu`.
fn sign(t: &Value, key: Result<dsa::PrivateKey>) -> Option<bool> {
    if !has(t, "msg") {
        assert!(t["flags"].to_string().contains("Internal"));
        assert!(!has(t, "rnd"), "mu cases are deterministic");
        let mu: [u8; 64] = bytes(t, "mu").try_into().expect("mu is 64 bytes");
        let mu = dsa::Mu::from_bytes(mu);
        let sig = key.and_then(|sk| dsa::sign_mu(&sk, &mu, dsa::SigningMode::Deterministic));
        return Some(sig.is_ok_and(|s| s.as_bytes() == bytes(t, "sig")));
    }
    let ctx = if has(t, "ctx") {
        bytes(t, "ctx")
    } else {
        vec![]
    };
    let msg = bytes(t, "msg");
    let sig = key.and_then(|sk| {
        if has(t, "rnd") {
            dsa::sign_with_rng(&sk, &msg, &ctx, &mut Fixed(bytes(t, "rnd")))
        } else {
            dsa::sign(&sk, &msg, &ctx, dsa::SigningMode::Deterministic)
        }
    });
    Some(sig.is_ok_and(|s| s.as_bytes() == bytes(t, "sig")))
}

#[test]
#[ignore = "needs the Wycheproof vectors"]
fn ml_dsa_sign() {
    for (n, ps) in DSA {
        run(&format!("mldsa_{n}_sign_seed_test.json"), |g, t| {
            // A seed of the wrong length is an invalid key.
            let key = <&[u8; 32]>::try_from(&bytes(g, "privateSeed")[..])
                .map_err(|_| turtl::Error::InvalidPrivateKey)
                .and_then(|seed| dsa::KeyPair::from_seed(seed, ps));
            if let (Ok(k), true) = (&key, has(g, "publicKey")) {
                assert_eq!(k.public_key().as_bytes(), bytes(g, "publicKey"));
            }
            sign(t, key.map(|k| k.private_key()))
        });
        run(&format!("mldsa_{n}_sign_noseed_test.json"), |g, t| {
            sign(t, dsa::PrivateKey::new(bytes(g, "privateKey"), ps))
        });
    }
}

/// Wycheproof's ECDH cases for one curve: peer keys as raw SEC 1 points
/// (invalid-curve points, edge cases of the doubling and addition formulas,
/// encodings), and in SubjectPublicKeyInfo. turtl takes the point itself, so
/// the SPKI case accepts only id-ecPublicKey with the curve's named OID
/// (RFC 5480), as TLS and X.509 use, and hands the point to
/// `from_sec1_bytes`.
#[cfg(feature = "ecdh")]
macro_rules! wycheproof_ecdh {
    ($test:ident, $curve:path, $name:literal, $oid:literal, $len:literal) => {
        #[test]
        #[ignore = "needs the Wycheproof vectors"]
        fn $test() {
            use $curve::{PublicKey, SecretKey};
            // A big-endian integer, possibly with a leading zero byte or
            // shorter than the field.
            let secret = |t: &Value| {
                let raw = bytes(t, "private");
                let digits = &raw[raw.iter().take_while(|&&b| b == 0).count()..];
                let mut scalar = [0u8; $len];
                scalar[$len - digits.len()..].copy_from_slice(digits);
                SecretKey::from_bytes(&scalar).expect("Wycheproof's private keys are valid")
            };
            let ecdh = |t: &Value, peer: Result<PublicKey>| {
                peer.and_then(|peer| secret(t).diffie_hellman(&peer))
                    .is_ok_and(|shared| shared.as_bytes().as_slice() == bytes(t, "shared"))
            };
            run(concat!("ecdh_", $name, "_ecpoint_test.json"), |_, t| {
                Some(ecdh(t, PublicKey::from_sec1_bytes(&bytes(t, "public"))))
            });
            #[cfg(feature = "pkcs8")]
            {
                use ::pkcs8::der::{asn1::ObjectIdentifier, Decode};
                use ::pkcs8::spki::SubjectPublicKeyInfoRef;
                const EC_PUBLIC_KEY: ObjectIdentifier =
                    ObjectIdentifier::new_unwrap("1.2.840.10045.2.1");
                const CURVE: ObjectIdentifier = ObjectIdentifier::new_unwrap($oid);
                run(concat!("ecdh_", $name, "_test.json"), |_, t| {
                    let der = bytes(t, "public");
                    let point = SubjectPublicKeyInfoRef::from_der(&der)
                        .ok()
                        .and_then(|spki| {
                            let curve = spki
                                .algorithm
                                .parameters?
                                .decode_as::<ObjectIdentifier>()
                                .ok()?;
                            let named = spki.algorithm.oid == EC_PUBLIC_KEY && curve == CURVE;
                            named.then(|| spki.subject_public_key.as_bytes().map(<[u8]>::to_vec))?
                        });
                    let peer = point
                        .ok_or(turtl::Error::InvalidPublicKey)
                        .and_then(|p| PublicKey::from_sec1_bytes(&p));
                    Some(ecdh(t, peer))
                });
            }
        }
    };
}

#[cfg(feature = "ecdh")]
wycheproof_ecdh!(
    p256_ecdh,
    turtl::ecdh::p256,
    "secp256r1",
    "1.2.840.10045.3.1.7",
    32
);
#[cfg(feature = "ecdh")]
wycheproof_ecdh!(
    p384_ecdh,
    turtl::ecdh::p384,
    "secp384r1",
    "1.3.132.0.34",
    48
);

/// Wycheproof's 518 X25519 cases: twist points, low-order points,
/// non-canonical u-coordinates, edge-case scalars. Every case is checked
/// exactly, the "acceptable" ones included: turtl must give Wycheproof's
/// shared secret, and refuse the all-zero ones (RFC 7748 §6.1).
#[cfg(feature = "ecdh")]
#[test]
#[ignore = "needs the Wycheproof vectors"]
fn x25519_ecdh() {
    use turtl::ecdh::x25519::{PublicKey, SecretKey};
    let file = load("x25519_test.json");
    let mut ran = 0;
    for group in file["testGroups"].as_array().unwrap() {
        for t in group["tests"].as_array().unwrap() {
            let shared = bytes(t, "shared");
            let secret = SecretKey::from_bytes(&bytes(t, "private")).unwrap();
            let peer = PublicKey::from_bytes(&bytes(t, "public")).unwrap();
            let got = secret.diffie_hellman(&peer);
            if shared.iter().all(|&b| b == 0) {
                assert!(t["flags"].to_string().contains("ZeroSharedSecret"));
                assert_eq!(
                    got.unwrap_err(),
                    turtl::Error::InvalidPublicKey,
                    "#{}",
                    t["tcId"]
                );
            } else {
                assert_eq!(got.unwrap().as_bytes()[..], shared[..], "#{}", t["tcId"]);
            }
            ran += 1;
        }
    }
    println!("x25519_test.json: {ran} run");
    assert_eq!(ran, file["numberOfTests"].as_u64().unwrap());
}

/// HMAC and HKDF with SHA-256, SHA-384 and SHA-512. A MAC group with a shorter
/// tag size checks the leading bytes of the tag; changed tags must not match.
/// HKDF must give the listed output and refuse the sizes past 255 blocks.
#[cfg(feature = "kdf")]
#[test]
#[ignore = "needs the Wycheproof vectors"]
fn hmac_and_hkdf() {
    use turtl::kdf::{hkdf, hmac, Sha2};
    for (name, hash) in [
        ("sha256", Sha2::Sha256),
        ("sha384", Sha2::Sha384),
        ("sha512", Sha2::Sha512),
    ] {
        run(&format!("hmac_{name}_test.json"), |g, t| {
            let size = g["tagSize"].as_u64().unwrap() as usize / 8;
            let tag = hmac(hash, &bytes(t, "key"), &bytes(t, "msg"));
            Some(tag[..size] == bytes(t, "tag")[..])
        });
        run(&format!("hkdf_{name}_test.json"), |_, t| {
            let size = t["size"].as_u64().unwrap() as usize;
            let okm = hkdf(
                hash,
                &bytes(t, "salt"),
                &bytes(t, "ikm"),
                &bytes(t, "info"),
                size,
            );
            Some(okm.is_ok_and(|okm| okm[..] == bytes(t, "okm")[..]))
        });
    }
}

/// ChaCha20-Poly1305, XChaCha20-Poly1305 and AES-256-GCM: every valid case must encrypt
/// to the listed ciphertext and tag and decrypt back, and every invalid one
/// (changed tags, edge-case Poly1305 keys and ciphertexts) must be refused.
/// Keys and nonces of other sizes are not expressible: the API takes
/// fixed-size arrays.
#[cfg(feature = "aead")]
fn aead_case<const N: usize>(
    t: &Value,
    encrypt: impl Fn(&[u8; 32], &[u8; N], &[u8], &[u8]) -> Result<Vec<u8>>,
    decrypt: impl Fn(&[u8; 32], &[u8; N], &[u8], &[u8]) -> Result<Vec<u8>>,
) -> Option<bool> {
    let key: [u8; 32] = bytes(t, "key").try_into().ok()?;
    let nonce: [u8; N] = bytes(t, "iv").try_into().ok()?;
    let (aad, msg) = (bytes(t, "aad"), bytes(t, "msg"));
    let mut sealed = bytes(t, "ct");
    sealed.extend(bytes(t, "tag"));
    let opened = decrypt(&key, &nonce, &aad, &sealed);
    Some(match t["result"].as_str().unwrap() {
        "valid" => {
            opened.as_deref() == Ok(&msg[..])
                && encrypt(&key, &nonce, &aad, &msg).as_deref() == Ok(&sealed[..])
        }
        _ => opened.is_ok(),
    })
}

#[cfg(feature = "aead")]
#[test]
#[ignore = "needs the Wycheproof vectors"]
fn aes_256_gcm() {
    use turtl::aead::Aes256Gcm;
    // Only AES-256 with a 12-byte nonce: 128- and 192-bit keys and other
    // nonce lengths are skipped.
    run("aes_gcm_test.json", |_, t| {
        aead_case::<12>(
            t,
            |k, n, a, m| Aes256Gcm::new(k).encrypt(n, a, m),
            |k, n, a, c| Aes256Gcm::new(k).decrypt(n, a, c).map(|p| p.to_vec()),
        )
    });
}

#[cfg(feature = "aead")]
#[test]
#[ignore = "needs the Wycheproof vectors"]
fn chacha20_poly1305() {
    use turtl::aead::{ChaCha20Poly1305, XChaCha20Poly1305};
    run("chacha20_poly1305_test.json", |_, t| {
        aead_case::<12>(
            t,
            |k, n, a, m| ChaCha20Poly1305::new(k).encrypt(n, a, m),
            |k, n, a, c| {
                ChaCha20Poly1305::new(k)
                    .decrypt(n, a, c)
                    .map(|p| p.to_vec())
            },
        )
    });
    run("xchacha20_poly1305_test.json", |_, t| {
        aead_case::<24>(
            t,
            |k, n, a, m| XChaCha20Poly1305::new(k).encrypt(n, a, m),
            |k, n, a, c| {
                XChaCha20Poly1305::new(k)
                    .decrypt(n, a, c)
                    .map(|p| p.to_vec())
            },
        )
    });
}

/// Wycheproof's ECDSA P-384 SHA-384 cases, with DER signatures (BER and other
/// malleable encodings must be refused) and with r || s (IEEE P1363): edge
/// cases of r and s, of the arithmetic and of the public key.
#[cfg(feature = "ecdsa")]
#[test]
#[ignore = "needs the Wycheproof vectors"]
fn ecdsa_p384() {
    use turtl::ecdsa::p384::{Signature, VerifyingKey};
    let check = |g: &Value, t: &Value, p1363: bool| {
        let key = VerifyingKey::from_sec1_bytes(&bytes(&g["publicKey"], "uncompressed"))
            .expect("Wycheproof's keys are valid");
        let sig = bytes(t, "sig");
        let sig = if p1363 {
            Signature::from_bytes(&sig)
        } else {
            Signature::from_der(&sig)
        };
        Some(sig.is_ok_and(|sig| key.verify(&bytes(t, "msg"), &sig)))
    };
    run("ecdsa_secp384r1_sha384_test.json", |g, t| {
        check(g, t, false)
    });
    run("ecdsa_secp384r1_sha384_p1363_test.json", |g, t| {
        check(g, t, true)
    });
}

/// PBKDF2 with HMAC-SHA256, -SHA384 and -SHA512: each case must derive the
/// listed key.
#[cfg(feature = "kdf")]
#[test]
#[ignore = "needs the Wycheproof vectors"]
fn pbkdf2() {
    use turtl::kdf::{pbkdf2, Sha2};
    for (name, hash) in [
        ("sha256", Sha2::Sha256),
        ("sha384", Sha2::Sha384),
        ("sha512", Sha2::Sha512),
    ] {
        run(&format!("pbkdf2_hmac{name}_test.json"), |_, t| {
            let iterations = u32::try_from(t["iterationCount"].as_u64().unwrap()).ok()?;
            let length = t["dkLen"].as_u64().unwrap() as usize;
            let dk = pbkdf2(
                hash,
                &bytes(t, "password"),
                &bytes(t, "salt"),
                iterations,
                length,
            );
            Some(dk.is_ok_and(|dk| dk[..] == bytes(t, "dk")[..]))
        });
    }
}

/// A DER element: tag, short or long-form length, contents.
#[cfg(feature = "pkcs8-encryption")]
fn der(tag: u8, parts: &[&[u8]]) -> Vec<u8> {
    let body = parts.concat();
    let mut out = vec![tag];
    match body.len() {
        n @ 0..0x80 => out.push(n as u8),
        n @ 0x80..0x100 => out.extend([0x81, n as u8]),
        n => out.extend([0x82, (n >> 8) as u8, n as u8]),
    }
    out.extend(body);
    out
}

/// PBES2 with PBKDF2-HMAC-SHA256, -SHA384 or -SHA512 and AES-256-CBC. Each
/// case is written here by hand as an EncryptedPrivateKeyInfo, so the test
/// also checks turtl's parser against an independent encoding, and must
/// decrypt to the listed message.
#[cfg(feature = "pkcs8-encryption")]
#[test]
#[ignore = "needs the Wycheproof vectors"]
fn pbes2_aes_256_cbc() {
    use turtl::pkcs8::decrypt_private_key_der;
    const OID: u8 = 0x06;
    const SEQ: u8 = 0x30;
    let oid = |arcs: &[u8]| der(OID, &[arcs]);
    let pbes2 = oid(&[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x05, 0x0d]);
    let pbkdf2 = oid(&[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x05, 0x0c]);
    let aes = oid(&[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x01, 0x2a]);
    for (name, prf) in [("sha256", 9u8), ("sha384", 10), ("sha512", 11)] {
        let hmac = der(
            SEQ,
            &[
                &oid(&[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x02, prf]),
                &[0x05, 0x00],
            ],
        );
        run(&format!("pbes2_hmac{name}_aes_256_test.json"), |_, t| {
            let n = t["iterationCount"].as_u64().unwrap();
            let count: Vec<u8> = n
                .to_be_bytes()
                .into_iter()
                .skip_while(|&b| b == 0)
                .collect();
            let count = if count[0] & 0x80 != 0 {
                [&[0][..], &count].concat()
            } else {
                count
            };
            let kdf_params = der(
                SEQ,
                &[
                    &der(0x04, &[&bytes(t, "salt")]),
                    &der(0x02, &[&count]),
                    &hmac,
                ],
            );
            let params = der(
                SEQ,
                &[
                    &der(SEQ, &[&pbkdf2, &kdf_params]),
                    &der(SEQ, &[&aes, &der(0x04, &[&bytes(t, "iv")])]),
                ],
            );
            let file = der(
                SEQ,
                &[
                    &der(SEQ, &[&pbes2, &params]),
                    &der(0x04, &[&bytes(t, "ct")]),
                ],
            );
            let opened = decrypt_private_key_der(&file, &bytes(t, "password"));
            Some(opened.is_ok_and(|m| m[..] == bytes(t, "msg")[..]))
        });
    }
}
