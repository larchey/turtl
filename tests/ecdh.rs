//! P-256, P-384 and X25519: NIST's CAVP vectors and RFC 7748's, differential
//! checks against RustCrypto's independent `p256` and `p384` crates and
//! against `x25519-dalek`, and API checks.
//! Wycheproof's ECDH vectors run in `tests/wycheproof.rs`.
#![cfg(feature = "ecdh")]

use rand::rngs::ChaCha20Rng;
use rand::{Rng, RngExt, SeedableRng};
use turtl::Error;

fn hex_array<const L: usize>(s: &str) -> [u8; L] {
    hex::decode(s).unwrap().try_into().unwrap()
}

/// a − k for a small k, big-endian.
fn minus<const L: usize>(a: &[u8; L], k: u8) -> [u8; L] {
    let mut out = *a;
    let mut borrow = k;
    for byte in out.iter_mut().rev() {
        let (v, b) = byte.overflowing_sub(borrow);
        *byte = v;
        borrow = u8::from(b);
        if borrow == 0 {
            break;
        }
    }
    out
}

fn small<const L: usize>(k: u64) -> [u8; L] {
    let mut out = [0u8; L];
    out[L - 8..].copy_from_slice(&k.to_be_bytes());
    out
}

fn uncompressed(x: &[u8], y: &[u8]) -> Vec<u8> {
    [&[0x04][..], x, y].concat()
}

/// A generator that always returns the same byte.
struct Constant(u8);
impl rand::TryRng for Constant {
    type Error = core::convert::Infallible;
    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        Ok(u32::from_le_bytes([self.0; 4]))
    }
    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        Ok(u64::from_le_bytes([self.0; 8]))
    }
    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), Self::Error> {
        dest.fill(self.0);
        Ok(())
    }
}
impl rand::TryCryptoRng for Constant {}

macro_rules! curve_tests {
    ($name:ident, $turtl:path, $rc:ident, $len:literal, $data:literal, $count:literal, $n:literal, $p:literal) => {
        mod $name {
            use super::*;
            use rc::elliptic_curve::sec1::ToSec1Point as _;
            use $rc as rc;
            use $turtl::{PublicKey, SecretKey, COMPRESSED_PUBLIC_KEY_SIZE, PUBLIC_KEY_SIZE};

            fn n() -> [u8; $len] {
                hex_array($n)
            }

            fn p() -> [u8; $len] {
                hex_array($p)
            }

            /// The SP 800-56A ECC CDH primitive vectors from NIST's CAVP: the
            /// public key of each dIUT, and the shared secret with QCAVS.
            #[test]
            fn nist_cavp_ecc_cdh() {
                let text = include_str!($data);
                let mut count = 0;
                for block in text.split("\n\n").filter(|b| b.contains("ZIUT")) {
                    let field = |name: &str| -> Vec<u8> {
                        let line = block
                            .lines()
                            .find(|l| l.starts_with(&format!("{name} = ")))
                            .unwrap_or_else(|| panic!("no {name}"));
                        hex::decode(line.split(" = ").nth(1).unwrap()).unwrap()
                    };
                    let peer = PublicKey::from_sec1_bytes(&uncompressed(
                        &field("QCAVSx"),
                        &field("QCAVSy"),
                    ))
                    .expect("QCAVS is valid");
                    let secret = SecretKey::from_bytes(&field("dIUT")).expect("dIUT is valid");
                    assert_eq!(
                        secret.public_key().to_uncompressed().to_vec(),
                        uncompressed(&field("QIUTx"), &field("QIUTy"))
                    );
                    let shared = secret.diffie_hellman(&peer).unwrap();
                    assert_eq!(shared.as_bytes().to_vec(), field("ZIUT"));
                    count += 1;
                }
                assert_eq!(count, $count);
            }

            /// One scalar against RustCrypto: public key, both encodings, and
            /// ECDH with a second key, both ways.
            fn agree(d: &[u8; $len], e: &[u8; $len]) {
                let ours = SecretKey::from_bytes(d).unwrap();
                let theirs = rc::SecretKey::from_slice(d).unwrap();
                let public = ours.public_key();
                assert_eq!(
                    public.to_uncompressed().as_slice(),
                    theirs.public_key().to_sec1_point(false).as_bytes(),
                    "d·G for {}",
                    hex::encode(d)
                );
                let compressed = theirs.public_key().to_sec1_point(true);
                assert_eq!(public.to_compressed().as_slice(), compressed.as_bytes());
                assert_eq!(
                    PublicKey::from_sec1_bytes(compressed.as_bytes()).unwrap(),
                    public
                );

                let other = SecretKey::from_bytes(e).unwrap();
                let other_public =
                    rc::PublicKey::from_sec1_bytes(&other.public_key().to_uncompressed()).unwrap();
                let expected =
                    rc::ecdh::diffie_hellman(theirs.to_nonzero_scalar(), other_public.as_affine());
                let shared = ours.diffie_hellman(&other.public_key()).unwrap();
                assert_eq!(
                    shared.as_bytes().as_slice(),
                    expected.raw_secret_bytes().as_slice()
                );
                assert_eq!(other.diffie_hellman(&public).unwrap(), shared);
            }

            #[test]
            fn agrees_with_rustcrypto_on_random_keys() {
                let mut rng = ChaCha20Rng::seed_from_u64($len);
                for _ in 0..64 {
                    let d = SecretKey::generate_with_rng(&mut rng).unwrap();
                    let e = SecretKey::generate_with_rng(&mut rng).unwrap();
                    agree(d.as_bytes(), e.as_bytes());
                }
            }

            /// Scalars at the edges: tiny, near n, single bits, and runs of
            /// equal bits, which stress every table entry and carry chain.
            #[test]
            fn agrees_with_rustcrypto_on_edge_scalars() {
                let mut scalars = vec![
                    small(1),
                    small(2),
                    small(3),
                    small(15),
                    small(16),
                    small(17),
                ];
                for k in 1..=17 {
                    scalars.push(minus(&n(), k));
                }
                for fill in [0x01u8, 0x0f, 0x10, 0x55, 0x7f, 0x80, 0xaa, 0xf0, 0xff] {
                    let mut s = [fill; $len];
                    s[0] = 0x7f; // below n
                    scalars.push(s);
                    let mut s = [0u8; $len];
                    s[$len - 1] = fill.max(1);
                    s[0] = fill & 0x7f;
                    scalars.push(s);
                }
                for bit in 0..(8 * $len - 1) {
                    let mut s = [0u8; $len];
                    s[$len - 1 - bit / 8] = 1 << (bit % 8);
                    scalars.push(s);
                }
                let partner = small(0xdead_beef);
                for s in &scalars {
                    agree(s, &partner);
                    agree(&partner, s);
                }
            }

            #[test]
            fn secret_key_range() {
                for bad in [[0u8; $len], n(), [0xff; $len]] {
                    assert_eq!(
                        SecretKey::from_bytes(&bad).unwrap_err(),
                        Error::InvalidPrivateKey
                    );
                }
                assert!(SecretKey::from_bytes(&minus(&n(), 1)).is_ok());
                assert!(SecretKey::from_bytes(&small::<$len>(1)).is_ok());
                for len in [0, $len - 1, $len + 1] {
                    assert_eq!(
                        SecretKey::from_bytes(&vec![1u8; len]).unwrap_err(),
                        Error::InvalidPrivateKey
                    );
                }
                // n − 1 is −1, so its public key is −G: G's x with the other y.
                let minus_g = SecretKey::from_bytes(&minus(&n(), 1)).unwrap().public_key();
                let g = SecretKey::from_bytes(&small::<$len>(1))
                    .unwrap()
                    .public_key();
                assert_eq!(
                    minus_g.to_uncompressed()[..=$len],
                    g.to_uncompressed()[..=$len]
                );
                assert_ne!(minus_g, g);
            }

            #[test]
            fn public_key_validation() {
                let g = SecretKey::from_bytes(&small::<$len>(1))
                    .unwrap()
                    .public_key()
                    .to_uncompressed();
                for bad in [
                    &[0x00][..],
                    &[],
                    &g[..PUBLIC_KEY_SIZE - 1],
                    &[&g[..], &[0]].concat(),
                ] {
                    assert_eq!(
                        PublicKey::from_sec1_bytes(bad).unwrap_err(),
                        Error::InvalidPublicKey
                    );
                }
                for prefix in [0x00, 0x01, 0x02, 0x05, 0x06, 0x07, 0xff] {
                    let mut bad = g;
                    bad[0] = prefix;
                    assert!(
                        PublicKey::from_sec1_bytes(&bad).is_err(),
                        "prefix {prefix:#x}"
                    );
                }
                // Off the curve: y + 1.
                let mut bad = g;
                bad[PUBLIC_KEY_SIZE - 1] ^= 1;
                assert!(PublicKey::from_sec1_bytes(&bad).is_err());
                // A coordinate of p or above.
                let mut x_is_p = g;
                x_is_p[1..=$len].copy_from_slice(&p());
                assert!(PublicKey::from_sec1_bytes(&x_is_p).is_err());
                let mut y_is_p = g;
                y_is_p[$len + 1..].copy_from_slice(&p());
                assert!(PublicKey::from_sec1_bytes(&y_is_p).is_err());
                // x + p for a point whose x is small, so that x + p still
                // fits: it reduces to a point on the curve, and only the
                // check that x is below p refuses it. (x = p above reduces to
                // 0, which is off the curve, so it does not test that check.)
                let (small_x, point) = (0u8..=255)
                    .find_map(|x| {
                        let compressed = [&[0x02][..], &small::<$len>(u64::from(x))].concat();
                        PublicKey::from_sec1_bytes(&compressed).ok().map(|k| (x, k))
                    })
                    .expect("some small x is on the curve");
                let mut x_plus_p = p();
                let mut carry = u16::from(small_x);
                for byte in x_plus_p.iter_mut().rev() {
                    let sum = u16::from(*byte) + carry;
                    *byte = sum as u8;
                    carry = sum >> 8;
                }
                assert_eq!(carry, 0, "x + p fits");
                let mut non_canonical = point.to_uncompressed();
                non_canonical[1..=$len].copy_from_slice(&x_plus_p);
                assert_eq!(
                    PublicKey::from_sec1_bytes(&non_canonical).unwrap_err(),
                    Error::InvalidPublicKey,
                    "x + p"
                );
                let compressed_plus_p = [&[0x02][..], &x_plus_p].concat();
                assert!(PublicKey::from_sec1_bytes(&compressed_plus_p).is_err());
                // The x-only "compact" form (tag 0x05) that RustCrypto's sec1
                // crate also reads is not SEC 1, and is refused.
                let compact = [&[0x05][..], &g[1..=$len]].concat();
                assert!(PublicKey::from_sec1_bytes(&compact).is_err(), "compact");
                let mut compressed = [0u8; COMPRESSED_PUBLIC_KEY_SIZE];
                compressed[0] = 0x02;
                compressed[1..].copy_from_slice(&p());
                assert!(PublicKey::from_sec1_bytes(&compressed).is_err());
                let zero_x = [&[0x02][..], &[0u8; $len]].concat();
                assert_eq!(
                    PublicKey::from_sec1_bytes(&zero_x).is_ok(),
                    rc::PublicKey::from_sec1_bytes(&zero_x).is_ok()
                );
            }

            /// Random and mutated encodings: turtl accepts exactly what
            /// RustCrypto accepts, and decodes it to the same point.
            #[test]
            fn decoding_agrees_with_rustcrypto() {
                let mut rng = ChaCha20Rng::seed_from_u64(0xdec0 + $len);
                let mut accepted = 0;
                for i in 0..4000 {
                    let key = SecretKey::generate_with_rng(&mut rng).unwrap().public_key();
                    let mut bytes = if i % 2 == 0 {
                        key.to_uncompressed().to_vec()
                    } else {
                        key.to_compressed().to_vec()
                    };
                    match i % 4 {
                        0 | 1 => {
                            let at = rng.random_range(0..bytes.len());
                            bytes[at] ^= 1 << rng.random_range(0..8);
                        }
                        2 => {
                            // A random x: a valid point about half the time.
                            bytes = vec![0u8; COMPRESSED_PUBLIC_KEY_SIZE];
                            rng.fill_bytes(&mut bytes);
                            bytes[0] = 0x02 | (bytes[0] & 1);
                        }
                        _ => {}
                    }
                    let ours = PublicKey::from_sec1_bytes(&bytes);
                    let theirs = rc::PublicKey::from_sec1_bytes(&bytes);
                    assert_eq!(ours.is_ok(), theirs.is_ok(), "{}", hex::encode(&bytes));
                    if let (Ok(ours), Ok(theirs)) = (ours, theirs) {
                        assert_eq!(
                            ours.to_uncompressed().as_slice(),
                            theirs.to_sec1_point(false).as_bytes()
                        );
                        accepted += 1;
                    }
                }
                assert!(accepted > 1500, "too few valid inputs: {accepted}");
            }

            #[test]
            fn generation_and_agreement() {
                let mut rng = ChaCha20Rng::seed_from_u64(7);
                let a = SecretKey::generate_with_rng(&mut rng).unwrap();
                let b = SecretKey::generate_with_rng(&mut rng).unwrap();
                assert_ne!(a.as_bytes(), b.as_bytes());
                let ab = a.diffie_hellman(&b.public_key()).unwrap();
                assert_eq!(ab, b.diffie_hellman(&a.public_key()).unwrap());
                let c = SecretKey::generate_with_rng(&mut rng).unwrap();
                assert_ne!(ab, a.diffie_hellman(&c.public_key()).unwrap());
                assert_eq!(
                    SecretKey::from_bytes(a.as_bytes()).unwrap().public_key(),
                    a.public_key()
                );
                let encoded = a.public_key().to_uncompressed();
                assert_eq!(
                    PublicKey::from_sec1_bytes(&encoded).unwrap(),
                    a.public_key()
                );
            }

            /// A generator that only returns invalid scalars is refused, not
            /// looped on forever.
            #[test]
            fn generation_failures() {
                for byte in [0x00, 0xff] {
                    assert_eq!(
                        SecretKey::generate_with_rng(&mut Constant(byte)).unwrap_err(),
                        Error::RandomnessError
                    );
                }
                let key = SecretKey::generate_with_rng(&mut Constant(0x11)).unwrap();
                assert_eq!(key.as_bytes(), &[0x11; $len]);
            }

            #[test]
            fn secrets_are_redacted() {
                let key = SecretKey::from_bytes(&small::<$len>(0x1234)).unwrap();
                let shared = key.diffie_hellman(&key.public_key()).unwrap();
                let curve = stringify!($name);
                assert_eq!(
                    format!("{key:?}"),
                    format!("{curve}::SecretKey([REDACTED])")
                );
                assert_eq!(
                    format!("{shared:?}"),
                    format!("{curve}::SharedSecret([REDACTED])")
                );
                assert!(format!("{:?}", key.public_key())
                    .starts_with(&format!("{curve}::PublicKey(04")));
            }
        }
    };
}

curve_tests!(
    p256,
    turtl::ecdh::p256,
    rustcrypto_p256,
    32,
    "data/p256_cdh.txt",
    25,
    "ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551",
    "ffffffff00000001000000000000000000000000ffffffffffffffffffffffff"
);

curve_tests!(
    p384,
    turtl::ecdh::p384,
    rustcrypto_p384,
    48,
    "data/p384_cdh.txt",
    25,
    "ffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973",
    "fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffff0000000000000000ffffffff"
);

mod x25519 {
    use super::*;
    use turtl::ecdh::x25519::{PublicKey, SecretKey};

    /// turtl's X25519 through the public API; `None` for the refused
    /// all-zero result.
    fn turtl_x25519(k: &[u8; 32], u: &[u8; 32]) -> Option<[u8; 32]> {
        let secret = SecretKey::from_bytes(k).unwrap();
        let peer = PublicKey::from_bytes(u).unwrap();
        match secret.diffie_hellman(&peer) {
            Ok(shared) => Some(*shared.as_bytes()),
            Err(e) => {
                assert_eq!(e, Error::InvalidPublicKey);
                None
            }
        }
    }

    fn dalek(k: &[u8; 32], u: &[u8; 32]) -> Option<[u8; 32]> {
        let out = x25519_dalek::x25519(*k, *u);
        (out != [0; 32]).then_some(out)
    }

    /// RFC 7748 §5.2, copied from the RFC text.
    #[test]
    fn rfc7748_vectors() {
        for (k, u, out) in [
            (
                "a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4",
                "e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c",
                "c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552",
            ),
            (
                "4b66e9d4d1b4673c5ad22691957d6af5c11b6421e0ea01d42ca4169e7918ba0d",
                "e5210f12786811d3f4b7959d0538ae2c31dbe7106fc03c3efc4cd549c715a493",
                "95cbde9476e8907d7aade45cb4b873f88b595a68799fa152e6f8f7647aac7957",
            ),
        ] {
            assert_eq!(
                turtl_x25519(&hex_array(k), &hex_array(u)),
                Some(hex_array(out))
            );
        }
    }

    /// RFC 7748 §5.2's iteration: k = u = 9, then repeatedly u, k = k,
    /// X25519(k, u).
    fn iterate(n: usize) -> [u8; 32] {
        let mut k = [0u8; 32];
        k[0] = 9;
        let mut u = k;
        for _ in 0..n {
            let r = turtl_x25519(&k, &u).unwrap();
            u = k;
            k = r;
        }
        k
    }

    #[test]
    fn rfc7748_iterated() {
        assert_eq!(
            iterate(1),
            hex_array("422c8e7a6227d7bca1350b3e2bb7279f7897b87bb6854b783c60e80311ae3079")
        );
        assert_eq!(
            iterate(1000),
            hex_array("684cf59ba83309552800ef566f2f4d3c1c3887c49360e3875f2eb94d99532c51")
        );
    }

    /// The million-step iteration: about three minutes in release mode.
    #[test]
    #[ignore = "slow"]
    fn rfc7748_iterated_million() {
        assert_eq!(
            iterate(1_000_000),
            hex_array("7c3911e0ab2586fd864497297e575e6f3bc601c0883c30df5f4dd2d24f665424")
        );
    }

    /// RFC 7748 §6.1.
    #[test]
    fn rfc7748_diffie_hellman() {
        let alice = SecretKey::from_bytes(&hex_array::<32>(
            "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a",
        ))
        .unwrap();
        let bob = SecretKey::from_bytes(&hex_array::<32>(
            "5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb",
        ))
        .unwrap();
        let alice_public = alice.public_key();
        let bob_public = bob.public_key();
        assert_eq!(
            alice_public.to_bytes(),
            hex_array("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a")
        );
        assert_eq!(
            bob_public.to_bytes(),
            hex_array("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f")
        );
        let shared =
            hex_array::<32>("4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742");
        assert_eq!(
            alice.diffie_hellman(&bob_public).unwrap().as_bytes(),
            &shared
        );
        assert_eq!(
            bob.diffie_hellman(&alice_public).unwrap().as_bytes(),
            &shared
        );
    }

    /// u-coordinates at the edges: small values, values around p and 2^255,
    /// the top bit set, and the points of small order (which give zero).
    fn edge_us() -> Vec<[u8; 32]> {
        let le = |s: &str| hex_array::<32>(s);
        let mut us = vec![
            le("0000000000000000000000000000000000000000000000000000000000000000"),
            le("0100000000000000000000000000000000000000000000000000000000000000"),
            le("0900000000000000000000000000000000000000000000000000000000000000"),
            // p − 1, p, p + 1, 2^255 − 1, 2^256 − 1
            le("ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"),
            le("edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"),
            le("eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"),
            le("ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"),
            le("ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"),
            // Points of order 8 (and those plus p).
            le("e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800"),
            le("5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157"),
            le("cdeb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b880"),
            le("4c9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f11d7"),
            le("d9ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"),
            le("daffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"),
            le("dbffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"),
        ];
        for k in 0..64u64 {
            let mut u = [0u8; 32];
            u[..8].copy_from_slice(&k.to_le_bytes());
            us.push(u);
            u[31] = 0x80; // top bit set: ignored
            us.push(u);
        }
        us
    }

    fn edge_scalars() -> Vec<[u8; 32]> {
        let mut ks = vec![[0u8; 32], [0xff; 32]];
        for bit in 0..256 {
            let mut k = [0u8; 32];
            k[bit / 8] = 1 << (bit % 8);
            ks.push(k);
        }
        for byte in [0x01, 0x55, 0x7f, 0x80, 0xaa, 0xfe] {
            ks.push([byte; 32]);
        }
        ks
    }

    #[test]
    fn agrees_with_dalek_on_edge_inputs() {
        let mut rng = ChaCha20Rng::seed_from_u64(25519);
        let us = edge_us();
        let ks = edge_scalars();
        let mut zero = 0;
        for u in &us {
            for k in ks.iter().step_by(7).chain([&rng.random::<[u8; 32]>()]) {
                let got = turtl_x25519(k, u);
                assert_eq!(
                    got,
                    dalek(k, u),
                    "k {} u {}",
                    hex::encode(k),
                    hex::encode(u)
                );
                zero += usize::from(got.is_none());
            }
        }
        // The small-order points (and 0 and 1, and p and p + 1) do give zero.
        assert!(zero > 100, "{zero}");
        for k in &ks {
            let secret = SecretKey::from_bytes(k).unwrap();
            assert_eq!(
                secret.public_key().to_bytes(),
                x25519_dalek::x25519(*k, x25519_dalek::X25519_BASEPOINT_BYTES)
            );
        }
    }

    #[test]
    fn agrees_with_dalek_on_random_inputs() {
        let mut rng = ChaCha20Rng::seed_from_u64(0x0002_5519);
        for _ in 0..500 {
            let k: [u8; 32] = rng.random();
            let u: [u8; 32] = rng.random();
            assert_eq!(turtl_x25519(&k, &u), dalek(&k, &u));
            let public = SecretKey::from_bytes(&k).unwrap().public_key();
            assert_eq!(
                public.to_bytes(),
                x25519_dalek::x25519(k, x25519_dalek::X25519_BASEPOINT_BYTES)
            );
        }
    }

    #[test]
    fn generation_and_lengths() {
        let alice = SecretKey::generate().unwrap();
        let bob = SecretKey::generate_with_rng(&mut ChaCha20Rng::seed_from_u64(7)).unwrap();
        assert_eq!(
            alice.diffie_hellman(&bob.public_key()).unwrap(),
            bob.diffie_hellman(&alice.public_key()).unwrap()
        );
        assert_ne!(alice.as_bytes(), bob.as_bytes());
        for len in [0, 31, 33, 64] {
            assert_eq!(
                SecretKey::from_bytes(&vec![1; len]).unwrap_err(),
                Error::InvalidPrivateKey
            );
            assert_eq!(
                PublicKey::from_bytes(&vec![9; len]).unwrap_err(),
                Error::InvalidPublicKey
            );
        }
        // The key is the 32 bytes drawn, as given.
        let key = SecretKey::generate_with_rng(&mut Constant(0x11)).unwrap();
        assert_eq!(key.as_bytes(), &[0x11; 32]);
    }

    #[test]
    fn secrets_are_redacted() {
        let key = SecretKey::from_bytes(&[0x42; 32]).unwrap();
        let shared = key.diffie_hellman(&key.public_key()).unwrap();
        for text in [format!("{key:?}"), format!("{shared:?}")] {
            assert!(text.contains("REDACTED"), "{text}");
            assert!(!text.contains("42"), "{text}");
        }
        assert!(format!("{:?}", key.public_key()).starts_with("x25519::PublicKey("));
    }
}
