//! P-256 and P-384 ECDH: NIST's CAVP vectors, a differential check against
//! RustCrypto's independent `p256` and `p384` crates, and API checks.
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
