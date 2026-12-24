//! P-384 ECDH: NIST's CAVP vectors, a differential check against RustCrypto's
//! independent `p384` crate, and API checks. Wycheproof's ECDH vectors run in
//! `tests/wycheproof.rs`.
#![cfg(feature = "p384")]

use rand::rngs::ChaCha20Rng;
use rand::{Rng, RngExt, SeedableRng};
use rustcrypto_p384 as rc;
use turtl::p384::{
    PublicKey, SecretKey, COMPRESSED_PUBLIC_KEY_SIZE, PUBLIC_KEY_SIZE, SECRET_KEY_SIZE,
};
use turtl::Error;

/// The group order n, big-endian.
const N: [u8; 48] = hex_literal(
    "ffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973",
);
/// The field prime p, big-endian.
const P: [u8; 48] = hex_literal(
    "fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffff0000000000000000ffffffff",
);

const fn hex_literal(s: &str) -> [u8; 48] {
    let s = s.as_bytes();
    let mut out = [0u8; 48];
    let mut i = 0;
    while i < 48 {
        out[i] = (nibble(s[2 * i]) << 4) | nibble(s[2 * i + 1]);
        i += 1;
    }
    out
}

const fn nibble(c: u8) -> u8 {
    match c {
        b'0'..=b'9' => c - b'0',
        _ => c - b'a' + 10,
    }
}

/// a − k for a small k, big-endian.
fn minus(a: &[u8; 48], k: u8) -> [u8; 48] {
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

fn small(k: u64) -> [u8; 48] {
    let mut out = [0u8; 48];
    out[40..].copy_from_slice(&k.to_be_bytes());
    out
}

fn uncompressed(x: &[u8], y: &[u8]) -> Vec<u8> {
    let mut out = vec![0x04];
    out.extend_from_slice(x);
    out.extend_from_slice(y);
    out
}

/// The SP 800-56A ECC CDH primitive vectors for P-384, from NIST's CAVP: the
/// public key of each dIUT, and the shared secret with QCAVS.
#[test]
fn nist_cavp_ecc_cdh() {
    let text = include_str!("data/p384_cdh.txt");
    let mut count = 0;
    for block in text.split("\n\n").filter(|b| b.contains("ZIUT")) {
        let field = |name: &str| -> Vec<u8> {
            let line = block
                .lines()
                .find(|l| l.starts_with(&format!("{name} = ")))
                .unwrap_or_else(|| panic!("no {name}"));
            hex::decode(line.split(" = ").nth(1).unwrap()).unwrap()
        };
        let peer = PublicKey::from_sec1_bytes(&uncompressed(&field("QCAVSx"), &field("QCAVSy")))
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
    assert_eq!(count, 25);
}

fn rc_secret(bytes: &[u8; 48]) -> rc::SecretKey {
    rc::SecretKey::from_slice(bytes).expect("a valid scalar")
}

fn rc_public(secret: &rc::SecretKey) -> Vec<u8> {
    use rc::elliptic_curve::sec1::ToSec1Point as _;
    secret.public_key().to_sec1_point(false).as_bytes().to_vec()
}

/// Checks one scalar against RustCrypto: public key, both encodings, and ECDH
/// with a second key, both ways.
fn agree(d: &[u8; 48], e: &[u8; 48]) {
    let ours = SecretKey::from_bytes(d).unwrap();
    let theirs = rc_secret(d);
    let public = ours.public_key();
    assert_eq!(
        public.to_uncompressed().to_vec(),
        rc_public(&theirs),
        "d·G for {}",
        hex::encode(d)
    );

    use rc::elliptic_curve::sec1::ToSec1Point as _;
    let compressed = theirs.public_key().to_sec1_point(true);
    assert_eq!(public.to_compressed().as_slice(), compressed.as_bytes());
    assert_eq!(
        PublicKey::from_sec1_bytes(compressed.as_bytes()).unwrap(),
        public
    );

    let other = SecretKey::from_bytes(e).unwrap();
    let other_public =
        rc::PublicKey::from_sec1_bytes(&other.public_key().to_uncompressed()).unwrap();
    let expected = rc::ecdh::diffie_hellman(theirs.to_nonzero_scalar(), other_public.as_affine());
    let ours_shared = ours.diffie_hellman(&other.public_key()).unwrap();
    assert_eq!(
        ours_shared.as_bytes().as_slice(),
        expected.raw_secret_bytes().as_slice()
    );
    assert_eq!(other.diffie_hellman(&public).unwrap(), ours_shared);
}

#[test]
fn agrees_with_rustcrypto_on_random_keys() {
    let mut rng = ChaCha20Rng::seed_from_u64(0x9384);
    for _ in 0..64 {
        let d = SecretKey::generate_with_rng(&mut rng).unwrap();
        let e = SecretKey::generate_with_rng(&mut rng).unwrap();
        agree(d.as_bytes(), e.as_bytes());
    }
}

/// Scalars at the edges: tiny, near n, and with long runs of equal bits,
/// which stress every table entry and the carry chains.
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
        scalars.push(minus(&N, k));
    }
    for fill in [0x01u8, 0x0f, 0x10, 0x55, 0x7f, 0x80, 0xaa, 0xf0, 0xff] {
        let mut s = [fill; 48];
        s[0] = 0x7f; // below n
        scalars.push(s);
        let mut s = [0u8; 48];
        s[47] = fill.max(1);
        s[0] = fill & 0x7f;
        scalars.push(s);
    }
    for bit in 0..383 {
        let mut s = [0u8; 48];
        s[47 - bit / 8] = 1 << (bit % 8);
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
    assert_eq!(
        SecretKey::from_bytes(&[0u8; 48]).unwrap_err(),
        Error::InvalidPrivateKey
    );
    assert_eq!(
        SecretKey::from_bytes(&N).unwrap_err(),
        Error::InvalidPrivateKey
    );
    assert_eq!(
        SecretKey::from_bytes(&[0xff; 48]).unwrap_err(),
        Error::InvalidPrivateKey
    );
    assert!(SecretKey::from_bytes(&minus(&N, 1)).is_ok());
    assert!(SecretKey::from_bytes(&small(1)).is_ok());
    assert_eq!(
        SecretKey::from_bytes(&[1u8; 47]).unwrap_err(),
        Error::InvalidPrivateKey
    );
    assert_eq!(
        SecretKey::from_bytes(&[1u8; 49]).unwrap_err(),
        Error::InvalidPrivateKey
    );
    // n − 1 is −1, so its public key is −G: G's x with the other y.
    let minus_g = SecretKey::from_bytes(&minus(&N, 1)).unwrap().public_key();
    let g = SecretKey::from_bytes(&small(1)).unwrap().public_key();
    assert_eq!(minus_g.to_uncompressed()[..49], g.to_uncompressed()[..49]);
    assert_ne!(minus_g, g);
}

#[test]
fn public_key_validation() {
    let g = SecretKey::from_bytes(&small(1))
        .unwrap()
        .public_key()
        .to_uncompressed();
    // Identity, empty, hybrid forms and wrong lengths.
    for bad in [&[0x00][..], &[], &g[..96], &[&g[..], &[0]].concat()] {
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
    bad[96] ^= 1;
    assert!(PublicKey::from_sec1_bytes(&bad).is_err());
    // A coordinate of p or above, even when it reduces to a valid one.
    let mut x_plus_p = g;
    x_plus_p[1..49].copy_from_slice(&P);
    assert!(PublicKey::from_sec1_bytes(&x_plus_p).is_err());
    let mut y_is_p = g;
    y_is_p[49..].copy_from_slice(&P);
    assert!(PublicKey::from_sec1_bytes(&y_is_p).is_err());
    let mut compressed = [0u8; COMPRESSED_PUBLIC_KEY_SIZE];
    compressed[0] = 0x02;
    compressed[1..].copy_from_slice(&P);
    assert!(PublicKey::from_sec1_bytes(&compressed).is_err());
    // (0, √b) is on the curve; x = 0 must not be mistaken for "absent".
    let zero_x = [&[0x02][..], &[0u8; 48]].concat();
    assert_eq!(
        PublicKey::from_sec1_bytes(&zero_x).is_ok(),
        rc::PublicKey::from_sec1_bytes(&zero_x).is_ok()
    );
}

/// Random and mutated encodings: turtl accepts exactly what RustCrypto
/// accepts, and decodes it to the same point.
#[test]
fn decoding_agrees_with_rustcrypto() {
    use rc::elliptic_curve::sec1::ToSec1Point as _;
    let mut rng = ChaCha20Rng::seed_from_u64(0x0384_dec0);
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
                // Flip a random bit.
                let at = rng.random_range(0..bytes.len());
                bytes[at] ^= 1 << rng.random_range(0..8);
            }
            2 => {
                // Random x with a compressed prefix: a valid point about
                // half the time.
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
    assert!(
        accepted > 1500,
        "too few valid inputs to be a useful test: {accepted}"
    );
}

#[test]
fn generation_and_agreement() {
    let mut rng = ChaCha20Rng::seed_from_u64(7);
    let a = SecretKey::generate_with_rng(&mut rng).unwrap();
    let b = SecretKey::generate_with_rng(&mut rng).unwrap();
    assert_ne!(a.as_bytes(), b.as_bytes());
    let ab = a.diffie_hellman(&b.public_key()).unwrap();
    let ba = b.diffie_hellman(&a.public_key()).unwrap();
    assert_eq!(ab, ba);
    let c = SecretKey::generate_with_rng(&mut rng).unwrap();
    assert_ne!(ab, a.diffie_hellman(&c.public_key()).unwrap());
    // Round trips.
    assert_eq!(
        SecretKey::from_bytes(a.as_bytes()).unwrap().public_key(),
        a.public_key()
    );
    let encoded = a.public_key().to_uncompressed();
    assert_eq!(encoded.len(), PUBLIC_KEY_SIZE);
    assert_eq!(
        PublicKey::from_sec1_bytes(&encoded).unwrap(),
        a.public_key()
    );
    assert_eq!(a.as_bytes().len(), SECRET_KEY_SIZE);
}

/// A generator that only returns bytes at or above n is refused, not looped
/// on forever; a failing one is reported.
#[test]
fn generation_failures() {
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
    assert_eq!(
        SecretKey::generate_with_rng(&mut Constant(0xff)).unwrap_err(),
        Error::RandomnessError
    );
    assert_eq!(
        SecretKey::generate_with_rng(&mut Constant(0)).unwrap_err(),
        Error::RandomnessError
    );
    let key = SecretKey::generate_with_rng(&mut Constant(0x11)).unwrap();
    assert_eq!(key.as_bytes(), &[0x11; 48]);
}

#[test]
fn secrets_are_redacted() {
    let key = SecretKey::from_bytes(&small(0x1234)).unwrap();
    let shared = key.diffie_hellman(&key.public_key()).unwrap();
    assert_eq!(format!("{key:?}"), "p384::SecretKey([REDACTED])");
    assert_eq!(format!("{shared:?}"), "p384::SharedSecret([REDACTED])");
    assert!(format!("{:?}", key.public_key()).starts_with("p384::PublicKey(04"));
}
