//! P-256 and P-384 against RustCrypto's independent `p256` and `p384`: both
//! must accept the same secret keys and SEC 1 public key encodings, decode them to
//! the same point, and compute the same shared secret. X25519 against
//! `x25519-dalek`: the same public key and shared secret for any 32-byte
//! scalar and u-coordinate, and turtl refuses exactly the all-zero results.
//!
//! Input: a mode byte (bit 6 picks X25519; otherwise bit 7 picks P-384 over
//! P-256). For X25519, a 32-byte scalar and a 32-byte u-coordinate. For the
//! NIST curves, a field-sized scalar,
//! then either a raw SEC 1 encoding (bit 0 set) or the scalar of a valid peer
//! whose encoding is then mutated (bit 1: compressed; bit 2: flip the bit
//! named by the next byte).
#![no_main]

macro_rules! oracle {
    ($fn:ident, $turtl:path, $rc:ident, $len:literal) => {
        fn $fn(mode: u8, rest: &[u8]) {
            use $rc as rc;
            use rc::elliptic_curve::sec1::ToSec1Point as _;
            use $turtl::{PublicKey, SecretKey};

            let scalar = |bytes: &[u8]| -> [u8; $len] {
                let mut out = [0u8; $len];
                let n = bytes.len().min($len);
                out[$len - n..].copy_from_slice(&bytes[..n]);
                out
            };
            let (d, rest) = rest.split_at(rest.len().min($len));
            let d = scalar(d);
            let ours = SecretKey::from_bytes(&d);
            let theirs = rc::SecretKey::from_slice(&d);
            assert_eq!(ours.is_ok(), theirs.is_ok(), "secret key {}", hex(&d));

            let encoding = if mode & 1 == 1 {
                rest.to_vec()
            } else {
                let (e, tail) = rest.split_at(rest.len().min($len));
                let Ok(peer) = SecretKey::from_bytes(&scalar(e)) else {
                    return;
                };
                let mut enc = if mode & 2 == 2 {
                    peer.public_key().to_compressed().to_vec()
                } else {
                    peer.public_key().to_uncompressed().to_vec()
                };
                if mode & 4 == 4 {
                    let bit = usize::from(tail.first().copied().unwrap_or(0)) % (8 * enc.len());
                    enc[bit / 8] ^= 1 << (bit % 8);
                }
                enc
            };

            let our_peer = PublicKey::from_sec1_bytes(&encoding);
            // RustCrypto's sec1 crate also reads an x-only "compact" form
            // (tag 0x05), which is not in SEC 1 or SP 800-56A. turtl must
            // refuse it; there is nothing to compare.
            if encoding.first() == Some(&0x05) {
                assert!(our_peer.is_err(), "compact point accepted");
                return;
            }
            let their_peer = rc::PublicKey::from_sec1_bytes(&encoding);
            assert_eq!(our_peer.is_ok(), their_peer.is_ok(), "public key {}", hex(&encoding));
            let (Ok(our_peer), Ok(their_peer)) = (our_peer, their_peer) else {
                return;
            };
            assert_eq!(
                our_peer.to_uncompressed().as_slice(),
                their_peer.to_sec1_point(false).as_bytes()
            );
            let (Ok(ours), Ok(theirs)) = (ours, theirs) else {
                return;
            };
            assert_eq!(
                ours.public_key().to_uncompressed().as_slice(),
                theirs.public_key().to_sec1_point(false).as_bytes()
            );
            let shared = ours.diffie_hellman(&our_peer).expect("a valid peer");
            let expected =
                rc::ecdh::diffie_hellman(theirs.to_nonzero_scalar(), their_peer.as_affine());
            assert_eq!(shared.as_bytes().as_slice(), expected.raw_secret_bytes().as_slice());
        }
    };
}

oracle!(p256, turtl::ecdh::p256, rustcrypto_p256, 32);
oracle!(p384, turtl::ecdh::p384, rustcrypto_p384, 48);

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn x25519(rest: &[u8]) {
    use turtl::ecdh::x25519::{PublicKey, SecretKey};
    let mut k = [0u8; 32];
    let mut u = [0u8; 32];
    let n = rest.len().min(32);
    k[..n].copy_from_slice(&rest[..n]);
    let rest = &rest[n..];
    let m = rest.len().min(32);
    u[..m].copy_from_slice(&rest[..m]);

    let ours = SecretKey::from_bytes(&k).unwrap();
    assert_eq!(
        ours.public_key().to_bytes(),
        x25519_dalek::x25519(k, x25519_dalek::X25519_BASEPOINT_BYTES)
    );
    let expected = x25519_dalek::x25519(k, u);
    match ours.diffie_hellman(&PublicKey::from_bytes(&u).unwrap()) {
        Ok(shared) => {
            assert_ne!(expected, [0; 32]);
            assert_eq!(shared.as_bytes(), &expected, "k {} u {}", hex(&k), hex(&u));
        }
        Err(_) => assert_eq!(expected, [0; 32], "k {} u {}", hex(&k), hex(&u)),
    }
}

libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    let Some((&mode, rest)) = data.split_first() else {
        return;
    };
    if mode & 0x40 != 0 {
        x25519(rest);
    } else if mode & 0x80 == 0 {
        p256(mode, rest);
    } else {
        p384(mode, rest);
    }
});
