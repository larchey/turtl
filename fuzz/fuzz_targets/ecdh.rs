//! P-256 and P-384 against RustCrypto's independent `p256` and `p384`: both
//! must accept the same secret keys and public key encodings, decode them to
//! the same point, and compute the same shared secret.
//!
//! Input: a mode byte (bit 7 picks P-384 over P-256), a field-sized scalar,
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

libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    let Some((&mode, rest)) = data.split_first() else {
        return;
    };
    if mode & 0x80 == 0 {
        p256(mode, rest);
    } else {
        p384(mode, rest);
    }
});
