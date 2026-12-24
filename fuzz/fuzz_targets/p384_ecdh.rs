//! P-384 against RustCrypto's independent `p384`: both must accept the same
//! secret keys and public key encodings, decode them to the same point, and
//! compute the same shared secret.
//!
//! Input: a mode byte, a 48-byte scalar, then either a raw SEC 1 encoding
//! (mode bit 0 set) or the 48-byte scalar of a valid peer whose encoding is
//! then mutated (bit 1: compressed; bit 2: flip the bit named by the next
//! byte).
#![no_main]
use rustcrypto_p384 as rc;
use rc::elliptic_curve::sec1::ToSec1Point as _;
use turtl::p384::{PublicKey, SecretKey};

fn scalar(bytes: &[u8]) -> [u8; 48] {
    let mut out = [0u8; 48];
    let n = bytes.len().min(48);
    out[48 - n..].copy_from_slice(&bytes[..n]);
    out
}

libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    let Some((&mode, rest)) = data.split_first() else {
        return;
    };
    let (d, rest) = rest.split_at(rest.len().min(48));
    let d = scalar(d);

    let ours = SecretKey::from_bytes(&d);
    let theirs = rc::SecretKey::from_slice(&d);
    assert_eq!(ours.is_ok(), theirs.is_ok(), "secret key {}", hex(&d));

    let encoding = if mode & 1 == 1 {
        rest.to_vec()
    } else {
        let (e, tail) = rest.split_at(rest.len().min(48));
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
    let expected = rc::ecdh::diffie_hellman(theirs.to_nonzero_scalar(), their_peer.as_affine());
    assert_eq!(shared.as_bytes().as_slice(), expected.raw_secret_bytes().as_slice());
});

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}
