//! ECDSA P-384 against RustCrypto's independent `p384`: both must accept the
//! same signing keys, make the same deterministic (RFC 6979) signature, and
//! reach the same verdict on attacker signatures.
//!
//! Input: a 48-byte scalar, a mode byte, a length byte for the message, the
//! message, then the signature material. Mode bit 0: the rest is a raw
//! r || s signature. Bit 1: the rest is a DER signature; what RustCrypto's
//! strict parser takes, turtl's must take with the same values. Otherwise the
//! genuine signature is edited: the next byte names a bit to flip.
#![no_main]

use libfuzzer_sys::fuzz_target;
use rustcrypto_p384::ecdsa::signature::{Signer, Verifier};
use turtl::ecdsa::p384::{Signature, SigningKey};

fuzz_target!(|data: &[u8]| {
    if data.len() < 50 {
        return;
    }
    let (d, rest) = data.split_at(48);
    let ours = SigningKey::from_bytes(d);
    let theirs = rustcrypto_p384::ecdsa::SigningKey::from_slice(d);
    assert_eq!(ours.is_ok(), theirs.is_ok(), "signing key");
    let (Ok(ours), Ok(theirs)) = (ours, theirs) else {
        return;
    };
    let (mode, len, rest) = (rest[0], usize::from(rest[1]), &rest[2..]);
    let (msg, rest) = rest.split_at(rest.len().min(len));

    let genuine = ours.sign(msg);
    let their_sig: rustcrypto_p384::ecdsa::Signature = theirs.sign(msg);
    assert_eq!(
        genuine.to_bytes()[..],
        their_sig.to_bytes()[..],
        "RFC 6979 signature"
    );

    let candidate = if mode & 1 == 1 {
        Signature::from_bytes(rest).ok()
    } else if mode & 2 == 2 {
        let parsed = Signature::from_der(rest).ok();
        // RustCrypto's DER is strict and also range-checks r and s; turtl
        // range-checks in verify. What RustCrypto takes, turtl must read the
        // same way.
        if let Ok(theirs) = rustcrypto_p384::ecdsa::Signature::from_der(rest) {
            let ours = parsed.as_ref().expect("DER RustCrypto accepts");
            assert_eq!(ours.to_bytes()[..], theirs.to_bytes()[..], "DER values");
        }
        parsed
    } else {
        let mut bytes = genuine.to_bytes();
        if let Some(&bit) = rest.first() {
            let bit = usize::from(bit) % (8 * bytes.len());
            bytes[bit / 8] ^= 1 << (bit % 8);
        }
        Signature::from_bytes(&bytes).ok()
    };
    let Some(candidate) = candidate else {
        return;
    };
    let our_verdict = ours.verifying_key().verify(msg, &candidate);
    // RustCrypto refuses r or s outside [1, n − 1] when parsing.
    let their_verdict = rustcrypto_p384::ecdsa::Signature::from_slice(&candidate.to_bytes())
        .is_ok_and(|s| theirs.verifying_key().verify(msg, &s).is_ok());
    assert_eq!(our_verdict, their_verdict, "verdict");
});
