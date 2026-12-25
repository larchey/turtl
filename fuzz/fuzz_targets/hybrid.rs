//! The RFC 10024 hybrids on attacker-controlled key shares. Whether turtl
//! accepts a share must match independent checks of each half: `fips203` for
//! the ML-KEM encapsulation key, RustCrypto's `p256` and `p384` for the
//! points (uncompressed only, as TLS requires), and `x25519-dalek` for the
//! all-zero X25519 result. Neither side may panic.
//!
//! Input: a mode byte (its value mod 3 picks the group; bit 7 picks the
//! server's share over the client's), then the share. A share of the right
//! length is built from the input over a valid one, so that the checks of
//! each half are reached.
#![no_main]

use fips203::traits::SerDes as _;
use std::sync::OnceLock;
use turtl::hybrid::{self, Ciphertext, Group, KeyPair, PublicKey};

const GROUPS: [Group; 3] = [
    Group::X25519MlKem768,
    Group::SecP256r1MlKem768,
    Group::SecP384r1MlKem1024,
];

/// One fixed client key pair per group.
fn client(i: usize) -> &'static KeyPair {
    static KEYS: OnceLock<Vec<KeyPair>> = OnceLock::new();
    &KEYS.get_or_init(|| {
        GROUPS
            .iter()
            .map(|&g| KeyPair::generate(g).unwrap())
            .collect()
    })[i]
}

/// The classical half and the ML-KEM half, from the wire layout.
fn halves(group: Group, bytes: &[u8]) -> (&[u8], &[u8]) {
    match group {
        Group::X25519MlKem768 => {
            let (m, e) = bytes.split_at(bytes.len() - 32);
            (e, m)
        }
        Group::SecP256r1MlKem768 => bytes.split_at(65),
        Group::SecP384r1MlKem1024 => bytes.split_at(97),
    }
}

/// Whether a point passes RustCrypto's validation, uncompressed only. Every
/// 32 bytes are an X25519 key.
fn point_ok(group: Group, point: &[u8]) -> bool {
    let uncompressed = point.first() == Some(&0x04);
    match group {
        Group::X25519MlKem768 => true,
        Group::SecP256r1MlKem768 => {
            uncompressed && rustcrypto_p256::PublicKey::from_sec1_bytes(point).is_ok()
        }
        Group::SecP384r1MlKem1024 => {
            uncompressed && rustcrypto_p384::PublicKey::from_sec1_bytes(point).is_ok()
        }
    }
}

fn ek_ok(group: Group, ek: &[u8]) -> bool {
    match group {
        Group::SecP384r1MlKem1024 => {
            fips203::ml_kem_1024::EncapsKey::try_from_bytes(ek.try_into().unwrap()).is_ok()
        }
        _ => fips203::ml_kem_768::EncapsKey::try_from_bytes(ek.try_into().unwrap()).is_ok(),
    }
}

/// Overlay the input on a valid share.
fn overlay(valid: &[u8], data: &[u8]) -> Vec<u8> {
    let mut out = valid.to_vec();
    // The first input byte picks where the input lands; the rest is written
    // there, so either half can be reached.
    if let Some((&at, rest)) = data.split_first() {
        let start = usize::from(at) * out.len() / 256;
        for (dst, src) in out[start..].iter_mut().zip(rest) {
            *dst = *src;
        }
    }
    out
}

libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    let Some((&mode, rest)) = data.split_first() else {
        return;
    };
    let i = usize::from(mode & 0x7f) % 3;
    let group = GROUPS[i];
    let keys = client(i);

    if mode & 0x80 == 0 {
        // A client share, as a server parses it.
        let _ = PublicKey::new(rest.to_vec(), group);
        let share = overlay(keys.public_key().as_bytes(), rest);
        let (point, ek) = halves(group, &share);
        let (point_valid, ek_valid) = (point_ok(group, point), ek_ok(group, ek));
        let expected = point_valid && ek_valid;
        match PublicKey::new(share.clone(), group) {
            Ok(public) => {
                assert!(
                    expected,
                    "{group:?} accepted (point {point_valid}, ek {ek_valid}) {}",
                    hex(&share)
                );
                // X25519: the server refuses exactly the all-zero result,
                // which its random scalar gives only for small-order points.
                if let Err(e) = hybrid::encapsulate(&public) {
                    assert_eq!(group, Group::X25519MlKem768, "{e:?}");
                    let u: [u8; 32] = point.try_into().unwrap();
                    assert_eq!(x25519_dalek::x25519([0x55; 32], u), [0; 32]);
                }
            }
            Err(_) => assert!(!expected, "{group:?} refused {}", hex(&share)),
        }
    } else {
        // A server share, as the client parses it.
        let _ = Ciphertext::new(rest.to_vec(), group);
        let (valid, _) = hybrid::encapsulate(&keys.public_key()).unwrap();
        let share = overlay(valid.as_bytes(), rest);
        let (point, _) = halves(group, &share);
        let ct = Ciphertext::new(share.clone(), group).unwrap();
        let got = hybrid::decapsulate(&keys.private_key(), &ct);
        let expected = match group {
            Group::X25519MlKem768 => {
                let u: [u8; 32] = point.try_into().unwrap();
                // Small-order points give zero for every clamped scalar.
                x25519_dalek::x25519([0x55; 32], u) != [0; 32]
            }
            _ => point_ok(group, point),
        };
        assert_eq!(got.is_ok(), expected, "{}", hex(&share));
    }
});

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}
