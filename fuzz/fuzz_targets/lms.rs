#![no_main]
//! LMS and HSS verification on attacker input: raw signatures, and sparse
//! edits of a genuine signature, key or message from `tests/data/lms.txt`.
//! There is no Rust reference to compare with, so the oracle is that nothing
//! panics and nothing but the genuine input verifies.

use std::sync::OnceLock;
use turtl::lms::{verify, PublicKey};

struct Genuine {
    hss: bool,
    key: Vec<u8>,
    message: Vec<u8>,
    signature: Vec<u8>,
}

fn genuine() -> &'static [Genuine] {
    static ALL: OnceLock<Vec<Genuine>> = OnceLock::new();
    ALL.get_or_init(|| {
        let unhex = |s: &str| -> Vec<u8> {
            (0..s.len())
                .step_by(2)
                .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
                .collect()
        };
        include_str!("../../tests/data/lms.txt")
            .lines()
            .filter(|l| !l.starts_with('#') && l.ends_with(" 1"))
            .map(|l| {
                let f: Vec<&str> = l.split(' ').collect();
                Genuine {
                    hss: f[0] == "hss",
                    key: unhex(f[1]),
                    message: unhex(f[2]),
                    signature: unhex(f[3]),
                }
            })
            .collect()
    })
}

fn apply_edits(base: &mut [u8], edits: &[u8]) {
    if base.is_empty() {
        return;
    }
    for e in edits.as_chunks::<3>().0 {
        let pos = u16::from_le_bytes([e[0], e[1]]) as usize % base.len();
        base[pos] ^= e[2];
    }
}

libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    let (Some(&pick), Some(&mode)) = (data.first(), data.get(1)) else {
        return;
    };
    let all = genuine();
    let g = &all[pick as usize % all.len()];
    let edits = &data[2..];
    let (mut key, mut message, mut signature) =
        (g.key.clone(), g.message.clone(), g.signature.clone());
    match mode % 4 {
        0 => signature = edits.to_vec(),
        1 => apply_edits(&mut signature, edits),
        2 => apply_edits(&mut key, edits),
        _ => apply_edits(&mut message, edits),
    }
    let loaded = if g.hss {
        PublicKey::new(key.clone())
    } else {
        PublicKey::from_lms(key.clone())
    };
    let Ok(public_key) = loaded else {
        return;
    };
    if verify(&public_key, &message, &signature) {
        assert_eq!(key, g.key, "a changed key verified");
        assert_eq!(message, g.message, "a changed message verified");
        assert_eq!(signature, g.signature, "a changed signature verified");
    }
});
