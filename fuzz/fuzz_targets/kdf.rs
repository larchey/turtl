#![no_main]
//! turtl's HMAC and HKDF against RustCrypto's `hmac` and `hkdf`. The input
//! gives the hash, the lengths of the key (or salt), the message (or input
//! keying material) and the output, then the bytes themselves.
use hmac::{Hmac, KeyInit, Mac};
use turtl::kdf::{hkdf, hmac, verify_hmac, Sha2};

macro_rules! reference {
    ($d:ty, $key:expr, $msg:expr, $info:expr, $len:expr) => {{
        let mut mac = <Hmac<$d> as KeyInit>::new_from_slice($key).unwrap();
        mac.update($msg);
        let tag = mac.finalize().into_bytes().to_vec();
        let mut okm = vec![0u8; $len];
        let ok = hkdf::Hkdf::<$d>::new(Some($key), $msg).expand($info, &mut okm).is_ok();
        (tag, ok.then_some(okm))
    }};
}

libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    let [which, key_len, msg_len, out_len, rest @ ..] = data else {
        return;
    };
    let (key, rest) = rest.split_at(usize::from(*key_len).min(rest.len()));
    let (msg, info) = rest.split_at(usize::from(*msg_len).min(rest.len()));
    // Up to 255 * 64 + 1, so that the length limit is reached for every hash.
    let length = (usize::from(*out_len) * 65).min(255 * 64 + 1);
    let (hash, (tag, okm)) = match which % 3 {
        0 => (Sha2::Sha256, reference!(sha2::Sha256, key, msg, info, length)),
        1 => (Sha2::Sha384, reference!(sha2::Sha384, key, msg, info, length)),
        _ => (Sha2::Sha512, reference!(sha2::Sha512, key, msg, info, length)),
    };
    assert_eq!(hmac(hash, key, msg), tag);
    assert!(verify_hmac(hash, key, msg, &tag));
    let mut bad = tag.clone();
    bad[usize::from(*which) % tag.len()] ^= 1;
    assert!(!verify_hmac(hash, key, msg, &bad));
    let ours = hkdf(hash, key, msg, info, length).ok().map(|okm| okm.to_vec());
    assert_eq!(ours, okm, "HKDF, {length} bytes");
});
