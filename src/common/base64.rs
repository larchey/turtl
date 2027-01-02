//! Base64 (RFC 4648, the standard alphabet with padding), with no branch or
//! table lookup on the data: PEM private keys and OpenSSH private keys carry
//! secrets in it.

use crate::security::declassify::declassify;
use alloc::{string::String, vec::Vec};
use zeroize::Zeroizing;

/// The base64 character for a 6-bit value, without a branch or table lookup
/// on it.
pub(crate) fn base64_char(v: u8) -> u8 {
    let v = i16::from(v);
    let mut diff = i16::from(b'A');
    diff += ((25 - v) >> 8) & 6; // 'a' - 26 - 'A'
    diff -= ((51 - v) >> 8) & 75; // to '0' - 52
    diff -= ((61 - v) >> 8) & 15; // to '+' - 62
    diff += ((62 - v) >> 8) & 3; // to '/' - 63
    (v + diff) as u8
}

/// The 6-bit value of a base64 character, or -1, without a branch or table
/// lookup on it. Each term is all ones exactly when `c` is in its range.
pub(crate) fn base64_value(c: u8) -> i16 {
    let c = i16::from(c);
    let mut value = -1;
    value += (((0x40 - c) & (c - 0x5b)) >> 8) & (c - 64); // A-Z
    value += (((0x60 - c) & (c - 0x7b)) >> 8) & (c - 70); // a-z
    value += (((0x2f - c) & (c - 0x3a)) >> 8) & (c + 5); // 0-9
    value += (((0x2a - c) & (c - 0x2c)) >> 8) & 63; // +
    value += (((0x2e - c) & (c - 0x30)) >> 8) & 64; // /
    value
}

/// Base64 of `data`, with padding.
pub fn encode(data: &[u8]) -> String {
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for group in data.chunks(3) {
        let mut b = [0u8; 3];
        b[..group.len()].copy_from_slice(group);
        let n = u32::from(b[0]) << 16 | u32::from(b[1]) << 8 | u32::from(b[2]);
        for i in 0..4 {
            let c = if i <= group.len() {
                base64_char((n >> (18 - 6 * i)) as u8 & 0x3f)
            } else {
                b'='
            };
            // Every character is ASCII; the mask says so to the compiler, so
            // that `push` does not branch on the UTF-8 length of a secret.
            out.push(char::from(c & 0x7f));
        }
    }
    out
}

/// `data` in base64 between `-----BEGIN label-----` and `-----END
/// label-----` lines, in lines of `width` characters with LF endings, wiped
/// on drop: PEM (RFC 7468) with a width of 64, OpenSSH's private key files
/// with 70.
#[cfg(any(feature = "pkcs8", feature = "ssh"))]
pub(crate) fn pem_encode(label: &str, data: &[u8], width: usize) -> Zeroizing<String> {
    let chars = data.len().div_ceil(3) * 4;
    let lines = chars.div_ceil(width);
    // "-----BEGIN " label "-----\n", the body, "-----END " label "-----\n".
    let size = (17 + label.len()) + chars + lines + (15 + label.len());
    let mut out = Zeroizing::new(String::with_capacity(size));
    out.push_str("-----BEGIN ");
    out.push_str(label);
    out.push_str("-----\n");
    let mut written = 0;
    for group in data.chunks(3) {
        let mut b = [0u8; 3];
        b[..group.len()].copy_from_slice(group);
        let n = u32::from(b[0]) << 16 | u32::from(b[1]) << 8 | u32::from(b[2]);
        let mut quad = [b'='; 4];
        for (i, q) in quad.iter_mut().enumerate().take(group.len() + 1) {
            *q = base64_char((n >> (18 - 6 * i)) as u8 & 0x3f);
        }
        for q in quad {
            // Every character is ASCII; the mask says so to the compiler, so
            // that `push` does not branch on the UTF-8 length of a secret.
            out.push(char::from(q & 0x7f));
            written += 1;
            if written % width == 0 {
                out.push('\n');
            }
        }
    }
    if written % width != 0 {
        out.push('\n');
    }
    out.push_str("-----END ");
    out.push_str(label);
    out.push_str("-----\n");
    debug_assert_eq!(out.len(), size);
    out
}

/// The bytes that the base64 `text` encodes, wiped on drop, or None unless
/// `text` is canonical base64 with padding: a multiple of four characters,
/// at most two `=` at the end, and zero bits after the data. Only whether
/// it is valid, and how much padding it has (which follows from the length
/// of the data), are made public.
pub fn decode(text: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
    let chars = text.len();
    if chars == 0 {
        return Some(Zeroizing::new(Vec::new()));
    }
    if !chars.is_multiple_of(4) {
        return None;
    }
    // `=` is 0x3d. The padding is public, as it follows from the length.
    let is_pad = |c: u8| (((i16::from(c) ^ 0x3d) - 1) >> 8) & 1;
    let pad =
        declassify(is_pad(text[chars - 1]) + (is_pad(text[chars - 1]) & is_pad(text[chars - 2])));
    let data = &text[..chars - pad as usize];
    let mut out = Zeroizing::new(Vec::with_capacity(chars / 4 * 3 - pad as usize));
    // Every character is decoded; an invalid one, or non-zero bits after the
    // end of the data, makes `bad` negative.
    let mut bad = 0i16;
    for quad in data.chunks(4) {
        let mut n = 0u32;
        for (i, &c) in quad.iter().enumerate() {
            let v = base64_value(c);
            bad |= v;
            n |= ((v & 0x3f) as u32) << (18 - 6 * i);
        }
        let bytes = (quad.len() * 6) / 8;
        out.extend_from_slice(&n.to_be_bytes()[1..1 + bytes]);
        // Bits past the last whole byte must be zero (canonical encoding):
        // `spare - 1` is negative only when they are.
        let spare = (n & (0x00ff_ffff >> (8 * bytes))) as i32;
        bad |= !((spare - 1) >> 16) as i16 & i16::MIN;
    }
    // A `=` that is not padding decoded as invalid above.
    if declassify(bad) < 0 {
        return None;
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64_alphabet() {
        let alphabet = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        for (v, &c) in alphabet.iter().enumerate() {
            assert_eq!(base64_char(v as u8), c);
            assert_eq!(base64_value(c), v as i16);
        }
        for c in 0..=255u8 {
            if !alphabet.contains(&c) {
                assert_eq!(base64_value(c), -1, "{c}");
            }
        }
    }

    #[test]
    fn round_trip_and_rfc4648_examples() {
        for (plain, text) in [
            ("", ""),
            ("f", "Zg=="),
            ("fo", "Zm8="),
            ("foo", "Zm9v"),
            ("foob", "Zm9vYg=="),
            ("fooba", "Zm9vYmE="),
            ("foobar", "Zm9vYmFy"),
        ] {
            assert_eq!(encode(plain.as_bytes()), text);
            assert_eq!(
                decode(text.as_bytes()).unwrap().as_slice(),
                plain.as_bytes()
            );
        }
        for bad in ["Zg=", "Zh==", "Z===", "Zm9v!A==", "Zm=v", "=Zm9"] {
            assert!(decode(bad.as_bytes()).is_none(), "{bad}");
        }
    }
}
