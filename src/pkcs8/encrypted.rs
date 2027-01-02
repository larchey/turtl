//! Password-encrypted PKCS #8: an EncryptedPrivateKeyInfo (RFC 5958 Section
//! 3) under PBES2 (RFC 8018 Section 6.2), with PBKDF2-HMAC-SHA-2 and
//! AES-256-CBC. This is the form `openssl pkcs8 -topk8 -v2 aes-256-cbc`
//! writes, and OpenSSL and other libraries read.
//!
//! Written: a 16-byte random salt, [`PBKDF2_DEFAULT_ITERATIONS`](crate::kdf::PBKDF2_DEFAULT_ITERATIONS) (or the
//! count given) of PBKDF2-HMAC-SHA256, and a random IV. Read: PBKDF2 with
//! HMAC-SHA256, -SHA384 or -SHA512, a salt of at least 8 bytes, at most
//! [`MAX_ITERATIONS`] iterations, and AES-256-CBC. Anything else (HMAC-SHA1,
//! the PRF PBKDF2 defaults to; AES-128; PBES1; scrypt) is refused with
//! `Error::InvalidParameterSet`, or `Error::HashTooWeak` for SHA-1.

use super::{push_header, tlv_size, Reader, INTEGER, OCTET_STRING, OID, SEQUENCE};
use crate::aead::aes::Aes256;
use crate::error::{Error, Result};
use crate::kdf::{pbkdf2, Sha2};
use crate::security::declassify::declassify;
use alloc::vec::Vec;
use rand_core::TryCryptoRng;
use zeroize::{Zeroize, Zeroizing};

/// The PEM label of an EncryptedPrivateKeyInfo (RFC 7468 Section 11).
pub(super) const LABEL: &str = "ENCRYPTED PRIVATE KEY";

/// The most PBKDF2 iterations a file may ask for. Deriving the key takes
/// time in proportion, so a file from elsewhere could otherwise stall the
/// reader; ten million takes several seconds.
#[cfg(not(fuzzing))]
pub const MAX_ITERATIONS: u32 = 10_000_000;
/// Under cargo-fuzz, a low limit, so that a mutated count cannot stall the
/// fuzzer.
#[cfg(fuzzing)]
pub const MAX_ITERATIONS: u32 = 4096;

const NULL: u8 = 0x05;
/// `pkcs-5 13`, id-PBES2.
const PBES2: [u8; 9] = [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x05, 0x0d];
/// `pkcs-5 12`, id-PBKDF2.
const PBKDF2: [u8; 9] = [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x05, 0x0c];
/// `rsadsi digestAlgorithm`: hmacWithSHA1 is 7, -SHA256 9, -SHA384 10,
/// -SHA512 11.
const HMAC_WITH: [u8; 7] = [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x02];
/// `aes 42`, id-aes256-CBC.
const AES256_CBC: [u8; 9] = [0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x01, 0x2a];

const SALT_SIZE: usize = 16;
const MIN_SALT_SIZE: usize = 8;

/// `der`, a PKCS #8 private key, encrypted under `password` with fresh
/// randomness from `rng` and `iterations` of PBKDF2-HMAC-SHA256.
pub(super) fn encrypt<R: TryCryptoRng + ?Sized>(
    der: &[u8],
    password: &[u8],
    iterations: u32,
    rng: &mut R,
) -> Result<Vec<u8>> {
    if iterations == 0 || iterations > MAX_ITERATIONS {
        return Err(Error::InvalidParameterSet);
    }
    let mut salt = [0u8; SALT_SIZE];
    let mut iv = [0u8; 16];
    rng.try_fill_bytes(&mut salt)
        .map_err(|_| Error::RandomnessError)?;
    rng.try_fill_bytes(&mut iv)
        .map_err(|_| Error::RandomnessError)?;
    encrypt_with(der, password, Sha2::Sha256, iterations, &salt, &iv)
}

/// As [`encrypt`], with every parameter given.
pub(super) fn encrypt_with(
    der: &[u8],
    password: &[u8],
    hash: Sha2,
    iterations: u32,
    salt: &[u8],
    iv: &[u8; 16],
) -> Result<Vec<u8>> {
    let key = pbkdf2(hash, password, salt, iterations, 32)?;
    let aes = Aes256::new(key[..].try_into().expect("32 bytes"));
    let ciphertext = cbc_encrypt(&aes, iv, der);

    // AlgorithmIdentifier { id-PBES2, PBES2-params { keyDerivationFunc,
    // encryptionScheme } }, with PBKDF2-params { salt, iterationCount, prf }.
    let prf_oid = [&HMAC_WITH[..], &[hash_number(hash)]].concat();
    let prf = tlv(SEQUENCE, &[&tlv(OID, &[&prf_oid]), &[NULL, 0]]);
    let kdf_params = tlv(
        SEQUENCE,
        &[
            &tlv(OCTET_STRING, &[salt]),
            &tlv(INTEGER, &[&integer(iterations)]),
            &prf,
        ],
    );
    let kdf = tlv(SEQUENCE, &[&tlv(OID, &[&PBKDF2]), &kdf_params]);
    let scheme = tlv(
        SEQUENCE,
        &[&tlv(OID, &[&AES256_CBC]), &tlv(OCTET_STRING, &[iv])],
    );
    let algorithm = tlv(
        SEQUENCE,
        &[&tlv(OID, &[&PBES2]), &tlv(SEQUENCE, &[&kdf, &scheme])],
    );
    Ok(tlv(
        SEQUENCE,
        &[&algorithm, &tlv(OCTET_STRING, &[&ciphertext])],
    ))
}

/// The PKCS #8 private key inside the EncryptedPrivateKeyInfo `der`.
pub(super) fn decrypt(der: &[u8], password: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    let params = Params::parse(der)?;
    let key = pbkdf2(params.hash, password, params.salt, params.iterations, 32)?;
    let aes = Aes256::new(key[..].try_into().expect("32 bytes"));
    cbc_decrypt(&aes, &params.iv, params.data)
}

/// The parameters and the encrypted data of an EncryptedPrivateKeyInfo.
struct Params<'a> {
    hash: Sha2,
    iterations: u32,
    salt: &'a [u8],
    iv: [u8; 16],
    data: &'a [u8],
}

impl<'a> Params<'a> {
    fn parse(der: &'a [u8]) -> Result<Self> {
        let mut outer = Reader::new(der);
        let body = outer.expect(SEQUENCE)?;
        outer.finish()?;
        let mut info = Reader::new(body);
        let algorithm = info.expect(SEQUENCE)?;
        let data = info.expect(OCTET_STRING)?;
        info.finish()?;

        let mut algorithm = Reader::new(algorithm);
        if algorithm.expect(OID)? != PBES2 {
            return Err(Error::InvalidParameterSet);
        }
        let params = algorithm.expect(SEQUENCE)?;
        algorithm.finish()?;
        let mut params = Reader::new(params);
        let kdf = params.expect(SEQUENCE)?;
        let scheme = params.expect(SEQUENCE)?;
        params.finish()?;

        // keyDerivationFunc: PBKDF2 { salt, iterationCount, keyLength?, prf? }
        let mut kdf = Reader::new(kdf);
        if kdf.expect(OID)? != PBKDF2 {
            return Err(Error::InvalidParameterSet);
        }
        let kdf_params = kdf.expect(SEQUENCE)?;
        kdf.finish()?;
        let mut kdf = Reader::new(kdf_params);
        // The salt CHOICE's other branch, otherSource, is for future use.
        let salt = kdf.expect(OCTET_STRING)?;
        if salt.len() < MIN_SALT_SIZE {
            return Err(Error::InvalidParameterSet);
        }
        let iterations = parse_integer(kdf.expect(INTEGER)?)?;
        if iterations == 0 || iterations > MAX_ITERATIONS {
            return Err(Error::InvalidParameterSet);
        }
        if let Some(length) = kdf.optional(INTEGER)? {
            if parse_integer(length)? != 32 {
                return Err(Error::InvalidParameterSet);
            }
        }
        // The prf defaults to hmacWithSHA1, which DER leaves out.
        let Some(prf) = kdf.optional(SEQUENCE)? else {
            return Err(Error::HashTooWeak);
        };
        kdf.finish()?;
        let mut prf = Reader::new(prf);
        let hash = match prf.expect(OID)? {
            [prefix @ .., n] if prefix == HMAC_WITH => match n {
                9 => Sha2::Sha256,
                10 => Sha2::Sha384,
                11 => Sha2::Sha512,
                7 | 8 => return Err(Error::HashTooWeak), // SHA-1, SHA-224
                _ => return Err(Error::InvalidParameterSet),
            },
            _ => return Err(Error::InvalidParameterSet),
        };
        // Parameters NULL, or absent.
        if let Some(null) = prf.optional(NULL)? {
            if !null.is_empty() {
                return Err(Error::InvalidEncoding);
            }
        }
        prf.finish()?;

        // encryptionScheme: aes256-CBC { iv }
        let mut scheme = Reader::new(scheme);
        if scheme.expect(OID)? != AES256_CBC {
            return Err(Error::InvalidParameterSet);
        }
        let iv = scheme
            .expect(OCTET_STRING)?
            .try_into()
            .map_err(|_| Error::InvalidEncoding)?;
        scheme.finish()?;

        if data.is_empty() || !data.len().is_multiple_of(16) {
            return Err(Error::InvalidEncoding);
        }
        Ok(Self {
            hash,
            iterations,
            salt,
            iv,
            data,
        })
    }
}

fn hash_number(hash: Sha2) -> u8 {
    match hash {
        Sha2::Sha256 => 9,
        Sha2::Sha384 => 10,
        Sha2::Sha512 => 11,
    }
}

/// A TLV of the concatenated `parts`.
fn tlv(tag: u8, parts: &[&[u8]]) -> Vec<u8> {
    let len = parts.iter().map(|p| p.len()).sum();
    let mut out = Vec::with_capacity(tlv_size(len));
    push_header(&mut out, tag, len);
    parts.iter().for_each(|p| out.extend_from_slice(p));
    out
}

/// The minimal two's-complement contents of a non-negative INTEGER.
fn integer(n: u32) -> Vec<u8> {
    let bytes = n.to_be_bytes();
    let skip = bytes.iter().take(3).take_while(|&&b| b == 0).count();
    let mut out = Vec::with_capacity(5);
    if bytes[skip] & 0x80 != 0 {
        out.push(0);
    }
    out.extend_from_slice(&bytes[skip..]);
    out
}

/// A DER INTEGER that is non-negative, minimal and fits in 32 bits.
fn parse_integer(contents: &[u8]) -> Result<u32> {
    let digits = match contents {
        [] => return Err(Error::InvalidEncoding),
        [0, next, ..] if next & 0x80 == 0 => return Err(Error::InvalidEncoding),
        [first, ..] if first & 0x80 != 0 => return Err(Error::InvalidParameterSet),
        [0, rest @ ..] if !rest.is_empty() => rest,
        _ => contents,
    };
    if digits.len() > 4 {
        return Err(Error::InvalidParameterSet);
    }
    Ok(digits.iter().fold(0u32, |n, &b| n << 8 | u32::from(b)))
}

/// CBC encryption with PKCS #7 padding (RFC 8018 Section 6.1.1 step 4).
fn cbc_encrypt(aes: &Aes256, iv: &[u8; 16], plaintext: &[u8]) -> Vec<u8> {
    let pad = 16 - plaintext.len() % 16;
    let mut out = Vec::with_capacity(plaintext.len() + pad);
    out.extend_from_slice(plaintext);
    out.resize(plaintext.len() + pad, pad as u8);
    let mut previous = *iv;
    for block in out.as_chunks_mut::<16>().0 {
        block.iter_mut().zip(previous).for_each(|(b, p)| *b ^= p);
        aes.encrypt(block);
        previous = *block;
    }
    out
}

/// CBC decryption and removal of the PKCS #7 padding. The padding is checked
/// without branching on the plaintext; a wrong password almost always gives
/// bad padding, so only whether it is good is made public.
fn cbc_decrypt(aes: &Aes256, iv: &[u8; 16], ciphertext: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    // Padding makes every ciphertext one or more whole blocks.
    if ciphertext.is_empty() || !ciphertext.len().is_multiple_of(16) {
        return Err(Error::InvalidPrivateKey);
    }
    let mut out = Zeroizing::new(ciphertext.to_vec());
    let blocks = ciphertext.as_chunks::<16>().0;
    let mut four = Zeroizing::new([[0u8; 16]; 4]);
    for (i, chunk) in blocks.chunks(4).enumerate() {
        four[..chunk.len()].copy_from_slice(chunk);
        aes.decrypt4(&mut four);
        for (j, block) in four[..chunk.len()].iter().enumerate() {
            let n = 4 * i + j;
            let previous = if n == 0 { iv } else { &blocks[n - 1] };
            let plain = &mut out[16 * n..16 * n + 16];
            for ((p, b), c) in plain.iter_mut().zip(block).zip(previous) {
                *p = b ^ c;
            }
        }
    }
    let len = out.len();
    let last: &[u8; 16] = out[len - 16..].try_into().expect("a whole block");
    let (valid, pad) = check_padding(last);
    if !declassify(valid) {
        return Err(Error::InvalidPrivateKey);
    }
    // The padding length follows from the length of the key, which is public.
    let pad = declassify(pad);
    let mut tail = out.split_off(len - pad);
    tail.zeroize();
    Ok(out)
}

/// Whether the last block ends in valid PKCS #7 padding, and its length,
/// computed without branches on the block.
fn check_padding(last: &[u8; 16]) -> (bool, usize) {
    let pad = u32::from(last[15]);
    // Masks are all ones when true: 1 <= pad <= 16.
    let nonzero = 0u32.wrapping_sub((pad.wrapping_neg() >> 31) & 1);
    let at_most_16 = 0u32.wrapping_sub((16u32.wrapping_sub(pad) >> 31) ^ 1);
    let mut bad = !(nonzero & at_most_16);
    for (k, &b) in last.iter().rev().enumerate() {
        // Byte k from the end is padding when k < pad.
        let in_pad = 0u32.wrapping_sub((k as u32).wrapping_sub(pad) >> 31);
        let differs = u32::from(b ^ last[15]);
        bad |= in_pad & 0u32.wrapping_sub(differs.wrapping_neg() >> 31);
    }
    (bad == 0, (pad & !bad) as usize)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn padding_checks() {
        for pad in 1..=16u8 {
            let mut block = [0x77u8; 16];
            block[16 - usize::from(pad)..].fill(pad);
            assert_eq!(check_padding(&block), (true, usize::from(pad)), "{pad}");
            if pad > 1 {
                // One padding byte changed.
                let mut bad = block;
                bad[16 - usize::from(pad)] ^= 1;
                assert!(!check_padding(&bad).0, "{pad}");
            }
        }
        for last in [0u8, 17, 0x80, 0xff] {
            let mut block = [last; 16];
            block[15] = last;
            assert!(!check_padding(&block).0, "{last}");
        }
    }

    #[test]
    fn partial_blocks_are_refused() {
        let aes = Aes256::new(&[9; 32]);
        for len in [0, 1, 15, 17, 31, 33] {
            assert_eq!(
                cbc_decrypt(&aes, &[3; 16], &alloc::vec![0; len]),
                Err(Error::InvalidPrivateKey),
                "{len}"
            );
        }
    }

    #[test]
    fn integers() {
        for n in [1u32, 127, 128, 255, 256, 2048, 600_000, u32::MAX] {
            assert_eq!(parse_integer(&integer(n)), Ok(n));
        }
        assert_eq!(integer(128), [0, 128]);
        assert_eq!(parse_integer(&[]), Err(Error::InvalidEncoding));
        assert_eq!(parse_integer(&[0, 1]), Err(Error::InvalidEncoding));
        assert_eq!(parse_integer(&[0x80]), Err(Error::InvalidParameterSet));
        assert_eq!(
            parse_integer(&[1, 0, 0, 0, 0]),
            Err(Error::InvalidParameterSet)
        );
        assert_eq!(parse_integer(&[0]), Ok(0));
    }

    #[test]
    fn cbc_round_trips_every_length() {
        let aes = Aes256::new(&[9; 32]);
        for len in 0..100 {
            let plaintext: Vec<u8> = (0..len as u8).collect();
            let ciphertext = cbc_encrypt(&aes, &[3; 16], &plaintext);
            assert_eq!(ciphertext.len(), (len / 16 + 1) * 16);
            assert_eq!(
                cbc_decrypt(&aes, &[3; 16], &ciphertext).unwrap()[..],
                plaintext[..]
            );
        }
    }

    /// Wycheproof's AES-256-CBC with PKCS #5 padding: each valid case
    /// encrypts to the listed ciphertext and back, and each invalid one (bad
    /// padding) is refused.
    #[test]
    #[ignore = "needs the Wycheproof vectors"]
    fn wycheproof_aes_cbc_pkcs5() {
        use serde_json::Value;
        let dir = std::env::var_os("TURTL_WYCHEPROOF_DIR").expect("set TURTL_WYCHEPROOF_DIR");
        let path = std::path::PathBuf::from(dir).join("aes_cbc_pkcs5_test.json");
        let file: Value = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
        let hex = |v: &Value, f: &str| hex::decode(v[f].as_str().unwrap()).unwrap();
        let (mut valid, mut invalid) = (0, 0);
        for group in file["testGroups"].as_array().unwrap() {
            if group["keySize"] != 256 {
                continue;
            }
            for t in group["tests"].as_array().unwrap() {
                let aes = Aes256::new(&hex(t, "key").try_into().unwrap());
                let iv: [u8; 16] = hex(t, "iv").try_into().unwrap();
                let (msg, ct) = (hex(t, "msg"), hex(t, "ct"));
                let opened = cbc_decrypt(&aes, &iv, &ct);
                if t["result"] == "valid" {
                    assert_eq!(cbc_encrypt(&aes, &iv, &msg), ct, "{}", t["tcId"]);
                    assert_eq!(opened.unwrap()[..], msg[..]);
                    valid += 1;
                } else {
                    assert!(opened.is_err(), "{}", t["tcId"]);
                    invalid += 1;
                }
            }
        }
        std::println!("aes_cbc_pkcs5_test.json (AES-256): {valid} valid, {invalid} invalid");
        assert_eq!((valid, invalid), (24, 48));
    }
}
