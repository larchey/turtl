#![no_main]
//! turtl's password-encrypted PKCS #8 against RustCrypto's `pkcs8`.
//!
//! The first byte picks the mode. Reading: the rest is an
//! EncryptedPrivateKeyInfo, decrypted with a fixed password; it must never
//! panic, and whatever RustCrypto decrypts under a scheme turtl supports,
//! turtl must decrypt to the same bytes. Writing: the rest gives an
//! iteration count, a password, a salt and IV, and a key to encrypt; turtl
//! must read it back, and so must RustCrypto whenever the key is valid DER.
//!
//! cargo-fuzz builds with `cfg(fuzzing)`, under which turtl's
//! `MAX_ITERATIONS` is 4096, so a mutated count cannot stall the fuzzer.
use pkcs8::pkcs5::pbes2::{EncryptionScheme, Kdf, Pbkdf2Prf};
use pkcs8::pkcs5::EncryptionScheme as Scheme;
use pkcs8::EncryptedPrivateKeyInfoRef;
use turtl::pkcs8::{decrypt_private_key_der, encrypt_private_key_der, MAX_ITERATIONS};

const PASSWORD: &[u8] = b"turtl-fuzz";

/// Hands out the bytes it was made with, then zeros.
struct Bytes<'a>(&'a [u8]);

impl turtl::rand_core::TryRng for Bytes<'_> {
    type Error = core::convert::Infallible;
    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        unimplemented!()
    }
    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        unimplemented!()
    }
    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), Self::Error> {
        for b in dest {
            *b = self.0.split_off_first().copied().unwrap_or(0);
        }
        Ok(())
    }
}

impl turtl::rand_core::TryCryptoRng for Bytes<'_> {}

/// Whether turtl reads this scheme: PBES2, PBKDF2 over HMAC-SHA256, -SHA384
/// or -SHA512 with a salt of at least 8 bytes, and AES-256-CBC.
fn supported(scheme: &Scheme) -> bool {
    let Scheme::Pbes2(params) = scheme else {
        return false;
    };
    let Kdf::Pbkdf2(kdf) = &params.kdf else {
        return false;
    };
    matches!(
        kdf.prf,
        Pbkdf2Prf::HmacWithSha256 | Pbkdf2Prf::HmacWithSha384 | Pbkdf2Prf::HmacWithSha512
    ) && kdf.salt.as_ref().len() >= 8
        && (1..=MAX_ITERATIONS).contains(&kdf.iteration_count)
        && kdf.key_length.is_none_or(|n| n == 32)
        && matches!(params.encryption, EncryptionScheme::Aes256Cbc { .. })
}

fn rustcrypto_decrypt(der: &[u8], password: &[u8]) -> Option<Vec<u8>> {
    let info = EncryptedPrivateKeyInfoRef::try_from(der).ok()?;
    if !supported(&info.encryption_algorithm) {
        return None;
    }
    Some(info.decrypt(password).ok()?.as_bytes().to_vec())
}

libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    let [mode, rest @ ..] = data else {
        return;
    };
    if mode % 2 == 0 {
        let ours = decrypt_private_key_der(rest, PASSWORD);
        if let Some(theirs) = rustcrypto_decrypt(rest, PASSWORD) {
            assert_eq!(ours.ok().as_deref().map(|k| &k[..]), Some(&theirs[..]));
        }
        return;
    }
    let [count, password_len, rest @ ..] = rest else {
        return;
    };
    let (password, rest) = rest.split_at(usize::from(*password_len).min(rest.len()));
    let Some((randomness, key)) = rest.split_first_chunk::<32>() else {
        return;
    };
    let iterations = 1 + u32::from(*count % 8);
    let sealed =
        encrypt_private_key_der(key, password, iterations, &mut Bytes(randomness)).unwrap();
    assert_eq!(
        decrypt_private_key_der(&sealed, password).unwrap()[..],
        key[..]
    );
    if pkcs8::der::SecretDocument::try_from(key).is_ok() {
        assert_eq!(rustcrypto_decrypt(&sealed, password).as_deref(), Some(key));
    }
});
