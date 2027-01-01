//! Signs and verifies turtl release folders with ML-DSA-87 (FIPS 204), using
//! turtl itself. The keys are standard PKCS #8 and SubjectPublicKeyInfo PEM
//! (RFC 9881), so OpenSSL 3.5 reads them and checks the same signatures.
//!
//! ```text
//! turtl-release keygen KEY.pem PUB.pem    a new key, seed form (for tests: throwaway keys)
//! turtl-release public KEY.pem PUB.pem    the public key of KEY.pem
//! turtl-release sign KEY.pem FILE SIG     sign FILE, empty context, hedged
//! turtl-release verify PUB.pem FILE SIG   exit 0 only if the signature is valid
//! turtl-release fingerprint PUB.pem       SHA-256 of the public key's DER
//! ```

use std::process::ExitCode;
use turtl::dsa::{self, KeyPair, ParameterSet, PublicKey, Signature, SigningMode};
use turtl::pkcs8::{DecodePrivateKey, DecodePublicKey, EncodePublicKey};

fn read(path: &str) -> Vec<u8> {
    std::fs::read(path).unwrap_or_else(|e| fail(&format!("{path}: {e}")))
}

fn fail(message: &str) -> ! {
    eprintln!("turtl-release: {message}");
    std::process::exit(2)
}

fn public_key(path: &str) -> PublicKey {
    let pem = String::from_utf8(read(path)).unwrap_or_else(|_| fail("public key is not text"));
    let key =
        PublicKey::from_public_key_pem(&pem).unwrap_or_else(|e| fail(&format!("{path}: {e}")));
    if key.parameter_set() != ParameterSet::MlDsa87 {
        fail("the release key must be ML-DSA-87");
    }
    key
}

fn private_key(path: &str) -> KeyPair {
    let pem = String::from_utf8(read(path)).unwrap_or_else(|_| fail("key is not text"));
    let pair = KeyPair::from_pkcs8_pem(&pem).unwrap_or_else(|e| fail(&format!("{path}: {e}")));
    if pair.parameter_set() != ParameterSet::MlDsa87 {
        fail("the release key must be ML-DSA-87");
    }
    pair
}

fn fingerprint(key: &PublicKey) -> String {
    turtl::common::sha2::digest::<turtl::common::sha2::Sha256>(&[&key.to_public_key_der()])
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    match args[..] {
        ["keygen", key_path, pub_path] => {
            let mut seed = [0u8; 32];
            getrandom::fill(&mut seed).unwrap_or_else(|e| fail(&format!("random: {e}")));
            let der = dsa::encode_seed_pkcs8(&seed, ParameterSet::MlDsa87);
            let pem = turtl::pkcs8::private_key_pem(&der);
            let pair = KeyPair::from_seed(&seed, ParameterSet::MlDsa87).unwrap();
            seed.fill(0);
            write_private(key_path, pem.as_bytes());
            std::fs::write(pub_path, pair.public_key().to_public_key_pem())
                .unwrap_or_else(|e| fail(&format!("{pub_path}: {e}")));
            println!("{}", fingerprint(&pair.public_key()));
        }
        ["public", key_path, pub_path] => {
            let pair = private_key(key_path);
            std::fs::write(pub_path, pair.public_key().to_public_key_pem())
                .unwrap_or_else(|e| fail(&format!("{pub_path}: {e}")));
        }
        ["sign", key_path, file, sig_path] => {
            let pair = private_key(key_path);
            let sig = dsa::sign(&pair.private_key(), &read(file), b"", SigningMode::Hedged)
                .unwrap_or_else(|e| fail(&format!("signing: {e}")));
            // Check before writing: a fault while signing must not ship.
            if dsa::verify(&pair.public_key(), &read(file), &sig, b"") != Ok(true) {
                fail("the new signature does not verify");
            }
            std::fs::write(sig_path, sig.as_bytes()).unwrap_or_else(|e| fail(&format!("{sig_path}: {e}")));
        }
        ["verify", pub_path, file, sig_path] => {
            let key = public_key(pub_path);
            let ok = Signature::new(read(sig_path), ParameterSet::MlDsa87)
                .and_then(|sig| dsa::verify(&key, &read(file), &sig, b""))
                .unwrap_or(false);
            if !ok {
                eprintln!("turtl-release: BAD signature on {file}");
                return ExitCode::FAILURE;
            }
            println!("Good ML-DSA-87 signature on {file} by {}", fingerprint(&key));
        }
        ["fingerprint", pub_path] => println!("{}", fingerprint(&public_key(pub_path))),
        _ => fail("usage: keygen KEY PUB | public KEY PUB | sign KEY FILE SIG | verify PUB FILE SIG | fingerprint PUB"),
    }
    ExitCode::SUCCESS
}

/// Write a private key readable by its owner only.
fn write_private(path: &str, data: &[u8]) {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .and_then(|mut f| f.write_all(data))
        .unwrap_or_else(|e| fail(&format!("{path}: {e}")));
}
