//! OpenSSH's composite `ssh-mldsa87-p384` (`ssh` feature), against stock
//! OpenSSH 10.7p2. The keys, signatures and certificates in `tests/data/ssh/`
//! were made by OpenSSH and by these tests (`make.sh` there); they are test
//! keys only.
//!
//! - turtl reads the private key `ssh-keygen -t mldsa87-p384` wrote, and
//!   derives the same public key line.
//! - turtl verifies OpenSSH's `ssh-keygen -Y sign` signature and a user
//!   certificate `ssh-keygen -s` signed.
//! - turtl's deterministic signatures (`ssh::sshsig`) and certificates
//!   (`ssh::certificate`) equal the committed files byte for byte, and equal
//!   what this file builds by hand from PROTOCOL.sshsig and
//!   PROTOCOL.certkeys. Stock OpenSSH accepted those files: `ssh-keygen -Y
//!   verify` for the signatures; sshd for a login with the user certificate,
//!   and with the one that forces a command, which it ran; and the client
//!   for a server with the host certificate. It refused each of them
//!   damaged.
//!
//! Set `TURTL_SSH_WRITE=1` to write turtl's files again (`make.sh`).
#![cfg(feature = "ssh")]

use rand::SeedableRng;
use turtl::common::base64;
use turtl::ssh::certificate::{Builder, Certificate, CertificateType};
use turtl::ssh::mldsa87_p384::{PublicKey, SigningKey, ALGORITHM};
use turtl::ssh::sshsig;

fn path(name: &str) -> String {
    format!("{}/tests/data/ssh/{name}", env!("CARGO_MANIFEST_DIR"))
}

fn bytes(name: &str) -> Vec<u8> {
    std::fs::read(path(name)).unwrap_or_else(|e| panic!("{name}: {e}"))
}

fn text(name: &str) -> String {
    String::from_utf8(bytes(name)).unwrap()
}

fn put(out: &mut Vec<u8>, data: &[u8]) {
    out.extend_from_slice(&u32::try_from(data.len()).unwrap().to_be_bytes());
    out.extend_from_slice(data);
}

/// SSH strings from the start of `data`, as many as there are.
fn strings(mut data: &[u8]) -> Vec<&[u8]> {
    let mut out = Vec::new();
    while data.len() >= 4 {
        let n = u32::from_be_bytes(data[..4].try_into().unwrap()) as usize;
        out.push(&data[4..4 + n]);
        data = &data[4 + n..];
    }
    out
}

fn ca() -> SigningKey {
    SigningKey::from_openssh(&text("ca")).unwrap()
}

fn ca_public() -> PublicKey {
    PublicKey::from_openssh(&text("ca.pub")).unwrap()
}

// PROTOCOL.sshsig: the data signed, and the armored signature.

fn sshsig_signed_data(namespace: &str, message: &[u8]) -> Vec<u8> {
    let mut data = b"SSHSIG".to_vec();
    put(&mut data, namespace.as_bytes());
    put(&mut data, b"");
    put(&mut data, b"sha512");
    put(
        &mut data,
        &turtl::common::sha2::digest::<turtl::common::sha2::Sha512>(&[message]),
    );
    data
}

fn sshsig_armor(key: &SigningKey, namespace: &str, signature: &[u8]) -> String {
    let mut blob = b"SSHSIG".to_vec();
    blob.extend_from_slice(&1u32.to_be_bytes());
    put(&mut blob, &key.public_key().to_blob());
    put(&mut blob, namespace.as_bytes());
    put(&mut blob, b"");
    put(&mut blob, b"sha512");
    put(&mut blob, signature);
    let text = base64::encode(&blob);
    let mut out = String::from("-----BEGIN SSH SIGNATURE-----\n");
    for line in text.as_bytes().chunks(70) {
        out.push_str(std::str::from_utf8(line).unwrap());
        out.push('\n');
    }
    out + "-----END SSH SIGNATURE-----\n"
}

/// The public key and signature blob of an armored SSHSIG, after checking
/// its namespace and hash.
fn sshsig_parse(armored: &str, namespace: &str) -> (Vec<u8>, Vec<u8>) {
    let body: String = armored
        .lines()
        .filter(|l| !l.starts_with("-----"))
        .collect();
    let blob = base64::decode(body.as_bytes()).unwrap();
    assert_eq!(&blob[..10], b"SSHSIG\0\0\0\x01");
    let fields = strings(&blob[10..]);
    assert_eq!(fields[1], namespace.as_bytes());
    assert_eq!(fields[3], b"sha512");
    (fields[0].to_vec(), fields[4].to_vec())
}

/// A user certificate for an Ed25519 key (PROTOCOL.certkeys), signed by `ca`.
fn certificate(ca: &SigningKey, user_line: &str, principal: &str) -> String {
    let user = base64::decode(user_line.split_whitespace().nth(1).unwrap().as_bytes()).unwrap();
    let user = strings(&user);
    assert_eq!(user[0], b"ssh-ed25519");
    let mut body = Vec::new();
    put(&mut body, b"ssh-ed25519-cert-v01@openssh.com");
    put(&mut body, &[7; 32]); // nonce
    put(&mut body, user[1]);
    body.extend_from_slice(&1u64.to_be_bytes()); // serial
    body.extend_from_slice(&1u32.to_be_bytes()); // user certificate
    put(&mut body, b"turtl-interop");
    let mut principals = Vec::new();
    put(&mut principals, principal.as_bytes());
    put(&mut body, &principals);
    body.extend_from_slice(&0u64.to_be_bytes());
    body.extend_from_slice(&u64::MAX.to_be_bytes());
    put(&mut body, b""); // critical options
    let mut extensions = Vec::new();
    put(&mut extensions, b"permit-pty");
    put(&mut extensions, b"");
    put(&mut body, &extensions);
    put(&mut body, b""); // reserved
    put(&mut body, &ca.public_key().to_blob());
    let signature = ca.sign_deterministic(&body).unwrap();
    put(&mut body, &signature);
    format!(
        "ssh-ed25519-cert-v01@openssh.com {} user\n",
        base64::encode(&body)
    )
}

/// Skip an SSH string at `*at`, returning where it started and its bytes.
fn string_at<'a>(blob: &'a [u8], at: &mut usize) -> (usize, &'a [u8]) {
    let start = *at;
    let n = u32::from_be_bytes(blob[start..start + 4].try_into().unwrap()) as usize;
    *at = start + 4 + n;
    (start, &blob[start + 4..*at])
}

/// Whether an Ed25519 user certificate's signature verifies with `ca`:
/// everything before the signature is signed.
fn certificate_verifies(ca: &PublicKey, line: &str) -> bool {
    let blob = base64::decode(line.split_whitespace().nth(1).unwrap().as_bytes()).unwrap();
    let at = &mut 0;
    assert_eq!(string_at(&blob, at).1, b"ssh-ed25519-cert-v01@openssh.com");
    string_at(&blob, at); // nonce
    string_at(&blob, at); // key
    *at += 8 + 4; // serial, type
    string_at(&blob, at); // key id
    string_at(&blob, at); // principals
    *at += 16; // validity
    for _ in 0..3 {
        string_at(&blob, at); // critical options, extensions, reserved
    }
    let signer = string_at(&blob, at).1;
    let (start, signature) = string_at(&blob, at);
    assert_eq!(*at, blob.len());
    signer == ca.to_blob().as_slice() && ca.verify(&blob[..start], signature)
}

#[test]
fn openssh_private_key_and_public_line() {
    let key = ca();
    assert_eq!(key.public_key(), ca_public());
    assert_eq!(
        key.public_key().to_openssh("turtl test CA"),
        text("ca.pub").trim()
    );
    let blob = key.public_key().to_blob();
    assert_eq!(PublicKey::from_blob(&blob).unwrap(), ca_public());
    assert_eq!(strings(&blob)[0], ALGORITHM.as_bytes());
}

#[test]
fn verifies_openssh_signatures() {
    let public = ca_public();
    let (signer, signature) = sshsig_parse(&text("msg1.openssh.sig"), "file");
    assert_eq!(signer, public.to_blob());
    assert!(public.verify(&sshsig_signed_data("file", &bytes("msg1")), &signature));
    assert!(!public.verify(&sshsig_signed_data("file", &bytes("msg2")), &signature));
    assert!(!public.verify(&sshsig_signed_data("other", &bytes("msg1")), &signature));

    // The same through `ssh::sshsig`.
    let armored = text("msg1.openssh.sig");
    assert!(sshsig::verify(&public, "file", &bytes("msg1"), &armored));
    assert!(!sshsig::verify(&public, "file", &bytes("msg2"), &armored));
    assert!(!sshsig::verify(&public, "git", &bytes("msg1"), &armored));

    // A user certificate that `ssh-keygen -s` signed.
    let cert = text("openssh-user-cert.pub");
    assert!(certificate_verifies(&public, &cert));
    assert!(Certificate::from_openssh(&cert).unwrap().verify(&public));
    let other = SigningKey::generate_with_rng(&mut rand::rngs::ChaCha20Rng::seed_from_u64(2));
    assert!(!Certificate::from_openssh(&cert)
        .unwrap()
        .verify(&other.unwrap().public_key()));
}

/// The certificates turtl signed for the OpenSSH checks in `make.sh`.
fn turtl_certificates(ca: &SigningKey) -> Vec<(&'static str, Certificate)> {
    let sign = |b: Builder| b.nonce([7; 32]).sign_with_rng(ca, &mut NoRng).unwrap();
    let user = || Builder::new(&text("user.pub"), CertificateType::User).unwrap();
    vec![
        (
            "user-cert.pub",
            sign(
                user()
                    .serial(1)
                    .key_id("turtl-interop")
                    .principal("alice")
                    .extension("permit-pty", ""),
            ),
        ),
        (
            "user-forced-cert.pub",
            sign(
                user()
                    .serial(2)
                    .key_id("turtl-forced")
                    .principal("alice")
                    .valid(1_700_000_000, 4_000_000_000)
                    // Given out of order: the builder sorts them.
                    .critical_option("source-address", "127.0.0.1/32")
                    .critical_option("force-command", "echo forced-by-turtl-cert"),
            ),
        ),
        (
            "host-cert.pub",
            sign(
                Builder::new(&text("host.pub"), CertificateType::Host)
                    .unwrap()
                    .serial(3)
                    .key_id("turtl-host")
                    .principal("127.0.0.1"),
            ),
        ),
    ]
}

/// Deterministic signing with a set nonce needs no randomness.
struct NoRng;

impl rand::TryRng for NoRng {
    type Error = core::convert::Infallible;
    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        unreachable!()
    }
    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        unreachable!()
    }
    fn try_fill_bytes(&mut self, _: &mut [u8]) -> Result<(), Self::Error> {
        unreachable!("a certificate with a set nonce drew randomness")
    }
}

impl rand::TryCryptoRng for NoRng {}

#[test]
fn turtl_files_are_what_openssh_accepted() {
    let key = ca();
    let write = std::env::var_os("TURTL_SSH_WRITE").is_some();
    for name in ["msg1", "msg2"] {
        let signature = key
            .sign_deterministic(&sshsig_signed_data("file", &bytes(name)))
            .unwrap();
        let armored = sshsig_armor(&key, "file", &signature);
        assert_eq!(
            sshsig::sign_deterministic(&key, "file", &bytes(name)).unwrap(),
            armored
        );
        let file = format!("{name}.turtl.sig");
        if write {
            std::fs::write(path(&file), &armored).unwrap();
        }
        assert_eq!(armored, text(&file), "{file}");
        assert!(key
            .public_key()
            .verify(&sshsig_signed_data("file", &bytes(name)), &signature));
    }
    // The first certificate was built by hand before `ssh::certificate`
    // existed; the library must give the same bytes.
    let by_hand = certificate(&key, &text("user.pub"), "alice");
    for (file, cert) in turtl_certificates(&key) {
        let line = cert.to_openssh("user");
        if file == "user-cert.pub" {
            assert_eq!(line + "\n", by_hand);
        }
        let line = cert.to_openssh("user") + "\n";
        if write {
            std::fs::write(path(file), &line).unwrap();
        }
        assert_eq!(line, text(file), "{file}");
        assert!(certificate_verifies(&key.public_key(), &line));
        assert!(cert.verify(&key.public_key()));
        assert_eq!(Certificate::from_openssh(&line).unwrap(), cert);
    }
}

#[test]
fn certificate_builder_rules() {
    let ca = ca();
    let mut rng = rand::rngs::ChaCha20Rng::seed_from_u64(3);
    let user = || Builder::new(&text("user.pub"), CertificateType::User).unwrap();
    // Random nonces and hedged signatures: two signings differ, both verify.
    let a = user()
        .principal("alice")
        .sign_with_rng(&ca, &mut rng)
        .unwrap();
    let b = user()
        .principal("alice")
        .sign_with_rng(&ca, &mut rng)
        .unwrap();
    assert_ne!(a, b);
    assert!(a.verify(&ca.public_key()) && b.verify(&ca.public_key()));
    // Options come out sorted whatever order they went in.
    let one = user()
        .extension("permit-pty", "")
        .extension("permit-agent-forwarding", "");
    let two = user()
        .extension("permit-agent-forwarding", "")
        .extension("permit-pty", "");
    assert_eq!(
        one.nonce([1; 32]).sign_with_rng(&ca, &mut NoRng).unwrap(),
        two.nonce([1; 32]).sign_with_rng(&ca, &mut NoRng).unwrap()
    );
    // A name twice, or validity that ends before it starts, is refused.
    let twice = user()
        .extension("permit-pty", "")
        .extension("permit-pty", "");
    assert!(twice.sign_with_rng(&ca, &mut rng).is_err());
    assert!(user().valid(10, 10).sign_with_rng(&ca, &mut rng).is_err());
    // Keys OpenSSH cannot certify, certificates and damaged lines are refused.
    assert!(Builder::new(&text("user-cert.pub"), CertificateType::User).is_err());
    assert!(Builder::new("ssh-dss AAAAB3NzaC1kc3MAAAA=", CertificateType::User).is_err());
    let line = text("user.pub").replacen("ssh-ed25519", "ecdsa-sha2-nistp384", 1);
    assert!(Builder::new(&line, CertificateType::User).is_err());
    // A certificate for a ssh-mldsa87-p384 key, too.
    let cert = Builder::new(&text("ca.pub"), CertificateType::Host)
        .unwrap()
        .sign_with_rng(&ca, &mut rng)
        .unwrap();
    assert!(cert
        .to_openssh("")
        .starts_with("ssh-mldsa87-p384-cert AAAA"));
    assert_eq!(
        Certificate::from_openssh(&cert.to_openssh("")).unwrap(),
        cert
    );
    // One bit anywhere breaks the signature, or the parse.
    let blob = a.as_blob().to_vec();
    for i in (0..blob.len()).step_by(97) {
        let mut bad = blob.clone();
        bad[i] ^= 1;
        let line = format!("ssh-ed25519-cert-v01@openssh.com {}", base64::encode(&bad));
        assert!(
            Certificate::from_openssh(&line).map_or(true, |c| !c.verify(&ca.public_key())),
            "byte {i}"
        );
    }

    // A certificate signed by the CA but naming another CA key, which
    // OpenSSH would verify with, is refused.
    let other = SigningKey::from_parts(&[3; 32], ca.ecdsa()).unwrap();
    let (ours, theirs) = (ca.public_key().to_blob(), other.public_key().to_blob());
    let at = blob.windows(ours.len()).position(|w| w == ours).unwrap();
    let signed = at + ours.len();
    let mut body = blob[..signed].to_vec();
    body[at..].copy_from_slice(&theirs);
    let signature = ca.sign_deterministic(&body).unwrap();
    body.extend_from_slice(&(signature.len() as u32).to_be_bytes());
    body.extend_from_slice(&signature);
    let line = format!("ssh-ed25519-cert-v01@openssh.com {}", base64::encode(&body));
    let renamed = Certificate::from_openssh(&line).unwrap();
    assert!(!renamed.verify(&ca.public_key()));
    assert!(!renamed.verify(&other.public_key()));
    // The same body naming the right CA, re-signed, verifies: only the name changed.
    body.truncate(signed);
    body[at..].copy_from_slice(&ours);
    let signature = ca.sign_deterministic(&body).unwrap();
    body.extend_from_slice(&(signature.len() as u32).to_be_bytes());
    body.extend_from_slice(&signature);
    let line = format!("ssh-ed25519-cert-v01@openssh.com {}", base64::encode(&body));
    assert!(Certificate::from_openssh(&line)
        .unwrap()
        .verify(&ca.public_key()));

    // Key lines with missing or extra key fields are refused.
    let user_line = text("user.pub");
    let key = base64::decode(user_line.split_whitespace().nth(1).unwrap().as_bytes()).unwrap();
    let extra = [&key[..], &[0, 0, 0, 0]].concat();
    let short = &key[..key.len() - 36];
    for bad in [&extra[..], short] {
        let line = format!("ssh-ed25519 {}", base64::encode(bad));
        assert!(Builder::new(&line, CertificateType::User).is_err());
    }
}

#[test]
fn sshsig_rules() {
    let key = ca();
    let mut rng = rand::rngs::ChaCha20Rng::seed_from_u64(4);
    let a = sshsig::sign_with_rng(&key, "file", b"data", &mut rng).unwrap();
    let b = sshsig::sign_with_rng(&key, "file", b"data", &mut rng).unwrap();
    assert_ne!(a, b);
    let public = key.public_key();
    assert!(
        sshsig::verify(&public, "file", b"data", &a)
            && sshsig::verify(&public, "file", b"data", &b)
    );
    assert!(!sshsig::verify(&public, "file", b"date", &a));
    assert!(!sshsig::verify(&public, "email", b"data", &a));
    let other = SigningKey::generate_with_rng(&mut rng)
        .unwrap()
        .public_key();
    assert!(!sshsig::verify(&other, "file", b"data", &a));
    assert!(!sshsig::verify(
        &public,
        "file",
        b"data",
        &a.replace("SSH SIGNATURE", "PGP SIGNATURE")
    ));
    assert!(!sshsig::verify(&public, "file", b"data", ""));
}

#[test]
fn hedged_signatures_differ_and_verify() {
    let mut rng = rand::rngs::ChaCha20Rng::seed_from_u64(1);
    let key = SigningKey::generate_with_rng(&mut rng).unwrap();
    let public = key.public_key();
    let a = key.sign_with_rng(b"message", &mut rng).unwrap();
    let b = key.sign_with_rng(b"message", &mut rng).unwrap();
    assert_ne!(a, b);
    assert!(public.verify(b"message", &a) && public.verify(b"message", &b));
    assert!(!public.verify(b"massage", &a));
    let other = SigningKey::generate_with_rng(&mut rng)
        .unwrap()
        .public_key();
    assert!(!other.verify(b"message", &a));
    // The deterministic form repeats itself.
    assert_eq!(
        key.sign_deterministic(b"message").unwrap(),
        key.sign_deterministic(b"message").unwrap()
    );
    // The parts rebuild the same key.
    let again = SigningKey::from_parts(key.mldsa_seed(), key.ecdsa()).unwrap();
    assert_eq!(again.public_key(), public);
    assert!(format!("{key:?}").contains("REDACTED"));
}

#[test]
fn damaged_signatures_fail() {
    let key = ca();
    let public = key.public_key();
    let message = b"message";
    let good = key.sign_deterministic(message).unwrap();
    assert!(public.verify(message, &good));
    // One bit anywhere: the name, the lengths, ML-DSA, r or s.
    for i in (0..good.len())
        .step_by(41)
        .chain([good.len() - 1, 30, 4700])
    {
        let mut bad = good.clone();
        bad[i] ^= 1;
        assert!(!public.verify(message, &bad), "byte {i}");
    }
    let mut longer = good.clone();
    longer.push(0);
    assert!(!public.verify(message, &longer));
    assert!(!public.verify(message, &good[..good.len() - 1]));
    assert!(!public.verify(message, &[]));

    // r with a needless leading zero, or with its top bit set and no zero.
    let outer = strings(&good);
    let inner = outer[1];
    let mldsa = &inner[..4627];
    let rs = strings(&inner[4627..]);
    let rebuild = |r: &[u8], s: &[u8]| {
        let mut inner = mldsa.to_vec();
        put(&mut inner, r);
        put(&mut inner, s);
        let mut blob = Vec::new();
        put(&mut blob, ALGORITHM.as_bytes());
        put(&mut blob, &inner);
        blob
    };
    assert!(public.verify(message, &rebuild(rs[0], rs[1])));
    let mut padded = vec![0];
    padded.extend_from_slice(rs[0]);
    if rs[0][0] & 0x80 == 0 {
        assert!(!public.verify(message, &rebuild(&padded, rs[1])));
    } else {
        assert!(!public.verify(message, &rebuild(&rs[0][1..], rs[1])));
    }
    // The ML-DSA half of a good signature under a different name.
    let mut renamed = Vec::new();
    put(&mut renamed, b"ssh-mldsa44-ed25519");
    put(&mut renamed, inner);
    assert!(!public.verify(message, &renamed));
}

#[test]
fn key_files_are_checked() {
    let pem = text("ca");
    // Another base64 body, or a damaged one.
    assert!(SigningKey::from_openssh(&pem.replace("OPENSSH", "RSA")).is_err());
    let mut lines: Vec<String> = pem.lines().map(String::from).collect();
    let mid = lines.len() / 2;
    let flipped: String = lines[mid]
        .chars()
        .enumerate()
        .map(|(i, c)| {
            if i == 3 {
                if c == 'A' {
                    'B'
                } else {
                    'A'
                }
            } else {
                c
            }
        })
        .collect();
    lines[mid] = flipped;
    assert!(SigningKey::from_openssh(&lines.join("\n")).is_err());

    // An encrypted key is refused, not misread.
    let body: String = pem.lines().filter(|l| !l.starts_with("-----")).collect();
    let raw = base64::decode(body.as_bytes()).unwrap();
    let mut encrypted = raw[..15].to_vec();
    put(&mut encrypted, b"aes256-ctr");
    encrypted.extend_from_slice(&raw[15 + 8..]);
    let armored = format!(
        "-----BEGIN OPENSSH PRIVATE KEY-----\n{}\n-----END OPENSSH PRIVATE KEY-----\n",
        base64::encode(&encrypted)
    );
    assert!(SigningKey::from_openssh(&armored).is_err());

    // Public key lines of another type, or with damaged base64.
    let line = text("ca.pub");
    assert!(PublicKey::from_openssh(&line.replacen("ssh-mldsa87-p384", "ssh-ed25519", 1)).is_err());
    assert!(PublicKey::from_openssh(&line.replacen("AAAA", "AAA!", 1)).is_err());
    assert!(PublicKey::from_openssh(&text("user.pub")).is_err());
}

/// Each field of an SSHSIG blob must agree with what was signed, as
/// `ssh-keygen -Y verify` checks: a signature made for one namespace is
/// refused when the blob is rewritten to name another, and so on.
#[test]
fn sshsig_blob_fields_are_checked() {
    let key = ca();
    let public = key.public_key();
    let message = b"release.tar.gz contents";
    let signature = key
        .sign_deterministic(&sshsig_signed_data("file", message))
        .unwrap();
    let genuine = sshsig_armor(&key, "file", &signature);
    assert!(sshsig::verify(&public, "file", message, &genuine));

    // A blob built from fields, so that one can be changed at a time.
    let armor = |fields: [&[u8]; 5], trailing: &[u8]| {
        let mut blob = b"SSHSIG".to_vec();
        blob.extend_from_slice(&1u32.to_be_bytes());
        for field in fields {
            put(&mut blob, field);
        }
        blob.extend_from_slice(trailing);
        let text = base64::encode(&blob);
        format!("-----BEGIN SSH SIGNATURE-----\n{text}\n-----END SSH SIGNATURE-----\n")
    };
    let blob = public.to_blob();
    let same = armor([&blob, b"file", b"", b"sha512", &signature], b"");
    assert!(sshsig::verify(&public, "file", message, &same));

    // The namespace in the blob must be the one asked for, even though the
    // signature itself is over "file".
    let renamed = armor([&blob, b"git", b"", b"sha512", &signature], b"");
    assert!(!sshsig::verify(&public, "file", message, &renamed));
    assert!(!sshsig::verify(&public, "git", message, &renamed));
    // Only sha256 and sha512, and the one that was signed.
    for hash in [&b"sha256"[..], b"sha1", b"SHA512", b""] {
        let other = armor([&blob, b"file", b"", hash, &signature], b"");
        assert!(
            !sshsig::verify(&public, "file", message, &other),
            "{hash:?}"
        );
    }
    // The signer must be the key asked about.
    let stranger = SigningKey::generate_with_rng(&mut rand::rngs::ChaCha20Rng::seed_from_u64(9))
        .unwrap()
        .public_key();
    let claimed = armor(
        [&stranger.to_blob(), b"file", b"", b"sha512", &signature],
        b"",
    );
    assert!(!sshsig::verify(&public, "file", message, &claimed));
    assert!(!sshsig::verify(&stranger, "file", message, &claimed));
    // The reserved field is not signed (OpenSSH ignores it too), but nothing
    // may follow the signature.
    let reserved = armor([&blob, b"file", b"x", b"sha512", &signature], b"");
    assert!(sshsig::verify(&public, "file", message, &reserved));
    let trailing = armor([&blob, b"file", b"", b"sha512", &signature], b"\0");
    assert!(!sshsig::verify(&public, "file", message, &trailing));
}
