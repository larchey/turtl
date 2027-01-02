//! SSH signatures: OpenSSH's composite ML-DSA-87 and ECDSA P-384 key,
//! `ssh-mldsa87-p384` (OpenSSH 10.7, draft-ietf-sshm-composite-sigs-01).
//!
//! A composite signature is two signatures over the same message, one
//! post-quantum and one classical, and it verifies only if both do: it stays
//! secure while either algorithm does. The SSH wire formats here are the ones
//! OpenSSH 10.7 uses, in `ssh-mldsa-ecdsa.c`.
//!
//! **ECDSA is not post-quantum safe**; ML-DSA-87 is. Together they are what
//! CNSA 2.0 allows during the move to post-quantum signatures.

/// `ssh-mldsa87-p384`: ML-DSA-87 and ECDSA P-384 with SHA-384, over a message
/// representative built with SHA-512.
///
/// For a message M (for SSH, the data an SSH signature covers, such as a
/// certificate's body or a session's exchange hash):
///
/// ```text
/// M' = "CompositeAlgorithmSignatures2025" || "COMPSIG-MLDSA87-ECDSA-P384-SHA512"
///      || 0x00 || SHA-512(M)
/// signature = ML-DSA-87.Sign(M', context = "COMPSIG-MLDSA87-ECDSA-P384-SHA512")
///          || ECDSA-P384-SHA384.Sign(M')
/// ```
///
/// On the wire, an SSH public key is `string "ssh-mldsa87-p384"`, then a
/// string holding the 2592-byte ML-DSA-87 public key and a string with the
/// uncompressed P-384 point. A signature is `string "ssh-mldsa87-p384"`, then
/// a string holding the 4627-byte ML-DSA-87 signature and r and s as
/// `mpint`s.
///
/// ```
/// # #[cfg(feature = "getrandom")]
/// # fn main() -> turtl::Result<()> {
/// use turtl::ssh::mldsa87_p384::{PublicKey, SigningKey};
///
/// let key = SigningKey::generate()?;
/// // The line for authorized_keys, or for TrustedUserCAKeys.
/// let line = key.public_key().to_openssh("ca@example");
/// assert!(line.starts_with("ssh-mldsa87-p384 AAAA"));
///
/// let signature = key.sign(b"data to sign")?;
/// let public = PublicKey::from_openssh(&line)?;
/// assert!(public.verify(b"data to sign", &signature));
/// # Ok(())
/// # }
/// # #[cfg(not(feature = "getrandom"))]
/// # fn main() {}
/// ```
///
/// # Security notes
///
/// - Verification succeeds only if both signatures verify. The ML-DSA-87
///   signature is checked first; an invalid one is not revealed as such
///   separately.
/// - The keys are turtl's own ML-DSA-87 and ECDSA P-384, with their
///   constant-time properties. Both parts of the key are wiped on drop.
/// - [`SigningKey::from_openssh`](mldsa87_p384::SigningKey::from_openssh) reads unencrypted OpenSSH private key files
///   only; decrypt a key with `ssh-keygen -p` first.
pub mod mldsa87_p384 {
    use super::keyfile;
    use super::wire::{put_mpint, put_secret_mpint, put_string, Reader};
    use crate::common::sha2::{digest, Sha512};
    use crate::dsa;
    use crate::ecdsa::p384 as ecdsa;
    use crate::{Error, Result};
    use alloc::{string::String, vec::Vec};
    use rand_core::TryCryptoRng;
    use zeroize::Zeroizing;

    /// The SSH name of the key and signature algorithm.
    pub const ALGORITHM: &str = "ssh-mldsa87-p384";
    /// The SSH name of certificates with this key type.
    pub const CERTIFICATE_ALGORITHM: &str = "ssh-mldsa87-p384-cert";
    /// The composite label: the ML-DSA context, and part of M'.
    pub const LABEL: &[u8] = b"COMPSIG-MLDSA87-ECDSA-P384-SHA512";
    const PREFIX: &[u8] = b"CompositeAlgorithmSignatures2025";
    const MLDSA_PUBLIC: usize = 2592;
    const MLDSA_SIGNATURE: usize = 4627;
    const POINT: usize = 97;

    /// The message representative M' for `message` (with an empty
    /// composite context, as SSH uses).
    fn m_prime(message: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(PREFIX.len() + LABEL.len() + 1 + 64);
        out.extend_from_slice(PREFIX);
        out.extend_from_slice(LABEL);
        out.push(0);
        out.extend_from_slice(&digest::<Sha512>(&[message]));
        out
    }

    /// An `ssh-mldsa87-p384` public key.
    #[derive(Clone, PartialEq, Eq)]
    pub struct PublicKey {
        mldsa: Vec<u8>,
        ecdsa: ecdsa::VerifyingKey,
    }

    impl core::fmt::Debug for PublicKey {
        fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
            f.debug_struct("mldsa87_p384::PublicKey")
                .field("ecdsa", &self.ecdsa)
                .finish_non_exhaustive()
        }
    }

    impl PublicKey {
        /// A public key from its two halves.
        ///
        /// # Errors
        ///
        /// `Error::InvalidPublicKey` if the ML-DSA-87 key is not 2592 bytes.
        pub fn from_parts(mldsa: &dsa::PublicKey, ecdsa: ecdsa::VerifyingKey) -> Result<Self> {
            if mldsa.parameter_set() != dsa::ParameterSet::MlDsa87 {
                return Err(Error::InvalidPublicKey);
            }
            Ok(Self {
                mldsa: mldsa.as_bytes().to_vec(),
                ecdsa,
            })
        }

        /// The ML-DSA-87 half.
        pub fn mldsa(&self) -> dsa::PublicKey {
            dsa::PublicKey::new(self.mldsa.clone(), dsa::ParameterSet::MlDsa87)
                .expect("checked when the key was made")
        }

        /// The ECDSA P-384 half.
        pub fn ecdsa(&self) -> &ecdsa::VerifyingKey {
            &self.ecdsa
        }

        /// The SSH wire encoding (RFC 4253 §6.6): what a certificate's
        /// signature key field, an SSHSIG and the server host key hold.
        pub fn to_blob(&self) -> Vec<u8> {
            let mut inner = Vec::with_capacity(MLDSA_PUBLIC + 4 + POINT);
            inner.extend_from_slice(&self.mldsa);
            put_string(&mut inner, &self.ecdsa.to_uncompressed());
            let mut out = Vec::with_capacity(4 + ALGORITHM.len() + 4 + inner.len());
            put_string(&mut out, ALGORITHM.as_bytes());
            put_string(&mut out, &inner);
            out
        }

        /// Parse the SSH wire encoding, validating both halves.
        ///
        /// # Errors
        ///
        /// `Error::InvalidPublicKey` for another algorithm, wrong lengths,
        /// trailing data, or a P-384 point that is not a valid public key.
        pub fn from_blob(blob: &[u8]) -> Result<Self> {
            let bad = || Error::InvalidPublicKey;
            let mut r = Reader(blob);
            if r.string().ok_or_else(bad)? != ALGORITHM.as_bytes() {
                return Err(bad());
            }
            let inner = r.string().ok_or_else(bad)?;
            r.end().ok_or_else(bad)?;
            Self::from_inner(inner).ok_or_else(bad)
        }

        fn from_inner(inner: &[u8]) -> Option<Self> {
            let mut r = Reader(inner);
            let mldsa = r.take(MLDSA_PUBLIC)?.to_vec();
            let point = r.string()?;
            r.end()?;
            let ecdsa = ecdsa::VerifyingKey::from_sec1_bytes(point).ok()?;
            // OpenSSH writes the point uncompressed.
            (point.len() == POINT).then_some(Self { mldsa, ecdsa })
        }

        /// The OpenSSH one-line form, `ssh-mldsa87-p384 <base64> <comment>`,
        /// for authorized_keys, known_hosts or `TrustedUserCAKeys`. An empty
        /// comment leaves it out.
        pub fn to_openssh(&self, comment: &str) -> String {
            let mut line = String::from(ALGORITHM);
            line.push(' ');
            line.push_str(&crate::common::base64::encode(&self.to_blob()));
            if !comment.is_empty() {
                line.push(' ');
                line.push_str(comment);
            }
            line
        }

        /// Parse the OpenSSH one-line form (any comment is ignored).
        ///
        /// # Errors
        ///
        /// `Error::InvalidPublicKey` if the line does not hold this key type,
        /// or `Error::InvalidEncoding` if its base64 is not canonical.
        pub fn from_openssh(line: &str) -> Result<Self> {
            let mut fields = line.split_ascii_whitespace();
            if fields.next() != Some(ALGORITHM) {
                return Err(Error::InvalidPublicKey);
            }
            let text = fields.next().ok_or(Error::InvalidEncoding)?;
            let blob =
                crate::common::base64::decode(text.as_bytes()).ok_or(Error::InvalidEncoding)?;
            Self::from_blob(&blob)
        }

        /// Verify an SSH signature blob (`string "ssh-mldsa87-p384"`,
        /// `string` composite signature) on `message`. Returns `false` for
        /// any malformed or invalid signature; both halves must verify.
        pub fn verify(&self, message: &[u8], signature: &[u8]) -> bool {
            let Some((mldsa_sig, ecdsa_sig)) = parse_signature(signature) else {
                return false;
            };
            let m = m_prime(message);
            let Ok(mldsa_sig) = dsa::Signature::new(mldsa_sig.to_vec(), dsa::ParameterSet::MlDsa87)
            else {
                return false;
            };
            dsa::verify(&self.mldsa(), &m, &mldsa_sig, LABEL) == Ok(true)
                && self.ecdsa.verify(&m, &ecdsa_sig)
        }
    }

    /// The two halves of a signature blob, if it is well formed.
    fn parse_signature(blob: &[u8]) -> Option<(&[u8], ecdsa::Signature)> {
        let mut r = Reader(blob);
        if r.string()? != ALGORITHM.as_bytes() {
            return None;
        }
        let inner = r.string()?;
        r.end()?;
        let mut r = Reader(inner);
        let mldsa = r.take(MLDSA_SIGNATURE)?;
        let sig_r = r.mpint48()?;
        let sig_s = r.mpint48()?;
        r.end()?;
        Some((mldsa, ecdsa::Signature::from_scalars(sig_r, sig_s)))
    }

    /// An `ssh-mldsa87-p384` signing key: the 32-byte ML-DSA-87 seed and the
    /// P-384 scalar, as OpenSSH keeps them. Wiped on drop.
    #[derive(Clone)]
    pub struct SigningKey {
        seed: Zeroizing<[u8; 32]>,
        mldsa: dsa::KeyPair,
        ecdsa: ecdsa::SigningKey,
    }

    impl core::fmt::Debug for SigningKey {
        fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
            f.write_str("mldsa87_p384::SigningKey([REDACTED])")
        }
    }

    impl SigningKey {
        /// Generate a key from the operating system's random number
        /// generator.
        ///
        /// # Errors
        ///
        /// `Error::RandomnessError` if the generator fails.
        #[cfg(feature = "getrandom")]
        #[cfg_attr(docsrs, doc(cfg(feature = "getrandom")))]
        pub fn generate() -> Result<Self> {
            Self::generate_with_rng(&mut getrandom::SysRng)
        }

        /// Generate a key with randomness from `rng`.
        ///
        /// # Errors
        ///
        /// `Error::RandomnessError` if `rng` fails.
        pub fn generate_with_rng<R: TryCryptoRng + ?Sized>(rng: &mut R) -> Result<Self> {
            let mut seed = Zeroizing::new([0u8; 32]);
            rng.try_fill_bytes(seed.as_mut())
                .map_err(|_| Error::RandomnessError)?;
            let ecdsa = ecdsa::SigningKey::generate_with_rng(rng)?;
            Self::from_parts(&seed, &ecdsa)
        }

        /// A key from the ML-DSA-87 seed (ξ of FIPS 204) and the ECDSA key.
        ///
        /// # Errors
        ///
        /// Those of `dsa::KeyPair::from_seed`.
        pub fn from_parts(mldsa_seed: &[u8; 32], ecdsa: &ecdsa::SigningKey) -> Result<Self> {
            Ok(Self {
                seed: Zeroizing::new(*mldsa_seed),
                mldsa: dsa::KeyPair::from_seed(mldsa_seed, dsa::ParameterSet::MlDsa87)?,
                ecdsa: ecdsa.clone(),
            })
        }

        /// The ML-DSA-87 seed. Handle with care: it is half of the key.
        pub fn mldsa_seed(&self) -> &[u8; 32] {
            &self.seed
        }

        /// The ECDSA P-384 half.
        pub fn ecdsa(&self) -> &ecdsa::SigningKey {
            &self.ecdsa
        }

        /// The public key.
        pub fn public_key(&self) -> PublicKey {
            PublicKey {
                mldsa: self.mldsa.public_key().as_bytes().to_vec(),
                ecdsa: self.ecdsa.verifying_key(),
            }
        }

        /// Sign `message`: ML-DSA-87 hedged with the operating system's
        /// random number generator, ECDSA deterministic (RFC 6979). Returns
        /// the SSH signature blob.
        ///
        /// # Errors
        ///
        /// `Error::RandomnessError` if the generator fails.
        #[cfg(feature = "getrandom")]
        #[cfg_attr(docsrs, doc(cfg(feature = "getrandom")))]
        pub fn sign(&self, message: &[u8]) -> Result<Vec<u8>> {
            self.sign_with_rng(message, &mut getrandom::SysRng)
        }

        /// Sign `message` with randomness from `rng` in both halves.
        ///
        /// # Errors
        ///
        /// `Error::RandomnessError` if `rng` fails.
        pub fn sign_with_rng<R: TryCryptoRng + ?Sized>(
            &self,
            message: &[u8],
            rng: &mut R,
        ) -> Result<Vec<u8>> {
            let m = m_prime(message);
            let mldsa = dsa::sign_with_rng(&self.mldsa.private_key(), &m, LABEL, rng)?;
            let ecdsa = self.ecdsa.sign_with_rng(&m, rng)?;
            Ok(signature_blob(mldsa.as_bytes(), &ecdsa))
        }

        /// Sign `message` deterministically in both halves: the same key and
        /// message always give the same signature.
        ///
        /// # Errors
        ///
        /// None in practice; the `Result` is ML-DSA's.
        pub fn sign_deterministic(&self, message: &[u8]) -> Result<Vec<u8>> {
            let m = m_prime(message);
            let mldsa = dsa::sign(
                &self.mldsa.private_key(),
                &m,
                LABEL,
                dsa::SigningMode::Deterministic,
            )?;
            Ok(signature_blob(mldsa.as_bytes(), &self.ecdsa.sign(&m)))
        }

        /// The unencrypted OpenSSH private key file
        /// (`-----BEGIN OPENSSH PRIVATE KEY-----`, PROTOCOL.key) for this
        /// key, as `ssh-keygen -t mldsa87-p384 -N ''` writes it, with
        /// `comment`. Wiped on drop: it holds the key in the clear.
        pub fn to_openssh(&self, comment: &str) -> Zeroizing<String> {
            // The check value only guards against a wrong passphrase, so an
            // unencrypted file needs no randomness for it.
            let blob = self.public_key().to_blob();
            let hash = digest::<Sha512>(&[&blob]);
            let check = u32::from_be_bytes(hash[..4].try_into().expect("4 bytes"));
            keyfile::encode(&blob, &self.private_fields(comment), check, None)
                .expect("no encryption to refuse")
        }

        /// The OpenSSH private key file for this key, with `comment`,
        /// encrypted under `passphrase` as `ssh-keygen` does by default:
        /// `aes256-ctr` under a key from bcrypt_pbkdf with a random 16-byte
        /// salt and [`DEFAULT_ROUNDS`](super::DEFAULT_ROUNDS) rounds.
        ///
        /// # Errors
        ///
        /// `Error::InvalidParameterSet` for an empty passphrase;
        /// `Error::RandomnessError` if the generator fails.
        #[cfg(all(feature = "ssh-encryption", feature = "getrandom"))]
        #[cfg_attr(
            docsrs,
            doc(cfg(all(feature = "ssh-encryption", feature = "getrandom")))
        )]
        pub fn to_openssh_encrypted(&self, comment: &str, passphrase: &[u8]) -> Result<String> {
            self.to_openssh_encrypted_with_rng(
                comment,
                passphrase,
                super::DEFAULT_ROUNDS,
                &mut getrandom::SysRng,
            )
        }

        /// The OpenSSH private key file for this key, with `comment`,
        /// encrypted under `passphrase` with `aes256-ctr` under a key from
        /// `rounds` of bcrypt_pbkdf (`ssh-keygen -a`), with the salt and the
        /// check value from `rng`.
        ///
        /// # Errors
        ///
        /// `Error::InvalidParameterSet` for an empty passphrase, or rounds of
        /// 0 or above [`MAX_ROUNDS`](super::MAX_ROUNDS);
        /// `Error::RandomnessError` if `rng` fails.
        #[cfg(feature = "ssh-encryption")]
        #[cfg_attr(docsrs, doc(cfg(feature = "ssh-encryption")))]
        pub fn to_openssh_encrypted_with_rng<R: TryCryptoRng + ?Sized>(
            &self,
            comment: &str,
            passphrase: &[u8],
            rounds: u32,
            rng: &mut R,
        ) -> Result<String> {
            let mut salt = [0u8; 16];
            let mut check = [0u8; 4];
            rng.try_fill_bytes(&mut salt)
                .and_then(|()| rng.try_fill_bytes(&mut check))
                .map_err(|_| Error::RandomnessError)?;
            let encryption = keyfile::Encryption {
                passphrase,
                salt,
                rounds,
            };
            let pem = keyfile::encode(
                &self.public_key().to_blob(),
                &self.private_fields(comment),
                u32::from_be_bytes(check),
                Some(encryption),
            )?;
            Ok(String::clone(&pem))
        }

        /// The private section of a key file after the check values: the
        /// key type, the public key, the secret (the ML-DSA seed, then the
        /// ECDSA scalar as an `mpint`) and the comment.
        fn private_fields(&self, comment: &str) -> Zeroizing<Vec<u8>> {
            let public = self.public_key().to_blob();
            let mut secret = Zeroizing::new(Vec::with_capacity(32 + 4 + 49));
            secret.extend_from_slice(self.seed.as_ref());
            put_secret_mpint(&mut secret, self.ecdsa.as_bytes());
            let mut out = Zeroizing::new(Vec::with_capacity(
                public.len() + secret.len() + comment.len() + 16,
            ));
            put_string(&mut out, ALGORITHM.as_bytes());
            // The public key blob without its type name, as `from_inner`
            // reads it.
            put_string(&mut out, &public[4 + ALGORITHM.len() + 4..]);
            put_string(&mut out, &secret);
            put_string(&mut out, comment.as_bytes());
            out
        }

        /// Read an unencrypted OpenSSH private key file
        /// (`-----BEGIN OPENSSH PRIVATE KEY-----`, PROTOCOL.key) holding one
        /// `ssh-mldsa87-p384` key, as `ssh-keygen -t mldsa87-p384 -N ''`
        /// writes it. The public key in the file must match the private key.
        ///
        /// # Errors
        ///
        /// `Error::InvalidEncoding` if the file is not such a key, is
        /// encrypted, or holds more than one key; `Error::InvalidPrivateKey`
        /// if the key inside is invalid or does not match its public key.
        pub fn from_openssh(pem: &str) -> Result<Self> {
            Self::from_decoded(&keyfile::decode(pem, None)?)
        }

        /// Read an OpenSSH private key file encrypted under `passphrase`, as
        /// `ssh-keygen -t mldsa87-p384` writes it when given one: bcrypt_pbkdf
        /// with `aes256-ctr` (the default), `aes256-gcm@openssh.com` or
        /// `chacha20-poly1305@openssh.com` (`ssh-keygen -Z`).
        ///
        /// # Errors
        ///
        /// `Error::InvalidPrivateKey` for a wrong passphrase, an invalid key,
        /// or one that does not match its public key; `Error::InvalidEncoding`
        /// if the file is not such a key, or is not encrypted (read it with
        /// [`from_openssh`](Self::from_openssh));
        /// `Error::InvalidParameterSet` for another cipher or KDF, or more
        /// than [`MAX_ROUNDS`](super::MAX_ROUNDS) rounds.
        #[cfg(feature = "ssh-encryption")]
        #[cfg_attr(docsrs, doc(cfg(feature = "ssh-encryption")))]
        pub fn from_openssh_encrypted(pem: &str, passphrase: &[u8]) -> Result<Self> {
            Self::from_decoded(&keyfile::decode(pem, Some(passphrase))?)
        }

        fn from_decoded(file: &keyfile::Decoded) -> Result<Self> {
            let bad = || Error::InvalidEncoding;
            let public = PublicKey::from_blob(&file.public).map_err(|_| bad())?;
            let mut r = Reader(&file.private);
            if r.string() != Some(ALGORITHM.as_bytes()) {
                return Err(bad());
            }
            let embedded = PublicKey::from_inner(r.string().ok_or_else(bad)?).ok_or_else(bad)?;
            let secret = r.string().ok_or_else(bad)?;
            let _comment = r.string().ok_or_else(bad)?;
            // Padding 1, 2, 3, ... to the cipher's block size.
            let padding = r.0;
            if padding.len() >= file.block_size || padding.iter().zip(1u8..).any(|(&b, i)| b != i) {
                return Err(bad());
            }

            let invalid = || Error::InvalidPrivateKey;
            let mut r = Reader(secret);
            let seed: &[u8; 32] = r
                .take(32)
                .ok_or_else(invalid)?
                .try_into()
                .map_err(|_| invalid())?;
            let scalar = r.secret_mpint48().ok_or_else(invalid)?;
            r.end().ok_or_else(invalid)?;
            let key = Self::from_parts(seed, &ecdsa::SigningKey::from_bytes(scalar.as_ref())?)?;
            // Whether the keys match is not secret.
            if key.public_key() != public || embedded != public {
                return Err(invalid());
            }
            Ok(key)
        }
    }

    fn signature_blob(mldsa: &[u8], ecdsa: &ecdsa::Signature) -> Vec<u8> {
        let mut inner = Vec::with_capacity(MLDSA_SIGNATURE + 2 * (4 + 49));
        inner.extend_from_slice(mldsa);
        put_mpint(&mut inner, ecdsa.r());
        put_mpint(&mut inner, ecdsa.s());
        let mut out = Vec::with_capacity(4 + ALGORITHM.len() + 4 + inner.len());
        put_string(&mut out, ALGORITHM.as_bytes());
        put_string(&mut out, &inner);
        out
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn mpint_encoding() {
            let mut v = [0u8; 48];
            v[47] = 0x7f;
            let mut out = Vec::new();
            put_mpint(&mut out, &v);
            assert_eq!(out, [0, 0, 0, 1, 0x7f]);
            v[46] = 0x80;
            out.clear();
            put_mpint(&mut out, &v);
            assert_eq!(out, [0, 0, 0, 3, 0, 0x80, 0x7f]);
            assert_eq!(Reader(&out).mpint48(), Some(v));
            for bad in [
                &[0, 0, 0, 0][..],      // zero
                &[0, 0, 0, 1, 0x80],    // negative
                &[0, 0, 0, 2, 0, 0x7f], // not minimal
                &[0, 0, 0, 1, 0],       // zero, not minimal
                &[0, 0, 0, 2, 0x01],    // short
            ] {
                assert_eq!(Reader(bad).mpint48(), None, "{bad:02x?}");
            }
        }
    }
}

/// OpenSSH certificates (PROTOCOL.certkeys) signed by an `ssh-mldsa87-p384`
/// certificate authority: the CA key a server names in `TrustedUserCAKeys`,
/// or a client in `@cert-authority` lines of `known_hosts`.
///
/// The certified key can be of any type OpenSSH knows (`ssh-ed25519`,
/// `ecdsa-sha2-nistp384`, `ssh-mldsa87-p384` and so on): its fields are
/// copied from its public key line as they are.
///
/// ```
/// # #[cfg(feature = "getrandom")]
/// # fn main() -> turtl::Result<()> {
/// use turtl::ssh::certificate::{Builder, CertificateType};
/// use turtl::ssh::mldsa87_p384::SigningKey;
///
/// let ca = SigningKey::generate()?;
/// let user_key = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIDvIh7bpNJsDZ4S5p5rIuV+ekgGyYmbtiPOmnZJdgRS2 alice";
/// let certificate = Builder::new(user_key, CertificateType::User)?
///     .key_id("alice@example")
///     .principal("alice")
///     .valid(1_767_225_600, 1_767_312_000)
///     .extension("permit-pty", "")
///     .sign(&ca)?;
/// // Save as id_ed25519-cert.pub beside the user's key.
/// assert!(certificate.to_openssh("alice").starts_with("ssh-ed25519-cert-v01@openssh.com "));
/// assert!(certificate.verify(&ca.public_key()));
/// # Ok(())
/// # }
/// # #[cfg(not(feature = "getrandom"))]
/// # fn main() {}
/// ```
pub mod certificate {
    use super::mldsa87_p384::{PublicKey, SigningKey};
    use super::wire::{put_string, Reader};
    use crate::{Error, Result};
    use alloc::{borrow::ToOwned, string::String, vec::Vec};
    use rand_core::TryCryptoRng;

    /// Whether a certificate is for a user or a host.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum CertificateType {
        /// For a user to log in with (`TrustedUserCAKeys`).
        User = 1,
        /// For a server to prove its identity (`@cert-authority`).
        Host = 2,
    }

    /// How many strings the key fields of a certificate with this name
    /// take (PROTOCOL.certkeys): the public key blob without its type.
    fn certified_type(name: &[u8]) -> Option<usize> {
        Some(match name {
            b"ssh-ed25519-cert-v01@openssh.com" | b"ssh-mldsa87-p384-cert" => 1,
            b"ssh-rsa-cert-v01@openssh.com"
            | b"ecdsa-sha2-nistp256-cert-v01@openssh.com"
            | b"ecdsa-sha2-nistp384-cert-v01@openssh.com"
            | b"ecdsa-sha2-nistp521-cert-v01@openssh.com" => 2,
            _ => return None,
        })
    }

    /// The certificate name for a key type, as PROTOCOL.certkeys and
    /// OpenSSH 10.7 give them.
    fn certificate_name(key_type: &str) -> Option<&'static str> {
        Some(match key_type {
            "ssh-ed25519" => "ssh-ed25519-cert-v01@openssh.com",
            "ssh-rsa" => "ssh-rsa-cert-v01@openssh.com",
            "ecdsa-sha2-nistp256" => "ecdsa-sha2-nistp256-cert-v01@openssh.com",
            "ecdsa-sha2-nistp384" => "ecdsa-sha2-nistp384-cert-v01@openssh.com",
            "ecdsa-sha2-nistp521" => "ecdsa-sha2-nistp521-cert-v01@openssh.com",
            "ssh-mldsa87-p384" => "ssh-mldsa87-p384-cert",
            _ => return None,
        })
    }

    /// The fields of a certificate, before the CA signs it.
    #[derive(Clone, Debug)]
    pub struct Builder {
        name: &'static str,
        key_fields: Vec<u8>,
        certificate_type: CertificateType,
        serial: u64,
        key_id: String,
        principals: Vec<String>,
        valid_after: u64,
        valid_before: u64,
        critical_options: Vec<(String, String)>,
        extensions: Vec<(String, String)>,
        nonce: Option<[u8; 32]>,
    }

    impl Builder {
        /// Start a certificate for the key in `public_key_line` (as in an
        /// `id_*.pub` file: type, base64, optional comment). It is valid
        /// forever, for any principal, with no options, until the methods
        /// below say otherwise.
        ///
        /// # Errors
        ///
        /// `Error::InvalidPublicKey` if the line is not a public key of a
        /// type OpenSSH can certify, or is itself a certificate.
        pub fn new(public_key_line: &str, certificate_type: CertificateType) -> Result<Self> {
            let bad = || Error::InvalidPublicKey;
            let mut fields = public_key_line.split_ascii_whitespace();
            let key_type = fields.next().ok_or_else(bad)?;
            let blob = crate::common::base64::decode(fields.next().ok_or_else(bad)?.as_bytes())
                .ok_or_else(bad)?;
            let mut r = Reader(&blob);
            if r.string().ok_or_else(bad)? != key_type.as_bytes() {
                return Err(bad());
            }
            let name = certificate_name(key_type).ok_or_else(bad)?;
            // The key fields must be the strings this key type has, and
            // nothing more, or OpenSSH cannot read the certificate.
            let key_fields = r.0;
            for _ in 0..certified_type(name.as_bytes()).ok_or_else(bad)? {
                r.string().ok_or_else(bad)?;
            }
            r.end().ok_or_else(bad)?;
            Ok(Self {
                name,
                key_fields: key_fields.to_vec(),
                certificate_type,
                serial: 0,
                key_id: String::new(),
                principals: Vec::new(),
                valid_after: 0,
                valid_before: u64::MAX,
                critical_options: Vec::new(),
                extensions: Vec::new(),
                nonce: None,
            })
        }

        /// The serial number, for revocation lists. Default 0.
        pub fn serial(mut self, serial: u64) -> Self {
            self.serial = serial;
            self
        }

        /// The key ID, written to the server's log on each login.
        pub fn key_id(mut self, key_id: &str) -> Self {
            self.key_id = key_id.to_owned();
            self
        }

        /// Add a user name (user certificate) or host name (host
        /// certificate) the certificate is valid for. With none, it is
        /// valid for every one: OpenSSH refuses such user certificates
        /// unless the server names them in `AuthorizedPrincipalsFile`.
        pub fn principal(mut self, principal: &str) -> Self {
            self.principals.push(principal.to_owned());
            self
        }

        /// Valid from `after` until before `before`, in seconds since 1970
        /// (UTC).
        pub fn valid(mut self, after: u64, before: u64) -> Self {
            self.valid_after = after;
            self.valid_before = before;
            self
        }

        /// Add a critical option, such as `force-command` or
        /// `source-address`. A server that does not know one refuses the
        /// certificate.
        pub fn critical_option(mut self, name: &str, value: &str) -> Self {
            self.critical_options
                .push((name.to_owned(), value.to_owned()));
            self
        }

        /// Add an extension, such as `permit-pty` (value ""). User
        /// certificates without `permit-pty` get no terminal.
        pub fn extension(mut self, name: &str, value: &str) -> Self {
            self.extensions.push((name.to_owned(), value.to_owned()));
            self
        }

        /// Use this nonce instead of a random one. For tests: two
        /// certificates that differ only in their nonce are both valid.
        pub fn nonce(mut self, nonce: [u8; 32]) -> Self {
            self.nonce = Some(nonce);
            self
        }

        /// Sign with the CA key, with a random nonce and hedged signing
        /// from the operating system's generator (deterministic if a nonce
        /// was set).
        ///
        /// # Errors
        ///
        /// As [`Builder::sign_with_rng`].
        #[cfg(feature = "getrandom")]
        #[cfg_attr(docsrs, doc(cfg(feature = "getrandom")))]
        pub fn sign(self, ca: &SigningKey) -> Result<Certificate> {
            self.sign_with_rng(ca, &mut getrandom::SysRng)
        }

        /// Sign with the CA key, with randomness from `rng` for the nonce
        /// and the signature. If a nonce was set, the signature is
        /// deterministic and `rng` is not used, so the same fields always
        /// give the same certificate.
        ///
        /// # Errors
        ///
        /// `Error::InvalidEncoding` if an option or extension name appears
        /// twice or the validity ends before it starts;
        /// `Error::RandomnessError` if `rng` fails.
        pub fn sign_with_rng<R: TryCryptoRng + ?Sized>(
            mut self,
            ca: &SigningKey,
            rng: &mut R,
        ) -> Result<Certificate> {
            if self.valid_before <= self.valid_after {
                return Err(Error::InvalidEncoding);
            }
            let deterministic = self.nonce.is_some();
            let nonce = match self.nonce {
                Some(n) => n,
                None => {
                    let mut n = [0u8; 32];
                    rng.try_fill_bytes(&mut n)
                        .map_err(|_| Error::RandomnessError)?;
                    n
                }
            };
            let mut body = Vec::new();
            put_string(&mut body, self.name.as_bytes());
            put_string(&mut body, &nonce);
            body.extend_from_slice(&self.key_fields);
            body.extend_from_slice(&self.serial.to_be_bytes());
            body.extend_from_slice(&(self.certificate_type as u32).to_be_bytes());
            put_string(&mut body, self.key_id.as_bytes());
            let mut principals = Vec::new();
            for p in &self.principals {
                put_string(&mut principals, p.as_bytes());
            }
            put_string(&mut body, &principals);
            body.extend_from_slice(&self.valid_after.to_be_bytes());
            body.extend_from_slice(&self.valid_before.to_be_bytes());
            put_string(&mut body, &options(&mut self.critical_options)?);
            put_string(&mut body, &options(&mut self.extensions)?);
            put_string(&mut body, b""); // reserved
            put_string(&mut body, &ca.public_key().to_blob());
            let signature = if deterministic {
                ca.sign_deterministic(&body)?
            } else {
                ca.sign_with_rng(&body, rng)?
            };
            let signed = body.len();
            put_string(&mut body, &signature);
            Ok(Certificate { blob: body, signed })
        }
    }

    /// Options and extensions: sorted by name, as PROTOCOL.certkeys
    /// requires, each value wrapped in a string of its own unless empty.
    fn options(list: &mut [(String, String)]) -> Result<Vec<u8>> {
        list.sort();
        if list.windows(2).any(|w| w[0].0 == w[1].0) {
            return Err(Error::InvalidEncoding);
        }
        let mut out = Vec::new();
        for (name, value) in list.iter() {
            put_string(&mut out, name.as_bytes());
            if value.is_empty() {
                put_string(&mut out, b"");
            } else {
                let mut wrapped = Vec::new();
                put_string(&mut wrapped, value.as_bytes());
                put_string(&mut out, &wrapped);
            }
        }
        Ok(out)
    }

    /// A signed OpenSSH certificate.
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct Certificate {
        blob: Vec<u8>,
        /// Where the signature string starts: everything before it is signed.
        signed: usize,
    }

    impl Certificate {
        /// Read a `-cert.pub` line (any comment is ignored), such as one
        /// `ssh-keygen -s` wrote, to check its signature with
        /// [`Certificate::verify`].
        ///
        /// # Errors
        ///
        /// `Error::InvalidEncoding` if the line is not a certificate of a
        /// key type listed for [`Builder::new`], or is malformed.
        pub fn from_openssh(line: &str) -> Result<Self> {
            let bad = || Error::InvalidEncoding;
            let mut fields = line.split_ascii_whitespace();
            let name = fields.next().ok_or_else(bad)?;
            let blob = crate::common::base64::decode(fields.next().ok_or_else(bad)?.as_bytes())
                .ok_or_else(bad)?
                .to_vec();
            let signed = Self::signed_length(&blob, name.as_bytes()).ok_or_else(bad)?;
            Ok(Self { blob, signed })
        }

        /// The length of the signed part: everything up to the signature,
        /// which must be the last field.
        fn signed_length(blob: &[u8], name: &[u8]) -> Option<usize> {
            let mut r = Reader(blob);
            let certificate_type = r.string()?;
            if certificate_type != name {
                return None;
            }
            let key_strings = certified_type(certificate_type)?;
            r.string()?; // nonce
            for _ in 0..key_strings {
                r.string()?;
            }
            r.take(8 + 4)?; // serial, type
            r.string()?; // key id
            r.string()?; // principals
            r.take(16)?; // validity
            for _ in 0..4 {
                r.string()?; // critical options, extensions, reserved, CA key
            }
            let signed = blob.len() - r.0.len();
            r.string()?;
            r.end()?;
            Some(signed)
        }

        /// The certificate as SSH wire data.
        pub fn as_blob(&self) -> &[u8] {
            &self.blob
        }

        /// The `-cert.pub` line: certificate type, base64, and the comment
        /// (left out if empty).
        pub fn to_openssh(&self, comment: &str) -> String {
            let name = Reader(&self.blob).string().expect("written by the builder");
            let mut line = String::from_utf8(name.to_vec()).expect("ASCII");
            line.push(' ');
            line.push_str(&crate::common::base64::encode(&self.blob));
            if !comment.is_empty() {
                line.push(' ');
                line.push_str(comment);
            }
            line
        }

        /// Whether `ca` signed this certificate and is the CA key it names.
        /// This checks the signature only: a server also checks the type,
        /// principals, validity and options.
        pub fn verify(&self, ca: &PublicKey) -> bool {
            let mut r = Reader(&self.blob[self.signed..]);
            let Some(signature) = r.string() else {
                return false;
            };
            // The CA key is the last string before the signature. OpenSSH
            // verifies with the key the certificate names, so one signed by
            // `ca` but naming another key is not valid.
            let ca_blob = ca.to_blob();
            let Some(named_at) = self.signed.checked_sub(4 + ca_blob.len()) else {
                return false;
            };
            let named = &self.blob[named_at..self.signed];
            named[..4] == (ca_blob.len() as u32).to_be_bytes()
                && named[4..] == ca_blob[..]
                && r.end().is_some()
                && ca.verify(&self.blob[..self.signed], signature)
        }
    }
}

/// SSH signatures of files or messages (PROTOCOL.sshsig), as
/// `ssh-keygen -Y sign` makes and `ssh-keygen -Y verify` checks them, with
/// an `ssh-mldsa87-p384` key. The message is hashed with SHA-512.
///
/// ```
/// # #[cfg(feature = "getrandom")]
/// # fn main() -> turtl::Result<()> {
/// use turtl::ssh::{mldsa87_p384::SigningKey, sshsig};
///
/// let key = SigningKey::generate()?;
/// let armored = sshsig::sign(&key, "file", b"release.tar.gz contents")?;
/// assert!(armored.starts_with("-----BEGIN SSH SIGNATURE-----"));
/// assert!(sshsig::verify(&key.public_key(), "file", b"release.tar.gz contents", &armored));
/// # Ok(())
/// # }
/// # #[cfg(not(feature = "getrandom"))]
/// # fn main() {}
/// ```
pub mod sshsig {
    use super::mldsa87_p384::{PublicKey, SigningKey};
    use super::wire::{put_string, Reader};
    use crate::common::sha2::{digest, Sha512};
    use crate::Result;
    use alloc::{string::String, vec::Vec};
    use rand_core::TryCryptoRng;

    const MAGIC: &[u8] = b"SSHSIG";
    const BEGIN: &str = "-----BEGIN SSH SIGNATURE-----";
    const END: &str = "-----END SSH SIGNATURE-----";

    /// What is signed: the magic, the namespace, an empty reserved field,
    /// the hash name and the message's SHA-512.
    fn signed_data(namespace: &str, message: &[u8]) -> Vec<u8> {
        let mut data = MAGIC.to_vec();
        put_string(&mut data, namespace.as_bytes());
        put_string(&mut data, b"");
        put_string(&mut data, b"sha512");
        put_string(&mut data, &digest::<Sha512>(&[message]));
        data
    }

    fn armor(key: &SigningKey, namespace: &str, signature: &[u8]) -> String {
        let mut blob = MAGIC.to_vec();
        blob.extend_from_slice(&1u32.to_be_bytes());
        put_string(&mut blob, &key.public_key().to_blob());
        put_string(&mut blob, namespace.as_bytes());
        put_string(&mut blob, b"");
        put_string(&mut blob, b"sha512");
        put_string(&mut blob, signature);
        let text = crate::common::base64::encode(&blob);
        let mut out = String::from(BEGIN);
        out.push('\n');
        for line in text.as_bytes().chunks(70) {
            out.push_str(core::str::from_utf8(line).expect("base64 is ASCII"));
            out.push('\n');
        }
        out.push_str(END);
        out.push('\n');
        out
    }

    /// Sign `message` in `namespace` (OpenSSH uses `file` for files and
    /// `git` for Git), hedged with the operating system's generator.
    /// Returns the armored signature, as `ssh-keygen -Y sign` writes to
    /// `FILE.sig`.
    ///
    /// # Errors
    ///
    /// `Error::RandomnessError` if the generator fails.
    #[cfg(feature = "getrandom")]
    #[cfg_attr(docsrs, doc(cfg(feature = "getrandom")))]
    pub fn sign(key: &SigningKey, namespace: &str, message: &[u8]) -> Result<String> {
        sign_with_rng(key, namespace, message, &mut getrandom::SysRng)
    }

    /// As `sign`, with randomness from `rng`.
    ///
    /// # Errors
    ///
    /// `Error::RandomnessError` if `rng` fails.
    pub fn sign_with_rng<R: TryCryptoRng + ?Sized>(
        key: &SigningKey,
        namespace: &str,
        message: &[u8],
        rng: &mut R,
    ) -> Result<String> {
        let signature = key.sign_with_rng(&signed_data(namespace, message), rng)?;
        Ok(armor(key, namespace, &signature))
    }

    /// As `sign`, deterministic: the same key, namespace and message
    /// always give the same signature.
    ///
    /// # Errors
    ///
    /// None in practice; the `Result` is ML-DSA's.
    pub fn sign_deterministic(key: &SigningKey, namespace: &str, message: &[u8]) -> Result<String> {
        let signature = key.sign_deterministic(&signed_data(namespace, message))?;
        Ok(armor(key, namespace, &signature))
    }

    /// The signer's public key, namespace and signature blob of an armored
    /// signature, or `None` if it is not one of version 1 with SHA-512 or
    /// SHA-256.
    fn parse(armored: &str) -> Option<(Vec<u8>, String, &'static str, Vec<u8>)> {
        let body = armored.trim().strip_prefix(BEGIN)?.strip_suffix(END)?;
        let text: Vec<u8> = body.bytes().filter(|c| !c.is_ascii_whitespace()).collect();
        let blob = crate::common::base64::decode(&text)?;
        let mut r = Reader(&blob);
        if r.take(6)? != MAGIC || r.u32()? != 1 {
            return None;
        }
        let key = r.string()?.to_vec();
        let namespace = String::from_utf8(r.string()?.to_vec()).ok()?;
        let _reserved = r.string()?;
        let hash = match r.string()? {
            b"sha512" => "sha512",
            b"sha256" => "sha256",
            _ => return None,
        };
        let signature = r.string()?.to_vec();
        r.end()?;
        Some((key, namespace, hash, signature))
    }

    /// Whether `armored` is a valid signature by `key` on `message` in
    /// `namespace`. Like `ssh-keygen -Y verify`, the key inside the
    /// signature must be `key`; check separately that `key` is one you
    /// trust for this use.
    pub fn verify(key: &PublicKey, namespace: &str, message: &[u8], armored: &str) -> bool {
        let Some((signer, signed_namespace, hash, signature)) = parse(armored) else {
            return false;
        };
        if signer != key.to_blob() || signed_namespace != namespace {
            return false;
        }
        let mut data = MAGIC.to_vec();
        put_string(&mut data, namespace.as_bytes());
        put_string(&mut data, b"");
        put_string(&mut data, hash.as_bytes());
        match hash {
            "sha512" => put_string(&mut data, &digest::<Sha512>(&[message])),
            _ => put_string(
                &mut data,
                &digest::<crate::common::sha2::Sha256>(&[message]),
            ),
        }
        key.verify(&data, &signature)
    }
}

#[cfg(feature = "ssh-encryption")]
mod bcrypt;
mod keyfile;
#[cfg(feature = "ssh-encryption")]
#[cfg_attr(docsrs, doc(cfg(feature = "ssh-encryption")))]
pub use keyfile::{DEFAULT_ROUNDS, MAX_ROUNDS};

/// SSH wire encoding (RFC 4251 Section 5), shared by the modules here.
mod wire {
    use crate::security::declassify::declassify;
    use alloc::vec::Vec;
    use zeroize::Zeroizing;

    pub(super) fn put_string(out: &mut Vec<u8>, data: &[u8]) {
        out.extend_from_slice(&(data.len() as u32).to_be_bytes());
        out.extend_from_slice(data);
    }

    /// A non-negative integer as an SSH `mpint` (RFC 4251 §5): minimal
    /// big-endian two's complement, with a zero byte before a set top bit.
    pub(super) fn put_mpint(out: &mut Vec<u8>, value: &[u8; 48]) {
        let start = value.iter().position(|&b| b != 0).unwrap_or(48);
        let digits = &value[start..];
        let pad = digits.first().is_some_and(|&b| b & 0x80 != 0);
        out.extend_from_slice(&((digits.len() + usize::from(pad)) as u32).to_be_bytes());
        if pad {
            out.push(0);
        }
        out.extend_from_slice(digits);
    }

    /// A secret non-negative integer as an SSH `mpint`, as `put_mpint`
    /// writes it, without a branch on the value: its length, which the
    /// encoding makes public anyway, is found in constant time and only
    /// then declassified.
    pub(super) fn put_secret_mpint(out: &mut Vec<u8>, value: &[u8; 48]) {
        let (mut zeros, mut seen, mut top) = (0u32, 0u32, 0u32);
        for &b in value {
            let nonzero = u32::from(b).wrapping_neg() >> 31;
            let first = nonzero & !seen & 1;
            top |= first & u32::from(b >> 7);
            seen |= nonzero;
            zeros += 1 - seen;
        }
        let zeros = declassify(zeros) as usize;
        let pad = declassify(top) as usize;
        out.extend_from_slice(&((48 - zeros + pad) as u32).to_be_bytes());
        if pad == 1 {
            out.push(0);
        }
        out.extend_from_slice(&value[zeros..]);
    }

    /// A cursor over SSH wire data that fails, rather than panics, past the
    /// end.
    pub(super) struct Reader<'a>(pub(super) &'a [u8]);

    impl<'a> Reader<'a> {
        pub(super) fn take(&mut self, n: usize) -> Option<&'a [u8]> {
            (self.0.len() >= n).then(|| {
                let (head, rest) = self.0.split_at(n);
                self.0 = rest;
                head
            })
        }

        pub(super) fn u32(&mut self) -> Option<u32> {
            Some(u32::from_be_bytes(self.take(4)?.try_into().ok()?))
        }

        pub(super) fn string(&mut self) -> Option<&'a [u8]> {
            let len = self.u32()? as usize;
            self.take(len)
        }

        /// A positive `mpint` below 2^384, in minimal form, as 48 bytes.
        pub(super) fn mpint48(&mut self) -> Option<[u8; 48]> {
            let raw = self.string()?;
            match raw {
                [] => return None,
                [first, ..] if first & 0x80 != 0 => return None,
                [0, second, ..] if second & 0x80 == 0 => return None,
                [0] => return None,
                _ => {}
            }
            let digits = raw.strip_prefix(&[0]).unwrap_or(raw);
            if digits.len() > 48 {
                return None;
            }
            let mut out = [0u8; 48];
            out[48 - digits.len()..].copy_from_slice(digits);
            Some(out)
        }

        /// A secret scalar held as an `mpint`, as 48 bytes: only its length,
        /// which the encoding makes public anyway, decides the control flow.
        /// `SigningKey::from_bytes` then checks the range in constant time.
        pub(super) fn secret_mpint48(&mut self) -> Option<Zeroizing<[u8; 48]>> {
            let raw = self.string()?;
            let mut out = Zeroizing::new([0u8; 48]);
            let digits = match raw.len() {
                49 => {
                    // The sign byte: any value but zero makes the key invalid.
                    // (The value is never out of range for an honest file.)
                    if crate::security::declassify::declassify(raw[0]) != 0 {
                        return None;
                    }
                    &raw[1..]
                }
                1..=48 => raw,
                _ => return None,
            };
            out[48 - digits.len()..].copy_from_slice(digits);
            Some(out)
        }

        pub(super) fn end(&self) -> Option<()> {
            self.0.is_empty().then_some(())
        }
    }
}
