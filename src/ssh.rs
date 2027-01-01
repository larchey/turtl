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
            let bad = || Error::InvalidEncoding;
            let body = pem
                .trim()
                .strip_prefix("-----BEGIN OPENSSH PRIVATE KEY-----")
                .and_then(|b| b.strip_suffix("-----END OPENSSH PRIVATE KEY-----"))
                .ok_or_else(bad)?;
            let text: Zeroizing<Vec<u8>> =
                Zeroizing::new(body.bytes().filter(|c| !c.is_ascii_whitespace()).collect());
            let file = crate::common::base64::decode(&text).ok_or_else(bad)?;
            let mut r = Reader(&file);
            if r.take(15).ok_or_else(bad)? != b"openssh-key-v1\0" {
                return Err(bad());
            }
            // Cipher and KDF "none", empty KDF options, one key.
            if r.string() != Some(b"none")
                || r.string() != Some(b"none")
                || r.string() != Some(b"")
                || r.u32() != Some(1)
            {
                return Err(bad());
            }
            let public = PublicKey::from_blob(r.string().ok_or_else(bad)?).map_err(|_| bad())?;
            let private = r.string().ok_or_else(bad)?;
            r.end().ok_or_else(bad)?;

            let mut r = Reader(private);
            let (check1, check2) = (r.u32().ok_or_else(bad)?, r.u32().ok_or_else(bad)?);
            if check1 != check2 || r.string() != Some(ALGORITHM.as_bytes()) {
                return Err(bad());
            }
            let embedded = PublicKey::from_inner(r.string().ok_or_else(bad)?).ok_or_else(bad)?;
            let secret = r.string().ok_or_else(bad)?;
            let _comment = r.string().ok_or_else(bad)?;
            // Padding 1, 2, 3, ... to the cipher's block size of 8.
            let padding = r.0;
            if padding.len() >= 8 || padding.iter().zip(1u8..).any(|(&b, i)| b != i) {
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

    fn put_string(out: &mut Vec<u8>, data: &[u8]) {
        out.extend_from_slice(&(data.len() as u32).to_be_bytes());
        out.extend_from_slice(data);
    }

    /// A non-negative integer as an SSH `mpint` (RFC 4251 §5): minimal
    /// big-endian two's complement, with a zero byte before a set top bit.
    fn put_mpint(out: &mut Vec<u8>, value: &[u8; 48]) {
        let start = value.iter().position(|&b| b != 0).unwrap_or(48);
        let digits = &value[start..];
        let pad = digits.first().is_some_and(|&b| b & 0x80 != 0);
        out.extend_from_slice(&((digits.len() + usize::from(pad)) as u32).to_be_bytes());
        if pad {
            out.push(0);
        }
        out.extend_from_slice(digits);
    }

    /// A cursor over SSH wire data that fails, rather than panics, past the
    /// end.
    struct Reader<'a>(&'a [u8]);

    impl<'a> Reader<'a> {
        fn take(&mut self, n: usize) -> Option<&'a [u8]> {
            (self.0.len() >= n).then(|| {
                let (head, rest) = self.0.split_at(n);
                self.0 = rest;
                head
            })
        }

        fn u32(&mut self) -> Option<u32> {
            Some(u32::from_be_bytes(self.take(4)?.try_into().ok()?))
        }

        fn string(&mut self) -> Option<&'a [u8]> {
            let len = self.u32()? as usize;
            self.take(len)
        }

        /// A positive `mpint` below 2^384, in minimal form, as 48 bytes.
        fn mpint48(&mut self) -> Option<[u8; 48]> {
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
        fn secret_mpint48(&mut self) -> Option<Zeroizing<[u8; 48]>> {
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

        fn end(&self) -> Option<()> {
            self.0.is_empty().then_some(())
        }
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
