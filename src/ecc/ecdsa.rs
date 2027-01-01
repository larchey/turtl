//! ECDSA (FIPS 186-5 Section 6).

/// ECDSA on P-384 with SHA-384 (FIPS 186-5 Section 6; SEC 1 Section 4.1), the
/// classical signature CNSA 2.0 allows beside ML-DSA-87 during the move to
/// post-quantum signatures.
///
/// **Not post-quantum safe on its own.** A quantum computer running Shor's
/// algorithm recovers the signing key from the public key. Use it beside
/// ML-DSA-87, as a composite or hybrid signature, or where a verifier accepts
/// nothing else.
///
/// ```
/// # #[cfg(feature = "ecdsa")]
/// # fn main() -> turtl::Result<()> {
/// use turtl::ecdsa::p384::{Signature, SigningKey, VerifyingKey};
///
/// let signing_key = SigningKey::generate()?;
/// let signature = signing_key.sign(b"message");
///
/// // The verifier gets the public key and the signature as bytes.
/// let public = signing_key.verifying_key().to_uncompressed();
/// let verifying_key = VerifyingKey::from_sec1_bytes(&public)?;
/// let signature = Signature::from_der(&signature.to_der())?;
/// assert!(verifying_key.verify(b"message", &signature));
/// assert!(!verifying_key.verify(b"another message", &signature));
/// # Ok(())
/// # }
/// # #[cfg(not(feature = "ecdsa"))]
/// # fn main() {}
/// ```
///
/// # Security notes
///
/// - Signing is deterministic by default, with the nonce derived from the key
///   and the message as RFC 6979 describes (FIPS 186-5 Section 6.3.2 allows
///   this), so no random number generator can leak the key through a repeated
///   or biased nonce. [`SigningKey::sign_with_rng`](p384::SigningKey::sign_with_rng) also mixes fresh randomness
///   into the nonce (RFC 6979 Section 3.6), which makes fault attacks harder.
/// - Constant time where a secret is used: the nonce, its inverse and the key
///   go through the branch-free Montgomery arithmetic and the fixed-window
///   scalar multiplication of the ECDH code. Valgrind checks this in CI.
/// - Verification takes public data only, refuses r or s outside [1, n − 1],
///   and parses DER strictly (minimal integers, no trailing data).
/// - Signatures are not unique: (r, n − s) verifies as well as (r, s), as in
///   every ECDSA. Do not use a signature as an identifier.
pub mod p384 {
    use crate::common::sha2::{digest, hmac, Sha384};
    use crate::ecc::field::{Fe, Modulus};
    use crate::ecc::p384::{PublicKey, SecretKey, P384};
    use crate::ecc::point::Point;
    use crate::security::declassify::{declassify, declassify_slice};
    use crate::{Error, Result};
    use alloc::vec::Vec;
    use rand_core::TryCryptoRng;
    use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

    /// Size of a scalar, and of r and s: 48 bytes.
    pub const SCALAR_SIZE: usize = 48;
    /// Size of a signature as r || s (IEEE P1363, or "raw"): 96 bytes.
    pub const SIGNATURE_SIZE: usize = 2 * SCALAR_SIZE;
    /// The longest DER encoding of a signature: 104 bytes.
    pub const MAX_DER_SIGNATURE_SIZE: usize = 104;

    /// The order n of P-384's group, as the modulus of the scalar field.
    #[derive(Clone, Copy)]
    pub(crate) struct Order;

    impl Modulus<6> for Order {
        const P: [u64; 6] = <P384 as crate::ecc::point::Curve<6>>::ORDER;
        const P_INV: u64 = 0x6ed4_6089_e88f_dc45;
        const R: [u64; 6] = [
            0x1313_e695_333a_d68d,
            0xa7e5_f24d_b74f_5885,
            0x389c_b27e_0bc8_d220,
            0,
            0,
            0,
        ];
        const R2: [u64; 6] = [
            0x2d31_9b24_19b4_09a9,
            0xff3d_81e5_df1a_a419,
            0xbc3e_483a_fcb8_2947,
            0xd40d_4917_4aab_1cc5,
            0x3fb0_5b7a_2826_6895,
            0x0c84_ee01_2b39_bf21,
        ];
        const P_MINUS_2: [u64; 6] = [
            0xecec_196a_ccc5_2971,
            0x581a_0db2_48b0_a77a,
            0xc763_4d81_f437_2ddf,
            0xffff_ffff_ffff_ffff,
            0xffff_ffff_ffff_ffff,
            0xffff_ffff_ffff_ffff,
        ];
    }

    /// An integer modulo n, in Montgomery form.
    type Scalar = Fe<6, Order>;

    /// A 48-byte big-endian string as a scalar: its value modulo n (the value
    /// is below 2^384 < 2n, which the Montgomery conversion reduces), and a
    /// mask that is all ones if the string was already below n.
    fn scalar(bytes: &[u8; SCALAR_SIZE]) -> (Scalar, u64) {
        Scalar::from_be_bytes(bytes)
    }

    fn scalar_bytes(s: &Scalar) -> [u8; SCALAR_SIZE] {
        let mut out = [0u8; SCALAR_SIZE];
        s.write_be_bytes(&mut out);
        out
    }

    /// SHA-384 of the message: 384 bits, the length of n, so no truncation
    /// is needed (FIPS 186-5 Section 6.4.1, step 2).
    fn message_digest(message: &[u8]) -> [u8; SCALAR_SIZE] {
        digest::<Sha384>(&[message])
            .try_into()
            .expect("SHA-384 gives 48 bytes")
    }

    /// An ECDSA P-384 signing key: a scalar d with 1 ≤ d < n. Wiped on drop.
    #[derive(Clone)]
    pub struct SigningKey(SecretKey);

    impl core::fmt::Debug for SigningKey {
        fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
            f.write_str("p384::SigningKey([REDACTED])")
        }
    }

    impl Zeroize for SigningKey {
        fn zeroize(&mut self) {
            self.0.zeroize();
        }
    }

    impl ZeroizeOnDrop for SigningKey {}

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
            SecretKey::generate().map(Self)
        }

        /// Generate a key with randomness from `rng` (FIPS 186-5 A.4.2,
        /// rejection sampling).
        ///
        /// # Errors
        ///
        /// `Error::RandomnessError` if `rng` fails.
        pub fn generate_with_rng<R: TryCryptoRng + ?Sized>(rng: &mut R) -> Result<Self> {
            SecretKey::generate_with_rng(rng).map(Self)
        }

        /// A key from its 48-byte big-endian scalar.
        ///
        /// # Errors
        ///
        /// `Error::InvalidPrivateKey` if `bytes` is not 48 bytes long, or is
        /// zero or not below the group order n.
        pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
            SecretKey::from_bytes(bytes).map(Self)
        }

        /// The big-endian scalar. Handle with care: it is the key.
        pub fn as_bytes(&self) -> &[u8; SCALAR_SIZE] {
            self.0.as_bytes()
        }

        /// The matching public key, d·G.
        pub fn verifying_key(&self) -> VerifyingKey {
            VerifyingKey(self.0.public_key())
        }

        /// Sign `message` (hashed with SHA-384), deterministically: the same
        /// key and message always give the same signature (RFC 6979).
        pub fn sign(&self, message: &[u8]) -> Signature {
            self.sign_digest(&message_digest(message))
        }

        /// Sign a SHA-384 digest that the caller has computed, for example
        /// over a stream, deterministically (RFC 6979).
        pub fn sign_digest(&self, digest: &[u8; SCALAR_SIZE]) -> Signature {
            self.sign_inner(digest, &[])
        }

        /// Sign `message` (hashed with SHA-384) with 48 bytes from `rng`
        /// mixed into the deterministic nonce (RFC 6979 Section 3.6). The
        /// nonce stays secret and unbiased even if `rng` is broken; with a
        /// working `rng`, signing the same message twice gives different
        /// signatures.
        ///
        /// # Errors
        ///
        /// `Error::RandomnessError` if `rng` fails.
        pub fn sign_with_rng<R: TryCryptoRng + ?Sized>(
            &self,
            message: &[u8],
            rng: &mut R,
        ) -> Result<Signature> {
            let mut extra = Zeroizing::new([0u8; SCALAR_SIZE]);
            rng.try_fill_bytes(extra.as_mut())
                .map_err(|_| Error::RandomnessError)?;
            Ok(self.sign_inner(&message_digest(message), extra.as_ref()))
        }

        /// FIPS 186-5 Section 6.4.1 with the nonce of RFC 6979 Section 3.2,
        /// where `extra` is the additional data k' of Section 3.6 (empty for
        /// plain RFC 6979).
        fn sign_inner(&self, h: &[u8; SCALAR_SIZE], extra: &[u8]) -> Signature {
            // e: the digest as an integer modulo n. bits2octets(h1) of RFC
            // 6979 is the same value's encoding.
            let (e, _) = scalar(h);
            let h1 = scalar_bytes(&e);
            let x = self.0.as_bytes();

            // RFC 6979 Section 3.2, steps b to f, with HMAC-SHA-384.
            let mut v = Zeroizing::new([0x01u8; SCALAR_SIZE]);
            let mut k = Zeroizing::new([0x00u8; SCALAR_SIZE]);
            let mut next = Zeroizing::new([0u8; SCALAR_SIZE]);
            for tag in [0x00u8, 0x01] {
                hmac::<Sha384>(
                    k.as_ref(),
                    &[v.as_ref(), &[tag][..], &x[..], &h1[..], extra],
                    next.as_mut(),
                );
                k.copy_from_slice(next.as_ref());
                hmac::<Sha384>(k.as_ref(), &[v.as_ref()], next.as_mut());
                v.copy_from_slice(next.as_ref());
            }

            let (d, _) = scalar(x);
            let mut d = Zeroizing::new(d.0);
            loop {
                // Step h: T = V is 384 bits, as long as n, so k = int(T).
                hmac::<Sha384>(k.as_ref(), &[v.as_ref()], next.as_mut());
                v.copy_from_slice(next.as_ref());
                let (nonce, in_range) = scalar(&v);
                let nonce_nonzero = !nonce.is_zero();
                // Whether a candidate is refused reveals nothing about the one
                // that is accepted; a refusal has probability about 2^-190.
                if declassify(in_range & nonce_nonzero) != 0 {
                    if let Some(signature) = self.try_sign(&nonce, &v, &e, &d) {
                        let mut nonce = nonce;
                        nonce.wipe();
                        d.zeroize();
                        return signature;
                    }
                }
                let mut nonce = nonce;
                nonce.wipe();
                hmac::<Sha384>(k.as_ref(), &[v.as_ref(), &[0x00]], next.as_mut());
                k.copy_from_slice(next.as_ref());
                hmac::<Sha384>(k.as_ref(), &[v.as_ref()], next.as_mut());
                v.copy_from_slice(next.as_ref());
            }
        }

        /// Steps 5 to 11 of FIPS 186-5 Section 6.4.1 for the nonce k (as a
        /// scalar and as its big-endian bytes), or None if r or s is zero.
        fn try_sign(
            &self,
            k: &Scalar,
            k_bytes: &[u8; SCALAR_SIZE],
            e: &Scalar,
            d: &[u64; 6],
        ) -> Option<Signature> {
            let mut point = Point::<6, P384>::GENERATOR.mul(k_bytes);
            let affine = point.to_affine();
            point.wipe();
            // k·G is never the identity for 1 ≤ k < n.
            let mut affine = affine?;
            let mut x = [0u8; SCALAR_SIZE];
            affine.x.write_be_bytes(&mut x);
            affine.wipe();
            // r is part of the signature, so public.
            declassify_slice(&mut x);
            let (r, _) = scalar(&x);
            if r.is_zero() != 0 {
                return None;
            }
            let d = Scalar::from_montgomery(*d);
            let mut k_inv = k.invert();
            let mut rd = r.mul(&d);
            let mut sum = e.add(&rd);
            let s = k_inv.mul(&sum);
            k_inv.wipe();
            rd.wipe();
            sum.wipe();
            let mut s_bytes = scalar_bytes(&s);
            // s is part of the signature, so public.
            declassify_slice(&mut s_bytes);
            if s_bytes.iter().all(|&b| b == 0) {
                return None;
            }
            Some(Signature {
                r: scalar_bytes(&r),
                s: s_bytes,
            })
        }
    }

    /// An ECDSA P-384 public key: a point on the curve, other than the
    /// identity.
    #[derive(Clone, PartialEq, Eq)]
    pub struct VerifyingKey(PublicKey);

    impl core::fmt::Debug for VerifyingKey {
        fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
            f.write_str("p384::VerifyingKey(04")?;
            for byte in &self.0.to_uncompressed()[1..] {
                write!(f, "{byte:02x}")?;
            }
            f.write_str(")")
        }
    }

    impl VerifyingKey {
        /// Parse and fully validate a SEC 1 encoded point, uncompressed
        /// (`0x04 || x || y`, 97 bytes) or compressed (`0x02`/`0x03 || x`,
        /// 49 bytes): both coordinates below p, on the curve, and not the
        /// identity.
        ///
        /// # Errors
        ///
        /// `Error::InvalidPublicKey` for anything else.
        pub fn from_sec1_bytes(bytes: &[u8]) -> Result<Self> {
            PublicKey::from_sec1_bytes(bytes).map(Self)
        }

        /// The uncompressed SEC 1 encoding, `0x04 || x || y`: 97 bytes.
        pub fn to_uncompressed(&self) -> [u8; 2 * SCALAR_SIZE + 1] {
            self.0.to_uncompressed()
        }

        /// The compressed SEC 1 encoding, `0x02` or `0x03` then x: 49 bytes.
        pub fn to_compressed(&self) -> [u8; SCALAR_SIZE + 1] {
            self.0.to_compressed()
        }

        /// Verify a signature on `message` (hashed with SHA-384). Returns
        /// `false` for any signature that is not valid, including one with r
        /// or s outside [1, n − 1].
        pub fn verify(&self, message: &[u8], signature: &Signature) -> bool {
            self.verify_digest(&message_digest(message), signature)
        }

        /// Verify a signature on a SHA-384 digest that the caller has
        /// computed.
        pub fn verify_digest(&self, digest: &[u8; SCALAR_SIZE], signature: &Signature) -> bool {
            // FIPS 186-5 Section 6.4.2. Everything here is public.
            let (r, r_ok) = scalar(&signature.r);
            let (s, s_ok) = scalar(&signature.s);
            if r_ok & s_ok == 0 || r.is_zero() != 0 || s.is_zero() != 0 {
                return false;
            }
            let (e, _) = scalar(digest);
            let w = s.invert();
            let u1 = scalar_bytes(&e.mul(&w));
            let u2 = scalar_bytes(&r.mul(&w));
            let point = Point::<6, P384>::GENERATOR
                .mul(&u1)
                .add(&self.0.to_point().mul(&u2));
            let Some(affine) = point.to_affine() else {
                return false;
            };
            let mut x = [0u8; SCALAR_SIZE];
            affine.x.write_be_bytes(&mut x);
            let (v, _) = scalar(&x);
            v.ct_eq(&r) != 0
        }
    }

    /// An ECDSA P-384 signature (r, s). It is not checked until
    /// [`VerifyingKey::verify`].
    #[derive(Clone, PartialEq, Eq)]
    pub struct Signature {
        r: [u8; SCALAR_SIZE],
        s: [u8; SCALAR_SIZE],
    }

    impl core::fmt::Debug for Signature {
        fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
            f.write_str("p384::Signature(")?;
            for byte in self.r.iter().chain(self.s.iter()) {
                write!(f, "{byte:02x}")?;
            }
            f.write_str(")")
        }
    }

    impl Signature {
        /// A signature from r and s, each 48 bytes big-endian.
        pub fn from_scalars(r: [u8; SCALAR_SIZE], s: [u8; SCALAR_SIZE]) -> Self {
            Self { r, s }
        }

        /// A signature from its 96-byte `r || s` encoding (IEEE P1363).
        ///
        /// # Errors
        ///
        /// `Error::InvalidSignature` if `bytes` is not 96 bytes long.
        pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
            if bytes.len() != SIGNATURE_SIZE {
                return Err(Error::InvalidSignature);
            }
            let mut sig = Self {
                r: [0; SCALAR_SIZE],
                s: [0; SCALAR_SIZE],
            };
            sig.r.copy_from_slice(&bytes[..SCALAR_SIZE]);
            sig.s.copy_from_slice(&bytes[SCALAR_SIZE..]);
            Ok(sig)
        }

        /// A signature from its DER encoding, `SEQUENCE { INTEGER r, INTEGER
        /// s }` (RFC 5480, RFC 3279): what X.509, CMS and OpenSSL use.
        ///
        /// # Errors
        ///
        /// `Error::InvalidSignature` unless `der` is exactly that, with
        /// minimal lengths and minimal, non-negative integers of at most 48
        /// bytes of value.
        pub fn from_der(der: &[u8]) -> Result<Self> {
            let (tag, body, rest) = der_tlv(der).ok_or(Error::InvalidSignature)?;
            if tag != 0x30 || !rest.is_empty() {
                return Err(Error::InvalidSignature);
            }
            let (tag_r, r, rest) = der_tlv(body).ok_or(Error::InvalidSignature)?;
            let (tag_s, s, rest) = der_tlv(rest).ok_or(Error::InvalidSignature)?;
            if tag_r != 0x02 || tag_s != 0x02 || !rest.is_empty() {
                return Err(Error::InvalidSignature);
            }
            Ok(Self {
                r: der_uint(r).ok_or(Error::InvalidSignature)?,
                s: der_uint(s).ok_or(Error::InvalidSignature)?,
            })
        }

        /// r, 48 bytes big-endian.
        pub fn r(&self) -> &[u8; SCALAR_SIZE] {
            &self.r
        }

        /// s, 48 bytes big-endian.
        pub fn s(&self) -> &[u8; SCALAR_SIZE] {
            &self.s
        }

        /// The 96-byte `r || s` encoding (IEEE P1363).
        pub fn to_bytes(&self) -> [u8; SIGNATURE_SIZE] {
            let mut out = [0u8; SIGNATURE_SIZE];
            out[..SCALAR_SIZE].copy_from_slice(&self.r);
            out[SCALAR_SIZE..].copy_from_slice(&self.s);
            out
        }

        /// The DER encoding, `SEQUENCE { INTEGER r, INTEGER s }`.
        pub fn to_der(&self) -> Vec<u8> {
            let r = der_integer(&self.r);
            let s = der_integer(&self.s);
            let mut out = Vec::with_capacity(MAX_DER_SIGNATURE_SIZE);
            out.push(0x30);
            // At most 2 × 51 bytes, so the short length form always fits.
            out.push((r.len() + s.len()) as u8);
            out.extend_from_slice(&r);
            out.extend_from_slice(&s);
            out
        }
    }

    /// The tag, contents and remaining bytes of one DER element whose length
    /// fits in one byte (short or `0x81` form, each minimal).
    fn der_tlv(der: &[u8]) -> Option<(u8, &[u8], &[u8])> {
        let (&tag, rest) = der.split_first()?;
        let (&len, rest) = rest.split_first()?;
        let (len, rest) = match len {
            0..=0x7f => (usize::from(len), rest),
            0x81 => {
                let (&len, rest) = rest.split_first()?;
                if len < 0x80 {
                    return None;
                }
                (usize::from(len), rest)
            }
            _ => return None,
        };
        (rest.len() >= len).then(|| (tag, &rest[..len], &rest[len..]))
    }

    /// The contents of a DER INTEGER as 48 bytes, if it is minimal,
    /// non-negative and below 2^384.
    fn der_uint(body: &[u8]) -> Option<[u8; SCALAR_SIZE]> {
        match body {
            [] => return None,
            [first, ..] if first & 0x80 != 0 => return None,
            [0, second, ..] if second & 0x80 == 0 => return None,
            _ => {}
        }
        let value = body.strip_prefix(&[0]).unwrap_or(body);
        if value.len() > SCALAR_SIZE {
            return None;
        }
        let mut out = [0u8; SCALAR_SIZE];
        out[SCALAR_SIZE - value.len()..].copy_from_slice(value);
        Some(out)
    }

    /// A minimal DER INTEGER for a non-negative big-endian value.
    fn der_integer(value: &[u8; SCALAR_SIZE]) -> Vec<u8> {
        let start = value
            .iter()
            .position(|&b| b != 0)
            .unwrap_or(SCALAR_SIZE - 1);
        let value = &value[start..];
        let pad = value[0] & 0x80 != 0;
        let mut out = Vec::with_capacity(value.len() + 3);
        out.push(0x02);
        out.push((value.len() + usize::from(pad)) as u8);
        if pad {
            out.push(0);
        }
        out.extend_from_slice(value);
        out
    }

    /// Keys in PKCS #8 and SubjectPublicKeyInfo (RFC 5480, RFC 5915), the
    /// forms OpenSSL reads and writes: `id-ecPublicKey` with the named curve
    /// secp384r1.
    #[cfg(feature = "pkcs8")]
    mod der_keys {
        use super::{SigningKey, VerifyingKey};
        use crate::pkcs8::ec::P384;
        use crate::pkcs8::{DecodePrivateKey, DecodePublicKey, EncodePrivateKey, EncodePublicKey};
        use crate::{Error, Result};
        use alloc::vec::Vec;
        use zeroize::Zeroizing;

        /// The point is written uncompressed.
        impl EncodePublicKey for VerifyingKey {
            fn to_public_key_der(&self) -> Vec<u8> {
                P384.encode_spki(&self.to_uncompressed())
            }
        }

        /// The point, compressed or not, is checked as
        /// [`VerifyingKey::from_sec1_bytes`] checks it. Another curve, or
        /// explicit curve parameters, give `Error::InvalidParameterSet`.
        impl DecodePublicKey for VerifyingKey {
            fn from_public_key_der(der: &[u8]) -> Result<Self> {
                VerifyingKey::from_sec1_bytes(P384.decode_spki(der)?)
            }
        }

        /// As OpenSSL writes it: version 1, with the public point in the
        /// ECPrivateKey and the curve only in the AlgorithmIdentifier.
        impl EncodePrivateKey for SigningKey {
            fn to_pkcs8_der(&self) -> Zeroizing<Vec<u8>> {
                P384.encode_pkcs8(self.as_bytes(), &self.verifying_key().to_uncompressed())
            }
        }

        /// The scalar must be 48 bytes and in [1, n − 1]. A public point, in
        /// the ECPrivateKey or the OneAsymmetricKey, must be d·G; curve
        /// parameters in the ECPrivateKey must name secp384r1.
        impl DecodePrivateKey for SigningKey {
            fn from_pkcs8_der(der: &[u8]) -> Result<Self> {
                let (scalar, points) = P384.decode_pkcs8(der)?;
                let key = SigningKey::from_bytes(scalar)?;
                let public = key.verifying_key();
                for point in points.into_iter().flatten() {
                    let given = VerifyingKey::from_sec1_bytes(point)
                        .map_err(|_| Error::InvalidPrivateKey)?;
                    if given != public {
                        return Err(Error::InvalidPrivateKey);
                    }
                }
                Ok(key)
            }
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn order_constants() {
            crate::ecc::field::tests::check_constants::<6, Order>();
            crate::ecc::field::tests::check_against_bigint::<6, Order>();
        }

        fn unhex<const L: usize>(s: &str) -> [u8; L] {
            hex::decode(s).unwrap().try_into().unwrap()
        }

        /// RFC 6979 Appendix A.2.6, P-384 with SHA-384: the nonce and the
        /// signatures for "sample" and "test".
        #[test]
        fn rfc6979_vectors() {
            let key = SigningKey::from_bytes(&unhex::<48>(
                "6B9D3DAD2E1B8C1C05B19875B6659F4DE23C3B667BF297BA9AA47740787137D8\
                 96D5724E4C70A825F872C9EA60D2EDF5",
            ))
            .unwrap();
            assert_eq!(
                key.verifying_key().to_uncompressed()[1..49],
                unhex::<48>(
                    "EC3A4E415B4E19A4568618029F427FA5DA9A8BC4AE92E02E06AAE5286B300C64\
                     DEF8F0EA9055866064A254515480BC13"
                )
            );
            for (message, r, s) in [
                (
                    &b"sample"[..],
                    "94EDBB92A5ECB8AAD4736E56C691916B3F88140666CE9FA73D64C4EA95AD133C\
                     81A648152E44ACF96E36DD1E80FABE46",
                    "99EF4AEB15F178CEA1FE40DB2603138F130E740A19624526203B6351D0A3A94F\
                     A329C145786E679E7B82C71A38628AC8",
                ),
                (
                    &b"test"[..],
                    "8203B63D3C853E8D77227FB377BCF7B7B772E97892A80F36AB775D509D7A5FEB\
                     0542A7F0812998DA8F1DD3CA3CF023DB",
                    "DDD0760448D42D8A43AF45AF836FCE4DE8BE06B485E9B61B827C2F13173923E0\
                     6A739F040649A667BF3B828246BAA5A5",
                ),
            ] {
                let sig = key.sign(message);
                assert_eq!(sig.r, unhex::<48>(r));
                assert_eq!(sig.s, unhex::<48>(s));
                assert!(key.verifying_key().verify(message, &sig));
            }
        }

        /// NIST CAVP's FIPS 186-4 SigGen vectors for P-384 with SHA-384,
        /// which give the nonce k: the signature must be the one expected.
        #[test]
        fn cavp_siggen_with_given_nonce() {
            let mut count = 0;
            for line in include_str!("../../tests/data/ecdsa_p384.txt").lines() {
                let f: alloc::vec::Vec<&str> = line.split(' ').collect();
                if f[0] != "siggen" {
                    continue;
                }
                let msg = hex::decode(f[1]).unwrap();
                let key = SigningKey::from_bytes(&unhex::<48>(f[2])).unwrap();
                let public = key.verifying_key().to_uncompressed();
                assert_eq!(public[1..49], unhex::<48>(f[3]));
                assert_eq!(public[49..], unhex::<48>(f[4]));
                let k_bytes = unhex::<48>(f[5]);
                let (k, _) = scalar(&k_bytes);
                let (e, _) = scalar(&message_digest(&msg));
                let (d, _) = scalar(key.as_bytes());
                let sig = key.try_sign(&k, &k_bytes, &e, &d.0).unwrap();
                assert_eq!(sig.r, unhex::<48>(f[6]));
                assert_eq!(sig.s, unhex::<48>(f[7]));
                assert!(key.verifying_key().verify(&msg, &sig));
                count += 1;
            }
            assert_eq!(count, 15);
        }

        #[test]
        fn der_round_trip_and_strictness() {
            let mut r = [0u8; 48];
            r[47] = 1;
            let mut s = [0xffu8; 48];
            s[0] = 0x7f;
            let sig = Signature::from_scalars(r, s);
            let der = sig.to_der();
            assert_eq!(&der[..5], &[0x30, 0x35, 0x02, 0x01, 0x01]);
            assert_eq!(Signature::from_der(&der).unwrap(), sig);
            let full = Signature::from_scalars([0x80; 48], [0x80; 48]);
            let der = full.to_der();
            assert_eq!(der.len(), MAX_DER_SIGNATURE_SIZE);
            assert_eq!(&der[..2], &[0x30, 0x66]);
            assert_eq!(Signature::from_der(&der).unwrap(), full);
            for bad in [
                &[0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01, 0x00][..], // trailing byte
                &[0x30, 0x06, 0x02, 0x01, 0x81, 0x02, 0x01, 0x01],           // negative r
                &[0x30, 0x07, 0x02, 0x02, 0x00, 0x01, 0x02, 0x01, 0x01],     // non-minimal r
                &[0x30, 0x81, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01],     // long form < 128
                &[0x30, 0x05, 0x02, 0x00, 0x02, 0x01, 0x01],                 // empty r
                &[0x31, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01],           // not a SEQUENCE
            ] {
                assert_eq!(
                    Signature::from_der(bad),
                    Err(Error::InvalidSignature),
                    "{bad:02x?}"
                );
            }
        }

        #[test]
        fn out_of_range_scalars_are_refused() {
            let key = SigningKey::from_bytes(&[7; 48]).unwrap();
            let sig = key.sign(b"m");
            let vk = key.verifying_key();
            assert!(vk.verify(b"m", &sig));
            let mut n = [0u8; 48];
            crate::ecc::field::limbs_to_be(&Order::P, &mut n);
            for (r, s) in [([0; 48], sig.s), (sig.r, [0; 48]), (n, sig.s), (sig.r, n)] {
                assert!(!vk.verify(b"m", &Signature::from_scalars(r, s)));
            }
        }
    }
}
