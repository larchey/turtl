//! K-PKE component for ML-KEM (FIPS 203).
//!
//! This module implements the K-PKE public-key encryption scheme
//! used as a component within ML-KEM, following FIPS 203 Algorithms 12-14.

use crate::common::ntt::NTTType;
use crate::common::packing::{pack, unpack};
use crate::common::reduce::{reduce, Q_KEM};
use crate::common::{hash, ntt::NTTContext, poly::Polynomial};
use crate::error::{Error, Result};
use crate::kem::ParameterSet;
use crate::security::declassify::declassify;
use alloc::{format, string::ToString, vec, vec::Vec};
use zeroize::Zeroizing;

use super::bits;

/// Generate the key components for K-PKE (FIPS 203 Algorithm 12)
///
/// Generates matrix A, secret vector s, and error vector e.
/// Returns (A, s, e) where all are in normal (non-NTT) domain.
pub(crate) fn generate_key_components(
    rho: &[u8; 32],
    sigma: &[u8; 32],
    parameter_set: ParameterSet,
) -> Result<(Vec<Vec<Polynomial>>, Vec<Polynomial>, Vec<Polynomial>)> {
    let k = parameter_set.k();
    let eta1 = parameter_set.eta1();

    // Generate matrix A-hat (sampled directly in the NTT domain, FIPS 203 Section 4.2)
    let matrix_a = expand_a(rho, k)?;

    // Generate secret vector s (FIPS 203 calls this s)
    let mut s = Vec::with_capacity(k);
    let mut counter = 0u8;

    for _i in 0..k {
        let mut seed = Zeroizing::new(Vec::with_capacity(sigma.len() + 1));
        seed.extend_from_slice(sigma);
        seed.push(counter);
        counter += 1;
        let s_i = sample_cbd(seed.as_slice(), eta1)?;
        s.push(s_i);
    }

    // Generate error vector e (FIPS 203 calls this e)
    let mut e = Vec::with_capacity(k);
    for _i in 0..k {
        let mut seed = Zeroizing::new(Vec::with_capacity(sigma.len() + 1));
        seed.extend_from_slice(sigma);
        seed.push(counter);
        counter += 1;
        let e_i = sample_cbd(seed.as_slice(), eta1)?;
        e.push(e_i);
    }

    Ok((matrix_a, s, e))
}

/// Compute the public value t-hat = A-hat·s-hat + e-hat (FIPS 203 Algorithm 13).
///
/// Per FIPS 203, the public key stores t-hat in the NTT domain, so this returns
/// t-hat (NTT domain) alongside s-hat (NTT domain), which the private key stores.
/// Matrix A is already in the NTT domain.
pub(crate) fn compute_public_t(
    matrix_a: &[Vec<Polynomial>],
    s: &[Polynomial],
    e: &[Polynomial],
) -> Result<(Vec<Polynomial>, Vec<Polynomial>)> {
    let k = matrix_a.len();
    let ntt_ctx = NTTContext::new(NTTType::MLKEM);

    // NTT transform s and e (FIPS 203 keeps both in the NTT domain)
    let mut s_hat = Vec::with_capacity(k);
    let mut e_hat = Vec::with_capacity(k);
    for i in 0..k {
        let mut s_i = s[i].clone();
        ntt_ctx.forward(&mut s_i)?;
        s_hat.push(s_i);

        let mut e_i = e[i].clone();
        ntt_ctx.forward(&mut e_i)?;
        e_hat.push(e_i);
    }

    // Compute t-hat = A-hat·s-hat + e-hat, staying in the NTT domain
    let mut t_hat = Vec::with_capacity(k);
    for i in 0..k {
        // Compute the i-th row of A-hat times s-hat
        let mut t_i = ntt_ctx.inner_product(matrix_a[i].iter().zip(&s_hat));

        // Add e-hat[i] (no inverse NTT: t-hat stays in NTT domain)
        t_i.add_assign(&e_hat[i], ntt_ctx.modulus);

        t_hat.push(t_i);
    }

    Ok((t_hat, s_hat))
}

/// Encode the public key (FIPS 203 Algorithm 13, step 8)
///
/// Public key format: ek_pke = ByteEncode_12(t-hat[0]) || ... || ByteEncode_12(t-hat[k-1]) || ρ
/// Note FIPS 203 places ρ *after* the encoded t-hat.
pub(crate) fn encode_public_key(
    rho: &[u8; 32],
    t: &[Polynomial],
    _parameter_set: ParameterSet,
) -> Result<Vec<u8>> {
    let k = t.len();

    // Public key size: k * 32 * 12 bits / 8 + 32 bytes (ρ) = k * 384 + 32 bytes
    let pk_size = k * 384 + 32;
    let mut public_key = Vec::with_capacity(pk_size);

    // Add ByteEncode_12(t-hat) for each polynomial
    // FIPS 203: ByteEncode_d encodes coefficients with d bits each
    for i in 0..k {
        let encoded = byte_encode_12(&t[i])?;
        public_key.extend(encoded);
    }

    // Add ρ (appended last, per FIPS 203)
    public_key.extend_from_slice(rho);

    Ok(public_key)
}

/// Encode the K-PKE private key (FIPS 203 uses s only, not t0)
///
/// Private key format: dk_pke = ByteEncode_12(s[0]) || ... || ByteEncode_12(s[k-1])
pub(crate) fn encode_private_key_pke(s: &[Polynomial]) -> Result<Vec<u8>> {
    let k = s.len();

    // Private key size: k * 32 * 12 bits / 8 = k * 384 bytes
    let sk_size = k * 384;
    let mut private_key = Vec::with_capacity(sk_size);

    // Add ByteEncode_12(s) for each polynomial
    for i in 0..k {
        let encoded = Zeroizing::new(byte_encode_12(&s[i])?);
        private_key.extend_from_slice(&encoded);
    }

    Ok(private_key)
}

/// Returns true if every 12-bit little-endian value packed in `bytes` is below q.
///
/// This is the FIPS 203 encapsulation-key modulus check: it holds exactly when
/// `ByteEncode_12(ByteDecode_12(bytes)) == bytes`. It also runs on the secret
/// s-hat, so only the overall result decides a branch.
pub(crate) fn encoded_coeffs_below_q(bytes: &[u8]) -> bool {
    let (chunks, rest) = bytes.as_chunks::<3>();
    // Stays negative while every coefficient minus q is negative.
    let below = chunks.iter().fold(-1i32, |acc, c| {
        let [b0, b1, b2] = c.map(i32::from);
        acc & ((b0 | (b1 & 0x0F) << 8) - Q_KEM) & ((b1 >> 4 | b2 << 4) - Q_KEM)
    });
    rest.is_empty() && declassify(below < 0)
}

/// Decode the public key
pub(crate) fn decode_public_key(
    public_key: &[u8],
    parameter_set: ParameterSet,
) -> Result<(Vec<Polynomial>, [u8; 32])> {
    let k = parameter_set.k();

    if public_key.len() != k * 384 + 32 {
        return Err(Error::EncodingError(format!(
            "Invalid public key length: expected {}, got {}",
            k * 384 + 32,
            public_key.len()
        )));
    }

    // Extract t-hat (decode each polynomial), then ρ which is appended last
    let mut t = Vec::with_capacity(k);
    for i in 0..k {
        let start = i * 384;
        let end = start + 384;
        let t_i = byte_decode_12(&public_key[start..end])?;
        t.push(t_i);
    }

    let mut rho = [0u8; 32];
    rho.copy_from_slice(&public_key[k * 384..k * 384 + 32]);

    Ok((t, rho))
}

/// Decode the private key
/// Returns (dk_pke, ek_pke, h, z)
pub(crate) fn decode_private_key(
    private_key: &[u8],
    parameter_set: ParameterSet,
) -> Result<(Zeroizing<Vec<u8>>, Vec<u8>, [u8; 32], Zeroizing<[u8; 32]>)> {
    let k = parameter_set.k();
    let dk_pke_size = k * 384;
    let ek_pke_size = parameter_set.public_key_size();

    if private_key.len() < dk_pke_size + ek_pke_size + 64 {
        return Err(Error::EncodingError(format!(
            "Private key too short: expected at least {}, got {}",
            dk_pke_size + ek_pke_size + 64,
            private_key.len()
        )));
    }

    // Extract components
    let dk_pke = Zeroizing::new(private_key[0..dk_pke_size].to_vec());
    let ek_pke = private_key[dk_pke_size..dk_pke_size + ek_pke_size].to_vec();

    let mut h = [0u8; 32];
    h.copy_from_slice(&private_key[dk_pke_size + ek_pke_size..dk_pke_size + ek_pke_size + 32]);

    let mut z = Zeroizing::new([0u8; 32]);
    z.copy_from_slice(&private_key[dk_pke_size + ek_pke_size + 32..dk_pke_size + ek_pke_size + 64]);

    Ok((dk_pke, ek_pke, h, z))
}

/// Decode s from dk_pke bytes
fn decode_s_from_dk_pke(dk_pke: &[u8], k: usize) -> Result<Vec<Polynomial>> {
    if dk_pke.len() != k * 384 {
        return Err(Error::EncodingError(format!(
            "Invalid dk_pke length: expected {}, got {}",
            k * 384,
            dk_pke.len()
        )));
    }

    let mut s = Vec::with_capacity(k);
    for i in 0..k {
        let start = i * 384;
        let end = start + 384;
        let s_i = byte_decode_12(&dk_pke[start..end])?;
        s.push(s_i);
    }

    Ok(s)
}

/// K-PKE Encrypt (FIPS 203 Algorithm 13)
pub(crate) fn encrypt(
    public_key: &[u8],
    message: &[u8; 32],
    randomness: &[u8; 32],
    parameter_set: ParameterSet,
) -> Result<Vec<u8>> {
    let k = parameter_set.k();
    let eta1 = parameter_set.eta1();
    let eta2 = parameter_set.eta2();
    let du = parameter_set.du();
    let dv = parameter_set.dv();

    // Initialize counter
    let mut counter = 0u8;

    // Decode the public key: t-hat is already in the NTT domain (FIPS 203)
    let (t_ntt, rho) = decode_public_key(public_key, parameter_set)?;

    // Generate matrix A (in NTT domain)
    let ntt_ctx = NTTContext::new(NTTType::MLKEM);
    let matrix_a = expand_a(&rho, k)?;

    // Sample vector r from CBD_η1
    let mut r = Vec::with_capacity(k);
    for _i in 0..k {
        let mut seed = Zeroizing::new(Vec::with_capacity(randomness.len() + 1));
        seed.extend_from_slice(randomness);
        seed.push(counter);
        counter += 1;
        let r_i = sample_cbd(seed.as_slice(), eta1)?;
        r.push(r_i);
    }

    // Sample vector e1 from CBD_η2
    let mut e1 = Vec::with_capacity(k);
    for _i in 0..k {
        let mut seed = Zeroizing::new(Vec::with_capacity(randomness.len() + 1));
        seed.extend_from_slice(randomness);
        seed.push(counter);
        counter += 1;
        let e1_i = sample_cbd(seed.as_slice(), eta2)?;
        e1.push(e1_i);
    }

    // Sample e2 from CBD_η2
    let mut seed = Zeroizing::new(Vec::with_capacity(randomness.len() + 1));
    seed.extend_from_slice(randomness);
    seed.push(counter);
    let e2 = sample_cbd(seed.as_slice(), eta2)?;

    // NTT transform r
    let mut r_ntt = Vec::with_capacity(k);
    for i in 0..k {
        let mut r_i = r[i].clone();
        ntt_ctx.forward(&mut r_i)?;
        r_ntt.push(r_i);
    }

    // Compute u = A^T·r + e1
    let mut u = Vec::with_capacity(k);
    for j in 0..k {
        // Compute the j-th column of A times r (A^T)
        let mut u_j = ntt_ctx.inner_product(matrix_a.iter().map(|row| &row[j]).zip(&r_ntt));

        // Transform back to normal domain
        ntt_ctx.inverse(&mut u_j)?;

        // Add e1[j]
        u_j.add_assign(&e1[j], ntt_ctx.modulus);

        u.push(u_j);
    }

    // Decode message
    let mu = decompress1(byte_decode1(message)?)?;

    // Compute v = t^T·r + e2 + μ
    let mut v = ntt_ctx.inner_product(t_ntt.iter().zip(&r_ntt));
    ntt_ctx.inverse(&mut v)?;
    v.add_assign(&e2, ntt_ctx.modulus);
    v.add_assign(&mu, ntt_ctx.modulus);

    // Compress u and v
    let u_compressed = compress_vector(&u, du)?;
    let v_compressed = compress(&v, dv)?;

    // Encode ciphertext
    let c1 = byte_encode_vector(&u_compressed, (1 << du) - 1)?;
    let c2 = byte_encode(&v_compressed, (1 << dv) - 1)?;

    let mut ciphertext = Vec::with_capacity(parameter_set.ciphertext_size());
    ciphertext.extend(c1);
    ciphertext.extend(c2);

    Ok(ciphertext)
}

/// K-PKE Decrypt (FIPS 203 Algorithm 14)
pub(crate) fn decrypt(
    private_key: &[u8],
    ciphertext: &[u8],
    parameter_set: ParameterSet,
) -> Result<Zeroizing<[u8; 32]>> {
    let k = parameter_set.k();
    let du = parameter_set.du();
    let dv = parameter_set.dv();

    // Decode ciphertext
    let c1_len = 32 * du * k;
    if ciphertext.len() < c1_len {
        return Err(Error::EncodingError(format!(
            "Ciphertext too short: expected at least {}, got {}",
            c1_len,
            ciphertext.len()
        )));
    }

    let c1 = &ciphertext[0..c1_len];
    let c2 = &ciphertext[c1_len..];

    let u = decompress_vector(&byte_decode_vector(c1, (1 << du) - 1)?, du)?;
    let v = decompress(&byte_decode(c2, (1 << dv) - 1)?, dv)?;

    // Decode private key to get s-hat (already in the NTT domain, FIPS 203)
    let s_ntt = decode_s_from_dk_pke(private_key, k)?;

    // Compute w = v - s^T·u
    let ntt_ctx = NTTContext::new(NTTType::MLKEM);
    let mut w = v.clone();

    // Transform u to NTT domain
    let mut u_ntt = Vec::with_capacity(k);
    for i in 0..k {
        let mut u_i = u[i].clone();
        ntt_ctx.forward(&mut u_i)?;
        u_ntt.push(u_i);
    }

    // Compute s-hat^T·u-hat
    let mut su = ntt_ctx.inner_product(s_ntt.iter().zip(&u_ntt));
    ntt_ctx.inverse(&mut su)?;
    w.sub_assign(&su, ntt_ctx.modulus);

    // Compress and encode message
    let m = Zeroizing::new(byte_encode1(compress1(w)?)?);

    let mut result = Zeroizing::new([0u8; 32]);
    result.copy_from_slice(&m);

    Ok(result)
}

// Helper functions

/// Rejection sampling in NTT domain (FIPS 203 Algorithm 16)
fn reject_sample_ntt(seed: &[u8]) -> Result<Polynomial> {
    let mut poly = Polynomial::new();
    let mut j = 0;

    let mut ctx = hash::SHAKE128Context::init();
    ctx.absorb(seed);
    let mut block = [0u8; hash::SHAKE128_RATE];

    // Three blocks are usually enough. The generous cap keeps a degenerate seed
    // from hanging the process; exhausting it is cryptographically implausible.
    for _ in 0..180 {
        ctx.squeeze_into(&mut block);
        for b in block.as_chunks::<3>().0 {
            let [b0, b1, b2] = b.map(i32::from);
            for d in [b0 | (b1 & 0x0F) << 8, b1 >> 4 | b2 << 4] {
                if d < Q_KEM {
                    poly.coeffs[j] = d;
                    j += 1;
                    if j == 256 {
                        return Ok(poly);
                    }
                }
            }
        }
    }

    Err(Error::RandomnessError)
}

/// Sample from the centered binomial distribution (FIPS 203 Algorithm 17)
fn sample_cbd(seed: &[u8], eta: usize) -> Result<Polynomial> {
    let mut poly = Polynomial::new();

    // Each coefficient is the difference of two sums of eta bits.
    let mut ctx = hash::SHAKE256Context::init();
    ctx.absorb(seed);
    let mut bytes = Zeroizing::new([0u8; 64 * 3]);
    let bytes = &mut bytes[..64 * eta];
    ctx.squeeze_into(bytes);

    for (c, &v) in poly.coeffs.iter_mut().zip(unpack(bytes, 2 * eta).iter()) {
        for j in 0..eta {
            *c += ((v >> j) & 1) as i32 - ((v >> (eta + j)) & 1) as i32;
        }
    }

    Ok(poly)
}

/// Expand matrix A (FIPS 203 Algorithm 15)
fn expand_a(rho: &[u8], k: usize) -> Result<Vec<Vec<Polynomial>>> {
    let mut matrix_a = Vec::with_capacity(k);
    for i in 0..k {
        let mut row = Vec::with_capacity(k);
        for j in 0..k {
            let mut seed = Vec::with_capacity(rho.len() + 2);
            seed.extend_from_slice(rho);
            seed.push(j as u8);
            seed.push(i as u8);
            let a_ij = reject_sample_ntt(&seed)?;
            row.push(a_ij);
        }
        matrix_a.push(row);
    }

    Ok(matrix_a)
}

// Encoding/Decoding functions

/// ByteEncode_12 for ML-KEM (FIPS 203 Algorithm 4)
/// Encodes a polynomial with coefficients in [0, q-1] using 12 bits per coefficient
fn byte_encode_12(poly: &Polynomial) -> Result<Vec<u8>> {
    let mut result = Vec::with_capacity(384);
    let coeffs = poly.coeffs.iter().map(|&c| reduce::<Q_KEM>(c) as u32);
    pack(&mut result, coeffs, 12);
    Ok(result)
}

/// ByteDecode_12 for ML-KEM (FIPS 203 Algorithm 5)
/// Decodes a byte array into a polynomial with coefficients in [0, q-1]
///
/// `PublicKey::new` and `PrivateKey::new` have already rejected encodings with
/// coefficients of q or more. The range is not checked again here, as that
/// would branch on the secret s-hat in every decapsulation.
fn byte_decode_12(bytes: &[u8]) -> Result<Polynomial> {
    byte_decode(bytes, (1 << 12) - 1)
}

/// Generic byte encoding (FIPS 203 Algorithm 4)
fn byte_encode(poly: &Polynomial, bound: u32) -> Result<Vec<u8>> {
    let bits_per_coeff = bits::ceil_log2(bound + 1) as usize;
    let mut result = Vec::with_capacity(32 * bits_per_coeff);

    // Decapsulation re-encrypts a secret message, so the range check is
    // accumulated and tested once. `bound` is always 2^d - 1.
    debug_assert!((bound + 1).is_power_of_two());
    let out_of_range = poly
        .coeffs
        .iter()
        .fold(0, |acc, &c| acc | c as u32 & !bound);
    if declassify(out_of_range != 0) {
        return Err(Error::EncodingError("Coefficient out of range".to_string()));
    }

    pack(
        &mut result,
        poly.coeffs.iter().map(|&c| c as u32),
        bits_per_coeff,
    );
    Ok(result)
}

/// Generic byte decoding (FIPS 203 Algorithm 5)
fn byte_decode(bytes: &[u8], bound: u32) -> Result<Polynomial> {
    let bits_per_coeff = bits::ceil_log2(bound + 1) as usize;
    let bytes_needed = 32 * bits_per_coeff;

    if bytes.len() < bytes_needed {
        return Err(Error::EncodingError(format!(
            "Input too short: expected at least {} bytes, got {}",
            bytes_needed,
            bytes.len()
        )));
    }

    debug_assert!((bound + 1).is_power_of_two());
    let mut poly = Polynomial::new();
    for (c, &v) in poly
        .coeffs
        .iter_mut()
        .zip(unpack(bytes, bits_per_coeff).iter())
    {
        *c = v as i32;
    }

    Ok(poly)
}

/// Encode a vector of polynomials
fn byte_encode_vector(polys: &[Polynomial], bound: usize) -> Result<Vec<u8>> {
    let mut result = Vec::new();

    for poly in polys {
        let encoded = byte_encode(poly, bound as u32)?;
        result.extend_from_slice(&encoded);
    }

    Ok(result)
}

/// Decode a vector of polynomials
fn byte_decode_vector(bytes: &[u8], bound: usize) -> Result<Vec<Polynomial>> {
    let bits_per_coeff = bits::ceil_log2(bound as u32 + 1);
    let bytes_per_poly = (256 * bits_per_coeff as usize).div_ceil(8);

    if !bytes.len().is_multiple_of(bytes_per_poly) {
        return Err(Error::EncodingError("Invalid input length".to_string()));
    }

    let num_polys = bytes.len() / bytes_per_poly;
    let mut result = Vec::with_capacity(num_polys);

    for i in 0..num_polys {
        let start = i * bytes_per_poly;
        let end = start + bytes_per_poly;

        let poly = byte_decode(&bytes[start..end], bound as u32)?;
        result.push(poly);
    }

    Ok(result)
}

/// Encode message (d = 1).
///
/// The coefficients are bits of the decrypted message m', which is secret, so
/// packing is branch-free; the range check is accumulated and tested once.
fn byte_encode1(poly: Polynomial) -> Result<Vec<u8>> {
    let mut result = vec![0u8; 32]; // 256 bits = 32 bytes
    let mut out_of_range = 0i32;

    for i in 0..256 {
        let coeff = poly.coeffs[i];
        out_of_range |= coeff & !1;
        result[i / 8] |= ((coeff & 1) as u8) << (i % 8);
    }

    if declassify(out_of_range != 0) {
        return Err(Error::EncodingError(
            "Coefficient out of range for d=1".to_string(),
        ));
    }
    Ok(result)
}

/// Decode message (d = 1). Branch-free: the bits are the secret message m'.
fn byte_decode1(bytes: &[u8]) -> Result<Polynomial> {
    if bytes.len() < 32 {
        return Err(Error::EncodingError(format!(
            "Input too short: expected at least 32 bytes, got {}",
            bytes.len()
        )));
    }

    let mut poly = Polynomial::new();
    for i in 0..256 {
        poly.coeffs[i] = ((bytes[i / 8] >> (i % 8)) & 1) as i32;
    }

    Ok(poly)
}

// Compression functions (FIPS 203 Algorithm 8 and 9)

/// Compress a polynomial (FIPS 203 Algorithm 8)
fn compress(poly: &Polynomial, d: usize) -> Result<Polynomial> {
    let mut result = Polynomial::new();
    let q = 3329;

    for i in 0..256 {
        let value = poly.coeffs[i];
        // Ensure value is in [0, q)
        let normalized = reduce::<Q_KEM>(value);

        // Compress_d(x) = ⌈(2^d/q) · x⌋ mod 2^d.
        // The division by q is done as a multiply-and-shift so no variable-time
        // divide instruction ever sees secret data (cf. KyberSlash). The
        // constant is ⌈2^40 / q⌉; the result is exact for every x < q, d <= 11.
        const Q_RECIP_40: u64 = 330_282_857;
        let n = ((normalized as u64) << d) + (q as u64 / 2);
        let compressed = ((n * Q_RECIP_40) >> 40) & ((1u64 << d) - 1);
        result.coeffs[i] = compressed as i32;
    }

    Ok(result)
}

/// Decompress a polynomial (FIPS 203 Algorithm 9)
fn decompress(poly: &Polynomial, d: usize) -> Result<Polynomial> {
    let mut result = Polynomial::new();
    let q = 3329;

    // Decapsulation decompresses the secret message m', so the range check is
    // accumulated and tested once.
    let mut out_of_range = 0i32;
    for i in 0..256 {
        let value = poly.coeffs[i];
        out_of_range |= value >> d;

        // Decompress_d(y) = ⌈(q/2^d) · y⌋
        let decompressed = ((q as i64 * value as i64) + (1 << (d - 1)) as i64) >> d;
        result.coeffs[i] = decompressed as i32;
    }

    if declassify(out_of_range != 0) {
        return Err(Error::EncodingError(format!(
            "Value out of range for Decompress_{d}"
        )));
    }
    Ok(result)
}

/// Compress a vector of polynomials
fn compress_vector(polys: &[Polynomial], d: usize) -> Result<Vec<Polynomial>> {
    let mut result = Vec::with_capacity(polys.len());
    for poly in polys {
        result.push(compress(poly, d)?);
    }
    Ok(result)
}

/// Decompress a vector of polynomials
fn decompress_vector(polys: &[Polynomial], d: usize) -> Result<Vec<Polynomial>> {
    let mut result = Vec::with_capacity(polys.len());
    for poly in polys {
        result.push(decompress(poly, d)?);
    }
    Ok(result)
}

/// Compress with d=1 for message encoding
fn compress1(poly: Polynomial) -> Result<Polynomial> {
    compress(&poly, 1)
}

/// Decompress with d=1 for message decoding
fn decompress1(poly: Polynomial) -> Result<Polynomial> {
    decompress(&poly, 1)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Compress_d(x) = round(2^d·x / q) mod 2^d, and Decompress_d its inverse,
    /// for every input.
    #[test]
    fn compression_matches_the_definition() {
        let q = Q_KEM as u64;
        for d in [1, 4, 5, 10, 11] {
            for start in (0..Q_KEM).step_by(256) {
                let mut x = Polynomial::new();
                for (i, c) in x.coeffs.iter_mut().enumerate() {
                    *c = (start + i as i32) % Q_KEM;
                }
                let y = compress(&x, d).unwrap();
                for (&x, &y) in x.coeffs.iter().zip(&y.coeffs) {
                    let rounded = (2 * ((x as u64) << d) + q) / (2 * q);
                    assert_eq!(y as u64, rounded % (1 << d), "d={d} x={x}");
                }
                for (&y, &z) in y.coeffs.iter().zip(&decompress(&y, d).unwrap().coeffs) {
                    let rounded = (2 * q * y as u64 + (1 << d)) >> (d + 1);
                    assert_eq!(z as u64, rounded, "d={d} y={y}");
                }
            }
            for bad in [-1, 1 << d, i32::MIN, i32::MAX] {
                let mut y = Polynomial::new();
                y.coeffs[255] = bad;
                assert!(decompress(&y, d).is_err(), "d={d} y={bad}");
            }
        }
    }

    #[test]
    fn modulus_check_finds_any_bad_coefficient() {
        let encode = |values: &[u32; 256]| {
            let mut out = Vec::new();
            pack(&mut out, values.iter().copied(), 12);
            out
        };
        assert!(encoded_coeffs_below_q(&encode(&[3328; 256])));
        for i in 0..256 {
            for bad in [3329, 4095] {
                let mut values = [3328; 256];
                values[i] = bad;
                assert!(!encoded_coeffs_below_q(&encode(&values)), "{i} {bad}");
            }
        }
    }

    #[test]
    fn encoders_reject_out_of_range_coefficients() {
        for i in [0, 1, 254, 255] {
            let with = |value: i32| {
                let mut p = Polynomial::new();
                p.coeffs[i] = value;
                p
            };
            for bits in [4, 5, 10, 11] {
                let max = (1 << bits) - 1;
                assert!(byte_encode(&with(max), max as u32).is_ok());
                assert!(byte_encode(&with(max + 1), max as u32).is_err());
                assert!(byte_encode(&with(-1), max as u32).is_err());
            }
            assert!(byte_encode1(with(1)).is_ok());
            assert!(byte_encode1(with(2)).is_err());
            assert!(byte_encode1(with(-1)).is_err());
        }
        // Several bad coefficients must not cancel out.
        let mut p = Polynomial::new();
        p.coeffs.fill(16);
        assert!(byte_encode(&p, 15).is_err());
        assert!(byte_encode1(p).is_err());
    }
}
