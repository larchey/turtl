//! Internal implementation details for ML-DSA.
//!
//! This module contains the core algorithms used for ML-DSA key generation,
//! signing, and verification as specified in NIST FIPS 204.

use crate::common::ntt::NTTType;
use crate::common::packing::{pack, unpack};
use crate::common::reduce::{reduce, Q_DSA};
use crate::common::{hash, ntt::NTTContext, poly::Polynomial};
use crate::dsa::{HashFunction, ParameterSet, PrivateKey, PublicKey};
use crate::error::{Error, Result};
use crate::security::declassify::{declassify, declassify_slice};
use alloc::{format, string::ToString, vec, vec::Vec};
use zeroize::Zeroizing;

/// Generate a keypair from a seed.
pub(crate) fn seed_to_keypair(
    seed: &[u8; 32],
    parameter_set: ParameterSet,
) -> Result<super::KeyPair> {
    // Call the internal key generation function
    let (public_key_bytes, private_key_bytes) = ml_dsa_keygen_internal(seed, parameter_set)?;

    // Create public and private key objects
    let public_key = PublicKey::new(public_key_bytes, parameter_set)?;
    let private_key = PrivateKey::new(private_key_bytes, parameter_set)?;

    // Return the key pair
    Ok(super::KeyPair::from_matching_keys(public_key, private_key))
}

/// True if the private key decodes with every s1/s2 coefficient in [-η, η]
/// (t0 is a 13-bit field, so every encoding is in range).
pub(crate) fn private_key_is_well_formed(
    private_key_bytes: &[u8],
    parameter_set: ParameterSet,
) -> bool {
    decode_private_key(private_key_bytes, parameter_set).is_ok()
}

/// True if `public_key_bytes` is the public key of `private_key`, and the parts
/// of the private key that follow from s1 and s2 are intact.
pub(crate) fn keys_match(public_key_bytes: &[u8], private_key: &PrivateKey) -> Result<bool> {
    let parameter_set = private_key.parameter_set();
    let (rho, _, tr, s1, s2, t0) = decode_private_key(private_key.as_bytes(), parameter_set)?;
    let (expected, expected_t0) = derive_public_key(&rho, &s1, &s2, parameter_set)?;
    Ok(public_key_bytes == expected
        && hash::h_function(public_key_bytes, 64) == tr
        && same_polynomials(&t0, &expected_t0))
}

/// The encoded public key that belongs to `private_key`. The private key's
/// tr and t0 must agree with the public key its ρ, s1 and s2 give.
#[cfg(feature = "pkcs8")]
pub(crate) fn public_key_of(private_key: &PrivateKey) -> Result<Vec<u8>> {
    let parameter_set = private_key.parameter_set();
    let (rho, _, tr, s1, s2, t0) = decode_private_key(private_key.as_bytes(), parameter_set)?;
    let (public_key, expected_t0) = derive_public_key(&rho, &s1, &s2, parameter_set)?;
    if hash::h_function(&public_key, 64) == tr && same_polynomials(&t0, &expected_t0) {
        Ok(public_key)
    } else {
        Err(Error::InvalidPrivateKey)
    }
}

/// Whether two secret polynomial vectors are equal, without stopping at the
/// first difference. Only the answer is revealed.
fn same_polynomials(a: &[Polynomial], b: &[Polynomial]) -> bool {
    let diff = a
        .iter()
        .zip(b)
        .flat_map(|(x, y)| x.coeffs.iter().zip(&y.coeffs))
        .fold(0i32, |acc, (x, y)| acc | (x ^ y));
    a.len() == b.len() && declassify(diff) == 0
}

/// The encoded public key for ρ, s1 and s2, and the low bits t0 of t = As1 + s2.
fn derive_public_key(
    rho: &[u8],
    s1: &[Polynomial],
    s2: &[Polynomial],
    parameter_set: ParameterSet,
) -> Result<(Vec<u8>, Vec<Polynomial>)> {
    let (k, l) = parameter_set.dimensions();
    let ntt_ctx = NTTContext::new(NTTType::MLDSA);
    let matrix_a = expand_a(rho, k, l)?;
    let t = compute_public_t(&matrix_a, s1, s2, &ntt_ctx)?;
    let (mut t1, t0) = power2round(&t, parameter_set.d())?;
    for p in &mut t1 {
        declassify_slice(&mut p.coeffs); // the public key
    }
    Ok((encode_public_key(rho, &t1, parameter_set)?, t0))
}

/// Implement ML-DSA key generation from seed
pub(crate) fn ml_dsa_keygen_internal(
    seed: &[u8; 32],
    parameter_set: ParameterSet,
) -> Result<(Vec<u8>, Vec<u8>)> {
    // Implementation of ML-DSA.KeyGen_internal from FIPS 204

    // Get parameter values
    let (k, l) = parameter_set.dimensions();
    let eta = parameter_set.eta();

    // 1. Expand the seed to get rho, sigma, and K
    let domain_bytes = [k as u8, l as u8];
    let mut data = Zeroizing::new(Vec::with_capacity(seed.len() + domain_bytes.len()));
    data.extend_from_slice(seed);
    data.extend_from_slice(&domain_bytes);
    let expanded = Zeroizing::new(hash::h_function(&data, 128));

    let mut rho = [0u8; 32];
    let mut sigma = Zeroizing::new([0u8; 64]);
    let mut key_seed = Zeroizing::new([0u8; 32]);

    rho.copy_from_slice(&expanded[0..32]);
    declassify_slice(&mut rho); // part of the public key
    sigma.copy_from_slice(&expanded[32..96]);
    key_seed.copy_from_slice(&expanded[96..128]);

    // 2-4. Generate vectors s1 and s2
    let (s1, s2) = expand_s(sigma.as_ref(), l, k, eta)?;

    // 5-8. Generate matrix A, compute t = As1 + s2, round it and encode t1
    let (public_key_bytes, t0) = derive_public_key(&rho, &s1, &s2, parameter_set)?;

    // 9-10. Encode the private key
    let tr = hash::h_function(&public_key_bytes, 64);
    let private_key_bytes = encode_private_key(&rho, &key_seed, &tr, &s1, &s2, &t0, parameter_set)?;

    Ok((public_key_bytes, private_key_bytes))
}

/// μ = H(tr || M', 64), where M' is the concatenation of `message`.
///
/// Absorbed piece by piece: the message may be large, and copies of it would
/// stay behind in freed memory.
fn message_representative(tr: &[u8], message: &[&[u8]]) -> Zeroizing<Vec<u8>> {
    let mut ctx = hash::SHAKE256Context::init();
    ctx.absorb(tr);
    for part in message {
        ctx.absorb(part);
    }
    ctx.squeeze(64)
}

/// Internal function for ML-DSA signing
///
/// The encoded message M' is given in pieces.
pub(crate) fn ml_dsa_sign_internal(
    private_key_bytes: &[u8],
    message: &[&[u8]],
    rnd: &[u8; 32],
    parameter_set: ParameterSet,
) -> Result<Vec<u8>> {
    // Extract components from private key
    let (rho, key, tr, s1, s2, t0) = decode_private_key(private_key_bytes, parameter_set)?;

    // Get parameters
    let (k, l) = parameter_set.dimensions();
    let gamma1 = parameter_set.gamma1();
    let gamma2 = parameter_set.gamma2();
    let tau = parameter_set.tau();
    let beta = parameter_set.beta();
    let omega = parameter_set.omega();

    // Create NTT context
    let ntt_ctx = NTTContext::new(NTTType::MLDSA);

    // Generate matrix A
    let matrix_a = expand_a(&rho, k, l)?;

    // Convert to NTT domain
    let mut s1_hat = Vec::with_capacity(l);
    let mut s2_hat = Vec::with_capacity(k);
    let mut t0_hat = Vec::with_capacity(k);

    for i in 0..l {
        let mut s1_i = s1[i].clone();
        ntt_ctx.forward(&mut s1_i)?;
        s1_hat.push(s1_i);
    }

    for i in 0..k {
        let mut s2_i = s2[i].clone();
        ntt_ctx.forward(&mut s2_i)?;
        s2_hat.push(s2_i);

        let mut t0_i = t0[i].clone();
        ntt_ctx.forward(&mut t0_i)?;
        t0_hat.push(t0_i);
    }

    // Compute mu = H(tr || message)
    let mu = message_representative(&tr, message);

    // Generate rho' = H(K || rnd || mu)
    // Sized up front: growing the Vec would free old blocks still holding K.
    let mut rho_data = Zeroizing::new(Vec::with_capacity(key.len() + rnd.len() + mu.len()));
    rho_data.extend_from_slice(&key);
    rho_data.extend_from_slice(rnd);
    rho_data.extend_from_slice(&mu);
    let rho_prime = Zeroizing::new(hash::h_function(&rho_data, 64));

    // FIPS 204: kappa is the ExpandMask nonce base, incremented by l each
    // rejection iteration. A separate counter bounds the loop.
    let mut kappa = 0u16;
    const MAX_ATTEMPTS: u32 = 1000;
    let mut attempts = 0u32;

    while attempts < MAX_ATTEMPTS {
        attempts += 1;
        // Generate y (in centered representation)
        let y = expand_mask(&rho_prime, kappa, l, gamma1)?;

        // Compute w = Ay
        let w = compute_w(&matrix_a, &y, &ntt_ctx)?;

        // Decompose w and compute w1
        let mut w1 = Vec::with_capacity(k);
        for i in 0..k {
            w1.push(decompose(&w[i], gamma2)?.0);
        }

        // Compute c = H(mu || w1)
        // Wiped: the commitment of a rejected attempt must stay secret.
        let w1_encoded = Zeroizing::new(encode_w1(&w1, gamma2)?);

        let mut c_data = Zeroizing::new(Vec::with_capacity(mu.len() + w1_encoded.len()));
        c_data.extend_from_slice(&mu);
        c_data.extend_from_slice(&w1_encoded);
        let mut c_tilde = hash::h_function(&c_data, parameter_set.lambda() / 4);
        // Public for an accepted attempt; for the others the security analysis
        // allows the challenge, though not the commitment, to be revealed.
        declassify_slice(&mut c_tilde);

        // Sample c from challenge space
        let c = sample_in_ball(&c_tilde, tau)?;

        // Convert c to NTT domain
        let mut c_hat = c.clone();
        ntt_ctx.forward(&mut c_hat)?;

        // Compute z = y + c*s1 using centered arithmetic
        let mut z = Vec::with_capacity(l);
        for i in 0..l {
            // Compute c*s1 in NTT domain
            let mut cs1_i = ntt_ctx.multiply_ntt(&c_hat, &s1_hat[i])?;
            ntt_ctx.inverse(&mut cs1_i)?;

            // Convert to centered representation
            cs1_i.to_centered_representation(ntt_ctx.modulus);

            // Add y (already centered) + cs1 (now centered) using regular addition
            let mut z_i = Polynomial::new();
            for j in 0..256 {
                z_i.coeffs[j] = y[i].coeffs[j] + cs1_i.coeffs[j];
            }
            // Reduce to [0, q-1] for subsequent operations
            z_i.reduce_modulo(ntt_ctx.modulus);
            z.push(z_i);
        }

        // Check if z is small enough (using centered norm)
        // Which polynomial is too large may be revealed, here and below: the
        // probability is the same for every coefficient, whatever the key.
        let mut z_ok = true;
        for i in 0..l {
            let norm = z[i].infinity_norm_centered(ntt_ctx.modulus);
            if declassify(norm >= (gamma1 - beta) as i32) {
                z_ok = false;
                break;
            }
        }

        if !z_ok {
            kappa += l as u16;
            continue;
        }

        // Compute r0 = LowBits(w - c*s2, gamma2)
        let mut r0 = Vec::with_capacity(k);
        let mut r1 = Vec::with_capacity(k);
        let mut w_cs2 = Vec::with_capacity(k);

        for i in 0..k {
            let mut cs2_i = ntt_ctx.multiply_ntt(&c_hat, &s2_hat[i])?;
            ntt_ctx.inverse(&mut cs2_i)?;

            let mut w_prime = w[i].clone();
            w_prime.sub_assign(&cs2_i, ntt_ctx.modulus);

            let (r1_i, r0_i) = decompose(&w_prime, gamma2)?;
            r0.push(r0_i);
            r1.push(r1_i);
            w_cs2.push(w_prime);
        }

        // Check if r0 is small enough (using centered norm)
        let mut r0_ok = true;
        for i in 0..k {
            let norm = r0[i].infinity_norm_centered(ntt_ctx.modulus);
            if declassify(norm >= (gamma2 - beta) as i32) {
                r0_ok = false;
                break;
            }
        }

        if !r0_ok {
            kappa += l as u16;
            continue;
        }

        // Compute ct0
        let mut ct0 = Vec::with_capacity(k);
        for i in 0..k {
            let mut ct0_i = ntt_ctx.multiply_ntt(&c_hat, &t0_hat[i])?;
            ntt_ctx.inverse(&mut ct0_i)?;
            ct0.push(ct0_i);
        }

        // Create hints
        let mut h = Vec::with_capacity(k);
        for i in 0..k {
            // Add ct0 to w - c*s2
            let w_prime = &mut w_cs2[i];
            w_prime.add_assign(&ct0[i], ntt_ctx.modulus);

            h.push(make_hint(w_prime, &r1[i], gamma2)?);
        }

        // FIPS 204 Algorithm 7, line 28: reject if ||ct0||∞ >= γ2 or the hint
        // has more than ω ones.
        let ct0_too_big = ct0
            .iter()
            .any(|p| declassify(p.infinity_norm_centered(ntt_ctx.modulus) >= gamma2 as i32));

        if ct0_too_big || declassify(count_ones(&h) > omega) {
            kappa += l as u16;
            continue;
        }

        // Convert z to centered representation for encoding
        let mut z_centered = z.clone();
        for i in 0..l {
            z_centered[i].to_centered_representation(ntt_ctx.modulus);
        }

        // Accepted: z and h are the signature.
        for p in z_centered.iter_mut().chain(&mut h) {
            declassify_slice(&mut p.coeffs);
        }

        // Encode the signature
        return encode_signature(&c_tilde, &z_centered, &h, parameter_set);
    }

    // Exhausted the attempt budget without producing a valid signature.
    Err(Error::RandomnessError)
}

/// Internal function for ML-DSA verification
pub(crate) fn ml_dsa_verify_internal(
    public_key_bytes: &[u8],
    message: &[&[u8]],
    signature_bytes: &[u8],
    parameter_set: ParameterSet,
) -> Result<bool> {
    // Decode public key
    let (rho, t1) = decode_public_key(public_key_bytes, parameter_set)?;

    // A signature that does not decode (e.g. malformed hint encoding) is simply
    // invalid: FIPS 204 Algorithm 8 returns false rather than an error.
    let (c_tilde, z, h) = match decode_signature(signature_bytes, parameter_set) {
        Ok(parts) => parts,
        Err(_) => return Ok(false),
    };

    // Get parameters
    let (k, l) = parameter_set.dimensions();
    let gamma1 = parameter_set.gamma1();
    let gamma2 = parameter_set.gamma2();
    let beta = parameter_set.beta();
    let tau = parameter_set.tau();
    let omega = parameter_set.omega();

    // Verify c_tilde length
    if c_tilde.len() != parameter_set.lambda() / 4 {
        return Err(Error::InvalidSignature);
    }

    // FIPS 204 Algorithm 8, line 13: reject if ||z||∞ >= γ1 - β.
    for zi in &z {
        if zi.infinity_norm() >= (gamma1 - beta) as i32 {
            return Ok(false);
        }
    }

    // HintBitUnpack already bounds the hint weight by ω; keep the check explicit.
    if count_ones(&h) > omega {
        return Ok(false);
    }

    // Create NTT context
    let ntt_ctx = NTTContext::new(NTTType::MLDSA);

    // Generate matrix A
    let matrix_a = expand_a(&rho, k, l)?;

    // Compute tr
    let tr = hash::h_function(public_key_bytes, 64);

    // Compute mu = H(tr || message)
    let mu = message_representative(&tr, message);

    // Sample c from challenge space
    let c = sample_in_ball(&c_tilde, tau)?;

    // Convert c to NTT domain
    let mut c_hat = c.clone();
    ntt_ctx.forward(&mut c_hat)?;

    // FIPS 204 Algorithm 8, line 9:
    // w' = NTT^{-1}(A ◦ NTT(z) - NTT(c) ◦ NTT(t1·2^d))
    let d = parameter_set.d();
    let mut z_hat = z;
    for z_i in &mut z_hat {
        ntt_ctx.forward(z_i)?;
    }
    let mut minus_c_hat = c_hat;
    for x in &mut minus_c_hat.coeffs {
        *x = -*x;
    }

    let mut w_prime = Vec::with_capacity(k);
    for i in 0..k {
        let mut t1_2d = Polynomial::new();
        for j in 0..256 {
            t1_2d.coeffs[j] = t1[i].coeffs[j] << d;
        }
        ntt_ctx.forward(&mut t1_2d)?;

        let az = matrix_a[i].iter().zip(&z_hat);
        let mut w_i = ntt_ctx.inner_product(az.chain([(&minus_c_hat, &t1_2d)]));
        ntt_ctx.inverse(&mut w_i)?;
        w_prime.push(w_i);
    }

    // Use hints to compute w1
    let mut w1 = Vec::with_capacity(k);
    for i in 0..k {
        let w1_i = use_hint(&h[i], &w_prime[i], gamma2)?;
        w1.push(w1_i);
    }

    // Encode w1
    let w1_encoded = encode_w1(&w1, gamma2)?;

    // Compute c' = H(mu || w1)
    let mut c_prime_data = Vec::new();
    c_prime_data.extend_from_slice(&mu);
    c_prime_data.extend_from_slice(&w1_encoded);
    let c_prime = hash::h_function(&c_prime_data, parameter_set.lambda() / 4);

    // Compare c_tilde and c_prime
    Ok(c_tilde == c_prime)
}

/// What precedes M in the pure ML-DSA message M' = 0 || |ctx| || ctx || M
/// (FIPS 204 Algorithm 2, line 10 / Algorithm 3, line 5).
pub(crate) fn pure_message_prefix(context: &[u8]) -> Result<Vec<u8>> {
    if context.len() > 255 {
        return Err(Error::ContextTooLong);
    }

    let mut prefix = Vec::with_capacity(2 + context.len());
    prefix.push(0u8); // domain separator for pure signing
    prefix.push(context.len() as u8);
    prefix.extend_from_slice(context);
    Ok(prefix)
}

/// Build the HashML-DSA message M' = 1 || |ctx| || ctx || OID(PH) || PH(M)
/// (FIPS 204 Algorithm 4, lines 10-23).
pub(crate) fn prehash_message(
    message: &[u8],
    context: &[u8],
    hash_function: HashFunction,
) -> Result<Vec<u8>> {
    if context.len() > 255 {
        return Err(Error::ContextTooLong);
    }

    let oid = get_hash_function_oid(hash_function);
    let digest = match hash_function {
        HashFunction::SHA3_256 => hash::sha3_256(message).to_vec(),
        HashFunction::SHA3_512 => hash::sha3_512(message).to_vec(),
        // FIPS 204: SHAKE128 with 256-bit output, SHAKE256 with 512-bit output.
        HashFunction::SHAKE128 => hash::shake128(message, 32),
        HashFunction::SHAKE256 => hash::shake256(message, 64),
        HashFunction::SHA2_224 => <sha2::Sha224 as sha2::Digest>::digest(message).to_vec(),
        HashFunction::SHA2_256 => <sha2::Sha256 as sha2::Digest>::digest(message).to_vec(),
        HashFunction::SHA2_384 => <sha2::Sha384 as sha2::Digest>::digest(message).to_vec(),
        HashFunction::SHA2_512 => <sha2::Sha512 as sha2::Digest>::digest(message).to_vec(),
        HashFunction::SHA2_512_224 => <sha2::Sha512_224 as sha2::Digest>::digest(message).to_vec(),
        HashFunction::SHA2_512_256 => <sha2::Sha512_256 as sha2::Digest>::digest(message).to_vec(),
        HashFunction::SHA3_224 => <sha3::Sha3_224 as sha3::Digest>::digest(message).to_vec(),
        HashFunction::SHA3_384 => <sha3::Sha3_384 as sha3::Digest>::digest(message).to_vec(),
    };

    let mut m_prime = Vec::with_capacity(2 + context.len() + oid.len() + digest.len());
    m_prime.push(1u8); // domain separator for pre-hash
    m_prime.push(context.len() as u8);
    m_prime.extend_from_slice(context);
    m_prime.extend_from_slice(&oid);
    m_prime.extend_from_slice(&digest);
    Ok(m_prime)
}

/// Internal function for ML-DSA hash-then-sign
pub(crate) fn ml_dsa_hash_sign_internal(
    private_key_bytes: &[u8],
    message: &[u8],
    context: &[u8],
    hash_function: HashFunction,
    rnd: &[u8; 32],
    parameter_set: ParameterSet,
) -> Result<Vec<u8>> {
    let m_prime = prehash_message(message, context, hash_function)?;
    ml_dsa_sign_internal(private_key_bytes, &[&m_prime], rnd, parameter_set)
}

/// Internal function for ML-DSA hash-then-verify
pub(crate) fn ml_dsa_hash_verify_internal(
    public_key_bytes: &[u8],
    message: &[u8],
    signature_bytes: &[u8],
    context: &[u8],
    hash_function: HashFunction,
    parameter_set: ParameterSet,
) -> Result<bool> {
    let m_prime = prehash_message(message, context, hash_function)?;
    ml_dsa_verify_internal(
        public_key_bytes,
        &[&m_prime],
        signature_bytes,
        parameter_set,
    )
}

// Utility functions

/// Get OID for hash function in DER encoding
fn get_hash_function_oid(hash_function: HashFunction) -> Vec<u8> {
    // The DER encoding of 2.16.840.1.101.3.4.2.n (NIST hash algorithms).
    let nist_hash = |n: u8| {
        vec![
            0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, n,
        ]
    };
    match hash_function {
        HashFunction::SHA2_256 => nist_hash(0x01),
        HashFunction::SHA2_384 => nist_hash(0x02),
        HashFunction::SHA2_512 => nist_hash(0x03),
        HashFunction::SHA2_224 => nist_hash(0x04),
        HashFunction::SHA2_512_224 => nist_hash(0x05),
        HashFunction::SHA2_512_256 => nist_hash(0x06),
        HashFunction::SHA3_224 => nist_hash(0x07),
        HashFunction::SHA3_384 => nist_hash(0x09),
        // id-sha3-256: 2.16.840.1.101.3.4.2.8
        HashFunction::SHA3_256 => vec![
            0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x08,
        ],
        // id-sha3-512: 2.16.840.1.101.3.4.2.10
        HashFunction::SHA3_512 => vec![
            0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x0A,
        ],
        // id-shake128: 2.16.840.1.101.3.4.2.11
        HashFunction::SHAKE128 => vec![
            0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x0B,
        ],
        // id-shake256: 2.16.840.1.101.3.4.2.12
        HashFunction::SHAKE256 => vec![
            0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x0C,
        ],
    }
}

/// Generate matrix A from seed
fn expand_a(rho: &[u8], k: usize, l: usize) -> Result<Vec<Vec<Polynomial>>> {
    let mut matrix_a = Vec::with_capacity(k);

    for i in 0..k {
        let mut row = Vec::with_capacity(l);
        for j in 0..l {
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

/// Rejection sampling of a uniform NTT-domain polynomial (FIPS 204 RejNTTPoly).
///
/// ML-DSA coefficients are ~23 bits (q = 8380417), so each candidate is built
/// from 3 bytes via CoeffFromThreeBytes (mask the top bit, reject if >= q).
fn reject_sample_ntt(seed: &[u8]) -> Result<Polynomial> {
    let mut poly = Polynomial::new();
    let mut j = 0;

    let mut ctx = hash::SHAKE128Context::init();
    ctx.absorb(seed);
    let mut block = [0u8; hash::SHAKE128_RATE];

    // Five blocks are usually enough. The generous cap keeps a degenerate seed
    // from hanging the process.
    for _ in 0..180 {
        ctx.squeeze_into(&mut block);
        for b in block.as_chunks::<3>().0 {
            // CoeffFromThreeBytes: 23-bit little-endian value (top bit of b2 cleared)
            let [b0, b1, b2] = b.map(i32::from);
            let coeff = b0 | b1 << 8 | (b2 & 0x7F) << 16;
            if coeff < Q_DSA {
                poly.coeffs[j] = coeff;
                j += 1;
                if j == 256 {
                    return Ok(poly);
                }
            }
        }
    }

    Err(Error::RandomnessError)
}

/// Sample secret vectors s1 and s2
fn expand_s(
    sigma: &[u8],
    l: usize,
    k: usize,
    eta: usize,
) -> Result<(Vec<Polynomial>, Vec<Polynomial>)> {
    let mut s1 = Vec::with_capacity(l);
    let mut s2 = Vec::with_capacity(k);

    // FIPS 204 ExpandS: nonce is a 2-byte little-endian integer; s1 uses
    // nonces 0..l and s2 uses nonces l..l+k.
    for i in 0..l {
        let seed = Zeroizing::new([sigma, &(i as u16).to_le_bytes()].concat());
        s1.push(sample_bounded_poly(&seed, eta)?);
    }
    for i in 0..k {
        let seed = Zeroizing::new([sigma, &((l + i) as u16).to_le_bytes()].concat());
        s2.push(sample_bounded_poly(&seed, eta)?);
    }

    Ok((s1, s2))
}

/// Map a half-byte to a coefficient in [-eta, eta] (FIPS 204 CoeffFromHalfByte).
///
/// Returns None when the value must be rejected. Rejections may be revealed:
/// they say nothing about the values that are kept.
fn coeff_from_half_byte(b: u8, eta: usize) -> Option<i32> {
    match eta {
        2 if declassify(b < 15) => {
            // b mod 5 without `%`, which unoptimized or size-optimized builds
            // compile to a variable-time divide on this secret value.
            let b = b as i32;
            Some(2 - (b - ((205 * b) >> 10) * 5))
        }
        4 if declassify(b < 9) => Some(4 - b as i32),
        _ => None,
    }
}

/// Sample a polynomial with coefficients in [-eta, eta] (FIPS 204 RejBoundedPoly).
fn sample_bounded_poly(seed: &[u8], eta: usize) -> Result<Polynomial> {
    let mut poly = Polynomial::new();
    let mut j = 0;

    let mut ctx = hash::SHAKE256Context::init();
    ctx.absorb(seed);
    let mut block = Zeroizing::new([0u8; hash::SHAKE256_RATE]);

    // Two blocks are usually enough; the cap is as in `reject_sample_ntt`.
    for _ in 0..80 {
        ctx.squeeze_into(block.as_mut());
        for &byte in block.iter() {
            // Low nibble first, then high nibble.
            for nibble in [byte & 0x0F, byte >> 4] {
                if let Some(c) = coeff_from_half_byte(nibble, eta) {
                    poly.coeffs[j] = c;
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

/// Compute t = As1 + s2
fn compute_public_t(
    matrix_a: &[Vec<Polynomial>],
    s1: &[Polynomial],
    s2: &[Polynomial],
    ntt_ctx: &NTTContext,
) -> Result<Vec<Polynomial>> {
    let k = matrix_a.len();
    let l = s1.len();

    // NTT transform s1
    let mut s1_hat = Vec::with_capacity(l);
    for i in 0..l {
        let mut s1_i_hat = s1[i].clone();
        ntt_ctx.forward(&mut s1_i_hat)?;
        s1_hat.push(s1_i_hat);
    }

    // Compute t = As1 + s2
    let mut t = Vec::with_capacity(k);

    for i in 0..k {
        // Compute A[i] * s1
        let mut t_i = ntt_ctx.inner_product(matrix_a[i].iter().zip(&s1_hat));

        // Inverse NTT
        ntt_ctx.inverse(&mut t_i)?;

        // Add s2[i]
        t_i.add_assign(&s2[i], ntt_ctx.modulus);

        t.push(t_i);
    }

    Ok(t)
}

/// Split t into high and low bits (Power2Round)
fn power2round(t: &[Polynomial], d: usize) -> Result<(Vec<Polynomial>, Vec<Polynomial>)> {
    let k = t.len();

    let mut t1 = Vec::with_capacity(k);
    let mut t0 = Vec::with_capacity(k);

    let two_d = 1i32 << d;
    for i in 0..k {
        let mut t1_i = Polynomial::new();
        let mut t0_i = Polynomial::new();

        for j in 0..256 {
            // FIPS 204 Power2Round: r0 is the centered remainder mod 2^d, so
            // t1 = round(r / 2^d) rather than floor.
            let r = reduce::<Q_DSA>(t[i].coeffs[j]);
            let mut r0 = r & (two_d - 1);
            r0 -= two_d & ((two_d / 2 - r0) >> 31); // if r0 > 2^(d-1)
            t1_i.coeffs[j] = (r - r0) >> d;
            t0_i.coeffs[j] = r0;
        }

        t1.push(t1_i);
        t0.push(t0_i);
    }

    Ok((t1, t0))
}

/// Sample a polynomial with exactly tau +/-1 coefficients (FIPS 204 Algorithm 29).
///
/// The first 8 squeezed bytes provide 64 sign bits; positions are then chosen by
/// rejection sampling one byte at a time (j <= i), giving a byte-exact, unbiased
/// mapping from c_tilde to the challenge polynomial.
fn sample_in_ball(seed: &[u8], tau: usize) -> Result<Polynomial> {
    let mut poly = Polynomial::new();

    // FIPS 204 uses tau <= 64 (fits within the 64 sign bits).
    if !(1..=64).contains(&tau) {
        return Err(Error::InvalidParameterSet);
    }

    let mut ctx = hash::SHAKE256Context::init();
    ctx.absorb(seed);

    let mut block = Zeroizing::new([0u8; hash::SHAKE256_RATE]);
    ctx.squeeze_into(block.as_mut());

    // First 8 bytes = 64 sign bits, consumed LSB-first as they are used.
    let signs = u64::from_le_bytes(*block.first_chunk().unwrap());
    let mut next = 8;

    for (sign_idx, i) in ((256 - tau)..256).enumerate() {
        // Rejection-sample j in [0, i] one byte at a time.
        let j = loop {
            if next == block.len() {
                ctx.squeeze_into(block.as_mut());
                next = 0;
            }
            let b = block[next] as usize;
            next += 1;
            if b <= i {
                break b;
            }
        };

        poly.coeffs[i] = poly.coeffs[j];
        poly.coeffs[j] = if (signs >> sign_idx) & 1 == 1 { -1 } else { 1 };
    }

    Ok(poly)
}

/// Generate mask vector y
fn expand_mask(rho_prime: &[u8], kappa: u16, l: usize, gamma1: usize) -> Result<Vec<Polynomial>> {
    let mut y = Vec::with_capacity(l);

    // FIPS 204 ExpandMask: y[r] uses the 2-byte little-endian nonce (kappa + r).
    for r in 0..l {
        let nonce = kappa + r as u16;
        let seed = Zeroizing::new([rho_prime, &nonce.to_le_bytes()].concat());
        y.push(sample_uniform_poly(&seed, gamma1)?);
    }

    Ok(y)
}

/// Sample a mask polynomial with coefficients in [-(gamma1-1), gamma1]
/// (FIPS 204 ExpandMask inner BitUnpack): each coefficient is gamma1 minus a
/// c-bit little-endian value, where c = bitlen(2*gamma1 - 1).
fn sample_uniform_poly(seed: &[u8], gamma1: usize) -> Result<Polynomial> {
    let mut poly = Polynomial::new();

    let c = bitlen((2 * gamma1 - 1) as u32);

    let mut ctx = hash::SHAKE256Context::init();
    ctx.absorb(seed);
    let v = ctx.squeeze(32 * c); // 256 coefficients * c bits / 8

    for (coeff, &value) in poly.coeffs.iter_mut().zip(unpack(&v, c).iter()) {
        *coeff = gamma1 as i32 - value as i32;
    }

    Ok(poly)
}

/// Compute w = Az
fn compute_w(
    matrix_a: &[Vec<Polynomial>],
    z: &[Polynomial],
    ntt_ctx: &NTTContext,
) -> Result<Vec<Polynomial>> {
    let k = matrix_a.len();
    let l = z.len();

    // NTT transform z
    let mut z_hat = Vec::with_capacity(l);
    for i in 0..l {
        let mut z_i_hat = z[i].clone();
        ntt_ctx.forward(&mut z_i_hat)?;
        z_hat.push(z_i_hat);
    }

    // Compute w = Az
    let mut w = Vec::with_capacity(k);

    for i in 0..k {
        // Compute A[i] * z
        let mut w_i = ntt_ctx.inner_product(matrix_a[i].iter().zip(&z_hat));

        // Inverse NTT
        ntt_ctx.inverse(&mut w_i)?;

        w.push(w_i);
    }

    Ok(w)
}

/// Decompose a polynomial into high and low bits
fn decompose(poly: &Polynomial, gamma2: usize) -> Result<(Polynomial, Polynomial)> {
    let mut high = Polynomial::new();
    let mut low = Polynomial::new();

    for i in 0..256 {
        let (h, l) = decompose_coefficient(poly.coeffs[i], gamma2);
        high.coeffs[i] = h;
        low.coeffs[i] = l;
    }

    Ok((high, low))
}

/// Decompose a single coefficient per FIPS 204 Algorithm 37.
///
/// Decomposes r into (r1, r0) such that r ≡ r1 * (2*alpha) + r0 (mod q),
/// where r0 is in the centered range (-alpha, alpha].
///
/// Includes the FIPS 204 special case: when r - r0 = q - 1, sets r1 = 0
/// and r0 = r0 - 1 to keep r1 in the valid range [0, (q-1)/(2*alpha) - 1].
fn decompose_coefficient(r: i32, alpha: usize) -> (i32, i32) {
    // Decompose (FIPS 204 Algorithm 36) without division or secret-dependent
    // branches, following the pq-crystals reference implementation: the
    // quotient by 2γ2 is a fixed-point multiply, and the q-1 wrap-around case
    // and the centring of r0 are applied with masks.
    const Q: i32 = Q_DSA;
    let a = reduce::<Q_DSA>(r); // [0, q)

    let mut a1 = (a + 127) >> 7;
    if alpha == ((Q - 1) / 32) as usize {
        a1 = (a1 * 1025 + (1 << 21)) >> 22;
        a1 &= 15;
    } else {
        debug_assert_eq!(alpha, ((Q - 1) / 88) as usize);
        a1 = (a1 * 11275 + (1 << 23)) >> 24;
        // a1 is at most 44, and 44 wraps to 0. Arithmetic rather than a sign
        // mask, which LLVM turned into a branch at opt-level 1.
        a1 -= 44 * ((a1 + 20) >> 6);
    }

    let mut a0 = a - a1 * 2 * alpha as i32;
    a0 -= (((Q - 1) / 2 - a0) >> 31) & Q;
    (a1, a0)
}

/// MakeHint (FIPS 204 Algorithm 39) for z = -ct₀ and r = w - cs₂ + ct₀.
///
/// `high` is HighBits(r + z) = HighBits(w - cs₂), which the caller already has.
fn make_hint(r: &Polynomial, high: &Polynomial, gamma2: usize) -> Result<Polynomial> {
    let mut h = Polynomial::new();
    for i in 0..256 {
        let (r1, _) = decompose_coefficient(r.coeffs[i], gamma2);
        h.coeffs[i] = (r1 != high.coeffs[i]) as i32;
    }
    Ok(h)
}

/// Use hint to recover high bits
fn use_hint(h: &Polynomial, r: &Polynomial, gamma2: usize) -> Result<Polynomial> {
    let mut w1 = Polynomial::new();
    let m = (Q_DSA - 1) / (2 * gamma2 as i32);

    for i in 0..256 {
        let (r1, r0) = decompose_coefficient(r.coeffs[i], gamma2);
        let d = match h.coeffs[i] {
            0 => 0,
            _ if r0 > 0 => 1,
            _ => -1,
        };
        w1.coeffs[i] = (r1 + d).rem_euclid(m);
    }

    Ok(w1)
}

/// Encode the w1 component for challenge hash
fn encode_w1(w1: &[Polynomial], gamma2: usize) -> Result<Vec<u8>> {
    // FIPS 204 Algorithm 28: bitlen(m-1) bits per coefficient, m = (q-1)/(2*gamma2)
    let m = (Q_DSA - 1) / (2 * gamma2 as i32);
    let bits = bitlen((m - 1) as u32);
    let mut result = Vec::with_capacity(w1.len() * 32 * bits);

    // w1 is secret until the attempt is accepted, so the range check is
    // accumulated and tested once. A negative value has high bits set too.
    let mut out_of_range = 0u32;
    for poly in w1 {
        let coeffs = poly.coeffs.iter().map(|&c| c as u32);
        out_of_range |= coeffs.clone().fold(0, |acc, c| acc | c >> bits);
        pack(&mut result, coeffs, bits);
    }

    if declassify(out_of_range != 0) {
        return Err(Error::EncodingError(
            "Coefficient out of range for w1 encoding".to_string(),
        ));
    }
    Ok(result)
}

/// Encode hint for ML-DSA (FIPS 204 Algorithm 20, HintBitPack).
///
/// Layout: omega position bytes (hint positions, per-polynomial in ascending
/// order) followed by k bytes holding the *cumulative* count of ones through
/// each polynomial.
fn encode_hint(h: &[Polynomial], omega: usize) -> Result<Vec<u8>> {
    let k = h.len();
    let mut result = vec![0u8; omega + k];

    let mut index = 0usize;
    for i in 0..k {
        for j in 0..256 {
            if h[i].coeffs[j] == 1 {
                if index >= omega {
                    return Err(Error::EncodingError(format!(
                        "Too many ones in hint, maximum allowed: {}",
                        omega
                    )));
                }
                result[index] = j as u8;
                index += 1;
            }
        }
        // Cumulative count of ones through polynomial i
        result[omega + i] = index as u8;
    }

    Ok(result)
}

/// Count the number of 1's in a hint polynomial vector
fn count_ones(hint: &[Polynomial]) -> usize {
    let mut count = 0;
    for poly in hint {
        for &coeff in &poly.coeffs {
            count += (coeff & 1) as usize;
        }
    }
    count
}

/// Encode the public key
fn encode_public_key(
    rho: &[u8],
    t1: &[Polynomial],
    parameter_set: ParameterSet,
) -> Result<Vec<u8>> {
    let k = parameter_set.dimensions().0;
    let d = parameter_set.d();

    // Calculate t1 size - coefficients are in [0, (q-1)/2^d]
    let max_value = (8380417 - 1) >> d;
    let bits_per_coeff = bitlen(max_value as u32);

    let mut public_key = Vec::with_capacity(parameter_set.public_key_size());

    // Add rho
    public_key.extend_from_slice(rho);

    // Encode t1
    for i in 0..k {
        let encoded = encode_poly(&t1[i], bits_per_coeff, max_value as u32)?;
        public_key.extend_from_slice(&encoded);
    }

    Ok(public_key)
}

/// Encode the private key
fn encode_private_key(
    rho: &[u8; 32],
    key_seed: &[u8; 32],
    tr: &[u8],
    s1: &[Polynomial],
    s2: &[Polynomial],
    t0: &[Polynomial],
    parameter_set: ParameterSet,
) -> Result<Vec<u8>> {
    let (k, l) = parameter_set.dimensions();
    let eta = parameter_set.eta();
    let d = parameter_set.d();

    // FIPS 204 packs t0 as a signed value in [-(2^(d-1)-1), 2^(d-1)].
    let t0_a = (1usize << (d - 1)) - 1;
    let t0_b = 1usize << (d - 1);

    let mut private_key = Vec::with_capacity(parameter_set.private_key_size());

    // Add rho, key, tr
    private_key.extend_from_slice(rho);
    private_key.extend_from_slice(key_seed);
    private_key.extend_from_slice(tr);

    // Encode s1
    for i in 0..l {
        let encoded = Zeroizing::new(encode_poly_signed(&s1[i], eta, eta)?);
        private_key.extend_from_slice(&encoded);
    }

    // Encode s2
    for i in 0..k {
        let encoded = Zeroizing::new(encode_poly_signed(&s2[i], eta, eta)?);
        private_key.extend_from_slice(&encoded);
    }

    // Encode t0
    for i in 0..k {
        let encoded = Zeroizing::new(encode_poly_signed(&t0[i], t0_a, t0_b)?);
        private_key.extend_from_slice(&encoded);
    }

    Ok(private_key)
}

/// Decode the public key
fn decode_public_key(
    public_key_bytes: &[u8],
    parameter_set: ParameterSet,
) -> Result<(Vec<u8>, Vec<Polynomial>)> {
    let (k, _) = parameter_set.dimensions();
    let d = parameter_set.d();

    // Extract rho
    if public_key_bytes.len() < 32 {
        return Err(Error::InvalidPublicKey);
    }
    let rho = public_key_bytes[0..32].to_vec();

    // Extract t1
    let max_value = (8380417 - 1) >> d;
    let bits_per_coeff = bitlen(max_value as u32);
    let bytes_per_poly = (256_usize * bits_per_coeff).div_ceil(8);

    // Check if we have enough bytes for the t1 polynomials
    if public_key_bytes.len() < 32 + k * bytes_per_poly {
        return Err(Error::InvalidPublicKey);
    }

    let mut t1 = Vec::with_capacity(k);

    for i in 0..k {
        let start = 32 + i * bytes_per_poly;
        let end = start + bytes_per_poly;

        if end > public_key_bytes.len() {
            return Err(Error::InvalidPublicKey);
        }

        let poly = decode_poly(
            &public_key_bytes[start..end],
            bits_per_coeff,
            max_value as u32,
        )?;
        t1.push(poly);
    }

    Ok((rho, t1))
}

/// Decode the private key
fn decode_private_key(
    private_key_bytes: &[u8],
    parameter_set: ParameterSet,
) -> Result<(
    Vec<u8>,
    Zeroizing<Vec<u8>>,
    Vec<u8>,
    Vec<Polynomial>,
    Vec<Polynomial>,
    Vec<Polynomial>,
)> {
    let (k, l) = parameter_set.dimensions();
    let eta = parameter_set.eta();
    let d = parameter_set.d();

    // Extract rho, key, tr
    if private_key_bytes.len() < 32 + 32 + 64 {
        return Err(Error::InvalidPrivateKey);
    }

    let rho = private_key_bytes[0..32].to_vec();
    let key = Zeroizing::new(private_key_bytes[32..64].to_vec());
    let tr = private_key_bytes[64..128].to_vec();

    // Calculate sizes
    let s_max_value = eta as u32;
    let _s_bits_per_coeff = bitlen(2 * s_max_value);
    let s_bytes_per_poly = (256 * _s_bits_per_coeff).div_ceil(8);

    // t0 is packed as a signed value in [-(2^(d-1)-1), 2^(d-1)] using d bits.
    let t0_a = (1usize << (d - 1)) - 1;
    let t0_b = 1usize << (d - 1);
    let t0_bytes_per_poly = (256 * d).div_ceil(8);

    // Check if private key has enough bytes
    let required_size = 128 + // rho + key + tr
                       (l * s_bytes_per_poly) + // s1
                       (k * s_bytes_per_poly) + // s2
                       (k * t0_bytes_per_poly); // t0

    if private_key_bytes.len() < required_size {
        return Err(Error::InvalidPrivateKey);
    }

    let mut offset = 128;

    // Decode s1
    let mut s1 = Vec::with_capacity(l);
    for _ in 0..l {
        if offset + s_bytes_per_poly > private_key_bytes.len() {
            return Err(Error::InvalidPrivateKey);
        }

        let poly = decode_poly_signed(
            &private_key_bytes[offset..offset + s_bytes_per_poly],
            eta,
            eta,
        )?;
        s1.push(poly);
        offset += s_bytes_per_poly;
    }

    // Decode s2
    let mut s2 = Vec::with_capacity(k);
    for _ in 0..k {
        if offset + s_bytes_per_poly > private_key_bytes.len() {
            return Err(Error::InvalidPrivateKey);
        }

        let poly = decode_poly_signed(
            &private_key_bytes[offset..offset + s_bytes_per_poly],
            eta,
            eta,
        )?;
        s2.push(poly);
        offset += s_bytes_per_poly;
    }

    // Decode t0
    let mut t0 = Vec::with_capacity(k);
    for _ in 0..k {
        if offset + t0_bytes_per_poly > private_key_bytes.len() {
            return Err(Error::InvalidPrivateKey);
        }

        let poly = decode_poly_signed(
            &private_key_bytes[offset..offset + t0_bytes_per_poly],
            t0_a,
            t0_b,
        )?;
        t0.push(poly);
        offset += t0_bytes_per_poly;
    }

    Ok((rho, key, tr, s1, s2, t0))
}

/// Decode signature
fn decode_signature(
    signature_bytes: &[u8],
    parameter_set: ParameterSet,
) -> Result<(Vec<u8>, Vec<Polynomial>, Vec<Polynomial>)> {
    let (k, l) = parameter_set.dimensions();
    let gamma1 = parameter_set.gamma1();
    let lambda = parameter_set.lambda();
    let omega = parameter_set.omega();

    // Extract c_tilde
    if signature_bytes.len() < lambda / 4 {
        return Err(Error::InvalidSignature);
    }

    let c_tilde = signature_bytes[0..lambda / 4].to_vec();

    // Extract z
    let z_max_value = gamma1 as u32 - 1;
    let z_bits_per_coeff = bitlen(2 * z_max_value);
    let z_bytes_per_poly = (256 * z_bits_per_coeff).div_ceil(8);

    // Calculate the required signature size
    let required_size = lambda / 4 + (l * z_bytes_per_poly) + omega + k;

    if signature_bytes.len() < required_size {
        return Err(Error::InvalidSignature);
    }

    let mut offset = lambda / 4;
    let mut z = Vec::with_capacity(l);

    for _ in 0..l {
        if offset + z_bytes_per_poly > signature_bytes.len() {
            return Err(Error::InvalidSignature);
        }

        let poly = decode_poly_signed(
            &signature_bytes[offset..offset + z_bytes_per_poly],
            gamma1 - 1,
            gamma1,
        )?;
        z.push(poly);
        offset += z_bytes_per_poly;
    }

    // Extract hints
    if offset + omega + k > signature_bytes.len() {
        return Err(Error::InvalidSignature);
    }

    let hint_bytes = &signature_bytes[offset..offset + omega + k];
    let h = decode_hint(hint_bytes, k, omega)?;

    Ok((c_tilde, z, h))
}

/// Decode hint from bytes
fn decode_hint(bytes: &[u8], k: usize, omega: usize) -> Result<Vec<Polynomial>> {
    if bytes.len() < omega + k {
        return Err(Error::InvalidSignature);
    }

    // Initialize polynomials with zeros
    let mut h = Vec::with_capacity(k);
    for _ in 0..k {
        h.push(Polynomial::new());
    }

    // Position bytes, then k cumulative-count bytes (FIPS 204 HintBitUnpack)
    let positions = &bytes[0..omega];
    let counts = &bytes[omega..omega + k];

    let mut index = 0usize;
    for i in 0..k {
        let end = counts[i] as usize;
        // Cumulative counts must be non-decreasing and bounded by omega
        if end < index || end > omega {
            return Err(Error::InvalidSignature);
        }

        let first = index;
        while index < end {
            // Positions within a polynomial must be strictly increasing
            if index > first && positions[index - 1] >= positions[index] {
                return Err(Error::InvalidSignature);
            }
            h[i].coeffs[positions[index] as usize] = 1;
            index += 1;
        }
    }

    // All remaining (unused) position bytes must be zero
    for &p in &positions[index..omega] {
        if p != 0 {
            return Err(Error::InvalidSignature);
        }
    }

    Ok(h)
}

/// Encode a polynomial with coefficients in [0, bound]
fn encode_poly(poly: &Polynomial, bits: usize, bound: u32) -> Result<Vec<u8>> {
    let coeffs = poly.coeffs.iter().map(|&c| c as u32);
    if coeffs.clone().any(|c| c > bound) {
        return Err(Error::EncodingError("Coefficient out of range".to_string()));
    }

    let mut result = Vec::with_capacity(32 * bits);
    pack(&mut result, coeffs, bits);
    Ok(result)
}

/// Decode a polynomial with coefficients in [0, bound]
fn decode_poly(bytes: &[u8], bits: usize, bound: u32) -> Result<Polynomial> {
    let bytes_needed = 32 * bits;
    if bytes.len() < bytes_needed {
        return Err(Error::EncodingError(format!(
            "Not enough bytes for polynomial: have {}, need {}",
            bytes.len(),
            bytes_needed
        )));
    }

    let values = unpack(bytes, bits);
    if values.iter().any(|&v| v > bound) {
        return Err(Error::EncodingError(
            "Decoded coefficient out of range".to_string(),
        ));
    }

    let mut poly = Polynomial::new();
    for (c, &v) in poly.coeffs.iter_mut().zip(values.iter()) {
        *c = v as i32;
    }
    Ok(poly)
}

/// Encode a polynomial with coefficients in [-a, b] using FIPS 204 BitPack.
///
/// BitPack(w, a, b) stores (b - w_i) in bitlen(a+b) bits per coefficient.
fn encode_poly_signed(poly: &Polynomial, a: usize, b: usize) -> Result<Vec<u8>> {
    let bits = bitlen((a + b) as u32);
    // FIPS 204 BitPack stores b - w_i, which lies in [0, a+b] for w in [-a, b].
    let coeffs = poly.coeffs.iter().map(|&c| b as i32 - c);

    // Negative if any coefficient is out of range. Tested once, so that no
    // branch depends on a single secret coefficient.
    let range = coeffs
        .clone()
        .fold(0, |acc, c| acc | c | ((a + b) as i32 - c));
    if declassify(range < 0) {
        return Err(Error::EncodingError(
            "Coefficient out of range for BitPack".to_string(),
        ));
    }

    let mut result = Vec::with_capacity(32 * bits);
    pack(&mut result, coeffs.map(|c| c as u32), bits);
    Ok(result)
}

/// Decode a polynomial with coefficients in [-a, b]
fn decode_poly_signed(bytes: &[u8], a: usize, b: usize) -> Result<Polynomial> {
    let bits = bitlen((a + b) as u32);
    let bytes_needed = 32 * bits;
    if bytes.len() < bytes_needed {
        return Err(Error::EncodingError(format!(
            "Not enough bytes for polynomial: have {}, need {}",
            bytes.len(),
            bytes_needed
        )));
    }

    let mut poly = Polynomial::new();
    // As in `encode_poly_signed`: this decodes s1, s2 and t0.
    let mut range = 0i32;
    for (c, &v) in poly.coeffs.iter_mut().zip(unpack(bytes, bits).iter()) {
        range |= (a + b) as i32 - v as i32;
        // FIPS 204 BitUnpack: w_i = b - (stored value)
        *c = b as i32 - v as i32;
    }

    if declassify(range < 0) {
        return Err(Error::EncodingError(
            "Decoded coefficient out of range".to_string(),
        ));
    }
    Ok(poly)
}

/// Encode a signature
fn encode_signature(
    c_tilde: &[u8],
    z: &[Polynomial],
    h: &[Polynomial],
    parameter_set: ParameterSet,
) -> Result<Vec<u8>> {
    let (_k, l) = parameter_set.dimensions();
    let gamma1 = parameter_set.gamma1();
    let omega = parameter_set.omega();

    let mut signature = Vec::with_capacity(parameter_set.signature_size());

    // Add c_tilde
    signature.extend_from_slice(c_tilde);

    // Encode z
    for i in 0..l {
        let encoded = encode_poly_signed(&z[i], gamma1 - 1, gamma1)?;
        signature.extend_from_slice(&encoded);
    }

    // Encode hint h
    let encoded_hint = encode_hint(h, omega)?;
    signature.extend_from_slice(&encoded_hint);

    Ok(signature)
}

/// Calculate bit length of an integer
fn bitlen(n: u32) -> usize {
    if n == 0 {
        return 0;
    }

    (32 - n.leading_zeros()) as usize
}

#[cfg(test)]
mod sib_tests {
    use super::*;
    use sha3::digest::{ExtendableOutput, Update, XofReader};

    // Inline FIPS 204 Algorithm 29 reference for cross-checking.
    fn ref_sample_in_ball(seed: &[u8], tau: usize) -> [i32; 256] {
        let mut c = [0i32; 256];
        let mut x = sha3::Shake256::default();
        x.update(seed);
        let mut r = x.finalize_xof();
        let mut s8 = [0u8; 8];
        r.read(&mut s8);
        let signs = u64::from_le_bytes(s8);
        for (si, i) in ((256 - tau)..256).enumerate() {
            let j = loop {
                let mut b = [0u8; 1];
                r.read(&mut b);
                if (b[0] as usize) <= i {
                    break b[0] as usize;
                }
            };
            c[i] = c[j];
            c[j] = if (signs >> si) & 1 == 1 { -1 } else { 1 };
        }
        c
    }

    #[test]
    fn sample_in_ball_matches_fips() {
        for (seed_byte, tau) in [(1u8, 39usize), (2, 49), (3, 60), (200, 39)] {
            let seed = [seed_byte; 32];
            let got = sample_in_ball(&seed, tau).unwrap();
            let expected = ref_sample_in_ball(&seed, tau);
            assert_eq!(got.coeffs, expected, "mismatch for tau={tau}");
        }
    }
}

#[cfg(test)]
mod prehash_tests {
    use super::*;

    /// M' = 1 || |ctx| || ctx || DER(OID) || PH(M), with the NIST hashAlgs OIDs
    /// (2.16.840.1.101.3.4.2.x) and FIPS 204 output lengths.
    #[test]
    fn prehash_message_layout() {
        let msg = b"abc";
        let ctx = b"ctx";
        let cases = [
            (HashFunction::SHA3_256, 0x08u8, hash::sha3_256(msg).to_vec()),
            (HashFunction::SHA3_512, 0x0A, hash::sha3_512(msg).to_vec()),
            (HashFunction::SHAKE128, 0x0B, hash::shake128(msg, 32)),
            (HashFunction::SHAKE256, 0x0C, hash::shake256(msg, 64)),
        ];
        for (hf, last_arc, digest) in cases {
            let m = prehash_message(msg, ctx, hf).unwrap();
            let mut expected = vec![1u8, 3];
            expected.extend_from_slice(ctx);
            expected.extend_from_slice(&[
                0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, last_arc,
            ]);
            expected.extend_from_slice(&digest);
            assert_eq!(m, expected, "{hf:?}");
        }
    }

    #[test]
    fn prehash_rejects_long_context() {
        assert!(matches!(
            prehash_message(b"m", &[0u8; 256], HashFunction::SHAKE128),
            Err(Error::ContextTooLong)
        ));
    }
}

#[cfg(test)]
mod decompose_tests {
    use super::*;

    /// The straightforward (variable-time) FIPS 204 Decompose, used only to
    /// check the constant-time version.
    fn decompose_reference(r: i32, alpha: usize) -> (i32, i32) {
        let q: i64 = 8380417;
        let two_alpha = (alpha as i64) * 2;

        // Ensure r is in [0, q-1]
        let r_plus = ((r as i64 % q) + q) % q;

        // Compute centered remainder: r0 = r mod± (2*alpha)
        // Result in (-alpha, alpha] per FIPS 204 Section 2.4
        let mut r0 = r_plus % two_alpha;
        if r0 > alpha as i64 {
            r0 -= two_alpha;
        }

        // FIPS 204 special case: when r - r0 = q - 1, wrap r1 to 0
        if r_plus - r0 == q - 1 {
            return (0, (r0 - 1) as i32);
        }

        let r1 = ((r_plus - r0) / two_alpha) as i32;
        (r1, r0 as i32)
    }

    #[test]
    fn decompose_matches_reference_for_every_input() {
        for gamma2 in [(Q_DSA as usize - 1) / 88, (Q_DSA as usize - 1) / 32] {
            for r in 0..Q_DSA {
                assert_eq!(
                    decompose_coefficient(r, gamma2),
                    decompose_reference(r, gamma2),
                    "r={r} gamma2={gamma2}"
                );
            }
            for r in [-1, -Q_DSA + 1, Q_DSA, 2 * Q_DSA - 1] {
                assert_eq!(
                    decompose_coefficient(r, gamma2),
                    decompose_reference(r, gamma2)
                );
            }
        }
    }

    #[test]
    fn power2round_matches_definition() {
        let d = 13;
        let mut t = Polynomial::new();
        for (j, c) in t.coeffs.iter_mut().enumerate() {
            *c = ((j as i64 * 32_771 + 5) % Q_DSA as i64) as i32;
        }
        t.coeffs[0] = Q_DSA - 1;
        t.coeffs[1] = 4096;
        t.coeffs[2] = 4097;
        let (t1, t0) = power2round(&[t.clone()], d).unwrap();
        for j in 0..256 {
            let r = t.coeffs[j];
            let mut r0 = r & ((1 << d) - 1);
            if r0 > 1 << (d - 1) {
                r0 -= 1 << d;
            }
            assert_eq!(t0[0].coeffs[j], r0);
            assert_eq!(t1[0].coeffs[j], (r - r0) >> d);
        }
    }
}

#[cfg(test)]
mod hint_tests {
    use super::*;

    /// FIPS 204 Algorithm 40 around every multiple of 2γ2, where r0 is 0.
    #[test]
    fn use_hint_matches_definition() {
        for gamma2 in [95_232, 261_888] {
            let m = (Q_DSA - 1) / (2 * gamma2 as i32);
            for centre in 0..m {
                for (offset, hinted) in [(-1, centre - 1), (0, centre - 1), (1, centre + 1)] {
                    let mut r = Polynomial::new();
                    r.coeffs[0] = (centre * 2 * gamma2 as i32 + offset).rem_euclid(Q_DSA);
                    let mut h = Polynomial::new();
                    let w1 = use_hint(&h, &r, gamma2).unwrap().coeffs[0];
                    assert_eq!(w1, centre, "no hint, offset {offset}");
                    h.coeffs[0] = 1;
                    let w1 = use_hint(&h, &r, gamma2).unwrap().coeffs[0];
                    assert_eq!(w1, hinted.rem_euclid(m), "hint, offset {offset}");
                }
            }
        }
    }

    /// A count below the previous one decodes to an empty polynomial unless it
    /// is rejected, which would give the hint a second encoding.
    #[test]
    fn decreasing_counts_are_rejected() {
        let (k, omega) = (4, 80);
        let mut bytes = vec![0u8; omega + k];
        bytes[..2].copy_from_slice(&[3, 9]);
        bytes[omega..].copy_from_slice(&[2, 2, 2, 2]);
        assert!(decode_hint(&bytes, k, omega).is_ok());
        bytes[omega + 1] = 1;
        assert!(decode_hint(&bytes, k, omega).is_err());
    }
}

#[cfg(test)]
mod range_check_tests {
    use super::*;

    /// One coefficient out of range, on either side and in any position, must
    /// be an error rather than a silently wrong encoding.
    #[test]
    fn encoders_reject_out_of_range_coefficients() {
        let with = |i: usize, value: i32| {
            let mut p = Polynomial::new();
            p.coeffs[i] = value;
            p
        };
        for i in [0, 1, 254, 255] {
            for (a, b) in [(2, 2), (4, 4), ((1 << 19) - 1, 1 << 19)] {
                let encode = |value| encode_poly_signed(&with(i, value), a, b);
                assert!(encode(b as i32).is_ok());
                assert!(encode(-(a as i32)).is_ok());
                assert!(encode(b as i32 + 1).is_err(), "{b} + 1 at {i}");
                assert!(encode(-(a as i32) - 1).is_err(), "-{a} - 1 at {i}");
            }
            for (gamma2, limit) in [(95_232, 64), (261_888, 16)] {
                let encode = |value| encode_w1(&[Polynomial::new(), with(i, value)], gamma2);
                assert!(encode(limit - 1).is_ok());
                assert!(encode(limit).is_err());
                assert!(encode(-1).is_err());
            }
        }
        // Several bad coefficients must not cancel out.
        let mut p = Polynomial::new();
        p.coeffs.fill(3);
        assert!(encode_poly_signed(&p, 2, 2).is_err());
        p.coeffs.fill(64);
        assert!(encode_w1(&[p], 95_232).is_err());
    }
}
