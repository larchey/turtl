//! P-384 (secp384r1) ECDH: key generation, SEC 1 public key encoding with
//! full validation, and Diffie–Hellman (SP 800-56A Rev. 3 §5.7.1.2).
//!
//! **Not post-quantum safe on its own.** A quantum computer running Shor's
//! algorithm recovers the secret key from the public key. Use it as the
//! classical half of a hybrid with ML-KEM-1024 (TLS 1.3's
//! `SecP384r1MLKEM1024`), or where a peer offers nothing else.
//!
//! ```
//! # #[cfg(feature = "ecdh")]
//! # fn main() -> turtl::Result<()> {
//! use turtl::ecdh::p384::{PublicKey, SecretKey};
//! let alice = SecretKey::generate()?;
//! let bob = SecretKey::generate()?;
//! // Each side sends its public key: 97 bytes, uncompressed.
//! let from_alice = alice.public_key().to_uncompressed();
//! let from_bob = bob.public_key().to_uncompressed();
//! // Each side validates the other's key while parsing it.
//! let alice_secret = alice.diffie_hellman(&PublicKey::from_sec1_bytes(&from_bob)?)?;
//! let bob_secret = bob.diffie_hellman(&PublicKey::from_sec1_bytes(&from_alice)?)?;
//! assert_eq!(alice_secret, bob_secret);
//! # Ok(())
//! # }
//! # #[cfg(not(feature = "ecdh"))]
//! # fn main() {}
//! ```
//!
//! # Security notes
//!
//! - Constant-time: branch-free Montgomery arithmetic, the complete
//!   Renes–Costello–Batina formulas, and a fixed 4-bit window whose table
//!   entries are read under masks. Valgrind checks this in CI.
//! - A public key is fully validated when parsed, so invalid-curve and
//!   small-subgroup points are refused.
//! - Secret keys and shared secrets are wiped on drop.

use crate::ecc::field::{Modulus, SqrtModulus};

/// p = 2^384 − 2^128 − 2^96 + 2^32 − 1.
#[derive(Clone, Copy)]
pub(crate) struct Fp;

impl Modulus<6> for Fp {
    const P: [u64; 6] = [
        0x0000_0000_ffff_ffff,
        0xffff_ffff_0000_0000,
        0xffff_ffff_ffff_fffe,
        0xffff_ffff_ffff_ffff,
        0xffff_ffff_ffff_ffff,
        0xffff_ffff_ffff_ffff,
    ];
    const P_INV: u64 = 0x0000_0001_0000_0001;
    const R: [u64; 6] = [
        0xffff_ffff_0000_0001,
        0x0000_0000_ffff_ffff,
        0x0000_0000_0000_0001,
        0,
        0,
        0,
    ];
    const R2: [u64; 6] = [
        0xffff_fffe_0000_0001,
        0x0000_0002_0000_0000,
        0xffff_fffe_0000_0000,
        0x0000_0002_0000_0000,
        0x0000_0000_0000_0001,
        0x0000_0000_0000_0000,
    ];
    const P_MINUS_2: [u64; 6] = [
        0x0000_0000_ffff_fffd,
        0xffff_ffff_0000_0000,
        0xffff_ffff_ffff_fffe,
        0xffff_ffff_ffff_ffff,
        0xffff_ffff_ffff_ffff,
        0xffff_ffff_ffff_ffff,
    ];
}

impl SqrtModulus<6> for Fp {
    const SQRT_EXP: [u64; 6] = [
        0x0000_0000_4000_0000,
        0xbfff_ffff_c000_0000,
        0xffff_ffff_ffff_ffff,
        0xffff_ffff_ffff_ffff,
        0xffff_ffff_ffff_ffff,
        0x3fff_ffff_ffff_ffff,
    ];
}

/// The curve y² = x³ − 3x + b over [`Fp`], with prime order n.
#[derive(Clone, Copy)]
pub(crate) struct P384;

impl Curve<6> for P384 {
    type F = Fp;
    const B: [u64; 6] = [
        0x0811_8871_9d41_2dcc,
        0xf729_add8_7a4c_32ec,
        0x77f2_209b_1920_022e,
        0xe337_4bee_9493_8ae2,
        0xb62b_21f4_1f02_2094,
        0xcd08_114b_604f_bff9,
    ];
    const GX: [u64; 6] = [
        0x3dd0_7566_49c0_b528,
        0x20e3_78e2_a0d6_ce38,
        0x879c_3afc_541b_4d6e,
        0x6454_8684_59a3_0eff,
        0x812f_f723_614e_de2b,
        0x4d3a_adc2_299e_1513,
    ];
    const GY: [u64; 6] = [
        0x2304_3dad_4b03_a4fe,
        0xa1bf_a8bf_7bb4_a9ac,
        0x8bad_e756_2e83_b050,
        0xc6c3_5219_68f4_ffd9,
        0xdd80_0226_3969_a840,
        0x2b78_abc2_5a15_c5e9,
    ];
    const ORDER: [u64; 6] = [
        0xecec_196a_ccc5_2973,
        0x581a_0db2_48b0_a77a,
        0xc763_4d81_f437_2ddf,
        0xffff_ffff_ffff_ffff,
        0xffff_ffff_ffff_ffff,
        0xffff_ffff_ffff_ffff,
    ];
}

crate::ecc::nist_ecdh!(P384, 6, 48, "P-384");

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn constants() {
        crate::ecc::field::tests::check_constants::<6, Fp>();
        crate::ecc::field::tests::check_sqrt::<6, Fp>();
    }

    #[test]
    fn field_agrees_with_bigint() {
        crate::ecc::field::tests::check_against_bigint::<6, Fp>();
        crate::ecc::field::tests::check_canonical_encoding::<6, Fp>();
    }

    #[test]
    fn group_law() {
        crate::ecc::point::tests::check_group_law::<6, P384>();
    }
}
