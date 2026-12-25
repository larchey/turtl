//! P-256 (secp256r1) ECDH: key generation, SEC 1 public key encoding with
//! full validation, and Diffie–Hellman (SP 800-56A Rev. 3 §5.7.1.2).
//!
//! **Not post-quantum safe on its own.** A quantum computer running Shor's
//! algorithm recovers the secret key from the public key. Use it as the
//! classical half of a hybrid with ML-KEM-768 (TLS 1.3's
//! `SecP256r1MLKEM768`), or where a peer offers nothing else.
//!
//! ```
//! # #[cfg(feature = "ecdh")]
//! # fn main() -> turtl::Result<()> {
//! use turtl::ecdh::p256::{PublicKey, SecretKey};
//! let alice = SecretKey::generate()?;
//! let bob = SecretKey::generate()?;
//! // Each side sends its public key: 65 bytes, uncompressed.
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

/// p = 2^256 − 2^224 + 2^192 + 2^96 − 1.
#[derive(Clone, Copy)]
pub(crate) struct Fp;

impl Modulus<4> for Fp {
    const P: [u64; 4] = [
        0xffff_ffff_ffff_ffff,
        0x0000_0000_ffff_ffff,
        0x0000_0000_0000_0000,
        0xffff_ffff_0000_0001,
    ];
    const P_INV: u64 = 1;
    const R: [u64; 4] = [
        0x0000_0000_0000_0001,
        0xffff_ffff_0000_0000,
        0xffff_ffff_ffff_ffff,
        0x0000_0000_ffff_fffe,
    ];
    const R2: [u64; 4] = [
        0x0000_0000_0000_0003,
        0xffff_fffb_ffff_ffff,
        0xffff_ffff_ffff_fffe,
        0x0000_0004_ffff_fffd,
    ];
    const P_MINUS_2: [u64; 4] = [
        0xffff_ffff_ffff_fffd,
        0x0000_0000_ffff_ffff,
        0x0000_0000_0000_0000,
        0xffff_ffff_0000_0001,
    ];
}

impl SqrtModulus<4> for Fp {
    const SQRT_EXP: [u64; 4] = [
        0x0000_0000_0000_0000,
        0x0000_0000_4000_0000,
        0x4000_0000_0000_0000,
        0x3fff_ffff_c000_0000,
    ];
}

/// The curve y² = x³ − 3x + b over [`Fp`], with prime order n.
#[derive(Clone, Copy)]
pub(crate) struct P256;

impl Curve<4> for P256 {
    type F = Fp;
    const B: [u64; 4] = [
        0xd89c_df62_29c4_bddf,
        0xacf0_05cd_7884_3090,
        0xe5a2_20ab_f721_2ed6,
        0xdc30_061d_0487_4834,
    ];
    const GX: [u64; 4] = [
        0x79e7_30d4_18a9_143c,
        0x75ba_95fc_5fed_b601,
        0x79fb_732b_7762_2510,
        0x1890_5f76_a537_55c6,
    ];
    const GY: [u64; 4] = [
        0xddf2_5357_ce95_560a,
        0x8b4a_b8e4_ba19_e45c,
        0xd2e8_8688_dd21_f325,
        0x8571_ff18_2588_5d85,
    ];
    const ORDER: [u64; 4] = [
        0xf3b9_cac2_fc63_2551,
        0xbce6_faad_a717_9e84,
        0xffff_ffff_ffff_ffff,
        0xffff_ffff_0000_0000,
    ];
}

crate::ecc::nist_ecdh!(P256, 4, 32, "P-256");

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn constants() {
        crate::ecc::field::tests::check_constants::<4, Fp>();
        crate::ecc::field::tests::check_sqrt::<4, Fp>();
    }

    #[test]
    fn field_agrees_with_bigint() {
        crate::ecc::field::tests::check_against_bigint::<4, Fp>();
        crate::ecc::field::tests::check_canonical_encoding::<4, Fp>();
    }

    #[test]
    fn group_law() {
        crate::ecc::point::tests::check_group_law::<4, P256>();
    }
}
