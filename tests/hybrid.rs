//! The RFC 10024 hybrids against independent implementations, in both
//! roles: ML-KEM from `fips203`, X25519 from `x25519-dalek` and P-256 and
//! P-384 from RustCrypto. The wire layout is written out here from the RFC
//! (§4), separately from turtl's code. Then every check the RFC requires.

use fips203::traits::{Decaps as _, Encaps as _, KeyGen as _, SerDes as _};
use rand::rngs::ChaCha20Rng;
use rand::{RngExt, SeedableRng};
use turtl::hybrid::{self, decapsulate, encapsulate, Ciphertext, Group, KeyPair, PublicKey};
use turtl::Error;

/// The classical half of a group, from the independent implementations.
#[derive(Clone, Copy)]
enum Classical {
    X25519,
    P256,
    P384,
}

impl Classical {
    fn share_len(self) -> usize {
        match self {
            Classical::X25519 => 32,
            Classical::P256 => 65,
            Classical::P384 => 97,
        }
    }

    /// A secret and its public share.
    fn keygen(self, rng: &mut ChaCha20Rng) -> (Vec<u8>, Vec<u8>) {
        use rustcrypto_p256::elliptic_curve::sec1::ToSec1Point as _;
        match self {
            Classical::X25519 => {
                let k: [u8; 32] = rng.random();
                let share = x25519_dalek::x25519(k, x25519_dalek::X25519_BASEPOINT_BYTES);
                (k.to_vec(), share.to_vec())
            }
            Classical::P256 => loop {
                let k: [u8; 32] = rng.random();
                if let Ok(sk) = rustcrypto_p256::SecretKey::from_slice(&k) {
                    let share = sk.public_key().to_sec1_point(false).as_bytes().to_vec();
                    break (k.to_vec(), share);
                }
            },
            Classical::P384 => loop {
                let k: [u8; 48] = rng.random();
                if let Ok(sk) = rustcrypto_p384::SecretKey::from_slice(&k) {
                    let share = sk.public_key().to_sec1_point(false).as_bytes().to_vec();
                    break (k.to_vec(), share);
                }
            },
        }
    }

    /// The ECDH secret, or `None` where TLS must abort.
    fn agree(self, secret: &[u8], peer: &[u8]) -> Option<Vec<u8>> {
        match self {
            Classical::X25519 => {
                let out =
                    x25519_dalek::x25519(secret.try_into().unwrap(), peer.try_into().unwrap());
                (out != [0; 32]).then(|| out.to_vec())
            }
            Classical::P256 => {
                use rustcrypto_p256 as rc;
                let sk = rc::SecretKey::from_slice(secret).unwrap();
                let pk = rc::PublicKey::from_sec1_bytes(peer).ok()?;
                let ss = rc::ecdh::diffie_hellman(sk.to_nonzero_scalar(), pk.as_affine());
                Some(ss.raw_secret_bytes().to_vec())
            }
            Classical::P384 => {
                use rustcrypto_p384 as rc;
                let sk = rc::SecretKey::from_slice(secret).unwrap();
                let pk = rc::PublicKey::from_sec1_bytes(peer).ok()?;
                let ss = rc::ecdh::diffie_hellman(sk.to_nonzero_scalar(), pk.as_affine());
                Some(ss.raw_secret_bytes().to_vec())
            }
        }
    }
}

/// RFC 10024 §4: X25519MLKEM768 puts ML-KEM first, the NIST groups put the
/// curve first; the shares and the secret follow the same order.
fn join(group: Group, ecdh: &[u8], ml_kem: &[u8]) -> Vec<u8> {
    match group {
        Group::X25519MlKem768 => [ml_kem, ecdh].concat(),
        _ => [ecdh, ml_kem].concat(),
    }
}

fn split(group: Group, bytes: &[u8], ecdh_len: usize) -> (&[u8], &[u8]) {
    match group {
        Group::X25519MlKem768 => {
            let (ml_kem, ecdh) = bytes.split_at(bytes.len() - ecdh_len);
            (ecdh, ml_kem)
        }
        _ => bytes.split_at(ecdh_len),
    }
}

macro_rules! interop {
    ($name:ident, $group:expr, $classical:expr, $refmod:path, $ek:literal, $ct:literal, $sizes:expr) => {
        mod $name {
            use super::*;
            use $refmod as r;

            const GROUP: Group = $group;
            const CLASSICAL: Classical = $classical;

            #[test]
            fn sizes() {
                let (pk, ct, ss) = $sizes;
                assert_eq!(GROUP.public_key_size(), pk);
                assert_eq!(GROUP.ciphertext_size(), ct);
                assert_eq!(GROUP.shared_secret_size(), ss);
                assert_eq!(pk, CLASSICAL.share_len() + $ek);
                assert_eq!(ct, CLASSICAL.share_len() + $ct);
            }

            /// A turtl client against an independent server.
            #[test]
            fn turtl_client_reference_server() {
                let mut rng = ChaCha20Rng::seed_from_u64(GROUP.code_point().into());
                for _ in 0..8 {
                    let client = KeyPair::generate_with_rng(GROUP, &mut rng).unwrap();
                    let share = client.public_key().as_bytes().to_vec();
                    assert_eq!(share.len(), GROUP.public_key_size());
                    let (client_ecdh, client_ek) = split(GROUP, &share, CLASSICAL.share_len());

                    let ek = r::EncapsKey::try_from_bytes(client_ek.try_into().unwrap())
                        .expect("fips203 refused turtl's encapsulation key");
                    let (ml_kem_ss, ml_kem_ct) = ek.try_encaps().unwrap();
                    let (secret, server_ecdh) = CLASSICAL.keygen(&mut rng);
                    let ecdh_ss = CLASSICAL.agree(&secret, client_ecdh).unwrap();

                    let server_share = join(GROUP, &server_ecdh, &ml_kem_ct.into_bytes());
                    let expected = join(GROUP, &ecdh_ss, &ml_kem_ss.into_bytes());
                    let ct = Ciphertext::new(server_share, GROUP).unwrap();
                    let got = decapsulate(&client.private_key(), &ct).unwrap();
                    assert_eq!(got.as_bytes(), expected.as_slice());
                    assert_eq!(got.as_bytes().len(), GROUP.shared_secret_size());
                }
            }

            /// An independent client against a turtl server.
            #[test]
            fn reference_client_turtl_server() {
                let mut rng = ChaCha20Rng::seed_from_u64(u64::from(GROUP.code_point()) + 1);
                for _ in 0..8 {
                    let (ek, dk) = r::KG::try_keygen().unwrap();
                    let (secret, client_ecdh) = CLASSICAL.keygen(&mut rng);
                    let share = join(GROUP, &client_ecdh, &ek.into_bytes());

                    let public = PublicKey::new(share, GROUP).unwrap();
                    let (ct, server_secret) =
                        hybrid::encapsulate_with_rng(&public, &mut rng).unwrap();
                    assert_eq!(ct.as_bytes().len(), GROUP.ciphertext_size());
                    let (server_ecdh, ml_kem_ct) =
                        split(GROUP, ct.as_bytes(), CLASSICAL.share_len());

                    let ml_kem_ct =
                        r::CipherText::try_from_bytes(ml_kem_ct.try_into().unwrap()).unwrap();
                    let ml_kem_ss = dk.try_decaps(&ml_kem_ct).unwrap();
                    let ecdh_ss = CLASSICAL.agree(&secret, server_ecdh).unwrap();
                    let expected = join(GROUP, &ecdh_ss, &ml_kem_ss.into_bytes());
                    assert_eq!(server_secret.as_bytes(), expected.as_slice());
                }
            }

            /// turtl on both sides, with the system generator.
            #[test]
            fn round_trip() {
                let client = KeyPair::generate(GROUP).unwrap();
                let public =
                    PublicKey::new(client.public_key().as_bytes().to_vec(), GROUP).unwrap();
                assert_eq!(public, client.public_key());
                assert_eq!(public.group(), GROUP);
                let (ct, server) = encapsulate(&public).unwrap();
                let ct = Ciphertext::new(ct.as_bytes().to_vec(), GROUP).unwrap();
                assert_eq!(ct.group(), GROUP);
                let ours = decapsulate(&client.private_key(), &ct).unwrap();
                assert_eq!(ours, server);
                assert_eq!(client.private_key().group(), GROUP);
            }

            /// Lengths are exact, and a tampered ML-KEM ciphertext gives an
            /// unrelated secret (implicit rejection), not an error.
            #[test]
            fn lengths_and_implicit_rejection() {
                let client = KeyPair::generate(GROUP).unwrap();
                let pk = client.public_key().as_bytes().to_vec();
                for len in [0, pk.len() - 1, pk.len() + 1] {
                    let mut bytes = pk.clone();
                    bytes.resize(len, 0);
                    assert_eq!(
                        PublicKey::new(bytes, GROUP).unwrap_err(),
                        Error::InvalidPublicKey
                    );
                }
                let (ct, good) = encapsulate(&client.public_key()).unwrap();
                let bytes = ct.as_bytes().to_vec();
                for len in [0, bytes.len() - 1, bytes.len() + 1] {
                    let mut short = bytes.clone();
                    short.resize(len, 0);
                    assert_eq!(
                        Ciphertext::new(short, GROUP).unwrap_err(),
                        Error::InvalidCiphertext
                    );
                }
                let mut tampered = bytes.clone();
                let ml_kem_at = match GROUP {
                    Group::X25519MlKem768 => 0,
                    _ => CLASSICAL.share_len(),
                };
                tampered[ml_kem_at + 5] ^= 1;
                let other = decapsulate(
                    &client.private_key(),
                    &Ciphertext::new(tampered, GROUP).unwrap(),
                )
                .unwrap();
                assert_ne!(other, good);
            }

            /// An ML-KEM encapsulation key with a coefficient of q or more
            /// fails the FIPS 203 §7.2 check.
            #[test]
            fn bad_ml_kem_key() {
                let pk = KeyPair::generate(GROUP)
                    .unwrap()
                    .public_key()
                    .as_bytes()
                    .to_vec();
                let ek_at = match GROUP {
                    Group::X25519MlKem768 => 0,
                    _ => CLASSICAL.share_len(),
                };
                let mut bad = pk.clone();
                // The first coefficient (12 bits, little-endian) becomes 0xfff.
                bad[ek_at] = 0xff;
                bad[ek_at + 1] |= 0x0f;
                assert_eq!(
                    PublicKey::new(bad, GROUP).unwrap_err(),
                    Error::InvalidPublicKey
                );
            }
        }
    };
}

interop!(
    x25519_mlkem768,
    Group::X25519MlKem768,
    Classical::X25519,
    fips203::ml_kem_768,
    1184,
    1088,
    (1216, 1120, 64)
);
interop!(
    secp256r1_mlkem768,
    Group::SecP256r1MlKem768,
    Classical::P256,
    fips203::ml_kem_768,
    1184,
    1088,
    (1249, 1153, 64)
);
interop!(
    secp384r1_mlkem1024,
    Group::SecP384r1MlKem1024,
    Classical::P384,
    fips203::ml_kem_1024,
    1568,
    1568,
    (1665, 1665, 80)
);

#[test]
fn code_points() {
    // The TLS Supported Groups registry.
    assert_eq!(Group::SecP256r1MlKem768.code_point(), 4587);
    assert_eq!(Group::X25519MlKem768.code_point(), 4588);
    assert_eq!(Group::SecP384r1MlKem1024.code_point(), 4589);
}

/// The X25519 points of small order, which give an all-zero result.
const SMALL_ORDER: [[u8; 32]; 3] = [
    [0; 32],
    {
        let mut u = [0; 32];
        u[0] = 1;
        u
    },
    [
        0xe0, 0xeb, 0x7a, 0x7c, 0x3b, 0x41, 0xb8, 0xae, 0x16, 0x56, 0xe3, 0xfa, 0xf1, 0x9f, 0xc4,
        0x6a, 0xda, 0x09, 0x8d, 0xeb, 0x9c, 0x32, 0xb1, 0xfd, 0x86, 0x62, 0x05, 0x16, 0x5f, 0x49,
        0xb8, 0x00,
    ],
];

/// RFC 10024 §4.3: both sides refuse an all-zero X25519 result.
#[test]
fn x25519_all_zero_is_refused() {
    let group = Group::X25519MlKem768;
    let client = KeyPair::generate(group).unwrap();
    let pk = client.public_key().as_bytes().to_vec();
    let (ct, _) = encapsulate(&client.public_key()).unwrap();
    for point in SMALL_ORDER {
        // A client share with a small-order point: parsed (every 32 bytes
        // is an X25519 key), then refused by the server.
        let mut bad = pk.clone();
        bad[1184..].copy_from_slice(&point);
        let public = PublicKey::new(bad, group).unwrap();
        assert_eq!(encapsulate(&public).unwrap_err(), Error::InvalidPublicKey);
        // A server share with one: refused by the client.
        let mut bad = ct.as_bytes().to_vec();
        bad[1088..].copy_from_slice(&point);
        let bad = Ciphertext::new(bad, group).unwrap();
        assert_eq!(
            decapsulate(&client.private_key(), &bad).unwrap_err(),
            Error::InvalidCiphertext
        );
    }
}

/// RFC 10024 §4.2 and RFC 8446 §4.2.8.2: P-256 and P-384 points must be
/// uncompressed and valid, in either share.
#[test]
fn nist_points_are_validated() {
    for (group, len) in [
        (Group::SecP256r1MlKem768, 65),
        (Group::SecP384r1MlKem1024, 97),
    ] {
        let client = KeyPair::generate(group).unwrap();
        let pk = client.public_key().as_bytes().to_vec();
        let (ct, _) = encapsulate(&client.public_key()).unwrap();
        let ct = ct.as_bytes().to_vec();
        let cases: [fn(&mut [u8]); 9] = [
            // The compressed and hybrid prefixes, with an uncompressed body.
            |p| p[0] = 0x02,
            |p| p[0] = 0x03,
            |p| p[0] = 0x06,
            |p| p[0] = 0x00,
            // Off the curve.
            |p| p[p.len() - 1] ^= 1,
            |p| p[1] ^= 0x80,
            // All zeros: not a point.
            |p| p.fill(0),
            // A coordinate of p or more.
            |p| p[1..].fill(0xff),
            // The point at infinity encoded as 0x04 then zeros.
            |p| {
                p.fill(0);
                p[0] = 0x04;
            },
        ];
        for edit in &cases {
            let mut bad = pk.clone();
            edit(&mut bad[..len]);
            assert_eq!(
                PublicKey::new(bad, group).unwrap_err(),
                Error::InvalidPublicKey
            );
            let mut bad = ct.clone();
            edit(&mut bad[..len]);
            let bad = Ciphertext::new(bad, group).unwrap();
            assert_eq!(
                decapsulate(&client.private_key(), &bad).unwrap_err(),
                Error::InvalidCiphertext
            );
        }
    }
}

#[test]
fn groups_must_match() {
    let a = KeyPair::generate(Group::X25519MlKem768).unwrap();
    let b = KeyPair::generate(Group::SecP256r1MlKem768).unwrap();
    let (ct, _) = encapsulate(&b.public_key()).unwrap();
    assert_eq!(
        decapsulate(&a.private_key(), &ct).unwrap_err(),
        Error::InvalidParameterSet
    );
    // A share of one group is not a share of another.
    assert!(PublicKey::new(a.public_key().as_bytes().to_vec(), Group::SecP256r1MlKem768).is_err());
}

#[test]
fn secrets_are_redacted() {
    let client = KeyPair::generate(Group::SecP384r1MlKem1024).unwrap();
    let (_, secret) = encapsulate(&client.public_key()).unwrap();
    for text in [
        format!("{:?}", client.private_key()),
        format!("{client:?}"),
        format!("{secret:?}"),
    ] {
        assert!(text.contains("REDACTED"), "{text}");
    }
    let hex: String = secret.as_bytes()[..4]
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    assert!(!format!("{client:?}{secret:?}").contains(&hex));
}

/// A generator that fails: generation and encapsulation report it.
#[test]
fn failing_generator() {
    struct Failing;
    impl rand::TryRng for Failing {
        type Error = std::io::Error;
        fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
            Err(std::io::Error::other("no entropy"))
        }
        fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
            Err(std::io::Error::other("no entropy"))
        }
        fn try_fill_bytes(&mut self, _: &mut [u8]) -> Result<(), Self::Error> {
            Err(std::io::Error::other("no entropy"))
        }
    }
    impl rand::TryCryptoRng for Failing {}
    let client = KeyPair::generate(Group::X25519MlKem768).unwrap();
    for group in [
        Group::X25519MlKem768,
        Group::SecP256r1MlKem768,
        Group::SecP384r1MlKem1024,
    ] {
        assert_eq!(
            KeyPair::generate_with_rng(group, &mut Failing).unwrap_err(),
            Error::RandomnessError
        );
    }
    assert_eq!(
        hybrid::encapsulate_with_rng(&client.public_key(), &mut Failing).unwrap_err(),
        Error::RandomnessError
    );
}
