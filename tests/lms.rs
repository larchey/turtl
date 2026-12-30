//! LMS and HSS verification (`turtl::lms`) against outside vectors: see the
//! header of `tests/data/lms.txt` for where each one comes from.

use turtl::lms::{self, LmOtsType, LmsType, PublicKey};

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

struct Vector {
    line: usize,
    hss: bool,
    key: Vec<u8>,
    message: Vec<u8>,
    signature: Vec<u8>,
    valid: bool,
}

fn vectors() -> Vec<Vector> {
    include_str!("data/lms.txt")
        .lines()
        .enumerate()
        .filter(|(_, l)| !l.starts_with('#') && !l.is_empty())
        .map(|(i, l)| {
            let f: Vec<&str> = l.split(' ').collect();
            assert_eq!(f.len(), 5, "line {}", i + 1);
            Vector {
                line: i + 1,
                hss: f[0] == "hss",
                key: unhex(f[1]),
                message: unhex(f[2]),
                signature: unhex(f[3]),
                valid: f[4] == "1",
            }
        })
        .collect()
}

fn load(v: &Vector) -> PublicKey {
    let key = if v.hss {
        PublicKey::new(v.key.clone())
    } else {
        PublicKey::from_lms(v.key.clone())
    };
    key.unwrap_or_else(|e| panic!("line {}: {e:?}", v.line))
}

#[test]
fn outside_vectors() {
    let vectors = vectors();
    for v in &vectors {
        let key = load(v);
        assert_eq!(
            lms::verify(&key, &v.message, &v.signature),
            v.valid,
            "line {}",
            v.line
        );
    }
}

/// Every hash function and both formats are among the vectors, valid and not.
#[test]
fn vectors_cover_every_hash_and_format() {
    let mut seen = std::collections::BTreeSet::new();
    for v in vectors() {
        let key = load(&v);
        seen.insert((
            format!("{:?}", key.lms_type())[..6].to_string(),
            v.hss,
            v.valid,
        ));
    }
    for hash in ["Sha256", "ShakeM"] {
        for hss in [true, false] {
            for valid in [true, false] {
                if hash == "ShakeM" && (!hss || !valid) {
                    // The SHAKE sets' outside vectors are the draft's valid HSS ones.
                    continue;
                }
                assert!(
                    seen.contains(&(hash.into(), hss, valid)),
                    "{hash} {hss} {valid}"
                );
            }
        }
    }
}

/// Changing any part of a valid signature, or its length, fails it. Every
/// valid vector is damaged at a sample of positions, and grown and shrunk.
#[test]
fn damaged_signatures_fail() {
    for v in vectors().iter().filter(|v| v.valid) {
        let key = load(v);
        let len = v.signature.len();
        for at in (0..len).step_by(len / 23 + 1).chain([len - 1]) {
            let mut sig = v.signature.clone();
            sig[at] ^= 0x40;
            assert!(
                !lms::verify(&key, &v.message, &sig),
                "line {} byte {at}",
                v.line
            );
        }
        let mut longer = v.signature.clone();
        longer.push(0);
        assert!(!lms::verify(&key, &v.message, &longer), "line {}", v.line);
        for cut in [1, len / 2, len] {
            let shorter = &v.signature[..len - cut];
            assert!(!lms::verify(&key, &v.message, shorter), "line {}", v.line);
        }
        let mut message = v.message.clone();
        message.push(b'x');
        assert!(
            !lms::verify(&key, &message, &v.signature),
            "line {}",
            v.line
        );
    }
}

fn first_valid(hss: bool) -> Vector {
    vectors()
        .into_iter()
        .find(|v| v.valid && v.hss == hss)
        .unwrap()
}

#[test]
fn key_checks() {
    let v = first_valid(true);
    let key = PublicKey::new(v.key.clone()).unwrap();
    assert_eq!(key.as_bytes(), &v.key[..]);
    assert_eq!(key.levels(), 2);
    assert_eq!(key.lms_type(), LmsType::Sha256M32H5);
    assert_eq!(key.ots_type(), LmOtsType::Sha256N32W8);
    assert_eq!(key.lms_type().height(), 5);
    assert_eq!(key.ots_type().width(), 8);

    // The top LMS key on its own, and the HSS key read as an LMS one.
    let lms_key = PublicKey::from_lms(v.key[4..].to_vec()).unwrap();
    assert_eq!(lms_key.levels(), 1);
    assert!(PublicKey::from_lms(v.key.clone()).is_err());

    let with = |at: usize, value: u32| {
        let mut k = v.key.clone();
        k[at..at + 4].copy_from_slice(&value.to_be_bytes());
        PublicKey::new(k)
    };
    for levels in [0, 9, u32::MAX] {
        assert_eq!(with(0, levels).err(), Some(turtl::Error::InvalidPublicKey));
    }
    assert!(with(0, 8).is_ok());
    for lms_type in [0, 4, 0x19] {
        assert!(with(4, lms_type).is_err(), "{lms_type:#x}");
    }
    for ots_type in [0, 0x11] {
        assert!(with(8, ots_type).is_err(), "{ots_type:#x}");
    }
    // SP 800-208: the one-time signatures use the tree's hash and length.
    assert!(with(8, LmOtsType::ShakeN32W8.code()).is_err());
    assert!(with(8, LmOtsType::Sha256N24W8.code()).is_err());
    assert!(with(8, LmOtsType::Sha256N32W1.code()).is_ok());
    let mut long = v.key.clone();
    long.push(0);
    assert!(PublicKey::new(long).is_err());
    assert!(PublicKey::new(v.key[..v.key.len() - 1].to_vec()).is_err());
    assert!(PublicKey::new(Vec::new()).is_err());
}

#[test]
fn hss_framing() {
    let v = first_valid(true);
    // One level claimed where the key has two, and two where it has one.
    let mut sig = v.signature.clone();
    sig[..4].copy_from_slice(&0u32.to_be_bytes());
    assert!(!lms::verify(&load(&v), &v.message, &sig));
    let mut key = v.key.clone();
    key[..4].copy_from_slice(&1u32.to_be_bytes());
    let one = PublicKey::new(key).unwrap();
    assert!(!lms::verify(&one, &v.message, &v.signature));

    // An LMS signature is not an HSS one, and the other way round.
    let lms = first_valid(false);
    let mut hss_key = 1u32.to_be_bytes().to_vec();
    hss_key.extend_from_slice(&lms.key);
    let hss_key = PublicKey::new(hss_key).unwrap();
    assert!(!lms::verify(&hss_key, &lms.message, &lms.signature));
    let mut framed = 0u32.to_be_bytes().to_vec();
    framed.extend_from_slice(&lms.signature);
    assert!(lms::verify(&hss_key, &lms.message, &framed));
    assert!(!lms::verify(&load(&lms), &lms.message, &framed));
}

/// q past the last leaf.
#[test]
fn leaf_index_out_of_range() {
    let v = first_valid(false);
    let key = load(&v);
    let height = key.lms_type().height();
    let mut sig = v.signature.clone();
    for q in [1u32 << height, u32::MAX] {
        sig[..4].copy_from_slice(&q.to_be_bytes());
        assert!(!lms::verify(&key, &v.message, &sig));
    }
}
