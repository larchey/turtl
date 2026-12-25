//! NIST CAVP vectors for turtl's own SHA-2, SHA-3 and SHAKE: every
//! short-message, Monte Carlo and variable-output test of the byte-oriented
//! sets, for each hash turtl implements, kept in `tests/data/cavp`.
//!
//! The files are the unmodified `.rsp` files from NIST's
//! `shabytetestvectors.zip`, `sha-3bytetestvectors.zip` and
//! `shakebytetestvectors.zip` (https://csrc.nist.gov/projects/
//! cryptographic-algorithm-validation-program/secure-hashing). The long-message
//! files are too large to keep here, so `long_messages` is ignored by default
//! and CI downloads them at pinned hashes. To run it locally, unpack the three
//! zips into one directory and run:
//!
//! ```text
//! TURTL_CAVP_DIR=<that directory> \
//!     cargo test --release --test hash_vectors -- --ignored --nocapture
//! ```

use std::path::{Path, PathBuf};
use turtl::common::keccak::{Sha3, Sha3_256, Sha3_384, Sha3_512, Shake128, Shake256, Sponge};
use turtl::common::sha2::{Hash, Sha256, Sha384, Sha512, Sha512_256};

/// One test case: the `key = value` lines from one record, in order.
type Record = Vec<(String, String)>;

/// The records of a `.rsp` file. A record ends at its last line, `MD` or
/// `Output`; the `[...]` header lines and the lines before the first `COUNT`
/// or `Len` (such as a Monte Carlo `Seed`) are returned with `header`.
fn parse(path: &Path) -> (Record, Vec<Record>) {
    let text = std::fs::read_to_string(path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    let (mut header, mut records, mut current) = (Record::new(), Vec::new(), Record::new());
    for line in text.lines().map(str::trim) {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some(inner) = line.strip_prefix('[').and_then(|l| l.strip_suffix(']')) {
            if let Some((k, v)) = inner.split_once('=') {
                header.push((k.trim().to_string(), v.trim().to_string()));
            }
            continue;
        }
        let (k, v) = line.split_once('=').expect("key = value");
        let (k, v) = (k.trim().to_string(), v.trim().to_string());
        let last = k == "MD" || k == "Output";
        if records.is_empty() && current.is_empty() && k != "COUNT" && k != "Len" {
            header.push((k, v));
            continue;
        }
        current.push((k, v));
        if last {
            records.push(std::mem::take(&mut current));
        }
    }
    assert!(current.is_empty(), "{}: unfinished record", path.display());
    assert!(!records.is_empty(), "{}: no records", path.display());
    (header, records)
}

fn get<'a>(record: &'a Record, key: &str) -> &'a str {
    record
        .iter()
        .find(|(k, _)| k == key)
        .map(|(_, v)| v.as_str())
        .unwrap_or_else(|| panic!("no {key}"))
}

fn bytes(record: &Record, key: &str) -> Vec<u8> {
    hex::decode(get(record, key)).unwrap()
}

fn number(record: &Record, key: &str) -> usize {
    get(record, key).parse().unwrap()
}

/// `Msg` as many bytes as `Len` says: the empty message is written `00`.
fn message(record: &Record) -> Vec<u8> {
    let mut msg = bytes(record, "Msg");
    let len = number(record, "Len");
    assert_eq!(len % 8, 0, "byte-oriented vectors only");
    msg.truncate(len / 8);
    msg
}

fn data(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/data/cavp")
        .join(name)
}

/// A fixed-output hash, through whichever interface it has.
trait Fixed {
    fn hash(parts: &[&[u8]]) -> Vec<u8>;
}

struct Sha2<H>(H);
impl<H: Hash> Fixed for Sha2<H> {
    fn hash(parts: &[&[u8]]) -> Vec<u8> {
        turtl::common::sha2::digest::<H>(parts)
    }
}

impl<const RATE: usize, const OUT: usize> Fixed for Sha3<RATE, OUT> {
    fn hash(parts: &[&[u8]]) -> Vec<u8> {
        let mut h = Self::new();
        parts.iter().for_each(|p| h.update(p));
        h.finalize().to_vec()
    }
}

/// Feed the message whole and in uneven pieces, so that buffering is covered.
fn check_fixed<F: Fixed>(msg: &[u8], expected: &[u8], what: &str) {
    assert_eq!(F::hash(&[msg]), expected, "{what}");
    let pieces: Vec<&[u8]> = msg.chunks(7).collect();
    assert_eq!(F::hash(&pieces), expected, "{what}, in pieces");
}

fn short_messages<F: Fixed>(file: &str) -> usize {
    let (_, records) = parse(&data(file));
    for r in &records {
        check_fixed::<F>(
            &message(r),
            &bytes(r, "MD"),
            &format!("{file} Len {}", get(r, "Len")),
        );
    }
    records.len()
}

/// SHAVS §6.4: each digest is of the three before it.
fn sha2_monte<F: Fixed>(file: &str) -> usize {
    let (header, records) = parse(&data(file));
    let mut seed = hex::decode(get(&header, "Seed")).unwrap();
    for r in &records {
        let (mut a, mut b, mut c) = (seed.clone(), seed.clone(), seed.clone());
        for _ in 0..1000 {
            let next = F::hash(&[&a, &b, &c]);
            (a, b, c) = (b, c, next);
        }
        assert_eq!(c, bytes(r, "MD"), "{file} COUNT {}", get(r, "COUNT"));
        seed = c;
    }
    records.len()
}

/// SHA3VS §6.2.3: each digest is of the one before it.
fn sha3_monte<F: Fixed>(file: &str) -> usize {
    let (header, records) = parse(&data(file));
    let mut md = hex::decode(get(&header, "Seed")).unwrap();
    for r in &records {
        for _ in 0..1000 {
            md = F::hash(&[&md]);
        }
        assert_eq!(md, bytes(r, "MD"), "{file} COUNT {}", get(r, "COUNT"));
    }
    records.len()
}

fn shake<const RATE: usize>(new: fn() -> Sponge<RATE>, parts: &[&[u8]], len: usize) -> Vec<u8> {
    let mut x = new();
    parts.iter().for_each(|p| x.absorb(p));
    let mut out = vec![0; len];
    x.squeeze(&mut out);
    out
}

/// Short messages and variable outputs: also squeeze in pieces.
fn shake_cases<const RATE: usize>(new: fn() -> Sponge<RATE>, file: &str) -> usize {
    let (header, records) = parse(&data(file));
    for r in &records {
        let out_bits = record_or_header(r, &header, "Outputlen");
        assert_eq!(out_bits % 8, 0, "byte-oriented vectors only");
        let msg = if r.iter().any(|(k, _)| k == "Len") {
            message(r)
        } else {
            bytes(r, "Msg")
        };
        let expected = bytes(r, "Output");
        let what = format!("{file} {r:?}");
        assert_eq!(shake(new, &[&msg], out_bits / 8), expected, "{what}");
        let mut x = new();
        msg.chunks(5).for_each(|p| x.absorb(p));
        let mut out = vec![0; expected.len()];
        out.chunks_mut(11).for_each(|p| x.squeeze(p));
        assert_eq!(out, expected, "{what}, in pieces");
    }
    records.len()
}

fn record_or_header(r: &Record, header: &Record, key: &str) -> usize {
    r.iter()
        .chain(header)
        .find(|(k, _)| k == key)
        .map(|(_, v)| v.parse().unwrap())
        .unwrap_or_else(|| panic!("no {key}"))
}

/// SHA3VS §6.3.3: each output's first 16 bytes are the next message, and its
/// last two bytes choose the next output length.
fn shake_monte<const RATE: usize>(new: fn() -> Sponge<RATE>, file: &str) -> usize {
    let (header, records) = parse(&data(file));
    let min = number(&header, "Minimum Output Length (bits)") / 8;
    let max = number(&header, "Maximum Output Length (bits)") / 8;
    let mut output = hex::decode(get(&header, "Msg")).unwrap();
    let mut len = max;
    for r in &records {
        for _ in 0..1000 {
            let mut msg = [0u8; 16];
            let n = output.len().min(16);
            msg[..n].copy_from_slice(&output[..n]);
            output = shake(new, &[&msg], len);
            let tail = u16::from_be_bytes([output[len - 2], output[len - 1]]) as usize;
            len = min + tail % (max - min + 1);
        }
        let what = format!("{file} COUNT {}", get(r, "COUNT"));
        assert_eq!(output, bytes(r, "Output"), "{what}");
        assert_eq!(output.len() * 8, number(r, "Outputlen"), "{what}");
    }
    records.len()
}

#[test]
fn sha2_short_messages() {
    let n = short_messages::<Sha2<Sha256>>("SHA256ShortMsg.rsp")
        + short_messages::<Sha2<Sha384>>("SHA384ShortMsg.rsp")
        + short_messages::<Sha2<Sha512>>("SHA512ShortMsg.rsp")
        + short_messages::<Sha2<Sha512_256>>("SHA512_256ShortMsg.rsp");
    assert_eq!(n, 65 + 129 + 129 + 129);
}

#[test]
fn sha2_monte_carlo() {
    let n = sha2_monte::<Sha2<Sha256>>("SHA256Monte.rsp")
        + sha2_monte::<Sha2<Sha384>>("SHA384Monte.rsp")
        + sha2_monte::<Sha2<Sha512>>("SHA512Monte.rsp")
        + sha2_monte::<Sha2<Sha512_256>>("SHA512_256Monte.rsp");
    assert_eq!(n, 400);
}

#[test]
fn sha3_short_messages() {
    let n = short_messages::<Sha3_256>("SHA3_256ShortMsg.rsp")
        + short_messages::<Sha3_384>("SHA3_384ShortMsg.rsp")
        + short_messages::<Sha3_512>("SHA3_512ShortMsg.rsp");
    assert_eq!(n, 137 + 105 + 73);
}

#[test]
fn sha3_monte_carlo() {
    let n = sha3_monte::<Sha3_256>("SHA3_256Monte.rsp")
        + sha3_monte::<Sha3_384>("SHA3_384Monte.rsp")
        + sha3_monte::<Sha3_512>("SHA3_512Monte.rsp");
    assert_eq!(n, 300);
}

#[test]
fn shake_short_messages() {
    let n = shake_cases(Shake128::shake128, "SHAKE128ShortMsg.rsp")
        + shake_cases(Shake256::shake256, "SHAKE256ShortMsg.rsp");
    assert_eq!(n, 337 + 273);
}

#[test]
fn shake_variable_output() {
    let n = shake_cases(Shake128::shake128, "SHAKE128VariableOut.rsp")
        + shake_cases(Shake256::shake256, "SHAKE256VariableOut.rsp");
    assert_eq!(n, 1126 + 1246);
}

#[test]
fn shake_monte_carlo() {
    let n = shake_monte(Shake128::shake128, "SHAKE128Monte.rsp")
        + shake_monte(Shake256::shake256, "SHAKE256Monte.rsp");
    assert_eq!(n, 200);
}

/// The long-message files: messages of thousands of bytes, through every
/// block boundary.
#[test]
#[ignore = "needs TURTL_CAVP_DIR; CI runs it"]
fn long_messages() {
    let dir = PathBuf::from(
        std::env::var_os("TURTL_CAVP_DIR").expect("set TURTL_CAVP_DIR to the unpacked zips"),
    );
    let find = |name: &str| {
        let hits: Vec<PathBuf> = walk(&dir)
            .into_iter()
            .filter(|p| p.file_name().is_some_and(|f| f == name))
            .collect();
        assert_eq!(hits.len(), 1, "{name} in {}", dir.display());
        hits.into_iter().next().unwrap()
    };
    let mut n = 0;
    type Check = fn(&[u8], &[u8], &str);
    let fixed: [(&str, Check); 7] = [
        ("SHA256LongMsg.rsp", check_fixed::<Sha2<Sha256>>),
        ("SHA384LongMsg.rsp", check_fixed::<Sha2<Sha384>>),
        ("SHA512LongMsg.rsp", check_fixed::<Sha2<Sha512>>),
        ("SHA512_256LongMsg.rsp", check_fixed::<Sha2<Sha512_256>>),
        ("SHA3_256LongMsg.rsp", check_fixed::<Sha3_256>),
        ("SHA3_384LongMsg.rsp", check_fixed::<Sha3_384>),
        ("SHA3_512LongMsg.rsp", check_fixed::<Sha3_512>),
    ];
    for (name, check) in fixed {
        let (_, records) = parse(&find(name));
        for r in &records {
            check(
                &message(r),
                &bytes(r, "MD"),
                &format!("{name} Len {}", get(r, "Len")),
            );
        }
        n += records.len();
    }
    for (name, rate) in [("SHAKE128LongMsg.rsp", 168), ("SHAKE256LongMsg.rsp", 136)] {
        let (header, records) = parse(&find(name));
        let out = number(&header, "Outputlen") / 8;
        for r in &records {
            let msg = message(r);
            let got = if rate == 168 {
                shake(Shake128::shake128, &[&msg], out)
            } else {
                shake(Shake256::shake256, &[&msg], out)
            };
            assert_eq!(got, bytes(r, "Output"), "{name} Len {}", get(r, "Len"));
        }
        n += records.len();
    }
    println!("{n} long-message vectors");
    assert!(n > 0);
}

fn walk(dir: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            out.extend(walk(&path));
        } else {
            out.push(path);
        }
    }
    out
}

/// Differential tests against the RustCrypto `sha2` and `sha3` crates
/// (dev-dependencies only): every length across several blocks, fed in
/// pieces of every awkward size.
mod differential {
    use super::*;
    use sha2::Digest as _;
    use sha3::digest::{ExtendableOutput, XofReader};

    fn input(len: usize) -> Vec<u8> {
        (0..len)
            .map(|i| (i as u32).wrapping_mul(2_654_435_761) as u8 ^ (i >> 8) as u8)
            .collect()
    }

    fn pieces(msg: &[u8], step: usize) -> Vec<&[u8]> {
        if msg.is_empty() {
            vec![msg]
        } else {
            msg.chunks(step).collect()
        }
    }

    fn check<F: Fixed>(reference: impl Fn(&[u8]) -> Vec<u8>, what: &str) {
        for len in 0..=400 {
            let msg = input(len);
            let expected = reference(&msg);
            for step in [1, 3, 64, 71, 128, 136, 400] {
                assert_eq!(
                    F::hash(&pieces(&msg, step)),
                    expected,
                    "{what} len {len} step {step}"
                );
            }
        }
    }

    #[test]
    fn sha2_matches_rustcrypto() {
        check::<Sha2<Sha256>>(|m| sha2::Sha256::digest(m).to_vec(), "SHA-256");
        check::<Sha2<Sha384>>(|m| sha2::Sha384::digest(m).to_vec(), "SHA-384");
        check::<Sha2<Sha512>>(|m| sha2::Sha512::digest(m).to_vec(), "SHA-512");
        check::<Sha2<Sha512_256>>(|m| sha2::Sha512_256::digest(m).to_vec(), "SHA-512/256");
    }

    #[test]
    fn sha3_matches_rustcrypto() {
        use sha3::Digest as _;
        check::<Sha3_256>(|m| sha3::Sha3_256::digest(m).to_vec(), "SHA3-256");
        check::<Sha3_384>(|m| sha3::Sha3_384::digest(m).to_vec(), "SHA3-384");
        check::<Sha3_512>(|m| sha3::Sha3_512::digest(m).to_vec(), "SHA3-512");
    }

    fn reference_xof(mut x: impl ExtendableOutput, msg: &[u8], len: usize) -> Vec<u8> {
        x.update(msg);
        let mut out = vec![0; len];
        x.finalize_xof().read(&mut out);
        out
    }

    #[test]
    fn shake_matches_rustcrypto() {
        for len in (0..=400).step_by(7).chain([135, 136, 137, 167, 168, 169]) {
            let msg = input(len);
            for out_len in [0, 1, 31, 32, 135, 136, 137, 168, 169, 500] {
                let what = format!("len {len} out {out_len}");
                let expected = reference_xof(sha3::Shake128::default(), &msg, out_len);
                assert_eq!(
                    shake(Shake128::shake128, &pieces(&msg, 13), out_len),
                    expected,
                    "SHAKE128 {what}"
                );
                let expected = reference_xof(sha3::Shake256::default(), &msg, out_len);
                assert_eq!(
                    shake(Shake256::shake256, &pieces(&msg, 13), out_len),
                    expected,
                    "SHAKE256 {what}"
                );
            }
        }
    }

    #[test]
    fn cshake_matches_rustcrypto() {
        for (name, custom) in [
            (&b""[..], &b""[..]),
            (b"KMAC", b""),
            (b"", b"Email Signature"),
            (b"KMAC", &[0x5a; 140][..]),
            (&[7; 300][..], b"x"),
        ] {
            for len in [0, 1, 135, 136, 137, 300] {
                let msg = input(len);
                let reference = sha3::CShake256::from_core(
                    sha3::CShake256Core::new_with_function_name(name, custom),
                );
                let expected = reference_xof(reference, &msg, 200);
                let mut x = Shake256::cshake256(name, custom);
                x.absorb(&msg);
                let mut out = vec![0; 200];
                x.squeeze(&mut out);
                assert_eq!(
                    out,
                    expected,
                    "name {} custom {} len {len}",
                    name.len(),
                    custom.len()
                );
            }
        }
    }
}
