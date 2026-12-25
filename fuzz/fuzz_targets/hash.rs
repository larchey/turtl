#![no_main]
//! turtl's SHA-2, SHA-3, SHAKE and cSHAKE against the RustCrypto crates, on
//! arbitrary input fed in arbitrary pieces. The first bytes choose the hash,
//! the piece size and the output length.
use sha2::Digest as _;
use sha3::digest::{ExtendableOutput, XofReader};
use turtl::common::keccak::{Sha3_256, Sha3_384, Sha3_512, Shake128, Shake256};
use turtl::common::sha2::{self as t2, Hash};

fn sha2_eq<H: Hash>(pieces: &[&[u8]], msg: &[u8], reference: Vec<u8>) {
    let mut h = H::new();
    pieces.iter().for_each(|p| h.update(p));
    let mut out = vec![0; H::OUTPUT];
    h.finalize_into(&mut out);
    assert_eq!(out, reference, "{} bytes", msg.len());
}

fn xof(mut x: impl ExtendableOutput, msg: &[u8], len: usize) -> Vec<u8> {
    x.update(msg);
    let mut out = vec![0; len];
    x.finalize_xof().read(&mut out);
    out
}

libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    let [which, step, out_len, split, rest @ ..] = data else {
        return;
    };
    let step = usize::from(*step).max(1);
    let out_len = usize::from(*out_len) * 3;
    // cSHAKE takes its name and customization from the front of the input.
    let (custom, msg) = rest.split_at(usize::from(*split).min(rest.len()));
    let pieces: Vec<&[u8]> = msg.chunks(step).collect();
    match which % 10 {
        0 => sha2_eq::<t2::Sha256>(&pieces, msg, sha2::Sha256::digest(msg).to_vec()),
        1 => sha2_eq::<t2::Sha384>(&pieces, msg, sha2::Sha384::digest(msg).to_vec()),
        2 => sha2_eq::<t2::Sha512>(&pieces, msg, sha2::Sha512::digest(msg).to_vec()),
        3 => sha2_eq::<t2::Sha512_256>(&pieces, msg, sha2::Sha512_256::digest(msg).to_vec()),
        4..=6 => {
            use sha3::Digest as _;
            let (ours, theirs) = match which % 10 {
                4 => {
                    let mut h = Sha3_256::new();
                    pieces.iter().for_each(|p| h.update(p));
                    (h.finalize().to_vec(), sha3::Sha3_256::digest(msg).to_vec())
                }
                5 => {
                    let mut h = Sha3_384::new();
                    pieces.iter().for_each(|p| h.update(p));
                    (h.finalize().to_vec(), sha3::Sha3_384::digest(msg).to_vec())
                }
                _ => {
                    let mut h = Sha3_512::new();
                    pieces.iter().for_each(|p| h.update(p));
                    (h.finalize().to_vec(), sha3::Sha3_512::digest(msg).to_vec())
                }
            };
            assert_eq!(ours, theirs);
        }
        7 | 8 => {
            let mut out = vec![0; out_len];
            if which % 10 == 7 {
                let mut x = Shake128::shake128();
                pieces.iter().for_each(|p| x.absorb(p));
                out.chunks_mut(step).for_each(|o| x.squeeze(o));
                assert_eq!(out, xof(sha3::Shake128::default(), msg, out_len));
            } else {
                let mut x = Shake256::shake256();
                pieces.iter().for_each(|p| x.absorb(p));
                out.chunks_mut(step).for_each(|o| x.squeeze(o));
                assert_eq!(out, xof(sha3::Shake256::default(), msg, out_len));
            }
        }
        _ => {
            let (name, custom) = custom.split_at(custom.len() / 2);
            let mut x = Shake256::cshake256(name, custom);
            pieces.iter().for_each(|p| x.absorb(p));
            let mut out = vec![0; out_len];
            x.squeeze(&mut out);
            let reference = sha3::CShake256::from_core(
                sha3::CShake256Core::new_with_function_name(name, custom),
            );
            assert_eq!(out, xof(reference, msg, out_len));
        }
    }
});
