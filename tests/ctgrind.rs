//! Secret-independence check under Valgrind (the "ctgrind" technique).
//!
//! Secret bytes are marked as undefined, and memcheck then reports every branch
//! and every memory index that depends on them. Unlike the t-tests in
//! `timing_leakage.rs` this involves no measurement, so it has no noise and
//! looks at the code as the optimizer left it.
//!
//! ML-DSA signing cannot be checked this way: it has to branch on whether an
//! attempt is rejected, and on the signature it outputs. To run it:
//!
//! ```text
//! cargo test --release --test ctgrind --no-run   # prints the path of <binary>
//! valgrind <binary> --ignored --test-threads=1
//! ```
#![cfg(all(target_arch = "x86_64", target_os = "linux"))]

use std::hint::black_box;
use turtl::kem;

/// Valgrind client request (`valgrind.h`). Does nothing outside Valgrind.
fn request(args: [usize; 6]) -> usize {
    let mut result = 0usize;
    // SAFETY: the rotations add up to 128 bits and `xchg rbx, rbx` is a no-op,
    // so on a real CPU this only moves `result` to itself.
    unsafe {
        std::arch::asm!(
            "rol rdi, 3", "rol rdi, 13", "rol rdi, 61", "rol rdi, 51",
            "xchg rbx, rbx",
            in("rax") args.as_ptr(),
            inout("rdx") result,
            inout("rdi") 0usize => _,
        );
    }
    result
}

const RUNNING_ON_VALGRIND: usize = 0x1001;
const MAKE_MEM_UNDEFINED: usize = 0x4d43_0001;
const MAKE_MEM_DEFINED: usize = 0x4d43_0002;
const COUNT_ERRORS: usize = 0x1201;

fn secret(bytes: &[u8]) {
    let (ptr, len) = (bytes.as_ptr() as usize, bytes.len());
    request([MAKE_MEM_UNDEFINED, ptr, len, 0, 0, 0]);
}

fn public(bytes: &[u8]) {
    let (ptr, len) = (bytes.as_ptr() as usize, bytes.len());
    request([MAKE_MEM_DEFINED, ptr, len, 0, 0, 0]);
}

/// Memcheck errors raised while running `f`.
fn errors(f: impl FnOnce()) -> usize {
    assert_ne!(
        request([RUNNING_ON_VALGRIND, 0, 0, 0, 0, 0]),
        0,
        "run this under valgrind"
    );
    let before = request([COUNT_ERRORS, 0, 0, 0, 0, 0]);
    f();
    request([COUNT_ERRORS, 0, 0, 0, 0, 0]) - before
}

#[test]
#[ignore = "run under valgrind"]
fn ml_kem_has_no_secret_dependent_branch_or_index() {
    for (ps, k) in [
        (kem::ParameterSet::MlKem512, 2),
        (kem::ParameterSet::MlKem768, 3),
        (kem::ParameterSet::MlKem1024, 4),
    ] {
        let kp = kem::KeyPair::from_seeds(&[1; 32], &[2; 32], ps).unwrap();
        let (pk, sk) = (kp.public_key(), kp.private_key());
        let m = [3; 32];
        let (good, _) = kem::encapsulate_deterministic(&pk, &m).unwrap();
        let mut bad = good.as_bytes().to_vec();
        bad[0] ^= 1;
        let bad = kem::Ciphertext::new(bad, ps).unwrap();

        let encaps = errors(|| {
            secret(&m);
            black_box(kem::encapsulate_deterministic(&pk, &m).unwrap());
            public(&m);
        });
        assert_eq!(encaps, 0, "{ps:?} encapsulation");

        // The secret parts of the key: s-hat, and the implicit-rejection value z.
        let key = sk.as_bytes();
        for (name, ct) in [("valid", &good), ("rejected", &bad)] {
            let decaps = errors(|| {
                secret(&key[..384 * k]);
                secret(&key[key.len() - 32..]);
                black_box(kem::decapsulate(&sk, ct).unwrap());
                public(key);
            });
            assert_eq!(decaps, 0, "{ps:?} decapsulation, {name} ciphertext");
        }
    }
}

/// Control: a branch on a secret must be reported, otherwise a passing result
/// above means nothing.
#[test]
#[ignore = "run under valgrind"]
fn harness_detects_a_secret_branch() {
    let key = [1u8; 32];
    let n = errors(|| {
        secret(&key);
        if black_box(&key)[0] == 1 {
            black_box(0);
        }
        public(&key);
    });
    assert!(n > 0, "harness failed to detect a known leak");
}
