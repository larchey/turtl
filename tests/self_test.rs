//! `turtl::self_test` and the pairwise checks, through the public API. The
//! failure paths and the origin of the expected values are unit-tested in
//! `src/self_test.rs` and next to each `pairwise_check`.

use turtl::{dsa, kem, self_test, slh_dsa};

#[test]
fn self_test_passes() {
    assert_eq!(self_test::run(), Ok(()));
    let failure = self_test::Failure::MlDsa;
    assert_eq!(failure.to_string(), "ML-DSA self-test failed");
}

#[test]
fn generated_keys_pass_the_pairwise_check() {
    for ps in [
        kem::ParameterSet::MlKem512,
        kem::ParameterSet::MlKem768,
        kem::ParameterSet::MlKem1024,
    ] {
        assert_eq!(kem::KeyPair::generate(ps).unwrap().pairwise_check(), Ok(()));
    }
    for ps in [
        dsa::ParameterSet::MlDsa44,
        dsa::ParameterSet::MlDsa65,
        dsa::ParameterSet::MlDsa87,
    ] {
        assert_eq!(dsa::KeyPair::generate(ps).unwrap().pairwise_check(), Ok(()));
    }
    for ps in [
        slh_dsa::ParameterSet::SlhDsaShake128f,
        slh_dsa::ParameterSet::SlhDsaSha2_128f,
        slh_dsa::ParameterSet::SlhDsaShake256f,
    ] {
        assert_eq!(
            slh_dsa::KeyPair::generate(ps).unwrap().pairwise_check(),
            Ok(())
        );
    }
}
