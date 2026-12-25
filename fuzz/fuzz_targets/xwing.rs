#![no_main]
libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    turtl_fuzz::xwing_oracle::fuzz_xwing(data);
});
