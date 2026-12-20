//! Marks values that are computed from secrets but may be revealed.
//!
//! Does nothing in a normal build. With `--cfg turtl_ctgrind` it reports each
//! such value to `tests/ctgrind.rs`, where Valgrind then checks that nothing
//! else derived from a secret decides a branch or a memory index.

/// Called with the address and size of every value that is made public.
#[cfg(turtl_ctgrind)]
pub static HOOK: std::sync::OnceLock<fn(*const u8, usize)> = std::sync::OnceLock::new();

/// `x`, which the algorithm makes public although it depends on a secret.
#[inline(always)]
pub(crate) fn declassify<T: Copy>(x: T) -> T {
    #[cfg(turtl_ctgrind)]
    let x = {
        let mut x = [x];
        declassify_slice(&mut x);
        x[0]
    };
    x
}

/// [`declassify`] for every element of `x`.
#[inline(always)]
pub(crate) fn declassify_slice<T>(x: &mut [T]) {
    #[cfg(turtl_ctgrind)]
    if let Some(hook) = HOOK.get() {
        let x = core::hint::black_box(x);
        hook(x.as_mut_ptr().cast(), core::mem::size_of_val(x));
        core::hint::black_box(x);
    }
    #[cfg(not(turtl_ctgrind))]
    let _ = x;
}
