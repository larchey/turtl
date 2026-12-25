//! Security-focused utilities: constant-time helpers and the declassification
//! hook of the Valgrind check.

pub(crate) mod constant_time;

#[cfg(not(turtl_ctgrind))]
pub(crate) mod declassify;
#[cfg(turtl_ctgrind)]
#[doc(hidden)]
pub mod declassify;
