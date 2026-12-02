// SPDX-License-Identifier: Apache-2.0 OR MIT
//! The public Nightside Rust crate. Features pick the parts.

#![no_std]

// The core exports nothing yet, so the glob is flagged as unused until it does.
#[allow(unused_imports)]
pub use nightside_core::*;
