// SPDX-License-Identifier: Apache-2.0 OR MIT
//! The Nightside protocol core: seal, open, chunks, descriptor.
//!
//! This crate takes bytes and returns bytes. It does no I/O: no network,
//! no files, and no clock it is not given.
//!
//! # Features
//!
//! - `seal`: sealing.
//! - `open`: opening.
//! - `archive-suites`: reserved for the reserved suites (FrodoKEM, HQC).
//!   It currently enables no code.
//! - `std`: links the standard library.

#![no_std]
#![forbid(unsafe_code)]

#[cfg(feature = "std")]
extern crate std;
