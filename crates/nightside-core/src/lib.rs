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

extern crate alloc;
#[cfg(feature = "std")]
extern crate std;

pub mod cbor;
pub mod descriptor;
pub mod envelope;
pub mod error;
pub mod header;
pub mod ids;
pub mod manifest;
pub mod types;

pub use descriptor::{
    Carrier, DESCRIPTOR_CONTEXT, Descriptor, LAUNCH_SIG_ALGS, Limits, OwnerKey, OwnerSig,
    ProfileRules, Profiles, Recipient, UnsignedDescriptor,
};
pub use envelope::{Chunk, Envelope, PartChunks};
pub use error::Error;
pub use header::{Gate, Header, Wrap};
pub use ids::{
    CarrierKind, GateKind, PartKind, ProfileId, RESERVED_SUITE_NAMES, SealingMode, SigAlg, SuiteId,
    WIRE_VERSION,
};
pub use manifest::{Manifest, PartEntry, PartNo};
pub use types::{HpkePublic, IdMap, KID_MAX_LEN, KID_MIN_LEN, Kid, Sha256};
