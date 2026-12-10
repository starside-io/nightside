// SPDX-License-Identifier: Apache-2.0 OR MIT
//! The QR carrier (spec/carriers/qr.md), with no I/O and no dependency
//! beyond nightside-core with no feature.
//!
//! - The frame codec ([`frames`], [`parse_frame`]): a payload (a compact
//!   envelope or a signed descriptor) as numbered frame texts, one per QR
//!   code (Q2, Q3).
//! - The set builder ([`Reader`]): takes scanned texts in any order and
//!   says, for each, whether it is not a frame (to be read as an address,
//!   spec/discovery.md D1), a damaged frame, progress, or the complete
//!   payload after the tag check (Q4), within the limits of Q6.
//! - The project's own QR symbol encoder ([`encode`], decision 8):
//!   alphanumeric mode only, versions 1 to 40, levels L, M, Q and H,
//!   Reed-Solomon over GF(256), all eight masks with the standard penalty
//!   scoring, format and version information (ISO/IEC 18004). This is
//!   error correction coding, not cryptography.
//! - Rendering a [`Symbol`] as terminal text ([`to_terminal`]) or as an
//!   SVG string ([`to_svg`]).
//!
//! # SHA-256
//!
//! The tag of Q3 is the first 10 bytes of SHA-256 of the payload. With
//! the `qr` feature alone this crate links no hash: the caller passes the
//! SHA-256 it already has (libcrux, through nightside-core's `seal` or
//! `open` in the CLI, or `libcrux-sha2` directly), as a [`Sha256`]
//! function. Nothing here implements SHA-256.

mod frame;
mod render;
mod symbol;

pub use frame::{
    DEFAULT_FRAME_BYTES, Frame, FrameError, Kind, MAX_FRAME_BYTES, MAX_FRAME_CHARS, MAX_FRAMES,
    MAX_FRAMING, MAX_PAYLOAD, MIN_FRAME_BYTES, Payload, Progress, Reader, Scan, Sha256, TAG_LEN,
    TAG_TEXT_LEN, WriteError, decodes_as, fold, frames, parse_frame, tag,
};
pub use render::{QUIET_ZONE, to_svg, to_terminal};
pub use symbol::{
    EncodeError, Level, MAX_VERSION, MIN_VERSION, Symbol, alphanumeric_capacity, encode,
    max_frame_bytes,
};
