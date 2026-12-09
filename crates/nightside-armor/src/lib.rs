// SPDX-License-Identifier: Apache-2.0 OR MIT
//! The Nightside armor text block and the `.nightside` file form
//! (spec/armor.md).
//!
//! A block carries one compact envelope as plain text, so it can be pasted
//! into a textarea, an email or a chat:
//!
//! ```text
//! -----BEGIN NIGHTSIDE MESSAGE-----
//! g6UBAQIZZHoEAQWBowFCazECWQRg8A3i6lQH6Q4kyoSvtmTJY2mrzi8l/XHHhlY4
//! ...
//! X2Vt16G3fNUNuiW8b77Lc5zlZy3HjZV8jjMxeIFqgdDTvINw
//! -----END NIGHTSIDE MESSAGE-----
//! ```
//!
//! Armor is a wrapping of the envelope's bytes and nothing more: decoding a
//! block gives back exactly the bytes that were encoded, so the envelope id
//! and every check of the protocol are unchanged.
//!
//! - [`armor`] writes the one canonical block of an envelope (A2), and
//!   refuses bytes that do not strictly decode as an envelope.
//! - [`dearmor`] reads a block as a textarea, a file or an email gives it
//!   (any line ending, a byte order mark, text around the block, any line
//!   width) and is strict about everything else (A3). It fails in one of
//!   two ways, [`ArmorError::Invalid`] or [`ArmorError::TooLarge`].
//! - [`armor_cap`] is the most input bytes [`dearmor`] reads for a compact
//!   cap (A4).
//! - [`read_nightside_file`] reads a `.nightside` file, binary or armored,
//!   told apart by its first byte (A5).
//!
//! The crate does no I/O, is `no_std` (it needs `alloc`) and has no
//! feature. Its one dependency, `nightside-core` without features, is the
//! strict envelope decode [`armor`] checks its input with. [`dearmor`]
//! does not decode the CBOR: the caller does, strictly, as for any
//! envelope it receives.
//!
//! # Example
//!
//! ```
//! use nightside_armor::{ArmorError, armor, armor_cap, dearmor};
//!
//! // The armor cap for the compact cap of 262,144 bytes (spec/armor.md, A4).
//! assert_eq!(armor_cap(262_144), 361_476);
//!
//! // Text with no block in it.
//! assert_eq!(dearmor(b"Hello", 262_144), Err(ArmorError::Invalid));
//!
//! // Armor an envelope and read it back, through a textarea that turned
//! // every line break into CR LF.
//! fn round_trip(envelope: &[u8]) -> bool {
//!     let Ok(text) = armor(envelope) else {
//!         return false; // not an envelope
//!     };
//!     let pasted = text.replace('\n', "\r\n");
//!     dearmor(pasted.as_bytes(), 262_144).as_deref() == Ok(envelope)
//! }
//! assert!(!round_trip(b"not an envelope"));
//! ```

#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

extern crate alloc;

mod base64;

#[cfg(test)]
extern crate std;

// The test vector definitions name this crate by its package name, as the
// generator example does.
#[cfg(test)]
extern crate self as nightside_armor;

#[cfg(test)]
mod tests;

use alloc::borrow::Cow;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

/// The begin line of a block, 33 ASCII characters (A1).
pub const BEGIN: &str = "-----BEGIN NIGHTSIDE MESSAGE-----";

/// The end line of a block, 31 ASCII characters (A1).
pub const END: &str = "-----END NIGHTSIDE MESSAGE-----";

/// Bytes of armor text around the block that [`armor_cap`] allows on top of
/// the largest block with `CR LF` line endings (A4).
const SLACK: u64 = 1024;

/// Why [`dearmor`] or [`read_nightside_file`] failed: exactly the two
/// results of spec/armor.md, A3. A drop answers them with 400 `malformed`
/// and 413 `too-large` (spec/carriers/http.md, H18).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ArmorError {
    /// Not a valid block: no begin or end line, a boundary line inside the
    /// block, an empty body, a byte outside the base64 alphabet, misplaced
    /// `=`, a body length that is not a multiple of 4, or pad bits that are
    /// not zero.
    Invalid,
    /// Too large: the input is longer than [`armor_cap`] of the compact
    /// cap, or the envelope it decodes to is longer than the compact cap.
    TooLarge,
}

impl fmt::Display for ArmorError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Invalid => "not a valid Nightside armor block",
            Self::TooLarge => {
                "the armor block or its envelope is larger than the compact cap allows"
            }
        })
    }
}

impl core::error::Error for ArmorError {}

/// The rule of A3 a failed decode broke. Finer than [`ArmorError`], for
/// this crate's tests and the `rule` field of the test vectors.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Rule {
    /// The input is longer than the armor cap (too large).
    TooLong,
    /// No line equal to `BEGIN`.
    NoBegin,
    /// No line equal to `END` after the begin line.
    NoEnd,
    /// A line between the boundaries starts with five hyphens.
    BoundaryInBody,
    /// The body is empty.
    EmptyBody,
    /// A byte outside the base64 alphabet and `=`.
    Character,
    /// `=` other than as the last one or two characters.
    Padding,
    /// The body length is not a multiple of 4.
    Length,
    /// The pad bits of the last group are not zero.
    PadBits,
    /// The decoded envelope is longer than the compact cap (too large).
    EnvelopeOverCap,
}

impl Rule {
    /// The failure class of the rule.
    pub(crate) const fn class(self) -> ArmorError {
        match self {
            Self::TooLong | Self::EnvelopeOverCap => ArmorError::TooLarge,
            _ => ArmorError::Invalid,
        }
    }

    /// The rule's name in the test vectors.
    #[cfg(test)]
    pub(crate) const fn name(self) -> &'static str {
        match self {
            Self::TooLong => "too-long",
            Self::NoBegin => "no-begin",
            Self::NoEnd => "no-end",
            Self::BoundaryInBody => "boundary-in-body",
            Self::EmptyBody => "empty-body",
            Self::Character => "character",
            Self::Padding => "padding",
            Self::Length => "length",
            Self::PadBits => "pad-bits",
            Self::EnvelopeOverCap => "envelope-over-cap",
        }
    }
}

impl From<base64::Fault> for Rule {
    fn from(fault: base64::Fault) -> Self {
        match fault {
            base64::Fault::Character => Self::Character,
            base64::Fault::Padding => Self::Padding,
            base64::Fault::Length => Self::Length,
            base64::Fault::PadBits => Self::PadBits,
        }
    }
}

/// The canonical armor of an envelope (spec/armor.md, A2): the begin line,
/// the base64 of the envelope in lines of 64 characters (the last 1 to
/// 64), and the end line, each followed by `LF`, with nothing before or
/// after and zero pad bits. Its length is `34 + B + L + 32` bytes for an
/// envelope of `n` bytes, with `B = 4 * ceil(n / 3)` and `L = ceil(B / 64)`.
///
/// # Errors
///
/// The error of `nightside_core::Envelope::decode` when `envelope` does not
/// strictly decode as an envelope: only envelopes are armored.
pub fn armor(envelope: &[u8]) -> Result<String, nightside_core::Error> {
    nightside_core::Envelope::decode(envelope)?;
    Ok(armor_bytes(envelope))
}

/// The A2 block of any bytes, unchecked. `bytes` is never empty here, since
/// an envelope is not.
pub(crate) fn armor_bytes(bytes: &[u8]) -> String {
    let chars = base64::encoded_len(bytes.len()).unwrap_or(0);
    let mut out = String::with_capacity(
        chars
            .saturating_add(chars.div_ceil(base64::LINE))
            .saturating_add(BEGIN.len() + END.len() + 2),
    );
    out.push_str(BEGIN);
    out.push('\n');
    base64::push_lines(&mut out, bytes);
    out.push_str(END);
    out.push('\n');
    out
}

/// The armor cap `A(C)` of a compact cap `C` (spec/armor.md, A4): the
/// most input bytes [`dearmor`] reads.
///
/// ```text
/// B(C) = 4 * ceil(C / 3)
/// L(C) = ceil(B(C) / 64)
/// A(C) = B(C) + 2 * L(C) + 1,024
/// ```
///
/// It fits the largest envelope armored with `CR LF` line endings and
/// leaves at least 956 bytes for whitespace and text around the block.
/// When `A(C)` does not fit in a `usize` (a `C` near `u64::MAX`, or above
/// about 3.1 GB where `usize` has 32 bits, as in WebAssembly) the result
/// is `usize::MAX`: no input is that long, so the cap is then the
/// envelope's `C` alone.
pub fn armor_cap(compact_cap: u64) -> usize {
    let cap = compact_cap
        .div_ceil(3)
        .checked_mul(4)
        .and_then(|b| {
            b.div_ceil(base64::LINE as u64)
                .checked_mul(2)
                .and_then(|l2| b.checked_add(l2))
        })
        .and_then(|a| a.checked_add(SLACK));
    cap.and_then(|a| usize::try_from(a).ok())
        .unwrap_or(usize::MAX)
}

/// Decodes one armor block (spec/armor.md, A3) and returns the envelope
/// bytes, exactly as they were encoded. `compact_cap` is `C`, the largest
/// envelope the caller takes (for a drop, the compact cap of
/// spec/carriers/http.md, H6 step 3).
///
/// Tolerant of what text goes through: `CR LF`, `CR` or `LF` line endings;
/// a UTF-8 byte order mark at the very start; spaces and tabs around every
/// line; whitespace anywhere in the body and any line width; any text
/// before the begin line and after the end line. Strict about everything
/// else. The result is not decoded as CBOR: the caller decodes it strictly.
///
/// # Errors
///
/// [`ArmorError::TooLarge`] when `text` is longer than
/// [`armor_cap`]`(compact_cap)` (checked before anything is read) or the
/// envelope is longer than `compact_cap`; [`ArmorError::Invalid`] for
/// every other failure.
pub fn dearmor(text: &[u8], compact_cap: u64) -> Result<Vec<u8>, ArmorError> {
    decode(text, compact_cap).map_err(Rule::class)
}

/// [`dearmor`], with the rule that failed.
pub(crate) fn decode(text: &[u8], compact_cap: u64) -> Result<Vec<u8>, Rule> {
    if text.len() > armor_cap(compact_cap) {
        return Err(Rule::TooLong);
    }
    let text = text.strip_prefix(b"\xef\xbb\xbf").unwrap_or(text);
    let mut lines = Lines(Some(text)).map(trim);
    if !lines.any(|line| line == BEGIN.as_bytes()) {
        return Err(Rule::NoBegin);
    }
    let mut body = Vec::new();
    let mut ended = false;
    for line in lines {
        if line == END.as_bytes() {
            ended = true;
            break;
        }
        if line.starts_with(b"-----") {
            return Err(Rule::BoundaryInBody);
        }
        body.extend(line.iter().filter(|&&b| b != b' ' && b != b'\t'));
    }
    if !ended {
        return Err(Rule::NoEnd);
    }
    if body.is_empty() {
        return Err(Rule::EmptyBody);
    }
    let envelope = base64::decode(&body)?;
    if u64::try_from(envelope.len()).unwrap_or(u64::MAX) > compact_cap {
        return Err(Rule::EnvelopeOverCap);
    }
    Ok(envelope)
}

/// Reads a `.nightside` file (spec/armor.md, A5): a binary compact
/// envelope or one armor block, told apart by the first byte. A first
/// byte from 0x80 to 0x9B (a CBOR array head, as every envelope starts
/// with) means binary, and the file's bytes are the envelope, borrowed.
/// Anything else, an empty file included, is read as armor text by
/// [`dearmor`], and the envelope is returned owned.
///
/// As with [`dearmor`], the result is not decoded as CBOR.
///
/// # Errors
///
/// For armor text, the errors of [`dearmor`]. For a binary file,
/// [`ArmorError::TooLarge`] when it is longer than `compact_cap`, the
/// same answer a drop gives such an envelope (spec/carriers/http.md, H18
/// step 6).
pub fn read_nightside_file(bytes: &[u8], compact_cap: u64) -> Result<Cow<'_, [u8]>, ArmorError> {
    read_file(bytes, compact_cap).map_err(Rule::class)
}

/// [`read_nightside_file`], with the rule that failed.
pub(crate) fn read_file(bytes: &[u8], compact_cap: u64) -> Result<Cow<'_, [u8]>, Rule> {
    match bytes.first() {
        Some(0x80..=0x9b) => {
            if u64::try_from(bytes.len()).unwrap_or(u64::MAX) > compact_cap {
                Err(Rule::EnvelopeOverCap)
            } else {
                Ok(Cow::Borrowed(bytes))
            }
        }
        _ => decode(bytes, compact_cap).map(Cow::Owned),
    }
}

/// The lines of a text split at every `CR LF`, `CR` or `LF`. The text after
/// the last line break is a line too, possibly empty.
struct Lines<'a>(Option<&'a [u8]>);

impl<'a> Iterator for Lines<'a> {
    type Item = &'a [u8];

    fn next(&mut self) -> Option<&'a [u8]> {
        let rest = self.0?;
        match rest.iter().position(|&b| b == b'\r' || b == b'\n') {
            None => {
                self.0 = None;
                Some(rest)
            }
            Some(at) => {
                let skip = if rest[at] == b'\r' && rest.get(at + 1) == Some(&b'\n') {
                    2
                } else {
                    1
                };
                self.0 = Some(&rest[at + skip..]);
                Some(&rest[..at])
            }
        }
    }
}

/// A line without its leading and trailing spaces and tabs.
fn trim(line: &[u8]) -> &[u8] {
    let blank = |b: &u8| *b == b' ' || *b == b'\t';
    let start = line.iter().position(|b| !blank(b)).unwrap_or(line.len());
    let end = line
        .iter()
        .rposition(|b| !blank(b))
        .map_or(start, |i| i + 1);
    &line[start..end]
}
