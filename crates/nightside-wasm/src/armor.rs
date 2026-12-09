// SPDX-License-Identifier: Apache-2.0 OR MIT
//! The armor text block and `.nightside` file form (spec/armor.md), over
//! `nightside-armor`. The bindings export [`armor`] in the sender and owner
//! builds, [`dearmor`] and [`read_file`] in the owner and drop builds, and
//! [`armor_cap`] in all three.
//!
//! A compact cap crosses the boundary as a JavaScript number, as every
//! size does in this crate's callers: a non-negative integer no larger
//! than 2^53 - 1. The wrapper checks it before calling; anything else is a
//! malformed call ([`Error::Layout`]).

use alloc::string::String;
use alloc::vec::Vec;

use crate::error::{Code, Error};

/// The largest integer a JavaScript number holds exactly.
const MAX_SAFE: f64 = 9_007_199_254_740_991.0;

/// A compact cap from JavaScript.
fn cap(value: f64) -> Result<u64, Error> {
    if (0.0..=MAX_SAFE).contains(&value) && value.fract() == 0.0 {
        // In range and integral, so the conversion is exact.
        Ok(value as u64)
    } else {
        Err(Error::Layout)
    }
}

/// The canonical block of an envelope; `envelope-invalid` when the bytes
/// do not strictly decode as one.
pub fn armor(envelope: &[u8]) -> Result<String, Error> {
    nightside_armor::armor(envelope).map_err(Error::core(Code::EnvelopeInvalid))
}

/// The envelope bytes of an armor block; `armor-invalid` or
/// `armor-too-large`.
pub fn dearmor(text: &[u8], compact_cap: f64) -> Result<Vec<u8>, Error> {
    nightside_armor::dearmor(text, cap(compact_cap)?).map_err(Error::Armor)
}

/// The envelope of a `.nightside` file, binary or armored;
/// `armor-invalid` or `armor-too-large`.
pub fn read_file(bytes: &[u8], compact_cap: f64) -> Result<Vec<u8>, Error> {
    nightside_armor::read_nightside_file(bytes, cap(compact_cap)?)
        .map(alloc::borrow::Cow::into_owned)
        .map_err(Error::Armor)
}

/// The armor cap `A(C)` of a compact cap, as a number. It saturates at
/// the platform's `usize::MAX` (2^32 - 1 in WebAssembly), which no input
/// exceeds.
pub fn armor_cap(compact_cap: f64) -> Result<f64, Error> {
    // A usize of at most 64 bits; exact below 2^53, which every armor cap
    // of a WebAssembly build is.
    Ok(nightside_armor::armor_cap(cap(compact_cap)?) as f64)
}

#[cfg(test)]
mod tests {
    use alloc::string::ToString;

    use super::{armor, armor_cap, dearmor, read_file};
    use crate::error::Error;

    fn code<T>(result: Result<T, Error>) -> &'static str {
        result.map(|_| ()).unwrap_err().code().name()
    }

    const ENVELOPE: &[u8] =
        include_bytes!("../../../test-vectors/v1/sealed/xwing-one-recipient.cbor");
    const BLOCK: &[u8] =
        include_bytes!("../../../test-vectors/v1/armor/encode/xwing-one-recipient.txt");

    #[test]
    fn round_trip_and_codes() {
        let block = armor(ENVELOPE).unwrap();
        assert_eq!(block.as_bytes(), BLOCK);
        assert_eq!(dearmor(BLOCK, 1332.0).unwrap(), ENVELOPE);
        assert_eq!(read_file(BLOCK, 1332.0).unwrap(), ENVELOPE);
        assert_eq!(read_file(ENVELOPE, 1332.0).unwrap(), ENVELOPE);
        assert_eq!(code(armor(b"not an envelope")), "envelope-invalid");
        assert_eq!(code(dearmor(b"no block", 1332.0)), "armor-invalid");
        assert_eq!(code(dearmor(BLOCK, 1331.0)), "armor-too-large");
        assert_eq!(code(read_file(b"", 1332.0)), "armor-invalid");
        assert_eq!(code(read_file(ENVELOPE, 1331.0)), "armor-too-large");
        assert_eq!(
            dearmor(b"x", 1.0).unwrap_err().to_string(),
            "not a valid Nightside armor block"
        );
    }

    #[test]
    fn caps_from_javascript() {
        assert_eq!(armor_cap(262_144.0).unwrap(), 361_476.0);
        assert_eq!(armor_cap(0.0).unwrap(), 1024.0);
        assert_eq!(
            armor_cap(9_007_199_254_740_991.0).unwrap(),
            nightside_armor::armor_cap(9_007_199_254_740_991) as f64
        );
        for bad in [-1.0, 0.5, f64::NAN, f64::INFINITY, 9_007_199_254_740_992.0] {
            assert_eq!(code(armor_cap(bad)), "internal", "{bad}");
            assert_eq!(code(dearmor(BLOCK, bad)), "internal", "{bad}");
            assert_eq!(code(read_file(BLOCK, bad)), "internal", "{bad}");
        }
    }
}
