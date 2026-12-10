// SPDX-License-Identifier: Apache-2.0 OR MIT
//! The receipt build's wordlist calls (spec/sealing.md S17): drawing a new
//! phrase and reading one a person typed. Both need the EFF large
//! wordlist, which only this build compiles in, so a page that sends
//! without a receipt never loads it.
//!
//! Each returns the phrase's canonical bytes: the page has to show the
//! phrase to the person once, and the sender build derives from those
//! bytes without the list. The phrase is wiped in the module as it drops,
//! and the wiping allocator zeroes the returned copy once the glue has
//! read it out.

use alloc::vec::Vec;

use nightside_core::{Entropy, ReceiptPhrase};

use crate::common::parse_suite;
use crate::error::{Code, Error};

/// The `draw_phrase` export: a fresh phrase for a message of `suite`
/// (S17), from caller entropy, redrawn until the reply key of `suite` can
/// be generated from it (S18).
pub fn draw(suite: &str, entropy: Entropy) -> Result<Vec<u8>, Error> {
    let suite = parse_suite(suite)?;
    let phrase = ReceiptPhrase::draw(suite, entropy).map_err(Error::core(Code::Internal))?;
    Ok(phrase.as_bytes().to_vec())
}

/// The `parse_phrase` export: the canonical bytes of a phrase a person
/// typed (S17): ASCII letters folded to lowercase, any run of whitespace a
/// separator, exactly ten words of the list. `text` is the UTF-8 the
/// person typed.
pub fn parse(text: &[u8]) -> Result<Vec<u8>, Error> {
    let invalid = || Error::Core(Code::PhraseInvalid, nightside_core::Error::InvalidPhrase);
    let text = core::str::from_utf8(text).map_err(|_| invalid())?;
    let phrase = ReceiptPhrase::parse(text).map_err(Error::core(Code::PhraseInvalid))?;
    Ok(phrase.as_bytes().to_vec())
}
