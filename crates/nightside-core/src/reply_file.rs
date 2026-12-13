// SPDX-License-Identifier: Apache-2.0 OR MIT
//! The `reply-to` file `nightside open` and `nightside inbox` write next to
//! the parts of a message that can be answered, and `nightside reply
//! --to-message` reads: a [`ReplyTarget`] as text.
//!
//! This is the CLI's file format, not a wire object. It lives here, with
//! no I/O, so that every writer and reader of a messages folder (the CLI,
//! and the owner WebAssembly build behind `@starside-io/nightside`) uses
//! this one form (spec/plugins.md, P10).
//!
//! It holds the public facts the owner needs to answer (spec/carriers/
//! http.md H35, "Owner"), all taken from the message's header and
//! manifest: the receipt id (header key 3), the profile (header key 2),
//! and the reply public key with its suite (manifest key 4). No private
//! key, no content key, no plaintext and nothing of the sender's phrase:
//! anyone holding the header already has the receipt id, and the reply
//! key is a public key. Five lines of text:
//!
//! ```text
//! nightside reply target 1
//! receipt <the receipt id, 52 characters of lowercase base32>
//! profile <the profile name>
//! suite <the suite name>
//! key <the reply public key, lowercase hex>
//! ```

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use crate::ids::{ProfileId, SuiteId};
use crate::receipt::ReceiptId;
use crate::reply::{ReplyTarget, allows_replies};
use crate::types::HpkePublic;

/// The file's name in a message directory.
pub const REPLY_FILE: &str = "reply-to";

/// The first line.
const MAGIC: &str = "nightside reply target 1";

/// The file's text for `target`.
pub fn reply_file_text(target: &ReplyTarget) -> String {
    let mut key = String::with_capacity(target.reply_key.key.len() * 2);
    for b in &target.reply_key.key {
        key.push(char::from(HEX[usize::from(b >> 4)]));
        key.push(char::from(HEX[usize::from(b & 15)]));
    }
    format!(
        "{MAGIC}\nreceipt {}\nprofile {}\nsuite {}\nkey {key}\n",
        target.receipt_id.to_base32(),
        target.profile.name(),
        target.reply_key.suite.name()
    )
}

/// Parses the file's text, exactly as [`reply_file_text`] writes it, for
/// a profile that takes replies. `None` for anything else.
pub fn parse_reply_file(bytes: &[u8]) -> Option<ReplyTarget> {
    let text = core::str::from_utf8(bytes).ok()?;
    let mut lines = text.strip_suffix('\n')?.split('\n');
    if lines.next()? != MAGIC {
        return None;
    }
    let mut field = |name: &str| lines.next()?.strip_prefix(name)?.strip_prefix(' ');
    let receipt_id = ReceiptId::from_base32(field("receipt")?).ok()?;
    let profile_name = field("profile")?;
    let profile = ProfileId::ALL
        .iter()
        .copied()
        .find(|p| p.name() == profile_name)?;
    let suite_name = field("suite")?;
    let suite = SuiteId::ALL
        .iter()
        .copied()
        .find(|s| s.name() == suite_name)?;
    let key = hex(field("key")?)?;
    if lines.next().is_some() || !allows_replies(profile) {
        return None;
    }
    let target = ReplyTarget {
        receipt_id,
        profile,
        reply_key: HpkePublic { suite, key },
    };
    // Only the exact form round-trips.
    (reply_file_text(&target).as_bytes() == bytes).then_some(target)
}

/// The lowercase hex digits.
const HEX: &[u8; 16] = b"0123456789abcdef";

/// Lowercase hex to bytes.
fn hex(text: &str) -> Option<Vec<u8>> {
    if text.is_empty() || !text.len().is_multiple_of(2) {
        return None;
    }
    let digit = |c: u8| HEX.iter().position(|&h| h == c);
    text.as_bytes()
        .chunks(2)
        .map(|pair| Some((digit(pair[0])? << 4 | digit(pair[1])?) as u8))
        .collect()
}

#[cfg(test)]
mod tests {
    use alloc::borrow::ToOwned;
    use alloc::vec;

    use super::*;

    #[test]
    fn round_trip_and_refusals() {
        let target = ReplyTarget {
            receipt_id: ReceiptId([7; 32]),
            profile: ProfileId::Contact,
            reply_key: HpkePublic {
                suite: SuiteId::ALL[0],
                key: vec![0xab, 0x01, 0xff],
            },
        };
        let t = reply_file_text(&target);
        assert_eq!(parse_reply_file(t.as_bytes()), Some(target.clone()));
        assert!(t.starts_with("nightside reply target 1\nreceipt "));
        assert!(t.ends_with("\nkey ab01ff\n"));
        for bad in [
            t.replace("contact", "file"),
            t.replace("ab01ff", "AB01FF"),
            t.replace("ab01ff", "ab01f"),
            t.replace("target 1", "target 2"),
            format!("{t}extra\n"),
            t.trim_end().to_owned(),
        ] {
            assert_eq!(parse_reply_file(bad.as_bytes()), None, "{bad}");
        }
    }
}
