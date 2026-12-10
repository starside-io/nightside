// SPDX-License-Identifier: Apache-2.0 OR MIT
//! The `reply-to` file `open` and `inbox` write next to the parts of a
//! message that can be answered, and `reply` reads.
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

use std::fs;
use std::path::Path;

use nightside_core::{
    Header, HpkePublic, Manifest, ProfileId, ReceiptId, ReplyTarget, SuiteId, allows_replies,
};

use crate::error::CliError;
use crate::files::{Mode, create_file};

/// The file's name in a message directory.
pub(crate) const REPLY_FILE: &str = "reply-to";

/// The first line.
const MAGIC: &str = "nightside reply target 1";

/// The file's text for `target`.
fn text(target: &ReplyTarget) -> String {
    let mut key = String::with_capacity(target.reply_key.key.len() * 2);
    for b in &target.reply_key.key {
        key.push_str(&format!("{b:02x}"));
    }
    format!(
        "{MAGIC}\nreceipt {}\nprofile {}\nsuite {}\nkey {key}\n",
        target.receipt_id.to_base32(),
        target.profile.name(),
        target.reply_key.suite.name()
    )
}

/// The reply target of a message, when it can be answered: a 32-byte
/// receipt id, a reply key of the message's suite, a profile that takes
/// replies.
pub(crate) fn target(header: &Header, manifest: &Manifest) -> Option<ReplyTarget> {
    ReplyTarget::of(header, manifest)
}

/// Writes `DIR/reply-to` (0600, never overwriting) for `target`, if any.
pub(crate) fn write(dir: &Path, target: Option<&ReplyTarget>) -> Result<(), CliError> {
    match target {
        Some(target) => create_file(
            &dir.join(REPLY_FILE),
            text(target).as_bytes(),
            Mode::Private,
        ),
        None => Ok(()),
    }
}

/// Reads `DIR/reply-to`.
pub(crate) fn read(dir: &Path) -> Result<ReplyTarget, CliError> {
    let path = dir.join(REPLY_FILE);
    let shown = path.display();
    let bytes = match fs::read(&path) {
        Ok(bytes) => bytes,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Err(CliError::failure(format!(
                "{} has no {REPLY_FILE} file, so the message cannot be answered: it carries no receipt (its sender sent it without one, or its profile takes no replies), or it was not saved by 'nightside inbox' or 'nightside open' of version 0.4 or later",
                dir.display()
            )));
        }
        Err(e) => return Err(CliError::failure(format!("cannot read {shown}: {e}"))),
    };
    parse(&bytes).ok_or_else(|| {
        CliError::failure(format!(
            "{shown} is not a reply-to file as 'nightside inbox' writes it"
        ))
    })
}

/// Parses the file's text, exactly as [`text`] writes it.
fn parse(bytes: &[u8]) -> Option<ReplyTarget> {
    let text = std::str::from_utf8(bytes).ok()?;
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
    (self::text(&target).as_bytes() == bytes).then_some(target)
}

/// Lowercase hex to bytes.
fn hex(text: &str) -> Option<Vec<u8>> {
    if text.is_empty() || !text.len().is_multiple_of(2) {
        return None;
    }
    text.as_bytes()
        .chunks(2)
        .map(|pair| {
            let s = std::str::from_utf8(pair).ok()?;
            if s.bytes().any(|b| b.is_ascii_uppercase()) {
                return None;
            }
            u8::from_str_radix(s, 16).ok()
        })
        .collect()
}

#[cfg(test)]
mod tests {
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
        let t = text(&target);
        assert_eq!(parse(t.as_bytes()), Some(target.clone()));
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
            assert_eq!(parse(bad.as_bytes()), None, "{bad}");
        }
    }
}
