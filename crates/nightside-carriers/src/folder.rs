// SPDX-License-Identifier: Apache-2.0 OR MIT
//! The folder carrier (spec/carriers/folder.md): the names of F2, the
//! reader decisions of F4, the stale rule and the start of the hour of F3
//! step 5, with the clock passed in. No I/O: the caller lists the folder,
//! reads, writes, renames and removes, and passes names, bytes and times.
//!
//! | Item | Section | Needs |
//! |---|---|---|
//! | [`message_name`], [`temp_name`], [`random_chars`] | F2 | nothing |
//! | [`classify`] | F2, F4 step 1 | nothing |
//! | [`decide`], [`first_byte_ok`] | F2, F4 steps 2 to 5 | nothing |
//! | [`is_stale`], [`start_of_hour`] | F3 step 5, F4 steps 3 and 6 | nothing |
//! | [`read_decision`] | F4 steps 2 to 5, decode and id included | `drop` or `client` |
//! | [`check_header`], [`check_envelope`] | F5 | `drop` or `client` |
//! | [`check_descriptor`] | F6 | `drop` or `client` |
//!
//! With the `folder` feature alone, nothing here hashes: the envelope id
//! (SHA-256 of the header bytes, spec/sealing.md S3) and signature checks
//! need nightside-core's `seal` or `open`, which `drop` and `client` turn
//! on. [`decide`] takes the id the caller computed; [`read_decision`]
//! computes it.

use alloc::format;
use alloc::string::String;

use nightside_core::base32;

/// The suffix of a message name, `{id}.nightside` (F2).
pub const MESSAGE_SUFFIX: &str = ".nightside";

/// The suffix of a temporary name, `.{id}.{r}.tmp` (F2, F3 step 3).
pub const TEMP_SUFFIX: &str = ".tmp";

/// The name of the owner's signed descriptor in the folder (F6).
pub const DESCRIPTOR_NAME: &str = "nightside-descriptor.cbor";

/// The length of `{id}`: 32 bytes in lowercase base32 without padding.
pub const ID_TEXT_LEN: usize = 52;

/// The length of `{r}` in a temporary name.
pub const RANDOM_LEN: usize = 8;

/// The random bytes [`random_chars`] turns into `{r}`: 40 bits, exactly 8
/// base32 characters.
pub const RANDOM_BYTES: usize = 5;

/// After this many seconds an undecodable message file is reported (F4
/// step 3) and a temporary file is removed (F4 step 6).
pub const STALE_AFTER: u64 = 86_400;

/// The precision of a modification time a sender sets (F3 step 5).
pub const HOUR: u64 = 3_600;

/// Whether `b` is a character of the base32 alphabet of `{id}` and `{r}`
/// (RFC 4648 section 6, lowercase).
fn is_alphabet(b: u8) -> bool {
    b.is_ascii_lowercase() || (b'2'..=b'7').contains(&b)
}

/// Whether `text` is `len` characters of the base32 alphabet.
fn is_base32(text: &str, len: usize) -> bool {
    text.len() == len && text.bytes().all(is_alphabet)
}

/// `{id}`, the text form of an envelope id: 52 characters of lowercase
/// base32 without padding (spec/carriers/http.md H3).
pub fn id_text(id: &[u8; 32]) -> String {
    base32::encode(id)
}

/// The message name of an envelope id: `{id}.nightside` (F2).
pub fn message_name(id: &[u8; 32]) -> String {
    format!("{}{MESSAGE_SUFFIX}", id_text(id))
}

/// `{r}` from 5 random bytes: 8 characters of the base32 alphabet, each
/// of the 32 equally likely.
pub fn random_chars(random: &[u8; RANDOM_BYTES]) -> String {
    base32::encode(random)
}

/// The temporary name `.{id}.{r}.tmp` of F3 step 3, for an envelope id
/// and 8 random characters `r` of the base32 alphabet. `None` if `r` is
/// not exactly that.
pub fn temp_name(id: &[u8; 32], r: &str) -> Option<String> {
    is_base32(r, RANDOM_LEN).then(|| format!(".{}.{r}{TEMP_SUFFIX}", id_text(id)))
}

/// What a directory entry is, as the caller found it without following
/// a link.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EntryKind {
    /// A regular file.
    File,
    /// A directory.
    Directory,
    /// Anything else: a symbolic link, a device, a socket.
    Other,
}

/// What a name at the top level of a folder is (F2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Class<'a> {
    /// `{id}.nightside`, a regular file: a message. `id` is the `{id}` of
    /// the name, not yet checked against the bytes (F4 step 4).
    Message {
        /// The `{id}` of the name.
        id: &'a str,
    },
    /// `.{id}.{r}.tmp`, a regular file: a message being written (F3).
    Temporary {
        /// The `{id}` of the name.
        id: &'a str,
    },
    /// `nightside-descriptor.cbor`, a regular file (F6).
    Descriptor,
    /// Anything else, which a reader ignores (F2): another name, a
    /// directory or a link under any name.
    Ignored,
}

/// Classifies a name at the top level of a folder (F2, F4 step 1). Names
/// are compared byte for byte: an uppercase id, a wrong length, a
/// character outside the alphabet, or any other suffix is ignored, and so
/// is every entry that is not a regular file.
pub fn classify(name: &str, kind: EntryKind) -> Class<'_> {
    if kind != EntryKind::File {
        return Class::Ignored;
    }
    if name == DESCRIPTOR_NAME {
        return Class::Descriptor;
    }
    if let Some(id) = name.strip_suffix(MESSAGE_SUFFIX)
        && is_base32(id, ID_TEXT_LEN)
    {
        return Class::Message { id };
    }
    if let Some(rest) = name
        .strip_prefix('.')
        .and_then(|n| n.strip_suffix(TEMP_SUFFIX))
        && let Some((id, r)) = rest.split_once('.')
        && is_base32(id, ID_TEXT_LEN)
        && is_base32(r, RANDOM_LEN)
    {
        return Class::Temporary { id };
    }
    Class::Ignored
}

/// Whether a file can be a binary envelope: it starts with a CBOR array
/// head, 0x80 to 0x9B (F2). Armor text and an empty file cannot.
pub fn first_byte_ok(bytes: &[u8]) -> bool {
    bytes.first().is_some_and(|b| (0x80..=0x9b).contains(b))
}

/// What the owner's reader does with a message file (F4).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Decision {
    /// The owner already holds a message with this id: not read, not
    /// opened; removed (F4 steps 2 and 6).
    Skip,
    /// The file does not decode strictly as an envelope (yet): left alone
    /// and tried again on the next run (F4 step 3). Report it once it is
    /// [`is_stale`].
    Leave,
    /// The bytes decode, but their envelope id is not the `{id}` of the
    /// name: left alone, reported, never opened (F4 step 4).
    Report {
        /// The envelope id the bytes give.
        found: [u8; 32],
    },
    /// Store the envelope locally and open it, then remove the file (F4
    /// steps 5 and 6). It is stored and reported even if it fails to open.
    Open,
}

impl Decision {
    /// Whether the reader removes the file once it has done what the
    /// decision says (F4 step 6), unless the owner keeps an archive in the
    /// folder.
    pub const fn removes(&self) -> bool {
        matches!(self, Self::Skip | Self::Open)
    }
}

/// F4 steps 2 to 5 for the message file whose name has `{id}` `name_id`:
/// `held` says whether the owner already holds that id, and `found` is
/// the envelope id of the file's bytes, or `None` when they do not decode
/// strictly as an envelope. `found` is not looked at when `held`.
pub fn decide(name_id: &str, held: bool, found: Option<&[u8; 32]>) -> Decision {
    if held {
        return Decision::Skip;
    }
    match found {
        None => Decision::Leave,
        Some(id) if id_text(id) == name_id => Decision::Open,
        Some(id) => Decision::Report { found: *id },
    }
}

/// Whether a time `modified` (Unix seconds) is more than
/// [`STALE_AFTER`] seconds before `now`: an undecodable message file to
/// report (F4 step 3), a temporary file to remove (F4 step 6). A time in
/// the future is not stale.
pub const fn is_stale(modified: u64, now: u64) -> bool {
    now.saturating_sub(modified) > STALE_AFTER
}

/// The start of the hour of `now` (Unix seconds): the modification time a
/// sender sets on a message file (F3 step 5).
pub const fn start_of_hour(now: u64) -> u64 {
    now - now % HOUR
}

#[cfg(any(feature = "drop", feature = "client"))]
mod hashed;

#[cfg(any(feature = "drop", feature = "client"))]
pub use hashed::{
    DescriptorRefusal, check_descriptor, check_envelope, check_header, read_decision,
};

#[cfg(test)]
mod tests {
    use super::*;

    const ID: [u8; 32] = [0x5a; 32];

    #[test]
    fn names() {
        let text = id_text(&ID);
        assert_eq!(text.len(), ID_TEXT_LEN);
        assert_eq!(message_name(&ID), format!("{text}.nightside"));
        let r = random_chars(&[0xff; 5]);
        assert_eq!(r, "77777777");
        assert_eq!(random_chars(&[0; 5]), "aaaaaaaa");
        assert_eq!(temp_name(&ID, &r), Some(format!(".{text}.77777777.tmp")));
        for bad in ["7777777", "777777777", "7777777A", "7777777!", "77777771"] {
            assert_eq!(temp_name(&ID, bad), None, "{bad}");
        }
    }

    #[test]
    fn classes() {
        let text = id_text(&ID);
        let msg = format!("{text}.nightside");
        assert_eq!(
            classify(&msg, EntryKind::File),
            Class::Message { id: &text }
        );
        assert_eq!(classify(&msg, EntryKind::Directory), Class::Ignored);
        assert_eq!(classify(&msg, EntryKind::Other), Class::Ignored);
        let tmp = format!(".{text}.abcdefgh.tmp");
        assert_eq!(
            classify(&tmp, EntryKind::File),
            Class::Temporary { id: &text }
        );
        assert_eq!(
            classify(DESCRIPTOR_NAME, EntryKind::File),
            Class::Descriptor
        );
        assert_eq!(
            classify(DESCRIPTOR_NAME, EntryKind::Directory),
            Class::Ignored
        );
        let upper = text.to_uppercase();
        for name in [
            format!("{upper}.nightside"),
            format!("{}.nightside", &text[..51]),
            format!("{text}a.nightside"),
            format!("{}1.nightside", &text[..51]),
            format!("{}8.nightside", &text[..51]),
            format!("{}9.nightside", &text[..51]),
            format!("{text}.nightside.tmp"),
            format!("{text} (1).nightside"),
            format!("{text}.NIGHTSIDE"),
            format!("{text}.sync-conflict-20261210-120000-ABCDEFG.nightside"),
            format!(".{text}.abcdefg.tmp"),
            format!(".{text}.abcdefgh.TMP"),
            format!("{text}.abcdefgh.tmp"),
            String::from(".nightside"),
            String::from("NIGHTSIDE-DESCRIPTOR.CBOR"),
            String::new(),
        ] {
            assert_eq!(classify(&name, EntryKind::File), Class::Ignored, "{name}");
        }
    }

    #[test]
    fn decisions() {
        let text = id_text(&ID);
        let other = [7u8; 32];
        assert_eq!(decide(&text, true, None), Decision::Skip);
        assert_eq!(decide(&text, true, Some(&other)), Decision::Skip);
        assert_eq!(decide(&text, false, None), Decision::Leave);
        assert_eq!(decide(&text, false, Some(&ID)), Decision::Open);
        assert_eq!(
            decide(&text, false, Some(&other)),
            Decision::Report { found: other }
        );
        assert!(Decision::Skip.removes() && Decision::Open.removes());
        assert!(!Decision::Leave.removes() && !Decision::Report { found: ID }.removes());
        assert!(first_byte_ok(&[0x80]) && first_byte_ok(&[0x9b]));
        assert!(!first_byte_ok(&[]) && !first_byte_ok(&[0x9c]) && !first_byte_ok(b"-----"));
    }

    #[test]
    fn clock() {
        assert!(!is_stale(1_000, 1_000 + STALE_AFTER));
        assert!(is_stale(1_000, 1_001 + STALE_AFTER));
        assert!(!is_stale(5_000, 1_000));
        assert_eq!(start_of_hour(7_199), 3_600);
        assert_eq!(start_of_hour(7_200), 7_200);
        assert_eq!(start_of_hour(0), 0);
    }
}
