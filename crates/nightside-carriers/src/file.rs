// SPDX-License-Identifier: Apache-2.0 OR MIT
//! The file carrier (spec/carriers/file.md), without I/O.
//!
//! A `.nightside` file is exactly a compact envelope, binary or as one
//! armor block, and a descriptor file is exactly a signed descriptor. This
//! module holds the rules a writer and a reader apply to those bytes; the
//! caller reads and writes the files.
//!
//! | Item | Section |
//! |---|---|
//! | [`FileKind`], [`read_message`], [`read_descriptor`] | E3, the first-byte rule |
//! | [`message_file_name`], [`DESCRIPTOR_FILE_NAME`], [`Form`], the media types | E2, names and media types |
//! | [`hour_start`] | E4, the modification time a writer sets |
//! | [`MessageFile`], [`HeldIds`] | E7, the reader steps 1 to 4 |
//! | `check_descriptor_file` (feature `drop` or `client`) | E6, the descriptor file |
//!
//! With the `file` feature alone the module computes no hash, so it takes
//! an envelope id from the caller ([`message_file_name`]). With `drop` or
//! `client` too, which bring SHA-256 and signature verification,
//! [`MessageFile::id`] computes the id from the header bytes and
//! `check_descriptor_file` verifies a descriptor file (E6).
//!
//! The file carrier has no carrier kind and is never listed in a
//! descriptor (E8): nothing here reads a descriptor's `carriers`.

use alloc::borrow::Cow;
use alloc::collections::BTreeSet;
use alloc::string::String;
use core::fmt;

use nightside_armor::ArmorError;
use nightside_core::{Envelope, base32};

/// The extension of a message file, binary or armored (E2, decision 1),
/// with its dot.
pub const MESSAGE_EXTENSION: &str = ".nightside";

/// The name a writer gives a descriptor file (E2, decision 3): the name
/// the no-script page uses for its download (spec/carriers/http.md H20).
pub const DESCRIPTOR_FILE_NAME: &str = "nightside-descriptor.cbor";

/// The media type of a binary message file (E2, decision 2):
/// `application/cbor`, registered by RFC 8949.
pub const BINARY_MEDIA_TYPE: &str = "application/cbor";

/// The media type of an armored message file (E2, decision 2).
pub const ARMOR_MEDIA_TYPE: &str = "text/plain; charset=us-ascii";

/// The media type of a descriptor file (E2, decision 2).
pub const DESCRIPTOR_MEDIA_TYPE: &str = "application/cbor";

/// The precision of the modification time a writer sets (E4), in seconds:
/// one hour, as a drop keeps (spec/carriers/http.md H14).
pub const MTIME_PRECISION: u64 = 3_600;

/// What a file holds, decided by its first byte alone (E3, decision 4).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum FileKind {
    /// A binary envelope: the first byte is 0x80 to 0x9B, a CBOR array
    /// head of definite length.
    Envelope,
    /// A descriptor: the first byte is 0xA0 to 0xBB, a CBOR map head of
    /// definite length.
    Descriptor,
    /// Armor text: any other first byte, and an empty file. An empty file
    /// is invalid (E3).
    Armor,
}

impl FileKind {
    /// The kind of a file whose first byte is `first` (`None` for an
    /// empty file).
    pub const fn of_first_byte(first: Option<u8>) -> Self {
        match first {
            Some(0x80..=0x9b) => Self::Envelope,
            Some(0xa0..=0xbb) => Self::Descriptor,
            _ => Self::Armor,
        }
    }

    /// The kind of `file`, from its first byte.
    pub fn of(file: &[u8]) -> Self {
        Self::of_first_byte(file.first().copied())
    }

    /// Whether a file of this kind holds a message: a binary envelope or
    /// armor text, which decodes to one or is invalid.
    pub const fn is_message(self) -> bool {
        matches!(self, Self::Envelope | Self::Armor)
    }

    /// The kind's name in an error message and the test vectors:
    /// `envelope`, `descriptor` or `armor`.
    pub const fn name(self) -> &'static str {
        match self {
            Self::Envelope => "envelope",
            Self::Descriptor => "descriptor",
            Self::Armor => "armor",
        }
    }

    /// What a file of this kind is, for a person.
    pub const fn describe(self) -> &'static str {
        match self {
            Self::Envelope => "a binary envelope (a sealed message)",
            Self::Descriptor => "a descriptor",
            Self::Armor => "text, read as an armor block (a sealed message)",
        }
    }
}

/// The two forms of a message file (E2).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Form {
    /// The compact envelope's bytes, the default for every size.
    Binary,
    /// One armor block (spec/armor.md, A2), only when the person asks for
    /// text.
    Armored,
}

impl Form {
    /// The media type a writer labels the form with where a medium asks
    /// for one (E2, decision 2). A reader never relies on it.
    pub const fn media_type(self) -> &'static str {
        match self {
            Self::Binary => BINARY_MEDIA_TYPE,
            Self::Armored => ARMOR_MEDIA_TYPE,
        }
    }

    /// The form's name in the test vectors: `binary` or `armored`.
    pub const fn name(self) -> &'static str {
        match self {
            Self::Binary => "binary",
            Self::Armored => "armored",
        }
    }
}

/// What a reader expects a file to hold (E3).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Expected {
    /// A message: `nightside open`, a drop's `POST {addr}/file`.
    Message,
    /// A descriptor: `nightside seal --to`, a sender's client.
    Descriptor,
}

impl Expected {
    /// The name in an error message and the test vectors: `message` or
    /// `descriptor`.
    pub const fn name(self) -> &'static str {
        match self {
            Self::Message => "message",
            Self::Descriptor => "descriptor",
        }
    }
}

/// Why a file was refused.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FileError {
    /// The file is of another kind than the reader expects (E3). The
    /// reader does not try to read it as the kind it expected.
    WrongKind {
        /// What the reader expects.
        expected: Expected,
        /// What the first byte says the file is.
        found: FileKind,
    },
    /// Armor text that is not a valid block, or a file too large for the
    /// reader's cap (spec/armor.md, A3 and A4; E5). An empty file is
    /// [`ArmorError::Invalid`].
    Armor(ArmorError),
    /// The envelope does not strictly decode (E7 step 3): a truncated
    /// file, trailing bytes, or anything the schema refuses.
    Envelope(nightside_core::Error),
    /// The descriptor does not strictly decode, or a signature does not
    /// verify (E6).
    Descriptor(nightside_core::Error),
    /// The descriptor's owner fingerprint is not the one the sender
    /// pinned (E6). Nothing may be sealed to it.
    FingerprintMismatch {
        /// The descriptor's owner fingerprint, in its 52-character text
        /// form.
        found: String,
    },
    /// The owner already holds a message with this envelope id (E7 step
    /// 4): the file is not opened again.
    AlreadyHeld,
}

impl FileError {
    /// The failure's name in the test vectors: `wrong-kind`, `invalid`,
    /// `too-large`, `envelope`, `descriptor`, `fingerprint` or
    /// `already-held`.
    pub const fn name(&self) -> &'static str {
        match self {
            Self::WrongKind { .. } => "wrong-kind",
            Self::Armor(ArmorError::Invalid) => "invalid",
            Self::Armor(ArmorError::TooLarge) => "too-large",
            Self::Envelope(_) => "envelope",
            Self::Descriptor(_) => "descriptor",
            Self::FingerprintMismatch { .. } => "fingerprint",
            Self::AlreadyHeld => "already-held",
        }
    }
}

impl fmt::Display for FileError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::WrongKind {
                expected: Expected::Message,
                found,
            } => write!(
                f,
                "the file is {}, not a message (its first byte says so)",
                found.describe()
            ),
            Self::WrongKind {
                expected: Expected::Descriptor,
                found,
            } => write!(
                f,
                "the file is {}, not a descriptor (its first byte says so)",
                found.describe()
            ),
            Self::Armor(e) => write!(f, "{e}"),
            Self::Envelope(e) => write!(f, "not a valid envelope: {e}"),
            Self::Descriptor(e) => write!(f, "not a valid descriptor: {e}"),
            Self::FingerprintMismatch { found } => write!(
                f,
                "the descriptor's fingerprint {found} is not the pinned fingerprint"
            ),
            Self::AlreadyHeld => f.write_str("a message with this envelope id is already held"),
        }
    }
}

impl core::error::Error for FileError {}

/// E3 for a reader that expects `expected`: `Ok` with the kind when the
/// file is of that kind, else [`FileError::WrongKind`]. A binary envelope
/// and armor text are both messages.
///
/// # Errors
///
/// [`FileError::WrongKind`], naming what the first byte says the file is.
pub fn expect(file: &[u8], expected: Expected) -> Result<FileKind, FileError> {
    let found = FileKind::of(file);
    let fits = match expected {
        Expected::Message => found.is_message(),
        Expected::Descriptor => found == FileKind::Descriptor,
    };
    if fits {
        Ok(found)
    } else {
        Err(FileError::WrongKind { expected, found })
    }
}

/// The name a writer gives a message file (E2, decision 3):
/// `{id}.nightside`, `{id}` the envelope id in its 52-character text form
/// (lowercase base32 without padding). Nothing else goes in the name.
pub fn message_file_name(id: &[u8; 32]) -> String {
    let mut name = base32::encode(id);
    name.push_str(MESSAGE_EXTENSION);
    name
}

/// The modification time a writer sets (E4): the start of the hour of
/// `unix_seconds`, a multiple of 3,600 seconds of Unix time.
pub const fn hour_start(unix_seconds: u64) -> u64 {
    unix_seconds - unix_seconds % MTIME_PRECISION
}

/// A message file read through E7 steps 1 to 3: of a message kind, its
/// envelope taken out (the binary bytes, or the A3 decode of the armor
/// block), and strictly decoded.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MessageFile<'a> {
    form: Form,
    envelope: Cow<'a, [u8]>,
    /// Where the exact header bytes are in `envelope`.
    header: core::ops::Range<usize>,
}

/// E7 steps 1 to 3 for a whole file: reads the first byte and refuses a
/// descriptor (E3), takes the envelope out (binary, or A3 for armor), and
/// decodes it strictly as an `envelope`.
///
/// `compact_cap` is the largest envelope the reader takes (E5): an armored
/// file over `A(compact_cap)` or a binary file over `compact_cap` is
/// refused as too large. A local reader that sets no cap passes
/// `u64::MAX`.
///
/// The file's name, times and media type play no part (E7).
///
/// # Errors
///
/// [`FileError::WrongKind`] for a descriptor; [`FileError::Armor`] for
/// armor text that is not a valid block (an empty file included) or a file
/// over the cap; [`FileError::Envelope`] when the envelope does not
/// strictly decode.
pub fn read_message(file: &[u8], compact_cap: u64) -> Result<MessageFile<'_>, FileError> {
    let kind = expect(file, Expected::Message)?;
    let form = if kind == FileKind::Envelope {
        Form::Binary
    } else {
        Form::Armored
    };
    let envelope =
        nightside_armor::read_nightside_file(file, compact_cap).map_err(FileError::Armor)?;
    let header = header_range(&envelope)?;
    Ok(MessageFile {
        form,
        envelope,
        header,
    })
}

/// Strictly decodes `envelope` and returns where its header bytes are.
fn header_range(envelope: &[u8]) -> Result<core::ops::Range<usize>, FileError> {
    let decoded = Envelope::decode(envelope).map_err(FileError::Envelope)?;
    // The array head holds 1 + N items, N >= 1, and the header follows it.
    let items = decoded.parts().len() + 1;
    let start = cbor_head_len(items as u64);
    Ok(start..start + decoded.header_bytes().len())
}

/// The length of a CBOR head with argument `arg`, in its shortest form.
const fn cbor_head_len(arg: u64) -> usize {
    if arg < 24 {
        1
    } else if arg <= 0xff {
        2
    } else if arg <= 0xffff {
        3
    } else if arg <= 0xffff_ffff {
        5
    } else {
        9
    }
}

impl<'a> MessageFile<'a> {
    /// The file's form.
    pub fn form(&self) -> Form {
        self.form
    }

    /// The envelope's bytes, exactly (E1).
    pub fn envelope_bytes(&self) -> &[u8] {
        &self.envelope
    }

    /// The envelope's bytes, borrowed from the file when it is binary.
    pub fn into_envelope_bytes(self) -> Cow<'a, [u8]> {
        self.envelope
    }

    /// The exact header bytes, from which the envelope id is computed
    /// (spec/sealing.md, S3).
    pub fn header_bytes(&self) -> &[u8] {
        self.envelope.get(self.header.clone()).unwrap_or_default()
    }

    /// The decoded envelope, its chunks borrowed from this file.
    ///
    /// # Errors
    ///
    /// None in practice: the bytes were decoded strictly when the file was
    /// read.
    pub fn envelope(&self) -> Result<Envelope<'_>, nightside_core::Error> {
        Envelope::decode(&self.envelope)
    }

    /// The envelope id: SHA-256 of the exact header bytes (S3).
    ///
    /// # Errors
    ///
    /// None in practice: SHA-256 takes any bytes.
    #[cfg(any(feature = "drop", feature = "client"))]
    pub fn id(&self) -> Result<nightside_core::EnvelopeId, nightside_core::Error> {
        nightside_core::EnvelopeId::from_header_bytes(self.header_bytes())
    }

    /// The name a writer gives this message's file (E2): `{id}.nightside`.
    ///
    /// # Errors
    ///
    /// As [`MessageFile::id`].
    #[cfg(any(feature = "drop", feature = "client"))]
    pub fn file_name(&self) -> Result<String, nightside_core::Error> {
        Ok(message_file_name(self.id()?.as_bytes()))
    }
}

/// The envelope ids of the messages an owner holds, for E7 step 4: a file
/// can be copied any number of times, and the owner opens each message
/// once (spec/sealing.md, S9, "Replay").
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct HeldIds {
    ids: BTreeSet<[u8; 32]>,
}

impl HeldIds {
    /// No message held.
    pub fn new() -> Self {
        Self::default()
    }

    /// Whether a message with envelope id `id` is held.
    pub fn holds(&self, id: &[u8; 32]) -> bool {
        self.ids.contains(id)
    }

    /// E7 step 4: records `id` as held, or refuses it when it already is.
    ///
    /// # Errors
    ///
    /// [`FileError::AlreadyHeld`] when a message with this id is held.
    pub fn take(&mut self, id: &[u8; 32]) -> Result<(), FileError> {
        if self.ids.insert(*id) {
            Ok(())
        } else {
            Err(FileError::AlreadyHeld)
        }
    }

    /// How many messages are held.
    pub fn len(&self) -> usize {
        self.ids.len()
    }

    /// Whether no message is held.
    pub fn is_empty(&self) -> bool {
        self.ids.is_empty()
    }
}

/// E3 for a descriptor file (E6): the file's bytes when its first byte is
/// a map head. A descriptor file holds exactly the signed descriptor's
/// bytes, with no armor (decision 6). Nothing is decoded here.
///
/// # Errors
///
/// [`FileError::WrongKind`] for a binary envelope or text.
pub fn read_descriptor(file: &[u8]) -> Result<&[u8], FileError> {
    expect(file, Expected::Descriptor).map(|_| file)
}

/// A descriptor file that passed E6: strictly decoded, both owner
/// signatures verified, and its fingerprint checked against the pinned
/// one when there was one.
#[cfg(any(feature = "drop", feature = "client"))]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CheckedDescriptor {
    /// The verified descriptor.
    pub descriptor: nightside_core::Descriptor,
    /// Its owner fingerprint.
    pub fingerprint: nightside_core::Fingerprint,
    /// Whether the fingerprint was checked against one the sender has
    /// from somewhere other than the file. When not, a client shows the
    /// fingerprint and says it is unpinned (E6).
    pub pinned: bool,
}

/// E6: reads a descriptor file a sender's client is given. Refuses any
/// other kind (E3), decodes the descriptor strictly, verifies both owner
/// signatures, and checks its owner fingerprint against `pinned` when the
/// sender has one, before any key or limit in it is used.
///
/// # Errors
///
/// [`FileError::WrongKind`] for a message file; [`FileError::Descriptor`]
/// when the descriptor does not decode or a signature does not verify;
/// [`FileError::FingerprintMismatch`] when the fingerprint is not
/// `pinned`.
#[cfg(any(feature = "drop", feature = "client"))]
pub fn check_descriptor_file(
    file: &[u8],
    pinned: Option<&nightside_core::Fingerprint>,
) -> Result<CheckedDescriptor, FileError> {
    let bytes = read_descriptor(file)?;
    let descriptor = nightside_core::Descriptor::decode(bytes).map_err(FileError::Descriptor)?;
    descriptor.verify().map_err(FileError::Descriptor)?;
    let fingerprint = descriptor.fingerprint().map_err(FileError::Descriptor)?;
    if let Some(pinned) = pinned
        && *pinned != fingerprint
    {
        return Err(FileError::FingerprintMismatch {
            found: fingerprint.to_base32(),
        });
    }
    Ok(CheckedDescriptor {
        descriptor,
        fingerprint,
        pinned: pinned.is_some(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn first_byte_rule_covers_every_byte() {
        assert_eq!(FileKind::of(&[]), FileKind::Armor);
        for b in 0..=255u8 {
            let want = match b {
                0x80..=0x9b => FileKind::Envelope,
                0xa0..=0xbb => FileKind::Descriptor,
                _ => FileKind::Armor,
            };
            assert_eq!(FileKind::of(&[b]), want, "{b:#04x}");
        }
        // Indefinite and reserved heads are text, so invalid.
        for b in [0x9c, 0x9d, 0x9e, 0x9f, 0xbc, 0xbf] {
            assert_eq!(FileKind::of(&[b]), FileKind::Armor);
        }
    }

    #[test]
    fn expected_kinds() {
        assert_eq!(expect(&[0x83], Expected::Message), Ok(FileKind::Envelope));
        assert_eq!(expect(b"-----", Expected::Message), Ok(FileKind::Armor));
        assert_eq!(expect(&[], Expected::Message), Ok(FileKind::Armor));
        assert_eq!(
            expect(&[0xa5], Expected::Message),
            Err(FileError::WrongKind {
                expected: Expected::Message,
                found: FileKind::Descriptor
            })
        );
        assert_eq!(
            expect(&[0xa5], Expected::Descriptor),
            Ok(FileKind::Descriptor)
        );
        for (file, found) in [
            (&[0x83u8][..], FileKind::Envelope),
            (b"-----", FileKind::Armor),
            (&[], FileKind::Armor),
        ] {
            assert_eq!(
                read_descriptor(file),
                Err(FileError::WrongKind {
                    expected: Expected::Descriptor,
                    found
                })
            );
        }
    }

    #[test]
    fn names_and_times() {
        let name = message_file_name(&[0; 32]);
        assert_eq!(name.len(), 52 + 10);
        assert_eq!(name, alloc::format!("{}.nightside", "a".repeat(52)));
        assert_eq!(hour_start(0), 0);
        assert_eq!(hour_start(3_599), 0);
        assert_eq!(hour_start(3_600), 3_600);
        assert_eq!(hour_start(1_765_000_123), 1_764_997_200);
        assert_eq!(Form::Binary.media_type(), "application/cbor");
        assert_eq!(Form::Armored.media_type(), "text/plain; charset=us-ascii");
    }

    #[test]
    fn empty_and_text_files_are_invalid_messages() {
        assert_eq!(
            read_message(&[], u64::MAX),
            Err(FileError::Armor(ArmorError::Invalid))
        );
        assert_eq!(
            read_message(&[0x9f, 0x01], u64::MAX),
            Err(FileError::Armor(ArmorError::Invalid))
        );
        // A binary file that is not an envelope fails the strict decode.
        assert!(matches!(
            read_message(&[0x82, 0x01], u64::MAX),
            Err(FileError::Envelope(_))
        ));
    }

    #[test]
    fn held_ids() {
        let mut held = HeldIds::new();
        assert!(held.is_empty());
        assert_eq!(held.take(&[1; 32]), Ok(()));
        assert!(held.holds(&[1; 32]));
        assert_eq!(held.take(&[1; 32]), Err(FileError::AlreadyHeld));
        assert_eq!(held.take(&[2; 32]), Ok(()));
        assert_eq!(held.len(), 2);
    }
}
