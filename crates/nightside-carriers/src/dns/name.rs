// SPDX-License-Identifier: Apache-2.0 OR MIT
//! Zones, the cap and frame names (spec/carriers/dns.md, N2, N3 and N7).
//!
//! A sender cuts an envelope `E` into `count` frames, each one TXT query
//! for `{data}.{index}-{count}.{tag}.{zone}`; a drop reads each name back
//! with [`classify`]. The arithmetic of N3 makes the names of one
//! envelope and zone the same in every implementation.

use alloc::string::String;
use alloc::vec::Vec;

use nightside_core::base32;
use nightside_core::{CarrierKind, Descriptor};

/// The largest envelope the DNS carrier carries, whatever the descriptor
/// says (N7, decision 10).
pub const CAP_MAX: u64 = 4_096;
/// The longest zone, in characters (N2, decision 3).
pub const ZONE_MAX_LEN: usize = 100;
/// The longest frame name, in characters (RFC 1035, as text).
pub const NAME_MAX_LEN: usize = 253;
/// The most frames of one envelope (`count` is at most 99).
pub const COUNT_MAX: usize = 99;
/// The longest data label, in characters.
pub const DATA_LABEL_MAX: usize = 63;
/// The bytes of a tag: the first 10 bytes of SHA-256 of the envelope.
pub const TAG_LEN: usize = 10;
/// The characters of a tag's base32 form.
pub const TAG_TEXT_LEN: usize = 16;

/// What the index label and the tag label take, with their dots: `99-99`
/// and its dot, the 16 characters of the tag and its dot (N3 step 2).
const FIXED_LABELS: usize = 6 + 17;

/// Why frame names cannot be built.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FrameError {
    /// The zone breaks the grammar of N2: lowercase A-label labels of
    /// letters, digits and inner hyphens, at most 100 characters, no
    /// trailing dot.
    Zone,
    /// The envelope is empty: there is nothing to send.
    Empty,
    /// The envelope needs more than 99 frames for this zone. An envelope
    /// within [`CAP_MAX`] never does.
    TooManyFrames,
}

impl core::fmt::Display for FrameError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Self::Zone => "not a zone of spec/carriers/dns.md N2",
            Self::Empty => "the envelope is empty",
            Self::TooManyFrames => "the envelope needs more than 99 frames",
        })
    }
}

/// Whether `zone` is a zone as N2 defines it: one or more labels of 1 to
/// 63 characters, each `a` to `z` and `0` to `9` with inner hyphens, all
/// lowercase, joined by dots, at most [`ZONE_MAX_LEN`] characters, with no
/// trailing dot.
pub fn check_zone(zone: &str) -> Result<(), FrameError> {
    if zone.is_empty() || zone.len() > ZONE_MAX_LEN {
        return Err(FrameError::Zone);
    }
    let let_dig = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit();
    for label in zone.split('.') {
        let b = label.as_bytes();
        let ok = match (b.first(), b.last()) {
            (Some(&first), Some(&last)) => {
                b.len() <= 63
                    && let_dig(first)
                    && let_dig(last)
                    && b.iter().all(|&c| let_dig(c) || c == b'-')
            }
            _ => false,
        };
        if !ok {
            return Err(FrameError::Zone);
        }
    }
    Ok(())
}

/// The zone the DNS carrier sends to (N10): the first address of the
/// descriptor's first `dns` carrier, with that carrier's cap `C` (N7).
/// `None` when the descriptor lists no `dns` carrier.
pub fn first_zone(descriptor: &Descriptor) -> Option<(&str, u64)> {
    let carrier = descriptor
        .carriers
        .iter()
        .find(|c| c.kind == CarrierKind::Dns)?;
    let zone = carrier.addrs.first()?;
    Some((zone.as_str(), cap(descriptor, carrier.max)))
}

/// The compact cap `C` of the DNS carrier (N7): the smallest of
/// [`CAP_MAX`], the descriptor's `limits.compact`, and `max`, the `max` of
/// the `dns` carrier entry when it has one.
pub fn cap(descriptor: &Descriptor, max: Option<u64>) -> u64 {
    let c = CAP_MAX.min(descriptor.limits.compact);
    max.map_or(c, |m| m.min(c))
}

/// The bytes of the envelope one frame carries for a zone of `zone_len`
/// characters (N3 step 2): `R = 253 - zone_len - 1 - 17 - 6` characters
/// of room, `D = R - ceil(R / 64)` characters of base32 rounded down to a
/// multiple of 8, `B = D * 5 / 8` bytes. 125 for a zone of 19
/// characters, 75 for one of 100. `None` for a zone longer than
/// [`ZONE_MAX_LEN`].
pub const fn frame_bytes(zone_len: usize) -> Option<usize> {
    if zone_len == 0 || zone_len > ZONE_MAX_LEN {
        return None;
    }
    let room = NAME_MAX_LEN - zone_len - 1 - FIXED_LABELS;
    let chars = room - room.div_ceil(DATA_LABEL_MAX + 1);
    let chars = chars - chars % 8;
    Some(chars * 5 / 8)
}

/// The number of frames an envelope of `len` bytes takes for a zone of
/// `zone_len` characters: `ceil(len / B)` (N3 step 3).
pub const fn frame_count(len: usize, zone_len: usize) -> Option<usize> {
    match frame_bytes(zone_len) {
        Some(b) => Some(len.div_ceil(b)),
        None => None,
    }
}

/// The tag of an envelope: the first 10 bytes of SHA-256 of it (N3 step
/// 1).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Tag(pub [u8; TAG_LEN]);

impl Tag {
    /// The 16 characters of base32 in a frame name.
    pub fn to_text(&self) -> String {
        base32::encode(&self.0)
    }

    /// Reads the tag label: exactly 16 characters of lowercase base32.
    pub fn from_text(text: &[u8]) -> Option<Self> {
        if text.len() != TAG_TEXT_LEN {
            return None;
        }
        let text = core::str::from_utf8(text).ok()?;
        let bytes = base32::decode(text).ok()?;
        <[u8; TAG_LEN]>::try_from(bytes.as_slice()).ok().map(Self)
    }
}

/// The tag of `envelope` (N3 step 1), through nightside-core's SHA-256.
#[cfg(any(feature = "drop", feature = "client"))]
pub fn tag_of(envelope: &[u8]) -> Tag {
    // `from_header_bytes` is SHA-256 of the bytes given, whatever they
    // are; it fails only if the library refuses its input, which it does
    // not for at most 1 MiB per call, so the zero tag is never used.
    let digest = nightside_core::EnvelopeId::from_header_bytes(envelope)
        .map(|id| id.0)
        .unwrap_or([0; 32]);
    let mut tag = [0; TAG_LEN];
    tag.copy_from_slice(&digest[..TAG_LEN]);
    Tag(tag)
}

/// The frame names of `envelope` for `zone` (N3), frame 1 first.
///
/// # Errors
///
/// As [`frame_names_with_tag`].
#[cfg(any(feature = "drop", feature = "client"))]
pub fn frame_names(envelope: &[u8], zone: &str) -> Result<Vec<String>, FrameError> {
    frame_names_with_tag(envelope, zone, &tag_of(envelope))
}

/// The frame names of `envelope` for `zone` with the tag `tag`, which
/// must be [`tag_of`] the envelope for a drop to take them (N3 steps 1 to
/// 4): frame `index` carries bytes `(index - 1) * B` up to `min(index *
/// B, n)` as base32, in labels of 63 characters from the left.
///
/// # Errors
///
/// [`FrameError::Zone`] for a zone N2 does not allow,
/// [`FrameError::Empty`] for an empty envelope, and
/// [`FrameError::TooManyFrames`] past 99 frames. The cap `C` is the
/// caller's to check (N7).
pub fn frame_names_with_tag(
    envelope: &[u8],
    zone: &str,
    tag: &Tag,
) -> Result<Vec<String>, FrameError> {
    check_zone(zone)?;
    let b = frame_bytes(zone.len()).ok_or(FrameError::Zone)?;
    if envelope.is_empty() {
        return Err(FrameError::Empty);
    }
    let count = envelope.len().div_ceil(b);
    if count > COUNT_MAX {
        return Err(FrameError::TooManyFrames);
    }
    let tag = tag.to_text();
    let mut names = Vec::with_capacity(count);
    for (i, slice) in envelope.chunks(b).enumerate() {
        let data = base32::encode(slice);
        let mut name = String::with_capacity(NAME_MAX_LEN);
        for (j, label) in data.as_bytes().chunks(DATA_LABEL_MAX).enumerate() {
            if j > 0 {
                name.push('.');
            }
            // Base32 is ASCII.
            name.extend(label.iter().map(|&c| char::from(c)));
        }
        name.push_str(&alloc::format!(".{}-{count}.{tag}.{zone}", i + 1));
        names.push(name);
    }
    Ok(names)
}

/// One frame read from its name.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Frame {
    /// `index`, 1 to `count`.
    pub index: u8,
    /// `count`, 1 to 99.
    pub count: u8,
    /// The tag.
    pub tag: Tag,
    /// The slice of the envelope the data labels carry, not empty.
    pub data: Vec<u8>,
}

/// What a query name is, for the name server of a zone (N4).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Classified {
    /// Not at or under the zone.
    OutOfZone,
    /// At or under the zone, with fewer than three labels below it: the
    /// zone itself, `{tag}.{zone}` or `{index}-{count}.{tag}.{zone}`, as a
    /// resolver doing QNAME minimisation asks them. Never a frame; it gets
    /// an empty NOERROR answer.
    NotAFrame,
    /// Three or more labels below the zone that do not make a frame (N4
    /// step 2): a tag that is not 16 characters of base32, an index label
    /// that is not `index-count` with 1 <= index <= count <= 99 and no
    /// leading zero, or data that is not valid base32 (a character outside
    /// the alphabet, a label over 63 characters, a length whose remainder
    /// modulo 8 is 1, 3 or 6, or non-zero pad bits).
    Malformed,
    /// A frame.
    Frame(Frame),
}

/// A `num` of N3: 1 to 99, no leading zero.
fn num(text: &[u8]) -> Option<u8> {
    match *text {
        [a @ b'1'..=b'9'] => Some(a - b'0'),
        [a @ b'1'..=b'9', b @ b'0'..=b'9'] => Some((a - b'0') * 10 + (b - b'0')),
        _ => None,
    }
}

/// Reads a query name, as its labels in any case, for `zone`, given as
/// its labels in lowercase (N3, N4 step 2). Every label is folded to
/// lowercase before it is read; data labels are read left to right, any
/// number of them, each 1 to 63 characters.
pub fn classify(labels: &[&[u8]], zone: &[&[u8]]) -> Classified {
    let Some(below) = labels.len().checked_sub(zone.len()) else {
        return Classified::OutOfZone;
    };
    let in_zone = labels.get(below..).is_some_and(|tail| {
        tail.iter()
            .zip(zone)
            .all(|(a, b)| a.eq_ignore_ascii_case(b))
    });
    if !in_zone {
        return Classified::OutOfZone;
    }
    let (Some(data), Some(&index_label), Some(&tag_label)) = (
        below.checked_sub(2).and_then(|n| labels.get(..n)),
        below.checked_sub(2).and_then(|n| labels.get(n)),
        below.checked_sub(1).and_then(|n| labels.get(n)),
    ) else {
        return Classified::NotAFrame;
    };
    if data.is_empty() {
        return Classified::NotAFrame;
    }
    let Some(tag) = Tag::from_text(&tag_label.to_ascii_lowercase()) else {
        return Classified::Malformed;
    };
    let index_label = index_label.to_ascii_lowercase();
    let mut parts = index_label.splitn(2, |&b| b == b'-');
    let (Some(index), Some(count)) = (parts.next().and_then(num), parts.next().and_then(num))
    else {
        return Classified::Malformed;
    };
    if index > count {
        return Classified::Malformed;
    }
    let mut text = String::new();
    for label in data {
        if label.is_empty()
            || label.len() > DATA_LABEL_MAX
            || !label
                .iter()
                .all(|&c| matches!(c.to_ascii_lowercase(), b'a'..=b'z' | b'2'..=b'7'))
        {
            return Classified::Malformed;
        }
        text.extend(label.iter().map(|&c| char::from(c.to_ascii_lowercase())));
    }
    match base32::decode(&text) {
        Ok(bytes) if !bytes.is_empty() => Classified::Frame(Frame {
            index,
            count,
            tag,
            data: bytes,
        }),
        _ => Classified::Malformed,
    }
}

/// [`classify`] for a name in presentation form (no trailing dot) and a
/// zone as text, for tests and test vectors.
pub fn classify_name(name: &str, zone: &str) -> Classified {
    let labels: Vec<&[u8]> = name.split('.').map(str::as_bytes).collect();
    let zone: Vec<&[u8]> = zone.split('.').map(str::as_bytes).collect();
    classify(&labels, &zone)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn arithmetic_of_n3() {
        assert_eq!(frame_bytes(19), Some(125));
        assert_eq!(frame_bytes(100), Some(75));
        assert_eq!(frame_bytes(101), None);
        assert_eq!(frame_count(4_096, 19), Some(33));
        assert_eq!(frame_count(4_096, 100), Some(55));
        assert_eq!(frame_count(1_332, 19), Some(11));
        assert_eq!(frame_count(1_876, 19), Some(16));
        for zone_len in 1..=ZONE_MAX_LEN {
            let b = frame_bytes(zone_len).unwrap();
            assert!(frame_count(CAP_MAX as usize, zone_len).unwrap() <= COUNT_MAX);
            // A full frame name fits in 253 characters.
            let chars = base32::encoded_len(b);
            let labels = chars.div_ceil(DATA_LABEL_MAX);
            assert!(chars + labels + FIXED_LABELS + zone_len <= NAME_MAX_LEN);
        }
    }

    #[test]
    fn zones() {
        for ok in ["in.drop.example.com", "a", "x-1.y", "0.a-b"] {
            assert_eq!(check_zone(ok), Ok(()), "{ok}");
        }
        let long = "a".repeat(64);
        for bad in [
            "",
            "In.drop.example.com",
            "a.",
            ".a",
            "a..b",
            "-a.b",
            "a-.b",
            "a_b.c",
            long.as_str(),
        ] {
            assert_eq!(check_zone(bad), Err(FrameError::Zone), "{bad}");
        }
        let hundred = alloc::format!("{}.{}", "a".repeat(63), "b".repeat(36));
        assert_eq!(hundred.len(), 100);
        assert_eq!(check_zone(&hundred), Ok(()));
        assert_eq!(
            check_zone(&alloc::format!("{hundred}c")),
            Err(FrameError::Zone)
        );
    }

    #[test]
    fn names_read_back() {
        let tag = Tag([7; TAG_LEN]);
        let envelope: Vec<u8> = (0..1_000u32).map(|i| (i * 7) as u8).collect();
        let zone = "in.drop.example.com";
        let names = frame_names_with_tag(&envelope, zone, &tag).unwrap();
        assert_eq!(names.len(), 8);
        let mut joined = Vec::new();
        for (i, name) in names.iter().enumerate() {
            assert!(name.len() <= NAME_MAX_LEN);
            let upper = name.to_ascii_uppercase();
            match classify_name(&upper, zone) {
                Classified::Frame(f) => {
                    assert_eq!((f.index as usize, f.count, f.tag), (i + 1, 8, tag));
                    joined.extend(f.data);
                }
                other => panic!("{other:?}"),
            }
        }
        assert_eq!(joined, envelope);
        assert_eq!(
            frame_names_with_tag(&[], zone, &tag),
            Err(FrameError::Empty)
        );
    }

    #[test]
    fn classification() {
        let zone = "in.drop.example.com";
        let tag = "aaaaaaaaaaaaaaaa";
        let c = |n: &str| classify_name(n, zone);
        assert_eq!(c("example.com"), Classified::OutOfZone);
        assert_eq!(c("in.drop.example.org"), Classified::OutOfZone);
        assert_eq!(c(zone), Classified::NotAFrame);
        assert_eq!(c(&alloc::format!("{tag}.{zone}")), Classified::NotAFrame);
        assert_eq!(
            c(&alloc::format!("1-1.{tag}.{zone}")),
            Classified::NotAFrame
        );
        assert!(matches!(
            c(&alloc::format!("me.1-1.{tag}.{zone}")),
            Classified::Frame(_)
        ));
        for bad in [
            "me.0-1",
            "me.2-1",
            "me.1-100",
            "me.01-1",
            "me.1-01",
            "me.1",
            "me.1-",
            "me.-1",
            "me.1-1-1",
            "m1.1-1",
            "m8.1-1",
            "m9.1-1",
            "m-.1-1",
            "mf.1-1",
            "m.1-1",
            "mzx.1-1",
            "mzxw6y.1-1",
        ] {
            assert_eq!(
                c(&alloc::format!("{bad}.{tag}.{zone}")),
                Classified::Malformed,
                "{bad}"
            );
        }
        // A 15-character tag, a 64-character data label.
        assert_eq!(
            c(&alloc::format!("me.1-1.aaaaaaaaaaaaaaa.{zone}")),
            Classified::Malformed
        );
        let long = "a".repeat(64);
        assert_eq!(
            c(&alloc::format!("{long}.1-1.{tag}.{zone}")),
            Classified::Malformed
        );
    }
}
