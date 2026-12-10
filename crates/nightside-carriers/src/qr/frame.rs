// SPDX-License-Identifier: Apache-2.0 OR MIT
//! Frames (Q2), splitting and the tag (Q3), the set builder (Q4) and the
//! size limit (Q6) of spec/carriers/qr.md.

use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use nightside_core::{Descriptor, Envelope, base32};

/// SHA-256 (FIPS 180-4) of the given bytes, supplied by the caller (see
/// the module documentation). Payloads here are at most [`MAX_PAYLOAD`]
/// bytes.
pub type Sha256 = fn(&[u8]) -> [u8; 32];

/// The largest payload, in bytes (Q6, decision 6).
pub const MAX_PAYLOAD: usize = 32_768;
/// The most frames in a set (Q6, decision 6).
pub const MAX_FRAMES: usize = 99;
/// The smallest `F` a writer may choose (Q3).
pub const MIN_FRAME_BYTES: usize = 16;
/// The largest `F` a writer may choose: what one version 40 symbol holds
/// at level L (Q2, Q3). Other levels hold less (see
/// [`max_frame_bytes`](super::max_frame_bytes)).
pub const MAX_FRAME_BYTES: usize = 2_667;
/// The `F` a writer uses unless told otherwise (Q3).
pub const DEFAULT_FRAME_BYTES: usize = 1_000;
/// The most characters of framing in one frame: `NS1M/99/99/`, the tag
/// and its `/` (Q2).
pub const MAX_FRAMING: usize = 28;
/// The most characters in one frame: a version 40 symbol at level L in
/// alphanumeric mode (Q2).
pub const MAX_FRAME_CHARS: usize = 4_296;
/// The bytes of SHA-256 the tag keeps (Q3).
pub const TAG_LEN: usize = 10;
/// The characters of the tag in base32 (Q2).
pub const TAG_TEXT_LEN: usize = 16;

/// What a set of frames carries (Q2, `kind`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Kind {
    /// `M`: a compact envelope.
    Message,
    /// `D`: a signed descriptor.
    Descriptor,
}

impl Kind {
    /// The letter of the frame grammar, `M` or `D`.
    pub const fn letter(self) -> char {
        match self {
            Self::Message => 'M',
            Self::Descriptor => 'D',
        }
    }

    const fn from_letter(b: u8) -> Option<Self> {
        match b {
            b'M' => Some(Self::Message),
            b'D' => Some(Self::Descriptor),
            _ => None,
        }
    }
}

/// Why a writer refuses a payload (Q3, Q6).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WriteError {
    /// `F` is outside 16 to 2,667.
    FrameBytes,
    /// The payload is empty: no frame can hold an empty slice.
    Empty,
    /// The payload is over 32,768 bytes, or needs over 99 frames.
    TooLarge,
}

impl core::fmt::Display for WriteError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Self::FrameBytes => "the payload bytes per frame must be 16 to 2667",
            Self::Empty => "the payload is empty",
            Self::TooLarge => {
                "the payload is too large for QR codes: at most 32768 bytes in at most 99 codes"
            }
        })
    }
}

/// Why a text that starts like a frame is a damaged frame (Q4 step 2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FrameError {
    /// It does not match the `frame` rule of Q2.
    Grammar,
    /// Its `index` is greater than its `count`.
    IndexOverCount,
    /// Its data has a length no byte string encodes to (1, 3 or 6
    /// characters past a multiple of 8).
    Base32Length,
    /// Its data has non-zero pad bits in its last character.
    Base32PadBits,
}

impl FrameError {
    /// The name the test vectors give the failure.
    pub const fn name(self) -> &'static str {
        match self {
            Self::Grammar => "grammar",
            Self::IndexOverCount => "index-over-count",
            Self::Base32Length => "base32-length",
            Self::Base32PadBits => "base32-pad-bits",
        }
    }
}

impl core::fmt::Display for FrameError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Self::Grammar => "it does not match the frame grammar",
            Self::IndexOverCount => "its index is greater than its count",
            Self::Base32Length => "its data has a length no bytes encode to",
            Self::Base32PadBits => "its data has non-zero pad bits",
        })
    }
}

/// Uppercase base32 of `bytes`, no padding (Q2, Notation).
fn base32_upper(bytes: &[u8]) -> String {
    let mut text = base32::encode(bytes);
    text.make_ascii_uppercase();
    text
}

/// The tag of a payload: the first 10 bytes of SHA-256 of it, as 16
/// characters of uppercase base32 (Q3 step 4).
pub fn tag(payload: &[u8], sha256: Sha256) -> String {
    let digest = sha256(payload);
    base32_upper(&digest[..TAG_LEN])
}

/// The frames of a payload, byte for byte as Q3 defines them: `count =
/// ceil(n / F)` frames, each a slice of `ceil(n / count)` bytes (the last
/// one shorter or equal).
///
/// # Errors
///
/// [`WriteError::FrameBytes`] for an `F` outside 16 to 2,667,
/// [`WriteError::Empty`] for an empty payload, and
/// [`WriteError::TooLarge`] for a payload over 32,768 bytes or one that
/// needs over 99 frames (Q6).
pub fn frames(
    kind: Kind,
    payload: &[u8],
    frame_bytes: usize,
    sha256: Sha256,
) -> Result<Vec<String>, WriteError> {
    if !(MIN_FRAME_BYTES..=MAX_FRAME_BYTES).contains(&frame_bytes) {
        return Err(WriteError::FrameBytes);
    }
    let n = payload.len();
    if n == 0 {
        return Err(WriteError::Empty);
    }
    if n > MAX_PAYLOAD {
        return Err(WriteError::TooLarge);
    }
    let count = n.div_ceil(frame_bytes);
    if count > MAX_FRAMES {
        return Err(WriteError::TooLarge);
    }
    // L <= F, so ceil(n / L) is exactly count and every slice is
    // non-empty.
    let len = n.div_ceil(count);
    let tag = tag(payload, sha256);
    Ok((1..=count)
        .map(|i| {
            let slice = &payload[(i - 1) * len..(i * len).min(n)];
            format!(
                "NS1{}/{i}/{count}/{tag}/{}",
                kind.letter(),
                base32_upper(slice)
            )
        })
        .collect())
}

/// A scanned text folded as Q2 says: spaces, tabs, `CR` and `LF` removed
/// at its start and end, and lowercase ASCII letters made uppercase in the
/// whole text.
pub fn fold(text: &str) -> String {
    let mut folded = String::from(text.trim_matches([' ', '\t', '\r', '\n']));
    folded.make_ascii_uppercase();
    folded
}

/// One frame, parsed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Frame {
    /// What its set carries.
    pub kind: Kind,
    /// Its index, 1 to `count`.
    pub index: u8,
    /// The number of frames in its set, 1 to 99.
    pub count: u8,
    /// The tag of its set, 16 characters of uppercase base32.
    pub tag: String,
    /// Its slice of the payload, decoded.
    pub data: Vec<u8>,
}

/// `num = %x31-39 [DIGIT]`.
fn num(text: &str) -> Option<u8> {
    let b = text.as_bytes();
    match b {
        [d @ b'1'..=b'9'] => Some(d - b'0'),
        [d @ b'1'..=b'9', e @ b'0'..=b'9'] => Some((d - b'0') * 10 + (e - b'0')),
        _ => None,
    }
}

/// `b32 = %x41-5A / %x32-37`.
fn is_b32(text: &str) -> bool {
    text.bytes()
        .all(|b| b.is_ascii_uppercase() || (b'2'..=b'7').contains(&b))
}

/// Parses one scanned text (Q4 steps 1 and 2), folded first as Q2 says.
/// `Ok(None)`: it is not a frame (it does not start with `NS1M/` or
/// `NS1D/`), and a reader that takes addresses passes the original text
/// to spec/discovery.md D1.
///
/// # Errors
///
/// A [`FrameError`] for a text that starts like a frame and is damaged.
/// It is never read as an address.
pub fn parse_frame(text: &str) -> Result<Option<Frame>, FrameError> {
    let folded = fold(text);
    let Some(rest) = folded.strip_prefix("NS1") else {
        return Ok(None);
    };
    let Some(kind) = rest.as_bytes().first().copied().and_then(Kind::from_letter) else {
        return Ok(None);
    };
    let Some(rest) = rest.get(1..).and_then(|r| r.strip_prefix('/')) else {
        return Ok(None);
    };
    let mut fields = rest.splitn(4, '/');
    let (Some(index), Some(count), Some(tag), Some(data)) =
        (fields.next(), fields.next(), fields.next(), fields.next())
    else {
        return Err(FrameError::Grammar);
    };
    let (Some(index), Some(count)) = (num(index), num(count)) else {
        return Err(FrameError::Grammar);
    };
    if tag.len() != TAG_TEXT_LEN || !is_b32(tag) || data.is_empty() || !is_b32(data) {
        return Err(FrameError::Grammar);
    }
    if index > count {
        return Err(FrameError::IndexOverCount);
    }
    if matches!(data.len() % 8, 1 | 3 | 6) {
        return Err(FrameError::Base32Length);
    }
    let data = base32::decode(&data.to_ascii_lowercase()).map_err(|_| FrameError::Base32PadBits)?;
    Ok(Some(Frame {
        kind,
        index,
        count,
        tag: String::from(tag),
        data,
    }))
}

/// How far a set has come (Q4 step 4).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Progress {
    /// What the set carries.
    pub kind: Kind,
    /// The set's tag.
    pub tag: String,
    /// The number of frames in the set.
    pub count: u8,
    /// How many of them the reader has.
    pub have: u8,
    /// The indices still missing, in increasing order.
    pub missing: Vec<u8>,
}

/// A payload rebuilt from a complete set whose tag checked (Q4 step 5).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Payload {
    /// What the set's frames said it carries. Q5 still decodes it
    /// strictly as that (see [`decodes_as`]).
    pub kind: Kind,
    /// The set's tag.
    pub tag: String,
    /// The payload.
    pub bytes: Vec<u8>,
}

/// What a reader made of one scanned text (Q4).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Scan {
    /// Step 1: not a frame. Pass the original text to address parsing
    /// (spec/discovery.md D1); anything else is not a Nightside code.
    NotAFrame,
    /// Step 2: a damaged frame. Say so and keep scanning.
    Damaged(FrameError),
    /// A new frame of a set that is not complete yet (step 4).
    Added(Progress),
    /// Step 3: an index the set already has, with the same data. Ignored.
    Repeat(Progress),
    /// Step 3: an index the set already has, with different data. Kept
    /// aside; the first one stays in the set.
    Conflict(Progress),
    /// Step 5: the set is complete and its tag checked. The set is
    /// dropped from the reader.
    Complete(Payload),
    /// Step 5: the set was complete and its tag did not check. The whole
    /// set, frames kept aside included, is dropped; scanning its codes
    /// again starts it over.
    SetDamaged {
        /// What the set carried.
        kind: Kind,
        /// The set's tag.
        tag: String,
    },
    /// Step 5 and Q6: the set's slices passed 32,768 bytes. The set is
    /// dropped.
    TooLarge {
        /// What the set carried.
        kind: Kind,
        /// The set's tag.
        tag: String,
    },
}

impl Scan {
    /// The name the test vectors give this outcome: `not-a-frame`,
    /// `damaged-frame:{reason}`, `added`, `repeat`, `conflict`,
    /// `complete`, `set-damaged` or `too-large`.
    pub fn name(&self) -> String {
        match self {
            Self::NotAFrame => String::from("not-a-frame"),
            Self::Damaged(e) => format!("damaged-frame:{}", e.name()),
            Self::Added(_) => String::from("added"),
            Self::Repeat(_) => String::from("repeat"),
            Self::Conflict(_) => String::from("conflict"),
            Self::Complete(_) => String::from("complete"),
            Self::SetDamaged { .. } => String::from("set-damaged"),
            Self::TooLarge { .. } => String::from("too-large"),
        }
    }
}

/// One set being rebuilt, in memory only.
#[derive(Debug)]
struct Set {
    kind: Kind,
    count: u8,
    tag: String,
    slices: Vec<Option<Vec<u8>>>,
    /// Frames with an index the set already had, with different data.
    aside: Vec<(u8, Vec<u8>)>,
    bytes: usize,
}

impl Set {
    fn progress(&self) -> Progress {
        let missing: Vec<u8> = (1..=self.count)
            .filter(|&i| self.slices[usize::from(i - 1)].is_none())
            .collect();
        Progress {
            kind: self.kind,
            tag: self.tag.clone(),
            count: self.count,
            // At most 99 frames.
            have: self.count - missing.len() as u8,
            missing,
        }
    }
}

/// The set builder of Q4: one set per (kind, count, tag) seen, in memory
/// only. It never writes frames, partial sets or anything else anywhere.
#[derive(Debug)]
pub struct Reader {
    sets: Vec<Set>,
    sha256: Sha256,
}

impl Reader {
    /// A reader with no set yet, checking tags with `sha256`.
    pub fn new(sha256: Sha256) -> Self {
        Self {
            sets: Vec::new(),
            sha256,
        }
    }

    /// Takes one scanned text, in any order, any number of times, mixed
    /// with the frames of other sets (Q4).
    pub fn scan(&mut self, text: &str) -> Scan {
        let frame = match parse_frame(text) {
            Ok(Some(frame)) => frame,
            Ok(None) => return Scan::NotAFrame,
            Err(e) => return Scan::Damaged(e),
        };
        let at = match self
            .sets
            .iter()
            .position(|s| s.kind == frame.kind && s.count == frame.count && s.tag == frame.tag)
        {
            Some(at) => at,
            None => {
                self.sets.push(Set {
                    kind: frame.kind,
                    count: frame.count,
                    tag: frame.tag.clone(),
                    slices: vec![None; usize::from(frame.count)],
                    aside: Vec::new(),
                    bytes: 0,
                });
                self.sets.len() - 1
            }
        };
        let set = &mut self.sets[at];
        let slot = &mut set.slices[usize::from(frame.index - 1)];
        if let Some(have) = slot {
            if *have == frame.data {
                return Scan::Repeat(set.progress());
            }
            set.aside.push((frame.index, frame.data));
            return Scan::Conflict(set.progress());
        }
        set.bytes += frame.data.len();
        *slot = Some(frame.data);
        if set.bytes > MAX_PAYLOAD {
            let set = self.sets.remove(at);
            return Scan::TooLarge {
                kind: set.kind,
                tag: set.tag,
            };
        }
        if set.slices.iter().any(Option::is_none) {
            return Scan::Added(set.progress());
        }
        let set = self.sets.remove(at);
        let mut bytes = Vec::with_capacity(set.bytes);
        for slice in set.slices.into_iter().flatten() {
            bytes.extend_from_slice(&slice);
        }
        if tag(&bytes, self.sha256) != set.tag {
            return Scan::SetDamaged {
                kind: set.kind,
                tag: set.tag,
            };
        }
        Scan::Complete(Payload {
            kind: set.kind,
            tag: set.tag,
            bytes,
        })
    }

    /// The progress of every set not complete yet, in the order they were
    /// first seen.
    pub fn progress(&self) -> Vec<Progress> {
        self.sets.iter().map(Set::progress).collect()
    }
}

/// Q5 step 1: whether `payload` decodes strictly as what `kind` says, an
/// `envelope` for [`Kind::Message`] and a `descriptor` for
/// [`Kind::Descriptor`] (spec/schema.md). A payload that does not is
/// refused. This does not verify the descriptor's signatures or open the
/// message; the client does that next.
pub fn decodes_as(kind: Kind, payload: &[u8]) -> bool {
    match kind {
        Kind::Message => Envelope::decode(payload).is_ok(),
        Kind::Descriptor => Descriptor::decode(payload).is_ok(),
    }
}
