// SPDX-License-Identifier: Apache-2.0 OR MIT
//! Storage (spec/carriers/http.md, H13): the five operations a drop needs
//! from its store, the informative key layout, and the inbox cursor.
//!
//! # Contract
//!
//! An entry has a key (bytes, at most [`KEY_MAX_LEN`]), a value (bytes)
//! and an expiry (Unix time, seconds). See [`Store`] for each operation.
//! No operation spans two keys, so no store needs transactions; the
//! handler orders its writes so that a crash between two leaves nothing
//! visible that should not be:
//!
//! - **Commit** (H6 step 11) puts the message entry first, then the index
//!   entry. The index entry is the commit point. A repeat that finds the
//!   message entry puts the index entry for the stored commit hour,
//!   create if absent, so it completes a commit a crash cut short without
//!   changing its hour or expiry.
//! - **Ack** (H10) deletes the index entry first, then the message entry.
//! - **Replay cache** (H7) is one put per accepted owner request,
//!   expiring at its `time + 301`, one past the last second at which the
//!   time check still accepts it.
//! - **Uploads** (H29) add entries, not operations. A chunk is put create
//!   if absent at its slot and never rewritten. A commit puts the message
//!   entry, which records the upload's generation, then the index entry,
//!   still the commit point. An ack deletes the index, message and upload
//!   entries and leaves the chunks to the sweep.
//! - **Receipts** (H34, 0.4) add entries, not operations, all create if
//!   absent and never rewritten. A commit of a message whose header has a
//!   32-byte `receipt` puts the receipt entry after the message entry and
//!   before the index entry, so a listed message always has its receipt.
//!   An ack of such a message puts the acknowledged entry before it deletes
//!   the index entry. A reply is one put. All three expire with the
//!   message, ack or not, and none of them holds anything of the message.
//!
//! # Layout
//!
//! | Key | Value | Expiry |
//! |---|---|---|
//! | `m/` and the 32-byte envelope id | `be(hour, 8)`, the profile id byte, the envelope | `hour + 3,600 + ttl` |
//! | `m/` and the envelope id, for an upload | `be(hour, 8)`, the profile id byte, `0x00`, the generation, `be(size, 8)`, the envelope head | the same |
//! | `i/`, `be(hour, 8)` and the envelope id | `be(size, 4)`, or `be(size, 8)` for a size over `u32::MAX` | the same |
//! | `r/` and SHA-256 of a `request-to-sign` | empty | `time + 301` |
//! | `u/` and the envelope id | `be(open hour, 8)`, the 16-byte generation, the header | `open hour + 3,600 + 86,400` |
//! | `c/`, the envelope id, the generation, `be(part, 8)`, `be(n, 8)` | the chunk | `open hour + 90,000 + ttl` |
//! | `t/` and the 32-byte receipt id | `be(expiry, 8)`, the entry's own expiry | the message's expiry, `hour + 3,600 + ttl` |
//! | `a/` and the receipt id | empty: the owner acknowledged | the receipt's expiry |
//! | `p/` and the receipt id | the `reply` body as received | the receipt's expiry |
//!
//! The receipt entry's value repeats its own expiry, the one fact a later
//! `a/` or `p/` put needs and a `get` does not return. It is the same
//! number as the entry's expiry, so it tells nothing the entry does not.
//!
//! The `0x00` after the profile tells the two message forms apart: an
//! envelope starts with a CBOR array head, `0x80` or more. The index value
//! of a store written before sizes could pass 4 GiB is 4 bytes, and reads
//! the same.
//!
//! # Cursor
//!
//! An inbox listing is `list("i/", start, 257)`: the 257th key only says
//! whether there is `more`. The cursor ([`Cursor`]) is opaque to the owner
//! and has one of three forms, chosen by [`next_cursor`] so that a later
//! listing never misses a message that is committed and not yet expired
//! or deleted, including one committed after the listing (the "No skips"
//! rule of H8):
//!
//! - 8 bytes, `be(hour, 8)`: start at the first entry of that hour. Used
//!   when a page ends in the current hour, which can still gain entries
//!   whose ids sort before the last one returned.
//! - 40 bytes, `be(hour, 8)` and an id: start after that entry. Used when
//!   a page ends in an earlier hour, which no longer changes.
//! - 48 bytes, the 40 bytes and `be(rescan, 8)`: start after that entry,
//!   and come back to the start of hour `rescan` once the listing has
//!   caught up. Used when a full page ends in the current hour: the
//!   8-byte form would return the same page forever when that hour holds
//!   more than [`PAGE`](super::PAGE) entries, so the listing moves on and
//!   remembers to rescan the hour.

use alloc::vec::Vec;
use core::fmt;

use nightside_core::ProfileId;

use super::expiry::commit_hour;

/// The longest key a drop writes, in bytes.
pub const KEY_MAX_LEN: usize = 128;

/// The key prefix of message entries.
pub const MESSAGE_PREFIX: &[u8; 2] = b"m/";

/// The key prefix of index entries.
pub const INDEX_PREFIX: &[u8; 2] = b"i/";

/// The key prefix of replay cache entries.
pub const REPLAY_PREFIX: &[u8; 2] = b"r/";

/// The key prefix of upload entries (H29).
pub const UPLOAD_PREFIX: &[u8; 2] = b"u/";

/// The key prefix of chunk entries (H29).
pub const CHUNK_PREFIX: &[u8; 2] = b"c/";

/// The key prefix of receipt entries (H34).
pub const RECEIPT_PREFIX: &[u8; 2] = b"t/";

/// The key prefix of acknowledged entries of receipts (H34).
pub const ACKED_PREFIX: &[u8; 2] = b"a/";

/// The key prefix of reply entries of receipts (H34).
pub const ANSWER_PREFIX: &[u8; 2] = b"p/";

/// The length of an upload's generation: random bytes the drop chooses
/// at open, so the chunks of an expired or acknowledged upload, still
/// waiting for the sweep, are never taken for chunks of a new upload of
/// the same id (H29). A label, not a key; never sent.
pub const GENERATION_LEN: usize = 16;

/// How long an upload lives after its open hour ends, in seconds (H27,
/// decision 59).
pub const UPLOAD_TTL: u64 = 86_400;

/// The marker byte of a message entry whose message arrived as an upload.
const UPLOAD_MARKER: u8 = 0x00;

const ID_LEN: usize = 32;

/// What [`Store::put`] found.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum PutOutcome {
    /// No unexpired entry had the key; the entry is written.
    Created,
    /// An unexpired entry had the key; it is left unchanged.
    Existed,
}

/// A store failure. Carries nothing: the handler answers 500 with no body,
/// and nothing about the failure reaches the client.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct StoreError;

impl fmt::Display for StoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("store operation failed")
    }
}

/// The storage contract of H13, for a store whose calls return at once.
///
/// `now` is passed wherever expiry matters; a store with its own expiry
/// (a key-value store's TTL, an object store's lifecycle rule) may ignore
/// it, as long as an entry is absent to `get` and `list` from its expiry
/// on.
pub trait Store {
    /// Writes the entry atomically: a reader sees all of the value or none
    /// of it. If an unexpired entry with that key exists, it is left
    /// unchanged and the call returns [`PutOutcome::Existed`] (create if
    /// absent). A store with no conditional write does a `get` first and
    /// accepts the race between the two.
    fn put(
        &mut self,
        key: &[u8],
        value: &[u8],
        expiry: u64,
        now: u64,
    ) -> Result<PutOutcome, StoreError>;

    /// The value, or `None`. An entry whose expiry is at or before `now`
    /// is absent.
    fn get(&mut self, key: &[u8], now: u64) -> Result<Option<Vec<u8>>, StoreError>;

    /// Up to `limit` keys that begin with `prefix` and sort after `start`
    /// (strictly), in ascending bytewise order, expired entries left out.
    fn list(
        &mut self,
        prefix: &[u8],
        start: &[u8],
        limit: usize,
        now: u64,
    ) -> Result<Vec<Vec<u8>>, StoreError>;

    /// Removes the entry. Deleting an absent key succeeds.
    fn delete(&mut self, key: &[u8]) -> Result<(), StoreError>;

    /// Whether storing `bytes` more stays within the drop's storage quota
    /// (H6 step 10). A drop without a quota keeps the default, `true`.
    fn has_room(&mut self, bytes: u64) -> Result<bool, StoreError> {
        let _ = bytes;
        Ok(true)
    }
}

/// One store operation the handler asks its caller to perform (see
/// `HttpDrop::start`). Each field means what the [`Store`] method of the
/// same name takes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StoreOp {
    /// [`Store::put`].
    Put {
        /// The key.
        key: Vec<u8>,
        /// The value.
        value: Vec<u8>,
        /// The expiry, Unix time in seconds.
        expiry: u64,
    },
    /// [`Store::get`].
    Get {
        /// The key.
        key: Vec<u8>,
    },
    /// [`Store::list`].
    List {
        /// The prefix.
        prefix: Vec<u8>,
        /// Keys sort strictly after this one.
        start: Vec<u8>,
        /// The most keys to return.
        limit: usize,
    },
    /// [`Store::delete`].
    Delete {
        /// The key.
        key: Vec<u8>,
    },
    /// [`Store::has_room`].
    HasRoom {
        /// The bytes about to be stored.
        bytes: u64,
    },
}

/// The result of one [`StoreOp`], given back to the handler.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StoreReply {
    /// The result of [`StoreOp::Put`].
    Put(PutOutcome),
    /// The result of [`StoreOp::Get`].
    Get(Option<Vec<u8>>),
    /// The result of [`StoreOp::List`].
    List(Vec<Vec<u8>>),
    /// [`StoreOp::Delete`] succeeded.
    Delete,
    /// The result of [`StoreOp::HasRoom`].
    HasRoom(bool),
    /// The operation failed. The handler answers 500.
    Failed,
}

/// Performs one operation on a synchronous store.
pub fn apply<S: Store + ?Sized>(store: &mut S, op: &StoreOp, now: u64) -> StoreReply {
    let reply = match op {
        StoreOp::Put { key, value, expiry } => {
            store.put(key, value, *expiry, now).map(StoreReply::Put)
        }
        StoreOp::Get { key } => store.get(key, now).map(StoreReply::Get),
        StoreOp::List {
            prefix,
            start,
            limit,
        } => store.list(prefix, start, *limit, now).map(StoreReply::List),
        StoreOp::Delete { key } => store.delete(key).map(|()| StoreReply::Delete),
        StoreOp::HasRoom { bytes } => store.has_room(*bytes).map(StoreReply::HasRoom),
    };
    reply.unwrap_or(StoreReply::Failed)
}

fn prefixed(prefix: &[u8; 2], parts: &[&[u8]]) -> Vec<u8> {
    let mut key = Vec::with_capacity(2 + parts.iter().map(|p| p.len()).sum::<usize>());
    key.extend_from_slice(prefix);
    for part in parts {
        key.extend_from_slice(part);
    }
    key
}

/// `m/` and the envelope id.
pub fn message_key(id: &[u8; ID_LEN]) -> Vec<u8> {
    prefixed(MESSAGE_PREFIX, &[id])
}

/// The message entry's value: `be(hour, 8)`, the profile id byte, then
/// the envelope bytes exactly as received.
pub fn message_value(hour: u64, profile: ProfileId, envelope: &[u8]) -> Vec<u8> {
    let mut value = Vec::with_capacity(9 + envelope.len());
    value.extend_from_slice(&hour.to_be_bytes());
    // Profile ids are 1 to 7.
    value.push(profile.to_wire() as u8);
    value.extend_from_slice(envelope);
    value
}

/// The message entry's value of a committed upload: `be(hour, 8)`, the
/// profile id byte, `0x00`, the upload's generation, `be(size, 8)` (the
/// compact envelope length), then the envelope head, `[header, part 0]`
/// (H28), whose chunks of parts 1 to N are the upload's chunk entries.
pub fn upload_message_value(
    hour: u64,
    profile: ProfileId,
    generation: &[u8; GENERATION_LEN],
    size: u64,
    head: &[u8],
) -> Vec<u8> {
    let mut value = Vec::with_capacity(34 + head.len());
    value.extend_from_slice(&hour.to_be_bytes());
    value.push(profile.to_wire() as u8);
    value.push(UPLOAD_MARKER);
    value.extend_from_slice(generation);
    value.extend_from_slice(&size.to_be_bytes());
    value.extend_from_slice(head);
    value
}

/// What a message entry holds of the message itself.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StoredBody<'a> {
    /// A message committed whole: the envelope bytes.
    Envelope(&'a [u8]),
    /// A committed upload: its generation, the compact envelope length,
    /// and the envelope head; the chunks of parts 1 to N are chunk entries.
    Upload {
        /// The upload's generation.
        generation: [u8; GENERATION_LEN],
        /// The compact envelope length.
        size: u64,
        /// The envelope head, `[header, part 0]`, as stored.
        head: &'a [u8],
    },
}

/// A message entry's value, read back.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StoredMessage<'a> {
    /// The commit hour.
    pub hour: u64,
    /// The header's profile.
    pub profile: ProfileId,
    /// The message.
    pub body: StoredBody<'a>,
}

impl<'a> StoredMessage<'a> {
    /// Reads a message entry's value. `None` if it is not one.
    pub fn parse(value: &'a [u8]) -> Option<Self> {
        let (hour, rest) = value.split_first_chunk::<8>()?;
        let (&profile, rest) = rest.split_first()?;
        let body = match rest.split_first() {
            Some((&UPLOAD_MARKER, rest)) => {
                let (generation, rest) = rest.split_first_chunk::<GENERATION_LEN>()?;
                let (size, head) = rest.split_first_chunk::<8>()?;
                StoredBody::Upload {
                    generation: *generation,
                    size: u64::from_be_bytes(*size),
                    head,
                }
            }
            _ => StoredBody::Envelope(rest),
        };
        Some(Self {
            hour: u64::from_be_bytes(*hour),
            profile: ProfileId::from_wire(u64::from(profile)).ok()?,
            body,
        })
    }

    /// The compact envelope length: the inbox `size` (H8, decision 58).
    pub fn size(&self) -> u64 {
        match self.body {
            StoredBody::Envelope(envelope) => envelope.len() as u64,
            StoredBody::Upload { size, .. } => size,
        }
    }
}

/// `u/` and the envelope id.
pub fn upload_key(id: &[u8; ID_LEN]) -> Vec<u8> {
    prefixed(UPLOAD_PREFIX, &[id])
}

/// The upload entry's value: `be(open hour, 8)`, the generation, then the
/// header bytes exactly as received.
pub fn upload_value(hour: u64, generation: &[u8; GENERATION_LEN], header: &[u8]) -> Vec<u8> {
    let mut value = Vec::with_capacity(8 + GENERATION_LEN + header.len());
    value.extend_from_slice(&hour.to_be_bytes());
    value.extend_from_slice(generation);
    value.extend_from_slice(header);
    value
}

/// An upload entry's value, read back.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StoredUpload<'a> {
    /// The open hour.
    pub hour: u64,
    /// The generation.
    pub generation: [u8; GENERATION_LEN],
    /// The header bytes.
    pub header: &'a [u8],
}

impl<'a> StoredUpload<'a> {
    /// Reads an upload entry's value. `None` if it is not one.
    pub fn parse(value: &'a [u8]) -> Option<Self> {
        let (hour, rest) = value.split_first_chunk::<8>()?;
        let (generation, header) = rest.split_first_chunk::<GENERATION_LEN>()?;
        Some(Self {
            hour: u64::from_be_bytes(*hour),
            generation: *generation,
            header,
        })
    }

    /// When the upload expires: `open hour + 3,600 + 86,400` (H27).
    pub fn expires(&self) -> u64 {
        upload_expires_at(self.hour)
    }
}

/// When an upload opened in `hour` expires: `hour + 3,600 + 86,400` (H27,
/// decision 59). Saturates at `u64::MAX`.
pub const fn upload_expires_at(hour: u64) -> u64 {
    hour.saturating_add(super::expiry::HOUR)
        .saturating_add(UPLOAD_TTL)
}

/// When the chunks of an upload opened in `hour`, for a message with
/// `ttl`, expire: `hour + 90,000 + ttl`, the latest its message could
/// expire (H29). The sweep removes them earlier once they are dead.
pub const fn chunk_expires_at(hour: u64, ttl: u64) -> u64 {
    upload_expires_at(hour).saturating_add(ttl)
}

/// `c/`, the envelope id and the generation: the prefix of every chunk
/// entry of one upload.
pub fn chunk_prefix(id: &[u8; ID_LEN], generation: &[u8; GENERATION_LEN]) -> Vec<u8> {
    prefixed(CHUNK_PREFIX, &[id, generation])
}

/// `c/`, the envelope id, the generation, `be(part, 8)` and `be(n, 8)`.
pub fn chunk_key(
    id: &[u8; ID_LEN],
    generation: &[u8; GENERATION_LEN],
    part: u64,
    index: u64,
) -> Vec<u8> {
    prefixed(
        CHUNK_PREFIX,
        &[id, generation, &part.to_be_bytes(), &index.to_be_bytes()],
    )
}

/// A chunk entry's key, read back.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ChunkKey {
    /// The envelope id.
    pub id: [u8; ID_LEN],
    /// The upload's generation.
    pub generation: [u8; GENERATION_LEN],
    /// The part, 1 to N.
    pub part: u64,
    /// The chunk index.
    pub index: u64,
}

/// Reads a chunk entry's key. `None` if it is not one.
pub fn parse_chunk_key(key: &[u8]) -> Option<ChunkKey> {
    let rest = key.strip_prefix(CHUNK_PREFIX.as_slice())?;
    let (id, rest) = rest.split_first_chunk::<ID_LEN>()?;
    let (generation, rest) = rest.split_first_chunk::<GENERATION_LEN>()?;
    let (part, rest) = rest.split_first_chunk::<8>()?;
    let index = <[u8; 8]>::try_from(rest).ok()?;
    Some(ChunkKey {
        id: *id,
        generation: *generation,
        part: u64::from_be_bytes(*part),
        index: u64::from_be_bytes(index),
    })
}

/// `i/`, `be(hour, 8)` and the envelope id.
pub fn index_key(hour: u64, id: &[u8; ID_LEN]) -> Vec<u8> {
    prefixed(INDEX_PREFIX, &[&hour.to_be_bytes(), id])
}

/// The hour and envelope id of an index key. `None` if it is not one.
pub fn parse_index_key(key: &[u8]) -> Option<(u64, [u8; ID_LEN])> {
    let rest = key.strip_prefix(INDEX_PREFIX.as_slice())?;
    let (hour, id) = rest.split_first_chunk::<8>()?;
    Some((
        u64::from_be_bytes(*hour),
        <[u8; ID_LEN]>::try_from(id).ok()?,
    ))
}

/// The index entry's value: `be(size, 4)`, or `be(size, 8)` for a size
/// over `u32::MAX` (a message of more than 4 GiB, H29). Sizes that fit 4
/// bytes keep the 4-byte form, so a store written before stays the same.
pub fn index_value(size: u64) -> Vec<u8> {
    match u32::try_from(size) {
        Ok(small) => small.to_be_bytes().to_vec(),
        Err(_) => size.to_be_bytes().to_vec(),
    }
}

/// The envelope size of an index entry's value, 4 or 8 bytes. `None` if
/// it is not one.
pub fn parse_index_value(value: &[u8]) -> Option<u64> {
    match value.len() {
        4 => <[u8; 4]>::try_from(value)
            .ok()
            .map(|b| u64::from(u32::from_be_bytes(b))),
        8 => <[u8; 8]>::try_from(value).ok().map(u64::from_be_bytes),
        _ => None,
    }
}

/// `r/` and SHA-256 of a `request-to-sign`.
pub fn replay_key(hash: &[u8; 32]) -> Vec<u8> {
    prefixed(REPLAY_PREFIX, &[hash])
}

/// `t/` and the receipt id: a receipt filed (H32, H34).
pub fn receipt_key(id: &[u8; ID_LEN]) -> Vec<u8> {
    prefixed(RECEIPT_PREFIX, &[id])
}

/// `a/` and the receipt id: the owner acknowledged the message (H34).
pub fn acked_key(id: &[u8; ID_LEN]) -> Vec<u8> {
    prefixed(ACKED_PREFIX, &[id])
}

/// `p/` and the receipt id: the owner's reply (H33, H34).
pub fn answer_key(id: &[u8; ID_LEN]) -> Vec<u8> {
    prefixed(ANSWER_PREFIX, &[id])
}

/// The receipt entry's value: `be(expiry, 8)`, its own expiry.
pub fn receipt_value(expiry: u64) -> Vec<u8> {
    expiry.to_be_bytes().to_vec()
}

/// The expiry a receipt entry's value holds. `None` if it is not one.
pub fn parse_receipt_value(value: &[u8]) -> Option<u64> {
    <[u8; 8]>::try_from(value).ok().map(u64::from_be_bytes)
}

/// An inbox cursor, in one of the three forms of the module
/// documentation.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Cursor {
    /// 8 bytes: start at the first entry of `hour`.
    Hour(u64),
    /// 40 or 48 bytes: start after the entry of `hour` and `id`, and
    /// rescan from the start of hour `rescan` once caught up, if set.
    After {
        /// The hour of the last entry listed.
        hour: u64,
        /// The id of the last entry listed.
        id: [u8; ID_LEN],
        /// An hour to list again from its start.
        rescan: Option<u64>,
    },
}

impl Cursor {
    /// The cursor bytes: 8, 40 or 48.
    pub fn encode(&self) -> Vec<u8> {
        match self {
            Self::Hour(hour) => hour.to_be_bytes().to_vec(),
            Self::After { hour, id, rescan } => {
                let mut out = Vec::with_capacity(48);
                out.extend_from_slice(&hour.to_be_bytes());
                out.extend_from_slice(id);
                if let Some(rescan) = rescan {
                    out.extend_from_slice(&rescan.to_be_bytes());
                }
                out
            }
        }
    }

    /// Reads cursor bytes. `None` for any length but 8, 40 and 48: a
    /// cursor this drop cannot read (400 `malformed`).
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        let (hour, rest) = bytes.split_first_chunk::<8>()?;
        let hour = u64::from_be_bytes(*hour);
        if rest.is_empty() {
            return Some(Self::Hour(hour));
        }
        let (id, rest) = rest.split_first_chunk::<ID_LEN>()?;
        let rescan = match rest.len() {
            0 => None,
            8 => Some(u64::from_be_bytes(<[u8; 8]>::try_from(rest).ok()?)),
            _ => return None,
        };
        Some(Self::After {
            hour,
            id: *id,
            rescan,
        })
    }

    /// The `start` of the `list` call that continues from this cursor.
    pub fn start_key(&self) -> Vec<u8> {
        match self {
            Self::Hour(hour) => prefixed(INDEX_PREFIX, &[&hour.to_be_bytes()]),
            Self::After { hour, id, .. } => index_key(*hour, id),
        }
    }

    fn rescan(&self) -> Option<u64> {
        match self {
            Self::Hour(_) => None,
            Self::After { rescan, .. } => *rescan,
        }
    }
}

/// The `next` cursor of a listing.
///
/// - `cursor`: the cursor the listing started from, if any.
/// - `last`: the hour and id of the last index key the store listed in
///   this page (whether or not its entry was still there to read).
/// - `more`: whether the store held a key past the page.
/// - `now`: the drop's clock; its hour is the current hour, the only one
///   that can still gain entries.
pub fn next_cursor(
    cursor: Option<&Cursor>,
    last: Option<(u64, [u8; ID_LEN])>,
    more: bool,
    now: u64,
) -> Cursor {
    let current = commit_hour(now);
    let rescan = cursor.and_then(Cursor::rescan);
    let open = |r: Option<u64>| r.map_or(current, |r| r.min(current));
    match last {
        Some((hour, id)) if more => Cursor::After {
            hour,
            id,
            rescan: if hour >= current {
                Some(open(rescan))
            } else {
                rescan
            },
        },
        Some((hour, _)) if hour >= current => Cursor::Hour(open(rescan)),
        Some((hour, id)) => match rescan {
            Some(r) => Cursor::Hour(r),
            None => Cursor::After {
                hour,
                id,
                rescan: None,
            },
        },
        None => Cursor::Hour(open(rescan)),
    }
}

/// An in-memory [`Store`] with a byte quota, for tests (feature
/// `test-util`, and this crate's unit tests).
#[cfg(any(test, feature = "test-util"))]
#[derive(Clone, Debug, Default)]
pub struct MemoryStore {
    entries: alloc::collections::BTreeMap<Vec<u8>, (Vec<u8>, u64)>,
    quota: Option<u64>,
}

#[cfg(any(test, feature = "test-util"))]
impl MemoryStore {
    /// An empty store without a quota.
    pub fn new() -> Self {
        Self::default()
    }

    /// An empty store whose [`Store::has_room`] is `false` once the values
    /// it holds and the new bytes would exceed `quota` bytes.
    pub fn with_quota(quota: u64) -> Self {
        Self {
            entries: alloc::collections::BTreeMap::new(),
            quota: Some(quota),
        }
    }

    /// Every entry, expired or not, in key order: key, value, expiry.
    pub fn entries(&self) -> impl Iterator<Item = (&[u8], &[u8], u64)> + '_ {
        self.entries
            .iter()
            .map(|(k, (v, e))| (k.as_slice(), v.as_slice(), *e))
    }

    /// Removes every entry whose expiry is at or before `now`.
    pub fn sweep(&mut self, now: u64) {
        self.entries.retain(|_, (_, expiry)| *expiry > now);
    }

    fn live(&self, key: &[u8], now: u64) -> Option<&Vec<u8>> {
        self.entries
            .get(key)
            .filter(|(_, expiry)| *expiry > now)
            .map(|(value, _)| value)
    }
}

#[cfg(any(test, feature = "test-util"))]
impl Store for MemoryStore {
    fn put(
        &mut self,
        key: &[u8],
        value: &[u8],
        expiry: u64,
        now: u64,
    ) -> Result<PutOutcome, StoreError> {
        if key.len() > KEY_MAX_LEN {
            return Err(StoreError);
        }
        if self.live(key, now).is_some() {
            return Ok(PutOutcome::Existed);
        }
        self.entries.insert(key.to_vec(), (value.to_vec(), expiry));
        Ok(PutOutcome::Created)
    }

    fn get(&mut self, key: &[u8], now: u64) -> Result<Option<Vec<u8>>, StoreError> {
        Ok(self.live(key, now).cloned())
    }

    fn list(
        &mut self,
        prefix: &[u8],
        start: &[u8],
        limit: usize,
        now: u64,
    ) -> Result<Vec<Vec<u8>>, StoreError> {
        use core::ops::Bound;
        // Keys with the prefix are one run in key order: the walk stops at
        // its end, so a listing costs the keys it returns and the expired
        // ones among them, whatever else the store holds.
        Ok(self
            .entries
            .range::<[u8], _>((Bound::Excluded(start), Bound::Unbounded))
            .skip_while(|(key, _)| !key.starts_with(prefix) && key.as_slice() < prefix)
            .take_while(|(key, _)| key.starts_with(prefix))
            .filter(|(_, (_, expiry))| *expiry > now)
            .take(limit)
            .map(|(key, _)| key.clone())
            .collect())
    }

    fn delete(&mut self, key: &[u8]) -> Result<(), StoreError> {
        self.entries.remove(key);
        Ok(())
    }

    fn has_room(&mut self, bytes: u64) -> Result<bool, StoreError> {
        let Some(quota) = self.quota else {
            return Ok(true);
        };
        let held: u64 = self.entries.values().map(|(v, _)| v.len() as u64).sum();
        Ok(held.saturating_add(bytes) <= quota)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const H: u64 = 1_796_637_600;

    #[test]
    fn layout() {
        let id = [7u8; 32];
        assert_eq!(message_key(&id).len(), 34);
        let key = index_key(H, &id);
        assert_eq!(key.len(), 42);
        assert_eq!(parse_index_key(&key), Some((H, id)));
        assert_eq!(parse_index_key(&key[..41]), None);
        assert_eq!(replay_key(&[1; 32]).len(), 34);
        let value = message_value(H, ProfileId::File, b"\x83env");
        assert_eq!(
            StoredMessage::parse(&value),
            Some(StoredMessage {
                hour: H,
                profile: ProfileId::File,
                body: StoredBody::Envelope(b"\x83env"),
            })
        );
        assert_eq!(StoredMessage::parse(&value).unwrap().size(), 4);
        assert_eq!(StoredMessage::parse(&value[..8]), None);
        let generation = [3u8; GENERATION_LEN];
        let value = upload_message_value(H, ProfileId::Tip, &generation, 5_000_000_000, b"head");
        let parsed = StoredMessage::parse(&value).unwrap();
        assert_eq!(
            parsed.body,
            StoredBody::Upload {
                generation,
                size: 5_000_000_000,
                head: b"head"
            }
        );
        assert_eq!(parsed.size(), 5_000_000_000);
        assert_eq!(StoredMessage::parse(&value[..20]), None);
        // The index value: 4 bytes up to u32::MAX, 8 above; both read.
        assert_eq!(index_value(1_332), 1_332u32.to_be_bytes());
        assert_eq!(parse_index_value(&index_value(1_332)), Some(1_332));
        let big = u64::from(u32::MAX) + 1;
        assert_eq!(index_value(big).len(), 8);
        assert_eq!(parse_index_value(&index_value(big)), Some(big));
        assert_eq!(parse_index_value(&index_value(u64::MAX)), Some(u64::MAX));
        for len in [0, 3, 5, 7, 9] {
            assert_eq!(parse_index_value(&alloc::vec![0; len]), None);
        }
        // Uploads and chunks.
        let upload = upload_value(H, &generation, b"hdr");
        let stored = StoredUpload::parse(&upload).unwrap();
        assert_eq!(
            (stored.hour, stored.generation, stored.header),
            (H, generation, &b"hdr"[..])
        );
        assert_eq!(stored.expires(), H + 90_000);
        assert_eq!(StoredUpload::parse(&upload[..23]), None);
        let key = chunk_key(&id, &generation, 2, u64::MAX);
        assert_eq!(key.len(), 66);
        assert!(key.starts_with(&chunk_prefix(&id, &generation)));
        assert_eq!(
            parse_chunk_key(&key),
            Some(ChunkKey {
                id,
                generation,
                part: 2,
                index: u64::MAX
            })
        );
        assert_eq!(parse_chunk_key(&key[..65]), None);
        assert_eq!(parse_chunk_key(&upload_key(&id)), None);
        assert_eq!(chunk_expires_at(H, 60), H + 90_060);
        assert_eq!(upload_expires_at(u64::MAX - 1), u64::MAX);
        // Receipts: three keys of 34 bytes, and the expiry value.
        let r = [0x5a; 32];
        for (key, prefix) in [
            (receipt_key(&r), b"t/"),
            (acked_key(&r), b"a/"),
            (answer_key(&r), b"p/"),
        ] {
            assert_eq!(key.len(), 34);
            assert!(key.starts_with(prefix));
            assert!(key.ends_with(&r));
        }
        assert_eq!(parse_receipt_value(&receipt_value(H + 1)), Some(H + 1));
        for len in [0, 7, 9] {
            assert_eq!(parse_receipt_value(&alloc::vec![0; len]), None);
        }
    }

    #[test]
    fn cursor_forms() {
        let id = [9u8; 32];
        for c in [
            Cursor::Hour(H),
            Cursor::After {
                hour: H,
                id,
                rescan: None,
            },
            Cursor::After {
                hour: H,
                id,
                rescan: Some(H - 3_600),
            },
        ] {
            let bytes = c.encode();
            assert!([8, 40, 48].contains(&bytes.len()));
            assert_eq!(Cursor::decode(&bytes), Some(c));
        }
        for len in [0, 1, 7, 9, 39, 41, 47, 49, 64] {
            assert_eq!(Cursor::decode(&alloc::vec![0; len]), None, "{len}");
        }
        // The spec's example cursors: aaaaaadlcz2za is be(09:00, 8).
        assert_eq!(
            Cursor::Hour(H - 3_600).encode(),
            1_796_634_000u64.to_be_bytes()
        );
        assert!(Cursor::Hour(H).start_key() < index_key(H, &[0; 32]));
        assert!(Cursor::Hour(H).start_key() > index_key(H - 3_600, &[0xff; 32]));
    }

    #[test]
    fn next_cursor_rules() {
        let now = H + 42;
        let id = [5u8; 32];
        // H8 example: a page ending in the current hour restarts it.
        assert_eq!(
            next_cursor(Some(&Cursor::Hour(H - 3_600)), Some((H, id)), false, now),
            Cursor::Hour(H)
        );
        // An empty inbox.
        assert_eq!(next_cursor(None, None, false, now), Cursor::Hour(H));
        // A page ending in an earlier hour continues after its last entry.
        assert_eq!(
            next_cursor(None, Some((H - 3_600, id)), false, now),
            Cursor::After {
                hour: H - 3_600,
                id,
                rescan: None
            }
        );
        // A full page ending in the current hour moves on and remembers.
        let full = next_cursor(None, Some((H, id)), true, now);
        assert_eq!(
            full,
            Cursor::After {
                hour: H,
                id,
                rescan: Some(H)
            }
        );
        // Caught up an hour later: rescan the remembered hour.
        assert_eq!(
            next_cursor(Some(&full), Some((H + 3_600, id)), false, now + 3_600),
            Cursor::Hour(H)
        );
        assert_eq!(
            next_cursor(Some(&full), None, false, now + 3_600),
            Cursor::Hour(H)
        );
        // A full page in an earlier hour keeps the rescan.
        assert_eq!(
            next_cursor(Some(&full), Some((H, id)), true, now + 3_600),
            Cursor::After {
                hour: H,
                id,
                rescan: Some(H)
            }
        );
    }

    #[test]
    fn memory_store_contract() {
        let mut s = MemoryStore::new();
        assert_eq!(s.put(b"i/a", b"1", 100, 10), Ok(PutOutcome::Created));
        assert_eq!(s.put(b"i/a", b"2", 200, 10), Ok(PutOutcome::Existed));
        assert_eq!(s.get(b"i/a", 10), Ok(Some(b"1".to_vec())));
        assert_eq!(s.get(b"i/a", 100), Ok(None));
        // Expired: a put creates again.
        assert_eq!(s.put(b"i/a", b"3", 300, 100), Ok(PutOutcome::Created));
        s.put(b"i/b", b"", 300, 0).unwrap();
        s.put(b"i/c", b"", 50, 0).unwrap();
        s.put(b"m/a", b"", 300, 0).unwrap();
        assert_eq!(
            s.list(b"i/", b"i/", 10, 60),
            Ok(alloc::vec![b"i/a".to_vec(), b"i/b".to_vec()])
        );
        assert_eq!(s.list(b"i/", b"i/a", 10, 0).unwrap().len(), 2);
        assert_eq!(s.list(b"i/", b"i/", 1, 0).unwrap().len(), 1);
        s.delete(b"i/a").unwrap();
        s.delete(b"i/zz").unwrap();
        assert_eq!(s.get(b"i/a", 0), Ok(None));
        s.sweep(60);
        assert_eq!(s.entries().count(), 2);
        let mut q = MemoryStore::with_quota(10);
        assert_eq!(q.has_room(10), Ok(true));
        q.put(b"k", b"12345", 9, 0).unwrap();
        assert_eq!(q.has_room(6), Ok(false));
        assert_eq!(
            apply(&mut q, &StoreOp::HasRoom { bytes: 5 }, 0),
            StoreReply::HasRoom(true)
        );
    }
}
