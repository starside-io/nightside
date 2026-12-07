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
//!
//! # Layout
//!
//! | Key | Value | Expiry |
//! |---|---|---|
//! | `m/` and the 32-byte envelope id | `be(hour, 8)`, the profile id byte, the envelope | `hour + 3,600 + ttl` |
//! | `i/`, `be(hour, 8)` and the envelope id | `be(size, 4)` | the same |
//! | `r/` and SHA-256 of a `request-to-sign` | empty | `time + 301` |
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

/// A message entry's value, read back.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StoredMessage<'a> {
    /// The commit hour.
    pub hour: u64,
    /// The header's profile.
    pub profile: ProfileId,
    /// The envelope bytes.
    pub envelope: &'a [u8],
}

impl<'a> StoredMessage<'a> {
    /// Reads a message entry's value. `None` if it is not one.
    pub fn parse(value: &'a [u8]) -> Option<Self> {
        let (hour, rest) = value.split_first_chunk::<8>()?;
        let (&profile, envelope) = rest.split_first()?;
        Some(Self {
            hour: u64::from_be_bytes(*hour),
            profile: ProfileId::from_wire(u64::from(profile)).ok()?,
            envelope,
        })
    }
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

/// The index entry's value: `be(size, 4)`.
pub fn index_value(size: u32) -> [u8; 4] {
    size.to_be_bytes()
}

/// The envelope size of an index entry's value. `None` if it is not one.
pub fn parse_index_value(value: &[u8]) -> Option<u32> {
    <[u8; 4]>::try_from(value).ok().map(u32::from_be_bytes)
}

/// `r/` and SHA-256 of a `request-to-sign`.
pub fn replay_key(hash: &[u8; 32]) -> Vec<u8> {
    prefixed(REPLAY_PREFIX, &[hash])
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
        Ok(self
            .entries
            .range::<[u8], _>((Bound::Excluded(start), Bound::Unbounded))
            .filter(|(key, (_, expiry))| key.starts_with(prefix) && *expiry > now)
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
        let value = message_value(H, ProfileId::File, b"env");
        assert_eq!(
            StoredMessage::parse(&value),
            Some(StoredMessage {
                hour: H,
                profile: ProfileId::File,
                envelope: b"env",
            })
        );
        assert_eq!(StoredMessage::parse(&value[..8]), None);
        assert_eq!(parse_index_value(&index_value(1_332)), Some(1_332));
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
