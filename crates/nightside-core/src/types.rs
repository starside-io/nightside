// SPDX-License-Identifier: Apache-2.0 OR MIT
//! Types shared by the wire objects, from the "Shared types and registries"
//! section of the wire schema: `kid`, `sha256`, `hpke-public`, and the
//! registry-keyed map used for `owner-key`, `owner-sig`, a recipient's
//! `keys` and `profiles`.

use alloc::string::String;
use alloc::vec::Vec;

use crate::cbor::{Decoder, Encoder, MapDecoder, MapEncoder};
use crate::error::Error;
use crate::ids::{SuiteId, WIRE_VERSION};

/// The shortest `kid` the schema allows, in bytes.
pub const KID_MIN_LEN: usize = 1;
/// The longest `kid` the schema allows, in bytes.
pub const KID_MAX_LEN: usize = 16;

/// A recipient key id: `kid = bstr .size (1..16)`, opaque and chosen by the
/// owner (decision 12).
///
/// It can only be built through [`Kid::new`], so it always has a length the
/// schema allows.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Kid(Vec<u8>);

impl Kid {
    /// Builds a key id. Fails with [`Error::InvalidLength`] unless `bytes`
    /// is 1 to 16 bytes long.
    pub fn new(bytes: &[u8]) -> Result<Self, Error> {
        if (KID_MIN_LEN..=KID_MAX_LEN).contains(&bytes.len()) {
            Ok(Self(bytes.to_vec()))
        } else {
            Err(Error::InvalidLength)
        }
    }

    /// The key id bytes.
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    pub(crate) fn write(&self, e: &mut Encoder) -> Result<(), Error> {
        // Re-checked so an encoder never writes a length the schema rejects.
        Self::new(&self.0)?;
        e.bytes(&self.0);
        Ok(())
    }

    pub(crate) fn read(d: &mut Decoder<'_>) -> Result<Self, Error> {
        Self::new(d.bytes()?)
    }
}

/// A SHA-256 value: `sha256 = bstr .size 32`.
///
/// Held as a fixed array, so it cannot have another length. This crate
/// only carries the value; it computes no hash.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Sha256(pub [u8; 32]);

impl Sha256 {
    pub(crate) fn write(&self, e: &mut Encoder) {
        e.bytes(&self.0);
    }

    pub(crate) fn read(d: &mut Decoder<'_>) -> Result<Self, Error> {
        let bytes = d.bytes()?;
        <[u8; 32]>::try_from(bytes)
            .map(Self)
            .map_err(|_| Error::InvalidLength)
    }
}

/// An HPKE public key with its suite: the `hpke-public` rule, used for the
/// manifest's `reply` key.
///
/// The key length is not checked here; Phase 3 parses it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HpkePublic {
    /// Key 1, `suite`: the suite the key belongs to.
    pub suite: SuiteId,
    /// Key 2, `key`: the raw public key.
    pub key: Vec<u8>,
}

impl HpkePublic {
    pub(crate) fn write(&self, e: &mut Encoder) -> Result<(), Error> {
        e.map(|m| {
            m.entry(1, |e| {
                self.suite.encode(e);
                Ok(())
            })?;
            m.bytes(2, &self.key)
        })
    }

    pub(crate) fn read(d: &mut Decoder<'_>) -> Result<Self, Error> {
        d.map(|m| {
            let suite = m.required(1, SuiteId::decode)?;
            let key = m.required(2, read_byte_vec)?;
            Ok(Self { suite, key })
        })
    }
}

/// A map keyed by a registry id (`SigAlg`, `SuiteId` or `ProfileId`).
///
/// The schema keys `owner-key`, `owner-sig`, a recipient's `keys` and
/// `profiles` by registry value. This map holds at most one value per key
/// by construction, and iterates in the deterministic order of the encoded
/// keys (encoding rules: map keys sorted bytewise on their encoded form),
/// whatever the insertion order.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IdMap<K, V> {
    entries: Vec<(K, V)>,
}

/// The bytewise order of an integer's deterministic encoding: major type
/// first (unsigned before negative), then the argument, since a shorter
/// head always holds a smaller argument.
fn encoded_order(key: i64) -> (u8, u64) {
    if key >= 0 {
        (0, key.unsigned_abs())
    } else {
        // For negative k, the CBOR argument is -1 - k.
        (1, key.unsigned_abs() - 1)
    }
}

impl<K, V> Default for IdMap<K, V> {
    fn default() -> Self {
        Self {
            entries: Vec::new(),
        }
    }
}

impl<K, V> IdMap<K, V>
where
    K: Copy + Eq + Into<i64>,
{
    /// An empty map.
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets the value for `key`, returning the value it replaces.
    pub fn insert(&mut self, key: K, value: V) -> Option<V> {
        let order = encoded_order(key.into());
        match self
            .entries
            .binary_search_by(|(k, _)| encoded_order((*k).into()).cmp(&order))
        {
            Ok(i) => self
                .entries
                .get_mut(i)
                .map(|slot| core::mem::replace(&mut slot.1, value)),
            Err(i) => {
                self.entries.insert(i, (key, value));
                None
            }
        }
    }

    /// The value for `key`, if present.
    pub fn get(&self, key: K) -> Option<&V> {
        self.entries.iter().find(|(k, _)| *k == key).map(|(_, v)| v)
    }

    /// Removes and returns the value for `key`, if present.
    pub fn remove(&mut self, key: K) -> Option<V> {
        let i = self.entries.iter().position(|(k, _)| *k == key)?;
        Some(self.entries.remove(i).1)
    }

    /// Whether `key` has a value.
    pub fn contains_key(&self, key: K) -> bool {
        self.get(key).is_some()
    }

    /// The number of entries.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Whether the map has no entries.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// The keys, in encoded order.
    pub fn keys(&self) -> impl Iterator<Item = K> + '_ {
        self.entries.iter().map(|(k, _)| *k)
    }

    /// The entries, in encoded order.
    pub fn iter(&self) -> impl Iterator<Item = (K, &V)> + '_ {
        self.entries.iter().map(|(k, v)| (*k, v))
    }

    /// Whether both maps hold exactly the same keys.
    pub fn same_keys<W>(&self, other: &IdMap<K, W>) -> bool {
        self.len() == other.len() && self.keys().zip(other.keys()).all(|(a, b)| a == b)
    }
}

impl<K, V> FromIterator<(K, V)> for IdMap<K, V>
where
    K: Copy + Eq + Into<i64>,
{
    /// Collects entries; a later value for the same key replaces an earlier
    /// one.
    fn from_iter<I: IntoIterator<Item = (K, V)>>(iter: I) -> Self {
        let mut map = Self::new();
        for (k, v) in iter {
            map.insert(k, v);
        }
        map
    }
}

/// Writes a registry-keyed map. The codec sorts the entries again and
/// rejects duplicates, so the output is deterministic.
pub(crate) fn write_id_map<K, V, F>(
    e: &mut Encoder,
    map: &IdMap<K, V>,
    mut f: F,
) -> Result<(), Error>
where
    K: Copy + Eq + Into<i64>,
    F: FnMut(&mut Encoder, &V) -> Result<(), Error>,
{
    e.map(|m| {
        for (k, v) in map.iter() {
            m.entry(k.into(), |e| f(e, v))?;
        }
        Ok(())
    })
}

/// Reads a registry-keyed map. A key that names no registry entry fails
/// with [`Error::UnknownId`]; order and duplicates are checked by the codec.
pub(crate) fn read_id_map<'a, K, V, F>(d: &mut Decoder<'a>, mut f: F) -> Result<IdMap<K, V>, Error>
where
    K: Copy + Eq + Into<i64> + TryFrom<i64, Error = Error>,
    F: FnMut(&mut Decoder<'a>) -> Result<V, Error>,
{
    d.map(|m| {
        let mut map = IdMap::new();
        while let Some((k, v)) = m.next_entry(|key, d| Ok((K::try_from(key)?, f(d)?)))? {
            map.insert(k, v);
        }
        Ok(map)
    })
}

/// Writes a registry-keyed map whose values are byte strings.
pub(crate) fn write_bytes_map<K>(e: &mut Encoder, map: &IdMap<K, Vec<u8>>) -> Result<(), Error>
where
    K: Copy + Eq + Into<i64>,
{
    write_id_map(e, map, |e, v| {
        e.bytes(v);
        Ok(())
    })
}

/// Reads a byte string into an owned vector.
pub(crate) fn read_byte_vec(d: &mut Decoder<'_>) -> Result<Vec<u8>, Error> {
    d.bytes().map(<[u8]>::to_vec)
}

/// Reads a text string into an owned string.
pub(crate) fn read_string(d: &mut Decoder<'_>) -> Result<String, Error> {
    d.text().map(String::from)
}

/// Writes an array of text strings.
pub(crate) fn write_text_array(e: &mut Encoder, items: &[String]) -> Result<(), Error> {
    e.array(|e| {
        for item in items {
            e.text(item);
        }
        Ok(())
    })
}

/// Fails with [`Error::UnsupportedVersion`] unless `v` is wire version 1.
pub(crate) fn check_version(v: u64) -> Result<(), Error> {
    if v == WIRE_VERSION {
        Ok(())
    } else {
        Err(Error::UnsupportedVersion)
    }
}

/// Fails with [`Error::Empty`] when a `+` array or map has no entries.
pub(crate) fn check_non_empty(len: usize) -> Result<(), Error> {
    if len == 0 { Err(Error::Empty) } else { Ok(()) }
}

/// Fails with [`Error::DuplicateKid`] when two kids are equal: the unique
/// kid rule for a header's `wraps` and a descriptor's `recipients`
/// (spec/sealing.md, S13). Kids are equal when their bytes are equal.
///
/// Sorts references instead of comparing every pair, so the cost stays
/// `O(n log n)` for hostile input with many entries.
pub(crate) fn check_unique_kids<'k>(kids: impl Iterator<Item = &'k Kid>) -> Result<(), Error> {
    let mut sorted: Vec<&[u8]> = kids.map(Kid::as_bytes).collect();
    sorted.sort_unstable();
    if sorted.windows(2).any(|pair| match pair {
        [a, b] => a == b,
        _ => false,
    }) {
        Err(Error::DuplicateKid)
    } else {
        Ok(())
    }
}

/// Reads the `v` field (key 1) and rejects any version but 1 before the
/// rest of the object is read (decision 34).
pub(crate) fn read_version(m: &mut MapDecoder<'_, '_>) -> Result<u64, Error> {
    let v = m.required(1, |d| d.uint())?;
    check_version(v)?;
    Ok(v)
}

/// Writes an optional unsigned integer field; absent when `None`.
pub(crate) fn write_opt_uint(
    m: &mut MapEncoder,
    key: i64,
    value: Option<u64>,
) -> Result<(), Error> {
    match value {
        Some(v) => m.uint(key, v),
        None => Ok(()),
    }
}

/// Helpers shared by the wire object tests.
#[cfg(test)]
pub(crate) mod test_util {
    use alloc::string::String;
    use alloc::vec::Vec;

    /// Parses hex, ignoring whitespace.
    pub(crate) fn hex(s: &str) -> Vec<u8> {
        let s: String = s.chars().filter(|c| !c.is_whitespace()).collect();
        assert!(s.len().is_multiple_of(2), "odd hex length");
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    /// The hex of `text` as a CBOR text string (short strings only).
    pub(crate) fn text_hex(text: &str) -> String {
        let mut out = String::new();
        let len = text.len();
        assert!(len < 256);
        if len < 24 {
            out.push_str(&alloc::format!("{:02x}", 0x60 + len));
        } else {
            out.push_str(&alloc::format!("78{len:02x}"));
        }
        for b in text.bytes() {
            out.push_str(&alloc::format!("{b:02x}"));
        }
        out
    }

    /// A map built from hex entry segments, each one key and its value.
    pub(crate) fn map_of(entries: &[&str]) -> Vec<u8> {
        assert!(entries.len() < 24);
        let mut out = alloc::vec![0xa0 + entries.len() as u8];
        for entry in entries {
            out.extend(hex(entry));
        }
        out
    }

    /// `base` with the entry segment starting with `key_hex` replaced by
    /// `with`, or with `with` appended when no entry has that key.
    pub(crate) fn set<'s>(base: &[&'s str], key_hex: &str, with: &'s str) -> Vec<&'s str> {
        let mut out: Vec<&str> = base.to_vec();
        match out.iter().position(|e| e.starts_with(key_hex)) {
            Some(i) => out[i] = with,
            None => out.push(with),
        }
        out
    }

    /// `base` without the entry segment starting with `key_hex`.
    pub(crate) fn without<'s>(base: &[&'s str], key_hex: &str) -> Vec<&'s str> {
        base.iter()
            .copied()
            .filter(|e| !e.starts_with(key_hex))
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cbor::{decode, encode};
    use crate::ids::{ProfileId, SigAlg};

    #[test]
    fn kid_length() {
        assert_eq!(Kid::new(&[]), Err(Error::InvalidLength));
        assert_eq!(Kid::new(&[0; 17]), Err(Error::InvalidLength));
        assert!(Kid::new(&[0; 1]).is_ok());
        assert!(Kid::new(&[0; 16]).is_ok());
        // Decoding applies the same rule.
        assert_eq!(decode(&[0x40], Kid::read), Err(Error::InvalidLength));
        let mut long = alloc::vec![0x51];
        long.extend_from_slice(&[0; 17]);
        assert_eq!(decode(&long, Kid::read), Err(Error::InvalidLength));
    }

    #[test]
    fn sha256_length() {
        let mut short = alloc::vec![0x58, 31];
        short.extend_from_slice(&[0; 31]);
        assert_eq!(decode(&short, Sha256::read), Err(Error::InvalidLength));
        let mut long = alloc::vec![0x58, 33];
        long.extend_from_slice(&[0; 33]);
        assert_eq!(decode(&long, Sha256::read), Err(Error::InvalidLength));
        let mut ok = alloc::vec![0x58, 32];
        ok.extend_from_slice(&[7; 32]);
        assert_eq!(decode(&ok, Sha256::read), Ok(Sha256([7; 32])));
    }

    #[test]
    fn id_map_order_and_duplicates() {
        let mut a: IdMap<SigAlg, u8> = IdMap::new();
        a.insert(SigAlg::MlDsa87, 2);
        a.insert(SigAlg::Ed25519, 1);
        let b: IdMap<SigAlg, u8> = [(SigAlg::Ed25519, 1), (SigAlg::MlDsa87, 2)]
            .into_iter()
            .collect();
        assert_eq!(a, b);
        assert_eq!(
            a.keys().collect::<Vec<_>>(),
            [SigAlg::Ed25519, SigAlg::MlDsa87]
        );
        assert_eq!(a.insert(SigAlg::Ed25519, 9), Some(1));
        assert_eq!(a.len(), 2);
        assert_eq!(a.get(SigAlg::Ed25519), Some(&9));
        assert_eq!(a.remove(SigAlg::Ed25519), Some(9));
        assert!(!a.contains_key(SigAlg::Ed25519));

        let mut p: IdMap<ProfileId, u8> = IdMap::new();
        p.insert(ProfileId::Agent, 7);
        p.insert(ProfileId::Tip, 1);
        assert_eq!(
            p.keys().collect::<Vec<_>>(),
            [ProfileId::Tip, ProfileId::Agent]
        );
        let bytes = encode(|e| {
            write_id_map(e, &p, |e, v| {
                e.uint(u64::from(*v));
                Ok(())
            })
        })
        .unwrap();
        assert_eq!(bytes, [0xa2, 0x01, 0x01, 0x07, 0x07]);
    }

    #[test]
    fn id_map_rejects_unknown_key() {
        // {-7: h''}: -7 is not in the signature registry.
        assert_eq!(
            decode(&[0xa1, 0x26, 0x40], |d| read_id_map::<SigAlg, _, _>(
                d,
                read_byte_vec
            )),
            Err(Error::UnknownId)
        );
    }

    #[test]
    fn hpke_public_unknown_key() {
        // {1: 81, 2: h'', 3: 0}
        assert_eq!(
            decode(
                &[0xa3, 0x01, 0x18, 0x51, 0x02, 0x40, 0x03, 0x00],
                HpkePublic::read
            ),
            Err(Error::UnknownKey)
        );
    }

    #[test]
    fn unique_kids() {
        let kids: Vec<Kid> = [&[1u8][..], &[1, 2], &[2], &[0; 16]]
            .iter()
            .map(|b| Kid::new(b).unwrap())
            .collect();
        assert_eq!(check_unique_kids(kids.iter()), Ok(()));
        assert_eq!(check_unique_kids(core::iter::empty()), Ok(()));
        let mut dup = kids.clone();
        dup.push(Kid::new(&[1, 2]).unwrap());
        assert_eq!(check_unique_kids(dup.iter()), Err(Error::DuplicateKid));
    }
}
