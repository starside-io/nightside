// SPDX-License-Identifier: Apache-2.0 OR MIT
//! Deterministic CBOR (RFC 8949, section 4.2.1) for the subset the wire
//! schema uses: unsigned and negative integers, byte strings, text strings,
//! arrays, maps with integer keys, and the simple value `true`.
//!
//! The API is typed and direct: there is no generic value tree.
//!
//! - [`encode`] runs a closure against an [`Encoder`] and returns the bytes.
//!   Heads are always shortest form, lengths are always definite, and
//!   container lengths are counted from what the closure writes, so they
//!   cannot disagree with the content.
//! - [`decode`] runs a closure against a [`Decoder`] and rejects anything
//!   outside the deterministic subset, plus trailing bytes.
//!
//! # Map ordering
//!
//! [`MapEncoder`] buffers each entry, then sorts entries bytewise by their
//! encoded key before writing. The caller may add entries in any order and
//! still gets deterministic output. A duplicate key is an error.
//!
//! [`MapDecoder`] checks that keys arrive in strictly increasing bytewise
//! order. The caller names the keys it accepts, in that same order; any key
//! it does not ask for fails the map with [`Error::UnknownKey`].

use alloc::vec::Vec;
use core::cmp::Ordering;

use crate::error::Error;

#[cfg(test)]
mod tests;

/// The deepest container nesting the decoder accepts.
///
/// The deepest value in wire version 1 is the descriptor's signed bytes:
/// the `descriptor-to-sign` array, the descriptor map, the `profiles` or
/// `recipients` level, and the `profile-rules` or `keys` map. That is four
/// levels; a compact envelope reaches four as well (envelope, header,
/// `wraps`, wrap). Eight leaves room for that plus a wrapper, and keeps
/// hostile input from driving deep nesting.
pub const MAX_DEPTH: usize = 8;

const MAJOR_UINT: u8 = 0;
const MAJOR_NINT: u8 = 1;
const MAJOR_BYTES: u8 = 2;
const MAJOR_TEXT: u8 = 3;
const MAJOR_ARRAY: u8 = 4;
const MAJOR_MAP: u8 = 5;
const MAJOR_SIMPLE: u8 = 7;
const SIMPLE_TRUE: u8 = 21;

/// Encodes one top-level item.
///
/// The closure must write exactly one item, or this returns
/// [`Error::ItemCount`].
pub fn encode<F>(f: F) -> Result<Vec<u8>, Error>
where
    F: FnOnce(&mut Encoder) -> Result<(), Error>,
{
    let mut encoder = Encoder::new();
    f(&mut encoder)?;
    if encoder.items != 1 {
        return Err(Error::ItemCount);
    }
    Ok(encoder.buf)
}

/// Decodes one top-level item from `input`.
///
/// The closure must read exactly one item, or this returns
/// [`Error::ItemCount`]. Bytes left after it fail with
/// [`Error::TrailingBytes`].
pub fn decode<'a, T, F>(input: &'a [u8], f: F) -> Result<T, Error>
where
    F: FnOnce(&mut Decoder<'a>) -> Result<T, Error>,
{
    let mut decoder = Decoder {
        input,
        pos: 0,
        depth: 0,
        remaining: 1,
    };
    let value = f(&mut decoder)?;
    if decoder.remaining != 0 {
        return Err(Error::ItemCount);
    }
    if decoder.pos != input.len() {
        return Err(Error::TrailingBytes);
    }
    Ok(value)
}

/// Writes the shortest head for `major` and `arg`. Returns the bytes and
/// how many of them are used.
fn head_bytes(major: u8, arg: u64) -> ([u8; 9], usize) {
    let (info, len) = if arg < 24 {
        (arg as u8, 0)
    } else if arg <= 0xff {
        (24, 1)
    } else if arg <= 0xffff {
        (25, 2)
    } else if arg <= 0xffff_ffff {
        (26, 4)
    } else {
        (27, 8)
    };
    let mut out = [0u8; 9];
    out[0] = (major << 5) | info;
    let be = arg.to_be_bytes();
    for (dst, src) in out.iter_mut().skip(1).zip(be.iter().skip(8 - len)) {
        *dst = *src;
    }
    (out, 1 + len)
}

fn write_head(buf: &mut Vec<u8>, major: u8, arg: u64) {
    let (bytes, len) = head_bytes(major, arg);
    buf.extend(bytes.iter().take(len));
}

/// The major type and argument of an integer, in CBOR terms.
const fn int_parts(value: i64) -> (u8, u64) {
    if value >= 0 {
        (MAJOR_UINT, value as u64)
    } else {
        // For negative v, !(v as u64) is -1 - v.
        (MAJOR_NINT, !(value as u64))
    }
}

/// Compares two integer map keys in bytewise order of their encoded form.
fn key_cmp(a: i64, b: i64) -> Ordering {
    let (a_major, a_arg) = int_parts(a);
    let (b_major, b_arg) = int_parts(b);
    let (a_bytes, a_len) = head_bytes(a_major, a_arg);
    let (b_bytes, b_len) = head_bytes(b_major, b_arg);
    a_bytes.iter().take(a_len).cmp(b_bytes.iter().take(b_len))
}

/// Writes deterministic CBOR. Obtained through [`encode`].
///
/// Primitive writes cannot fail. Container writes return an error when
/// their closure does, or when a map has a duplicate key.
#[derive(Debug)]
pub struct Encoder {
    buf: Vec<u8>,
    items: u64,
}

impl Encoder {
    const fn new() -> Self {
        Self {
            buf: Vec::new(),
            items: 0,
        }
    }

    fn count(&mut self) {
        self.items = self.items.saturating_add(1);
    }

    /// Writes an unsigned integer.
    pub fn uint(&mut self, value: u64) {
        write_head(&mut self.buf, MAJOR_UINT, value);
        self.count();
    }

    /// Writes the negative integer `-1 - n`, the full CBOR range down to
    /// -2^64.
    pub fn negative(&mut self, n: u64) {
        write_head(&mut self.buf, MAJOR_NINT, n);
        self.count();
    }

    /// Writes a signed integer as an unsigned or negative integer.
    pub fn int(&mut self, value: i64) {
        let (major, arg) = int_parts(value);
        write_head(&mut self.buf, major, arg);
        self.count();
    }

    /// Writes a byte string.
    pub fn bytes(&mut self, value: &[u8]) {
        write_head(&mut self.buf, MAJOR_BYTES, value.len() as u64);
        self.buf.extend_from_slice(value);
        self.count();
    }

    /// Writes a text string.
    pub fn text(&mut self, value: &str) {
        write_head(&mut self.buf, MAJOR_TEXT, value.len() as u64);
        self.buf.extend_from_slice(value.as_bytes());
        self.count();
    }

    /// Writes the simple value `true`.
    pub fn simple_true(&mut self) {
        self.buf.push((MAJOR_SIMPLE << 5) | SIMPLE_TRUE);
        self.count();
    }

    /// Writes one item that is already encoded, byte for byte. The caller
    /// guarantees that `item` is exactly one item in deterministic form
    /// (it decoded it strictly, or encoded it with this encoder).
    pub(crate) fn raw_item(&mut self, item: &[u8]) {
        self.buf.extend_from_slice(item);
        self.count();
    }

    /// Writes an array holding every item the closure writes.
    pub fn array<F>(&mut self, f: F) -> Result<(), Error>
    where
        F: FnOnce(&mut Encoder) -> Result<(), Error>,
    {
        let mut inner = Encoder::new();
        f(&mut inner)?;
        write_head(&mut self.buf, MAJOR_ARRAY, inner.items);
        self.buf.extend_from_slice(&inner.buf);
        self.count();
        Ok(())
    }

    /// Writes a map holding every entry the closure adds, sorted bytewise
    /// by encoded key. A duplicate key fails with [`Error::DuplicateKey`].
    pub fn map<F>(&mut self, f: F) -> Result<(), Error>
    where
        F: FnOnce(&mut MapEncoder) -> Result<(), Error>,
    {
        let mut map = MapEncoder {
            entries: Vec::new(),
        };
        f(&mut map)?;
        map.entries.sort_unstable_by(|a, b| a.key.cmp(&b.key));
        if map.entries.windows(2).any(|pair| match pair {
            [a, b] => a.key == b.key,
            _ => false,
        }) {
            return Err(Error::DuplicateKey);
        }
        write_head(&mut self.buf, MAJOR_MAP, map.entries.len() as u64);
        for entry in &map.entries {
            self.buf.extend_from_slice(&entry.key);
            self.buf.extend_from_slice(&entry.value);
        }
        self.count();
        Ok(())
    }
}

#[derive(Debug)]
struct MapEntry {
    key: Vec<u8>,
    value: Vec<u8>,
}

/// Collects the entries of one map. Obtained through [`Encoder::map`].
///
/// Keys are integers: small unsigned field keys, or registry ids such as
/// suite, profile and COSE algorithm ids.
#[derive(Debug)]
pub struct MapEncoder {
    entries: Vec<MapEntry>,
}

impl MapEncoder {
    /// Adds an entry whose value is the one item the closure writes.
    /// Writing zero or several items fails with [`Error::ItemCount`].
    pub fn entry<F>(&mut self, key: i64, f: F) -> Result<(), Error>
    where
        F: FnOnce(&mut Encoder) -> Result<(), Error>,
    {
        let mut encoded_key = Vec::new();
        let (major, arg) = int_parts(key);
        write_head(&mut encoded_key, major, arg);
        let mut value = Encoder::new();
        f(&mut value)?;
        if value.items != 1 {
            return Err(Error::ItemCount);
        }
        self.entries.push(MapEntry {
            key: encoded_key,
            value: value.buf,
        });
        Ok(())
    }

    /// Adds an entry with an unsigned integer value.
    pub fn uint(&mut self, key: i64, value: u64) -> Result<(), Error> {
        self.entry(key, |e| {
            e.uint(value);
            Ok(())
        })
    }

    /// Adds an entry with a byte string value.
    pub fn bytes(&mut self, key: i64, value: &[u8]) -> Result<(), Error> {
        self.entry(key, |e| {
            e.bytes(value);
            Ok(())
        })
    }

    /// Adds an entry with a text string value.
    pub fn text(&mut self, key: i64, value: &str) -> Result<(), Error> {
        self.entry(key, |e| {
            e.text(value);
            Ok(())
        })
    }
}

/// Reads deterministic CBOR strictly. Obtained through [`decode`].
///
/// Each read consumes one item at the current level. Reading past the
/// items a container holds fails with [`Error::ItemCount`]; it never reads
/// into the parent. Strings are borrowed from the input, never copied.
#[derive(Debug)]
pub struct Decoder<'a> {
    input: &'a [u8],
    pos: usize,
    depth: usize,
    /// Items still allowed at the current level.
    remaining: u64,
}

impl<'a> Decoder<'a> {
    fn remaining_bytes(&self) -> u64 {
        self.input.len().saturating_sub(self.pos) as u64
    }

    fn take(&mut self, n: usize) -> Result<&'a [u8], Error> {
        let end = self.pos.checked_add(n).ok_or(Error::Truncated)?;
        let slice = self.input.get(self.pos..end).ok_or(Error::Truncated)?;
        self.pos = end;
        Ok(slice)
    }

    fn fixed<const N: usize>(&mut self) -> Result<[u8; N], Error> {
        let slice = self.take(N)?;
        <[u8; N]>::try_from(slice).map_err(|_| Error::Truncated)
    }

    /// Reads and validates one head. Returns its major type and argument.
    /// Of major type 7 only `true` passes, as `(7, 21)`.
    fn head(&mut self) -> Result<(u8, u64), Error> {
        let [initial] = self.fixed::<1>()?;
        let major = initial >> 5;
        let info = initial & 0x1f;
        if (28..=30).contains(&info) {
            return Err(Error::ReservedAdditionalInfo);
        }
        if major == MAJOR_SIMPLE {
            return match info {
                SIMPLE_TRUE => Ok((MAJOR_SIMPLE, u64::from(SIMPLE_TRUE))),
                20 => Err(Error::False),
                22 => Err(Error::Null),
                23 => Err(Error::Undefined),
                25..=27 => Err(Error::Float),
                31 => Err(Error::Break),
                _ => Err(Error::SimpleValue),
            };
        }
        if major == 6 {
            return Err(Error::Tag);
        }
        let arg = match info {
            0..=23 => u64::from(info),
            24 => {
                let [b] = self.fixed::<1>()?;
                let v = u64::from(b);
                if v < 24 {
                    return Err(Error::NonShortest);
                }
                v
            }
            25 => {
                let v = u64::from(u16::from_be_bytes(self.fixed()?));
                if v <= 0xff {
                    return Err(Error::NonShortest);
                }
                v
            }
            26 => {
                let v = u64::from(u32::from_be_bytes(self.fixed()?));
                if v <= 0xffff {
                    return Err(Error::NonShortest);
                }
                v
            }
            27 => {
                let v = u64::from_be_bytes(self.fixed()?);
                if v <= 0xffff_ffff {
                    return Err(Error::NonShortest);
                }
                v
            }
            _ => {
                // 31: indefinite length on a string or container, and not
                // well-formed on an integer.
                return Err(if major >= MAJOR_BYTES {
                    Error::Indefinite
                } else {
                    Error::ReservedAdditionalInfo
                });
            }
        };
        Ok((major, arg))
    }

    /// Claims one item at the current level and reads its head.
    fn item(&mut self) -> Result<(u8, u64), Error> {
        self.remaining = self.remaining.checked_sub(1).ok_or(Error::ItemCount)?;
        self.head()
    }

    fn expect_major(&mut self, major: u8) -> Result<u64, Error> {
        let (found, arg) = self.item()?;
        if found != major {
            return Err(Error::UnexpectedType);
        }
        Ok(arg)
    }

    fn length(&self, declared: u64) -> Result<usize, Error> {
        if declared > self.remaining_bytes() {
            return Err(Error::LengthExceedsInput);
        }
        usize::try_from(declared).map_err(|_| Error::LengthExceedsInput)
    }

    fn enter(&mut self) -> Result<(), Error> {
        if self.depth >= MAX_DEPTH {
            return Err(Error::DepthExceeded);
        }
        self.depth += 1;
        Ok(())
    }

    fn leave(&mut self) {
        self.depth = self.depth.saturating_sub(1);
    }

    /// Reads an unsigned integer.
    pub fn uint(&mut self) -> Result<u64, Error> {
        self.expect_major(MAJOR_UINT)
    }

    /// Reads a negative integer and returns `n` where the value is `-1 - n`.
    pub fn negative(&mut self) -> Result<u64, Error> {
        self.expect_major(MAJOR_NINT)
    }

    /// Reads an unsigned or negative integer that fits in an `i64`.
    pub fn int(&mut self) -> Result<i64, Error> {
        let (major, arg) = self.item()?;
        int_value(major, arg)
    }

    /// Reads a byte string, borrowed from the input.
    pub fn bytes(&mut self) -> Result<&'a [u8], Error> {
        let declared = self.expect_major(MAJOR_BYTES)?;
        let len = self.length(declared)?;
        self.take(len)
    }

    /// Reads a text string, borrowed from the input.
    pub fn text(&mut self) -> Result<&'a str, Error> {
        let declared = self.expect_major(MAJOR_TEXT)?;
        let len = self.length(declared)?;
        let raw = self.take(len)?;
        core::str::from_utf8(raw).map_err(|_| Error::InvalidUtf8)
    }

    /// Reads the simple value `true`.
    pub fn simple_true(&mut self) -> Result<(), Error> {
        self.expect_major(MAJOR_SIMPLE).map(|_| ())
    }

    /// Reads an array. The closure gets the declared length and must read
    /// exactly that many items, or this fails with [`Error::ItemCount`].
    pub fn array<T, F>(&mut self, f: F) -> Result<T, Error>
    where
        F: FnOnce(&mut Self, u64) -> Result<T, Error>,
    {
        let len = self.expect_major(MAJOR_ARRAY)?;
        // Every item takes at least one byte.
        if len > self.remaining_bytes() {
            return Err(Error::LengthExceedsInput);
        }
        self.enter()?;
        let outer = core::mem::replace(&mut self.remaining, len);
        let value = f(self, len)?;
        if self.remaining != 0 {
            return Err(Error::ItemCount);
        }
        self.remaining = outer;
        self.leave();
        Ok(value)
    }

    /// Reads an array whose items all decode with `f`.
    ///
    /// The vector grows one item at a time, so its size is bounded by the
    /// input actually read, never by the declared length.
    pub fn array_of<T, F>(&mut self, mut f: F) -> Result<Vec<T>, Error>
    where
        F: FnMut(&mut Self) -> Result<T, Error>,
    {
        self.array(|d, len| {
            let mut out = Vec::new();
            for _ in 0..len {
                out.push(f(d)?);
            }
            Ok(out)
        })
    }

    /// Reads a map with integer keys.
    ///
    /// The closure asks for keys through the [`MapDecoder`]. Any entry it
    /// leaves unread fails the map with [`Error::UnknownKey`], so rejecting
    /// unknown keys is the default.
    pub fn map<T, F>(&mut self, f: F) -> Result<T, Error>
    where
        F: for<'d> FnOnce(&mut MapDecoder<'d, 'a>) -> Result<T, Error>,
    {
        let len = self.expect_major(MAJOR_MAP)?;
        // Every entry takes at least two bytes.
        if len > self.remaining_bytes() / 2 {
            return Err(Error::LengthExceedsInput);
        }
        self.enter()?;
        let outer = core::mem::replace(&mut self.remaining, 0);
        let mut map = MapDecoder {
            dec: self,
            entries_left: len,
            prev_key: None,
            pending: None,
            last_request: None,
        };
        let value = f(&mut map)?;
        // A key left unread fails the map. Reading it first reports a
        // misordered or duplicate key as such rather than as unknown.
        if map.peek_key()?.is_some() {
            return Err(Error::UnknownKey);
        }
        self.remaining = outer;
        self.leave();
        Ok(value)
    }

    /// Reads one item with `f` and also returns the exact input bytes that
    /// item occupied, borrowed from the input.
    ///
    /// The closure must read exactly one item at the current level, or this
    /// fails with [`Error::ItemCount`]. Every check `f` makes still applies.
    pub fn raw<T, F>(&mut self, f: F) -> Result<(T, &'a [u8]), Error>
    where
        F: FnOnce(&mut Self) -> Result<T, Error>,
    {
        let start = self.pos;
        let before = self.remaining;
        let value = f(self)?;
        if before.checked_sub(self.remaining) != Some(1) {
            return Err(Error::ItemCount);
        }
        let bytes = self.input.get(start..self.pos).ok_or(Error::Truncated)?;
        Ok((value, bytes))
    }
}

fn int_value(major: u8, arg: u64) -> Result<i64, Error> {
    match major {
        MAJOR_UINT => i64::try_from(arg).map_err(|_| Error::OutOfRange),
        MAJOR_NINT => {
            let n = i64::try_from(arg).map_err(|_| Error::OutOfRange)?;
            (-1i64).checked_sub(n).ok_or(Error::OutOfRange)
        }
        _ => Err(Error::UnexpectedType),
    }
}

/// Reads the entries of one map. Obtained through [`Decoder::map`].
///
/// Ask for keys in their encoded order: ascending for unsigned keys, and
/// all unsigned keys before all negative ones. Asking out of order fails
/// with [`Error::KeyRequestOrder`].
#[derive(Debug)]
pub struct MapDecoder<'d, 'a> {
    dec: &'d mut Decoder<'a>,
    entries_left: u64,
    prev_key: Option<&'a [u8]>,
    pending: Option<i64>,
    last_request: Option<i64>,
}

impl<'a> MapDecoder<'_, 'a> {
    /// Reads the next key without consuming its value, checking order.
    fn peek_key(&mut self) -> Result<Option<i64>, Error> {
        if let Some(key) = self.pending {
            return Ok(Some(key));
        }
        if self.entries_left == 0 {
            return Ok(None);
        }
        let start = self.dec.pos;
        let (major, arg) = self.dec.head()?;
        let key = int_value(major, arg)?;
        let encoded = self
            .dec
            .input
            .get(start..self.dec.pos)
            .ok_or(Error::Truncated)?;
        if let Some(prev) = self.prev_key {
            match prev.cmp(encoded) {
                Ordering::Less => {}
                Ordering::Equal => return Err(Error::DuplicateKey),
                Ordering::Greater => return Err(Error::UnsortedKeys),
            }
        }
        self.prev_key = Some(encoded);
        self.pending = Some(key);
        self.entries_left -= 1;
        Ok(Some(key))
    }

    fn value<T, F>(&mut self, f: F) -> Result<T, Error>
    where
        F: FnOnce(&mut Decoder<'a>) -> Result<T, Error>,
    {
        self.pending = None;
        self.dec.remaining = 1;
        let value = f(self.dec)?;
        if self.dec.remaining != 0 {
            return Err(Error::ItemCount);
        }
        Ok(value)
    }

    /// Positions on `key`. Returns whether it is present.
    fn find(&mut self, key: i64) -> Result<bool, Error> {
        if let Some(last) = self.last_request
            && key_cmp(key, last) != Ordering::Greater
        {
            return Err(Error::KeyRequestOrder);
        }
        self.last_request = Some(key);
        match self.peek_key()? {
            Some(next) => match key_cmp(next, key) {
                Ordering::Equal => Ok(true),
                Ordering::Less => Err(Error::UnknownKey),
                Ordering::Greater => Ok(false),
            },
            None => Ok(false),
        }
    }

    /// Reads the value of a required key. Absent fails with
    /// [`Error::MissingKey`].
    pub fn required<T, F>(&mut self, key: i64, f: F) -> Result<T, Error>
    where
        F: FnOnce(&mut Decoder<'a>) -> Result<T, Error>,
    {
        if self.find(key)? {
            self.value(f)
        } else {
            Err(Error::MissingKey)
        }
    }

    /// Reads the value of an optional key, or returns `None` if absent.
    pub fn optional<T, F>(&mut self, key: i64, f: F) -> Result<Option<T>, Error>
    where
        F: FnOnce(&mut Decoder<'a>) -> Result<T, Error>,
    {
        if self.find(key)? {
            self.value(f).map(Some)
        } else {
            Ok(None)
        }
    }

    /// Reads the next entry, whatever its key, for maps keyed by a
    /// registry value. Returns `None` when no entries are left.
    pub fn next_entry<T, F>(&mut self, f: F) -> Result<Option<T>, Error>
    where
        F: FnOnce(i64, &mut Decoder<'a>) -> Result<T, Error>,
    {
        match self.peek_key()? {
            Some(key) => {
                self.last_request = Some(key);
                self.value(|d| f(key, d)).map(Some)
            }
            None => Ok(None),
        }
    }
}
