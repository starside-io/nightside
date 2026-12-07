// SPDX-License-Identifier: Apache-2.0 OR MIT
//! The byte layouts that cross the JavaScript boundary (see the crate
//! documentation for each one).
//!
//! Four field forms, nothing else:
//!
//! - `u32`: four bytes, little-endian.
//! - `u64`: eight bytes, little-endian (times, sizes and expiries).
//! - `bytes`: a `u32` length, then that many bytes. `text` is `bytes`
//!   holding UTF-8.
//! - `opt`: the `u32` [`ABSENT`] for no value, else as `bytes`.

use alloc::string::String;
use alloc::vec::Vec;

use crate::error::Error;

/// The length prefix of an absent `opt` field.
pub const ABSENT: u32 = u32::MAX;

/// Reads fields from the front of a byte slice.
pub struct Reader<'a> {
    rest: &'a [u8],
}

impl<'a> Reader<'a> {
    /// A reader over `input`.
    pub fn new(input: &'a [u8]) -> Self {
        Self { rest: input }
    }

    fn take(&mut self, len: usize) -> Result<&'a [u8], Error> {
        let (head, tail) = self.rest.split_at_checked(len).ok_or(Error::Layout)?;
        self.rest = tail;
        Ok(head)
    }

    /// `len` raw bytes with no length prefix.
    pub fn raw(&mut self, len: usize) -> Result<&'a [u8], Error> {
        self.take(len)
    }

    /// A `u32` field.
    pub fn u32(&mut self) -> Result<u32, Error> {
        let bytes = self.take(4)?;
        let array = <[u8; 4]>::try_from(bytes).map_err(|_| Error::Layout)?;
        Ok(u32::from_le_bytes(array))
    }

    /// A `u64` field.
    pub fn u64(&mut self) -> Result<u64, Error> {
        let bytes = self.take(8)?;
        let array = <[u8; 8]>::try_from(bytes).map_err(|_| Error::Layout)?;
        Ok(u64::from_le_bytes(array))
    }

    /// A `u32` count followed by that many `text` fields.
    pub fn text_list(&mut self) -> Result<Vec<&'a str>, Error> {
        let count = self.u32()?;
        let mut out = Vec::new();
        for _ in 0..count {
            out.push(self.text()?);
        }
        Ok(out)
    }

    /// A `bytes` field.
    pub fn bytes(&mut self) -> Result<&'a [u8], Error> {
        let len = self.u32()?;
        if len == ABSENT {
            return Err(Error::Layout);
        }
        self.take(usize::try_from(len).map_err(|_| Error::Layout)?)
    }

    /// A `text` field.
    pub fn text(&mut self) -> Result<&'a str, Error> {
        core::str::from_utf8(self.bytes()?).map_err(|_| Error::Layout)
    }

    /// An `opt` field.
    pub fn opt(&mut self) -> Result<Option<&'a [u8]>, Error> {
        let len = self.u32()?;
        if len == ABSENT {
            return Ok(None);
        }
        let len = usize::try_from(len).map_err(|_| Error::Layout)?;
        self.take(len).map(Some)
    }

    /// An `opt` field holding text.
    pub fn opt_text(&mut self) -> Result<Option<&'a str>, Error> {
        self.opt()?
            .map(|b| core::str::from_utf8(b).map_err(|_| Error::Layout))
            .transpose()
    }

    /// Fails unless every byte has been read.
    pub fn finish(self) -> Result<(), Error> {
        if self.rest.is_empty() {
            Ok(())
        } else {
            Err(Error::Layout)
        }
    }
}

/// Appends fields to a byte vector.
#[derive(Default)]
pub struct Writer {
    out: Vec<u8>,
}

impl Writer {
    /// An empty writer with room for `capacity` bytes.
    pub fn with_capacity(capacity: usize) -> Self {
        Self {
            out: Vec::with_capacity(capacity),
        }
    }

    /// Raw bytes with no length prefix.
    pub fn raw(&mut self, bytes: &[u8]) {
        self.out.extend_from_slice(bytes);
    }

    /// A `u32` field.
    pub fn u32(&mut self, value: u32) {
        self.out.extend_from_slice(&value.to_le_bytes());
    }

    /// A `u64` field.
    pub fn u64(&mut self, value: u64) {
        self.out.extend_from_slice(&value.to_le_bytes());
    }

    /// A count or length as a `u32` field.
    pub fn len(&mut self, len: usize) -> Result<(), Error> {
        let value = u32::try_from(len)
            .ok()
            .filter(|&v| v != ABSENT)
            .ok_or(Error::Layout)?;
        self.u32(value);
        Ok(())
    }

    /// A `bytes` field.
    pub fn bytes(&mut self, bytes: &[u8]) -> Result<(), Error> {
        self.len(bytes.len())?;
        self.raw(bytes);
        Ok(())
    }

    /// A `text` field.
    pub fn text(&mut self, text: &str) -> Result<(), Error> {
        self.bytes(text.as_bytes())
    }

    /// An `opt` field.
    pub fn opt_bytes(&mut self, bytes: Option<&[u8]>) -> Result<(), Error> {
        match bytes {
            Some(b) => self.bytes(b),
            None => {
                self.u32(ABSENT);
                Ok(())
            }
        }
    }

    /// An `opt` field holding text.
    pub fn opt_text(&mut self, text: Option<&String>) -> Result<(), Error> {
        match text {
            Some(t) => self.text(t),
            None => {
                self.u32(ABSENT);
                Ok(())
            }
        }
    }

    /// The bytes written.
    pub fn finish(self) -> Vec<u8> {
        self.out
    }
}

#[cfg(test)]
mod tests {
    use alloc::string::ToString;
    use alloc::vec;

    use super::*;

    #[test]
    fn fields_round_trip() {
        let mut w = Writer::default();
        w.u32(7);
        w.bytes(b"abc").unwrap();
        w.text("tip/v1").unwrap();
        w.opt_text(None).unwrap();
        w.opt_text(Some(&"name".to_string())).unwrap();
        w.raw(&[9]);
        let bytes = w.finish();
        assert_eq!(
            bytes,
            vec![
                7, 0, 0, 0, 3, 0, 0, 0, b'a', b'b', b'c', 6, 0, 0, 0, b't', b'i', b'p', b'/', b'v',
                b'1', 0xff, 0xff, 0xff, 0xff, 4, 0, 0, 0, b'n', b'a', b'm', b'e', 9
            ]
        );
        let mut r = Reader::new(&bytes);
        assert_eq!(r.u32().unwrap(), 7);
        assert_eq!(r.bytes().unwrap(), b"abc");
        assert_eq!(r.text().unwrap(), "tip/v1");
        assert_eq!(r.opt().unwrap(), None);
        assert_eq!(r.opt_text().unwrap(), Some("name"));
        assert!(r.finish().is_err(), "one raw byte is left");
    }

    #[test]
    fn truncated_and_invalid_fields_are_rejected() {
        assert_eq!(Reader::new(&[1, 0, 0]).u32(), Err(Error::Layout));
        assert_eq!(Reader::new(&[4, 0, 0, 0, 1]).bytes(), Err(Error::Layout));
        assert_eq!(
            Reader::new(&[0xff, 0xff, 0xff, 0xff]).bytes(),
            Err(Error::Layout),
            "bytes is never absent"
        );
        assert_eq!(Reader::new(&[1, 0, 0, 0, 0xff]).text(), Err(Error::Layout));
        assert_eq!(Reader::new(&[]).finish(), Ok(()));
    }
}
