// SPDX-License-Identifier: Apache-2.0 OR MIT
//! The bodies of the owner endpoints (spec/carriers/http.md): `inbox`
//! and `inbox-entry` (H8), and `ack` (H10). Decoding is strict, as every
//! body of the API (H3).

use alloc::vec::Vec;

use nightside_core::Error;
use nightside_core::cbor::{self, Decoder, Encoder};

/// `PAGE`: the most entries in one `inbox`, and the most ids in one
/// `ack`.
pub const PAGE: usize = 256;

/// The longest cursor, in bytes: `cursor = bstr .size (1..64)`.
pub const CURSOR_MAX_LEN: usize = 64;

/// The length of an envelope id, in bytes.
const ID_LEN: usize = 32;

fn read_id(d: &mut Decoder<'_>) -> Result<[u8; ID_LEN], Error> {
    <[u8; ID_LEN]>::try_from(d.bytes()?).map_err(|_| Error::InvalidLength)
}

fn check_cursor(next: &[u8]) -> Result<(), Error> {
    if (1..=CURSOR_MAX_LEN).contains(&next.len()) {
        Ok(())
    } else {
        Err(Error::InvalidLength)
    }
}

/// The `inbox-entry` rule: one message the drop holds.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct InboxEntry {
    /// Key 1, `id`: the envelope id.
    pub id: [u8; ID_LEN],
    /// Key 2, `size`: the envelope's length in bytes.
    pub size: u64,
    /// Key 3, `time`: the start of the hour in which it was committed.
    pub time: u64,
}

impl InboxEntry {
    fn write(&self, e: &mut Encoder) -> Result<(), Error> {
        e.map(|m| {
            m.bytes(1, &self.id)?;
            m.uint(2, self.size)?;
            m.uint(3, self.time)
        })
    }

    fn read(d: &mut Decoder<'_>) -> Result<Self, Error> {
        d.map(|m| {
            let id = m.required(1, read_id)?;
            let size = m.required(2, |d| d.uint())?;
            let time = m.required(3, |d| d.uint())?;
            Ok(Self { id, size, time })
        })
    }
}

/// The `inbox` rule: one page of the listing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Inbox {
    /// Key 1, `entries`: at most [`PAGE`].
    pub entries: Vec<InboxEntry>,
    /// Key 2, `next`: the cursor to pass as `after=` on the next call, 1
    /// to 64 bytes, opaque to the owner.
    pub next: Vec<u8>,
    /// Key 3, `more`: `? 3 => true`. `true` when the drop has more entries
    /// right now; absent on the wire otherwise.
    pub more: bool,
}

impl Inbox {
    fn validate(&self) -> Result<(), Error> {
        if self.entries.len() > PAGE {
            return Err(Error::OutOfRange);
        }
        check_cursor(&self.next)
    }

    /// The deterministic CBOR of this `inbox`.
    ///
    /// # Errors
    ///
    /// [`Error::OutOfRange`] for more than [`PAGE`] entries,
    /// [`Error::InvalidLength`] for a cursor outside 1 to 64 bytes.
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        self.validate()?;
        cbor::encode(|e| {
            e.map(|m| {
                m.entry(1, |e| {
                    e.array(|e| self.entries.iter().try_for_each(|x| x.write(e)))
                })?;
                m.bytes(2, &self.next)?;
                if self.more {
                    m.entry(3, |e| {
                        e.simple_true();
                        Ok(())
                    })?;
                }
                Ok(())
            })
        })
    }

    /// Strictly decodes an `inbox`.
    ///
    /// # Errors
    ///
    /// Any codec error, and the errors of [`Inbox::encode`].
    pub fn decode(input: &[u8]) -> Result<Self, Error> {
        let inbox = cbor::decode(input, |d| {
            d.map(|m| {
                let entries = m.required(1, |d| {
                    d.array(|d, len| {
                        if len > PAGE as u64 {
                            return Err(Error::OutOfRange);
                        }
                        let mut out = Vec::new();
                        for _ in 0..len {
                            out.push(InboxEntry::read(d)?);
                        }
                        Ok(out)
                    })
                })?;
                let next = m.required(2, |d| d.bytes().map(<[u8]>::to_vec))?;
                let more = m.optional(3, |d| d.simple_true())?.is_some();
                Ok(Self {
                    entries,
                    next,
                    more,
                })
            })
        })?;
        inbox.validate()?;
        Ok(inbox)
    }
}

/// The `ack` rule: `[+ envelope-id]`, 1 to [`PAGE`] ids, no repeats.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Ack(pub Vec<[u8; ID_LEN]>);

impl Ack {
    fn validate(&self) -> Result<(), Error> {
        if self.0.is_empty() {
            return Err(Error::Empty);
        }
        if self.0.len() > PAGE {
            return Err(Error::OutOfRange);
        }
        let mut sorted: Vec<&[u8; ID_LEN]> = self.0.iter().collect();
        sorted.sort_unstable();
        if sorted.windows(2).any(|w| matches!(w, [a, b] if a == b)) {
            return Err(Error::DuplicateKey);
        }
        Ok(())
    }

    /// The deterministic CBOR of this `ack`.
    ///
    /// # Errors
    ///
    /// [`Error::Empty`] for no id, [`Error::OutOfRange`] for more than
    /// [`PAGE`], [`Error::DuplicateKey`] for a repeated id.
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        self.validate()?;
        cbor::encode(|e| {
            e.array(|e| {
                for id in &self.0 {
                    e.bytes(id);
                }
                Ok(())
            })
        })
    }

    /// Strictly decodes an `ack`.
    ///
    /// # Errors
    ///
    /// Any codec error, [`Error::InvalidLength`] for an id that is not 32
    /// bytes, and the errors of [`Ack::encode`].
    pub fn decode(input: &[u8]) -> Result<Self, Error> {
        let ids = cbor::decode(input, |d| {
            d.array(|d, len| {
                if len > PAGE as u64 {
                    return Err(Error::OutOfRange);
                }
                let mut out = Vec::new();
                for _ in 0..len {
                    out.push(read_id(d)?);
                }
                Ok(out)
            })
        })?;
        let ack = Self(ids);
        ack.validate()?;
        Ok(ack)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(text: &str) -> Vec<u8> {
        (0..text.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
            .collect()
    }

    fn id(text: &str) -> [u8; 32] {
        hex(text).try_into().unwrap()
    }

    const ID_MLKEM: &str = "afeb62d4fda5083b425d777b772941f8f4f6ce2418e9d71111cde391996606a0";
    const ID_XWING: &str = "2c60b69aac845481d16d59bf3a8ab8562a18f864d190dc1e52627374f06ebba5";

    /// H8 example: the inbox response, 105 bytes, and the empty inbox.
    #[test]
    fn h8_example() {
        let inbox = Inbox {
            entries: alloc::vec![
                InboxEntry {
                    id: id(ID_MLKEM),
                    size: 1_876,
                    time: 1_796_634_000,
                },
                InboxEntry {
                    id: id(ID_XWING),
                    size: 1_332,
                    time: 1_796_637_600,
                },
            ],
            next: hex("000000006b1683a0"),
            more: false,
        };
        let expected = hex(
            "a20182a3015820afeb62d4fda5083b425d777b772941f8f4f6ce2418e9d71111cde391996606a0\
             02190754031a6b167590a30158202c60b69aac845481d16d59bf3a8ab8562a18f864d190dc1e52\
             627374f06ebba502190534031a6b1683a00248000000006b1683a0",
        );
        assert_eq!(inbox.encode().unwrap(), expected);
        assert_eq!(expected.len(), 105);
        assert_eq!(Inbox::decode(&expected).unwrap(), inbox);
        let empty = Inbox {
            entries: Vec::new(),
            next: hex("000000006b1683a0"),
            more: false,
        };
        assert_eq!(empty.encode().unwrap(), hex("a201800248000000006b1683a0"));
    }

    /// H10 example: the ack body, 69 bytes.
    #[test]
    fn h10_example() {
        let ack = Ack(alloc::vec![id(ID_XWING), id(ID_MLKEM)]);
        let expected = hex(
            "8258202c60b69aac845481d16d59bf3a8ab8562a18f864d190dc1e52627374f06ebba55820afeb62\
             d4fda5083b425d777b772941f8f4f6ce2418e9d71111cde391996606a0",
        );
        assert_eq!(ack.encode().unwrap(), expected);
        assert_eq!(expected.len(), 69);
        assert_eq!(Ack::decode(&expected).unwrap(), ack);
    }

    #[test]
    fn ack_rules() {
        assert_eq!(Ack(Vec::new()).encode(), Err(Error::Empty));
        assert_eq!(Ack::decode(&[0x80]), Err(Error::Empty));
        let repeat = Ack(alloc::vec![id(ID_XWING), id(ID_MLKEM), id(ID_XWING)]);
        assert_eq!(repeat.encode(), Err(Error::DuplicateKey));
        let many: Vec<[u8; 32]> = (0..=256u32)
            .map(|i| {
                let mut x = [0u8; 32];
                x[..4].copy_from_slice(&i.to_be_bytes());
                x
            })
            .collect();
        assert_eq!(Ack(many[..256].to_vec()).encode().unwrap().len(), 8_707);
        assert_eq!(Ack(many.clone()).encode(), Err(Error::OutOfRange));
        // 257 ids, written by hand.
        let mut bytes = alloc::vec![0x99, 0x01, 0x01];
        for x in &many {
            bytes.extend([0x58, 0x20]);
            bytes.extend(x);
        }
        assert_eq!(Ack::decode(&bytes), Err(Error::OutOfRange));
        // A 31-byte id.
        assert_eq!(Ack::decode(&[0x81, 0x41, 0x00]), Err(Error::InvalidLength));
    }

    #[test]
    fn inbox_rules() {
        let mut inbox = Inbox {
            entries: Vec::new(),
            next: Vec::new(),
            more: true,
        };
        assert_eq!(inbox.encode(), Err(Error::InvalidLength));
        inbox.next = alloc::vec![0; 65];
        assert_eq!(inbox.encode(), Err(Error::InvalidLength));
        inbox.next = alloc::vec![0; 64];
        let bytes = inbox.encode().unwrap();
        assert_eq!(Inbox::decode(&bytes).unwrap(), inbox);
        assert_eq!(*bytes.last().unwrap(), 0xf5);
        // `3: false` is not allowed.
        let mut with_false = bytes.clone();
        *with_false.last_mut().unwrap() = 0xf4;
        assert_eq!(Inbox::decode(&with_false), Err(Error::False));
        inbox.entries = alloc::vec![
            InboxEntry {
                id: [0; 32],
                size: 0,
                time: 0
            };
            257
        ];
        assert_eq!(inbox.encode(), Err(Error::OutOfRange));
    }
}
