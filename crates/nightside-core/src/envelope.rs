// SPDX-License-Identifier: Apache-2.0 OR MIT
//! The compact envelope, from the "Part and chunks" and "Compact envelope"
//! sections of the wire schema: `[header, + part-chunks]`.
//!
//! Decoding borrows every chunk from the input, and keeps the exact bytes
//! the header occupied, so the envelope id can later be computed from the
//! envelope without re-encoding the header. This module computes no hash.

use alloc::borrow::Cow;
use alloc::vec::Vec;

use crate::cbor;
use crate::error::Error;
use crate::header::Header;
use crate::types::check_non_empty;

/// `chunk = bstr`: bare AEAD ciphertext and tag, borrowed. Its length is
/// not checked here; Phase 3 opens it.
pub type Chunk<'a> = &'a [u8];

/// `part-chunks = [+ chunk]`: one part, chunks in index order.
pub type PartChunks<'a> = Vec<Chunk<'a>>;

/// The `envelope` rule: the whole message in one value, the body of
/// `POST /v1/messages` and the exact contents of a `.nightside` file.
///
/// The fields are private so the header and its bytes always agree, and so
/// the `+` rules on the part list and on each `part-chunks` always hold.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Envelope<'a> {
    header: Header,
    header_bytes: Cow<'a, [u8]>,
    parts: Vec<PartChunks<'a>>,
}

fn validate_parts(parts: &[PartChunks<'_>]) -> Result<(), Error> {
    check_non_empty(parts.len())?;
    parts
        .iter()
        .try_for_each(|part| check_non_empty(part.len()))
}

impl<'a> Envelope<'a> {
    /// Builds an envelope. `parts` holds part 0 (the sealed manifest)
    /// first, then parts 1 to N. Fails if the header breaks a schema rule,
    /// if `parts` is empty, or if any part has no chunk.
    pub fn new(header: Header, parts: Vec<PartChunks<'a>>) -> Result<Self, Error> {
        validate_parts(&parts)?;
        let header_bytes = Cow::Owned(header.encode()?);
        Ok(Self {
            header,
            header_bytes,
            parts,
        })
    }

    /// The header.
    pub fn header(&self) -> &Header {
        &self.header
    }

    /// The deterministic CBOR of the header: exactly the bytes the envelope
    /// id is computed over. For a decoded envelope this is the slice the
    /// header occupied in the input.
    pub fn header_bytes(&self) -> &[u8] {
        &self.header_bytes
    }

    /// The parts: element 0 is part 0 (the manifest), element 1 is part 1,
    /// and so on. Each holds at least one chunk.
    pub fn parts(&self) -> &[PartChunks<'a>] {
        &self.parts
    }

    /// Splits the envelope into its header and parts.
    pub fn into_parts(self) -> (Header, Vec<PartChunks<'a>>) {
        (self.header, self.parts)
    }

    /// The deterministic CBOR of this envelope. Copies every chunk into the
    /// output.
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        validate_parts(&self.parts)?;
        cbor::encode(|e| {
            e.array(|e| {
                self.header.write(e)?;
                for part in &self.parts {
                    e.array(|e| {
                        for chunk in part {
                            e.bytes(chunk);
                        }
                        Ok(())
                    })?;
                }
                Ok(())
            })
        })
    }

    /// Strictly decodes an envelope. Chunks are borrowed from `input`, not
    /// copied, and the header keeps the slice of `input` it came from.
    pub fn decode(input: &'a [u8]) -> Result<Self, Error> {
        let (header, header_bytes, parts) = cbor::decode(input, |d| {
            d.array(|d, len| {
                let (header, header_bytes) = d.raw(Header::read)?;
                let mut parts = Vec::new();
                for _ in 1..len {
                    parts.push(d.array_of(|d| d.bytes())?);
                }
                Ok((header, header_bytes, parts))
            })
        })?;
        validate_parts(&parts)?;
        Ok(Self {
            header,
            header_bytes: Cow::Borrowed(header_bytes),
            parts,
        })
    }
}

#[cfg(test)]
mod tests {
    use alloc::vec;

    use super::*;
    use crate::header::{Gate, Wrap};
    use crate::ids::{GateKind, ProfileId, SuiteId};
    use crate::types::Kid;
    use crate::types::test_util::hex;

    // Expected bytes from a throwaway Python script with hand-rolled CBOR
    // head encoding (no third-party packages), fed the schema's "Compact
    // envelope" diagnostic example. HEADER_HEX is its first element alone.
    const ENVELOPE_HEX: &str = "83a601010219647a04030581a30141010242c1c20342d1d20681190400078201\
        420f0e8144a0a1a2a38144b0b1b2b3";
    const HEADER_HEX: &str = "a601010219647a04030581a30141010242c1c20342d1d20681190400078201420f0e";
    const PART_0: &str = "8144a0a1a2a3";
    const PART_1: &str = "8144b0b1b2b3";

    fn header() -> Header {
        Header {
            v: 1,
            suite: SuiteId::XWing,
            receipt: None,
            profile: ProfileId::Contact,
            wraps: vec![Wrap {
                kid: Kid::new(&[1]).unwrap(),
                enc: hex("c1c2"),
                key: hex("d1d2"),
            }],
            sizes: vec![1024],
            gate: Some(Gate {
                kind: GateKind::Pow,
                data: hex("0f0e"),
            }),
            sealed: None,
        }
    }

    fn envelope_hex(parts: &[&str]) -> alloc::vec::Vec<u8> {
        let mut out = vec![0x81 + parts.len() as u8];
        out.extend(hex(HEADER_HEX));
        for part in parts {
            out.extend(hex(part));
        }
        out
    }

    #[test]
    fn schema_example() {
        let chunk_0 = hex("a0a1a2a3");
        let chunk_1 = hex("b0b1b2b3");
        let value = Envelope::new(header(), vec![vec![&chunk_0[..]], vec![&chunk_1[..]]]).unwrap();
        let bytes = value.encode().unwrap();
        assert_eq!(bytes, hex(ENVELOPE_HEX));
        assert_eq!(value.header_bytes(), hex(HEADER_HEX));
        assert_eq!(envelope_hex(&[PART_0, PART_1]), bytes);

        let decoded = Envelope::decode(&bytes).unwrap();
        assert_eq!(decoded, value);
        assert_eq!(decoded.encode().unwrap(), bytes);
        let (h, parts) = decoded.into_parts();
        assert_eq!(h, header());
        assert_eq!(parts, vec![vec![&chunk_0[..]], vec![&chunk_1[..]]]);
    }

    #[test]
    fn decode_borrows_chunks_and_header() {
        let input = envelope_hex(&[PART_0, "82 43a1a2a3 41ff", PART_1]);
        let range = input.as_ptr_range();
        let decoded = Envelope::decode(&input).unwrap();
        assert_eq!(decoded.encode().unwrap(), input);
        for part in decoded.parts() {
            for chunk in part {
                let r = chunk.as_ptr_range();
                assert!(range.start <= r.start && r.end <= range.end);
            }
        }
        // The header slice sits right after the array head and equals the
        // header's own encoding.
        let header_bytes = decoded.header_bytes();
        assert_eq!(header_bytes.as_ptr(), input[1..].as_ptr());
        assert_eq!(header_bytes, decoded.header().encode().unwrap());
        assert_eq!(header_bytes, hex(HEADER_HEX));
        assert_eq!(decoded.parts()[1], [&hex("a1a2a3")[..], &[0xff][..]]);
    }

    #[test]
    fn round_trip_variants() {
        for parts in [&[PART_0][..], &[PART_0, "8140"], &[PART_0, PART_1, PART_1]] {
            let input = envelope_hex(parts);
            assert_eq!(Envelope::decode(&input).unwrap().encode().unwrap(), input);
        }
    }

    #[test]
    fn rejects_empty_part_list() {
        assert_eq!(Envelope::decode(&envelope_hex(&[])), Err(Error::Empty));
        assert_eq!(Envelope::decode(&hex("80")), Err(Error::ItemCount));
        assert_eq!(Envelope::new(header(), vec![]), Err(Error::Empty));
    }

    #[test]
    fn rejects_empty_part_chunks() {
        assert_eq!(
            Envelope::decode(&envelope_hex(&[PART_0, "80"])),
            Err(Error::Empty)
        );
        assert_eq!(
            Envelope::decode(&envelope_hex(&["80", PART_1])),
            Err(Error::Empty)
        );
        let chunk = [0u8; 4];
        assert_eq!(
            Envelope::new(header(), vec![vec![&chunk[..]], vec![]]),
            Err(Error::Empty)
        );
    }

    #[test]
    fn rejects_trailing_bytes() {
        let mut input = hex(ENVELOPE_HEX);
        input.push(0x00);
        assert_eq!(Envelope::decode(&input), Err(Error::TrailingBytes));
    }

    #[test]
    fn rejects_bad_header() {
        // Unknown key 9 in the inner header.
        let mut input = hex("83a7");
        input.extend(&hex(HEADER_HEX)[1..]);
        input.extend(hex("0900"));
        input.extend(hex(PART_0));
        input.extend(hex(PART_1));
        assert_eq!(Envelope::decode(&input), Err(Error::UnknownKey));
        // Wrong version in the inner header, on decode and on build.
        let mut input = hex(ENVELOPE_HEX);
        input[3] = 0x02;
        assert_eq!(Envelope::decode(&input), Err(Error::UnsupportedVersion));
        let mut h = header();
        h.v = 2;
        let chunk = [0u8; 4];
        assert_eq!(
            Envelope::new(h, vec![vec![&chunk[..]]]),
            Err(Error::UnsupportedVersion)
        );
    }

    #[test]
    fn rejects_non_bytes_chunk() {
        assert_eq!(
            Envelope::decode(&envelope_hex(&["8161a0"])),
            Err(Error::UnexpectedType)
        );
    }

    #[test]
    fn codec_raw_reads_exactly_one_item() {
        let input = hex("820102");
        let first = cbor::decode(&input, |d| {
            d.array(|d, _| {
                let (a, raw) = d.raw(|d| d.uint())?;
                let b = d.uint()?;
                Ok((a, raw, b))
            })
        });
        assert_eq!(first, Ok((1, &input[1..2], 2)));
        // A closure that reads two items, or none, fails.
        let two = cbor::decode(&input, |d| {
            d.array(|d, _| d.raw(|d| Ok((d.uint()?, d.uint()?))))
        });
        assert_eq!(two, Err(Error::ItemCount));
        let none = cbor::decode(&input, |d| d.array(|d, _| d.raw(|_| Ok(()))));
        assert_eq!(none, Err(Error::ItemCount));
    }
}
