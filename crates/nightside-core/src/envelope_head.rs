// SPDX-License-Identifier: Apache-2.0 OR MIT
//! The envelope head of spec/carriers/http.md H28, `[header, part-chunks]`,
//! and the length of a compact envelope computed from its header and part 0
//! (spec/schema.md decision 38, spec/carriers/http.md H23).
//!
//! Both are wire arithmetic and need no feature. This module computes no
//! hash and opens nothing.

use alloc::borrow::Cow;
use alloc::vec::Vec;

use crate::cbor;
use crate::chunk::{FULL, chunk_count, sealed_chunk_len};
use crate::envelope::{Chunk, PartChunks};
use crate::error::Error;
use crate::header::Header;
use crate::types::check_non_empty;

/// The `envelope-head` rule of spec/carriers/http.md H28: the first two
/// elements of a compact envelope, unchanged. The header, exactly as
/// hashed for the envelope id, and part 0, the sealed manifest. It is the
/// body of `GET {addr}/messages/{id}/head`, and everything an owner needs
/// to open the manifest (spec/sealing.md S8 steps 1 to 5).
///
/// The fields are private so the header and its bytes always agree and
/// part 0 always holds at least one chunk.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EnvelopeHead<'a> {
    header: Header,
    header_bytes: Cow<'a, [u8]>,
    part0: PartChunks<'a>,
}

impl<'a> EnvelopeHead<'a> {
    /// Builds a head from a header and the chunks of part 0. Fails if the
    /// header breaks a schema rule, or with [`Error::Empty`] if `part0` has
    /// no chunk.
    pub fn new(header: Header, part0: PartChunks<'a>) -> Result<Self, Error> {
        check_non_empty(part0.len())?;
        let header_bytes = Cow::Owned(header.encode()?);
        Ok(Self {
            header,
            header_bytes,
            part0,
        })
    }

    /// Builds a head from the exact header bytes (for example the ones a
    /// `Sealer` or [`crate::Envelope::header_bytes`] gives) and
    /// the chunks of part 0. The header bytes are strictly decoded, so they
    /// are the one deterministic encoding of the header.
    ///
    /// # Errors
    ///
    /// Any strict decoding error of the header, or [`Error::Empty`] if
    /// `part0` has no chunk.
    pub fn from_header_bytes(header_bytes: &'a [u8], part0: PartChunks<'a>) -> Result<Self, Error> {
        let header = Header::decode(header_bytes)?;
        check_non_empty(part0.len())?;
        Ok(Self {
            header,
            header_bytes: Cow::Borrowed(header_bytes),
            part0,
        })
    }

    /// The header.
    pub fn header(&self) -> &Header {
        &self.header
    }

    /// The deterministic CBOR of the header: exactly the bytes the envelope
    /// id is computed over.
    pub fn header_bytes(&self) -> &[u8] {
        &self.header_bytes
    }

    /// The chunks of part 0, the sealed manifest. At least one.
    pub fn part0(&self) -> &[Chunk<'a>] {
        &self.part0
    }

    /// The deterministic CBOR of this head: an array of two items, the
    /// header bytes as they are, then part 0 as `[+ chunk]`.
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        check_non_empty(self.part0.len())?;
        let part0 = cbor::encode(|e| {
            e.array(|e| {
                for chunk in &self.part0 {
                    e.bytes(chunk);
                }
                Ok(())
            })
        })?;
        let mut out = Vec::with_capacity(1 + self.header_bytes.len() + part0.len());
        // Array of two items: 0x82.
        out.push(0x82);
        out.extend_from_slice(&self.header_bytes);
        out.extend_from_slice(&part0);
        Ok(out)
    }

    /// Strictly decodes a head: exactly two items, a header and a
    /// `part-chunks` of at least one chunk, nothing after them. Chunks are
    /// borrowed from `input`, and the header keeps the slice of `input` it
    /// came from.
    ///
    /// # Errors
    ///
    /// Any decoding error; [`Error::ItemCount`] if the array does not hold
    /// exactly two items, [`Error::Empty`] if part 0 has no chunk.
    pub fn decode(input: &'a [u8]) -> Result<Self, Error> {
        let (header, header_bytes, part0) = cbor::decode(input, |d| {
            d.array(|d, len| {
                if len != 2 {
                    return Err(Error::ItemCount);
                }
                let (header, header_bytes) = d.raw(Header::read)?;
                let part0 = d.array_of(|d| d.bytes())?;
                Ok((header, header_bytes, part0))
            })
        })?;
        check_non_empty(part0.len())?;
        Ok(Self {
            header,
            header_bytes: Cow::Borrowed(header_bytes),
            part0,
        })
    }
}

/// The length in bytes of a CBOR head with argument `arg` (shortest form).
const fn cbor_head_len(arg: u64) -> u64 {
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

/// The encoded length of one chunk of `len` bytes: its byte string head
/// and its bytes.
fn chunk_item_len(len: u64) -> Result<u64, Error> {
    len.checked_add(cbor_head_len(len)).ok_or(Error::OutOfRange)
}

/// The length in bytes of a message's compact envelope, the deterministic
/// CBOR of `[header, part 0, part 1, ..., part N]` (spec/schema.md,
/// "Compact envelope"), from its header and the sealed lengths of the
/// chunks of part 0.
///
/// This is the number `limits.message` counts (spec/schema.md decision
/// 38), the number a drop compares with its message cap when an upload is
/// opened and committed (spec/carriers/http.md H24 step 6, H26 step 8),
/// and the inbox `size` of the message (H8). Every chunk length of parts 1
/// to N is fixed by the header's `sizes` (spec/sealing.md S5). At open
/// (H24 step 6) part 0 is at its smallest: pass `&[17]`.
///
/// Nothing is sealed or decoded: for a sealed message the result equals
/// the length of its envelope bytes.
///
/// # Errors
///
/// - [`Error::Empty`] if `part0_chunk_lens` is empty (`part-chunks` is
///   `[+ chunk]`).
/// - [`Error::OutOfRange`] if the length does not fit a `u64`.
/// - Any encoding error of the header (a header that breaks a schema
///   rule).
pub fn compact_envelope_len(header: &Header, part0_chunk_lens: &[usize]) -> Result<u64, Error> {
    check_non_empty(part0_chunk_lens.len())?;
    let to_u64 = |n: usize| u64::try_from(n).map_err(|_| Error::OutOfRange);
    let add = |a: u64, b: u64| a.checked_add(b).ok_or(Error::OutOfRange);

    let parts = to_u64(header.sizes.len())?;
    // The outer array: the header, part 0, then parts 1 to N.
    let items = add(parts, 2)?;
    let mut total = add(cbor_head_len(items), to_u64(header.encode()?.len())?)?;

    // Part 0, as given.
    total = add(total, cbor_head_len(to_u64(part0_chunk_lens.len())?))?;
    for &len in part0_chunk_lens {
        total = add(total, chunk_item_len(to_u64(len)?)?)?;
    }

    // Parts 1 to N, from their padded sizes: every chunk but the last is
    // FULL bytes (S5).
    let full = chunk_item_len(FULL as u64)?;
    for &padded in &header.sizes {
        let count = chunk_count(padded);
        let last = to_u64(sealed_chunk_len(padded, count - 1)?)?;
        let fulls = (count - 1).checked_mul(full).ok_or(Error::OutOfRange)?;
        total = add(total, cbor_head_len(count))?;
        total = add(total, fulls)?;
        total = add(total, chunk_item_len(last)?)?;
    }
    Ok(total)
}

#[cfg(test)]
mod tests {
    use alloc::vec;

    use super::*;
    use crate::envelope::Envelope;
    use crate::header::Wrap;
    use crate::ids::{ProfileId, SuiteId};
    use crate::types::Kid;
    use crate::types::test_util::hex;

    // The header of the schema's "Compact envelope" example (see
    // envelope.rs), and its part 0.
    const HEADER_HEX: &str = "a601010219647a04030581a30141010242c1c20342d1d20681190400078201420f0e";
    const PART_0: &str = "8144a0a1a2a3";

    fn header(sizes: Vec<u64>) -> Header {
        Header {
            v: 1,
            suite: SuiteId::XWing,
            receipt: None,
            profile: ProfileId::Tip,
            wraps: vec![Wrap {
                kid: Kid::new(b"k1").unwrap(),
                enc: vec![0; 4],
                key: vec![0; 4],
            }],
            sizes,
            gate: None,
            sealed: None,
        }
    }

    #[test]
    fn head_round_trip_and_borrow() {
        let mut input = vec![0x82];
        input.extend(hex(HEADER_HEX));
        input.extend(hex(PART_0));
        let head = EnvelopeHead::decode(&input).unwrap();
        assert_eq!(head.header_bytes(), hex(HEADER_HEX));
        assert_eq!(head.header_bytes().as_ptr(), input[1..].as_ptr());
        assert_eq!(head.part0(), [&hex("a0a1a2a3")[..]]);
        assert_eq!(head.encode().unwrap(), input);
        // The same head built from the header, and from its bytes.
        let chunk = hex("a0a1a2a3");
        let built = EnvelopeHead::new(head.header().clone(), vec![&chunk[..]]).unwrap();
        assert_eq!(built.encode().unwrap(), input);
        let header_bytes = hex(HEADER_HEX);
        let from = EnvelopeHead::from_header_bytes(&header_bytes, vec![&chunk[..]]).unwrap();
        assert_eq!(from.encode().unwrap(), input);
        assert_eq!(from, head);
    }

    #[test]
    fn head_is_the_start_of_the_envelope() {
        let c0 = [1u8; 17];
        let c1 = [2u8; 48];
        let h = header(vec![32]);
        let env = Envelope::new(h.clone(), vec![vec![&c0[..]], vec![&c1[..]]])
            .unwrap()
            .encode()
            .unwrap();
        let head = EnvelopeHead::new(h, vec![&c0[..]])
            .unwrap()
            .encode()
            .unwrap();
        // Same items after the outer array head.
        assert_eq!(head[1..], env[1..head.len()]);
    }

    #[test]
    fn head_rejects() {
        let mut three = vec![0x83];
        three.extend(hex(HEADER_HEX));
        three.extend(hex(PART_0));
        three.extend(hex(PART_0));
        assert_eq!(EnvelopeHead::decode(&three), Err(Error::ItemCount));
        let mut one = vec![0x81];
        one.extend(hex(HEADER_HEX));
        assert_eq!(EnvelopeHead::decode(&one), Err(Error::ItemCount));
        let mut empty = vec![0x82];
        empty.extend(hex(HEADER_HEX));
        empty.push(0x80);
        assert_eq!(EnvelopeHead::decode(&empty), Err(Error::Empty));
        let mut trailing = vec![0x82];
        trailing.extend(hex(HEADER_HEX));
        trailing.extend(hex(PART_0));
        trailing.push(0);
        assert_eq!(EnvelopeHead::decode(&trailing), Err(Error::TrailingBytes));
        assert_eq!(EnvelopeHead::new(header(vec![]), vec![]), Err(Error::Empty));
        let bytes = hex(HEADER_HEX);
        assert_eq!(
            EnvelopeHead::from_header_bytes(&bytes, vec![]),
            Err(Error::Empty)
        );
        // Header bytes in a non-deterministic form: version as 0x18 0x01.
        let mut loose = hex("a6011801");
        loose.extend(&bytes[3..]);
        assert_eq!(
            EnvelopeHead::from_header_bytes(&loose, vec![&bytes[..1]]),
            Err(Error::NonShortest)
        );
    }

    /// The length matches the encoded envelope for chunk layouts around
    /// every CBOR head width.
    #[test]
    fn compact_len_matches_encoding() {
        let full = vec![0u8; FULL];
        for sizes in [
            vec![],
            vec![0],
            vec![23, 24, 255, 256],
            vec![65_535, 65_536],
        ] {
            for part0 in [vec![17usize], vec![23, 24], vec![FULL, 300]] {
                let h = header(sizes.clone());
                let bufs: Vec<Vec<u8>> = part0.iter().map(|&n| vec![7u8; n]).collect();
                let mut parts: Vec<PartChunks<'_>> = vec![bufs.iter().map(Vec::as_slice).collect()];
                let lasts: Vec<Vec<u8>> = sizes
                    .iter()
                    .map(|&p| vec![0u8; sealed_chunk_len(p, chunk_count(p) - 1).unwrap()])
                    .collect();
                for (p, last) in sizes.iter().zip(&lasts) {
                    let mut chunks: PartChunks<'_> =
                        (1..chunk_count(*p)).map(|_| &full[..]).collect();
                    chunks.push(last);
                    parts.push(chunks);
                }
                let encoded = Envelope::new(h.clone(), parts).unwrap().encode().unwrap();
                assert_eq!(
                    compact_envelope_len(&h, &part0),
                    Ok(encoded.len() as u64),
                    "{sizes:?} {part0:?}"
                );
            }
        }
    }

    #[test]
    fn compact_len_large_and_edges() {
        // 2 GiB part: 2,048 full chunks, computed without encoding.
        let h = header(vec![1 << 31]);
        let header_len = h.encode().unwrap().len() as u64;
        let expected = 1 + header_len + (1 + 1 + 17) + (3 + 2_048 * (5 + FULL as u64));
        assert_eq!(compact_envelope_len(&h, &[17]), Ok(expected));
        assert_eq!(compact_envelope_len(&h, &[]), Err(Error::Empty));
        assert_eq!(
            compact_envelope_len(&header(vec![u64::MAX]), &[17]),
            Err(Error::OutOfRange)
        );
    }
}
