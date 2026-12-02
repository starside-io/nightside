// SPDX-License-Identifier: Apache-2.0 OR MIT
//! The header, from the "Header" section of the wire schema.
//!
//! [`Header::encode`] returns exactly the bytes a later phase hashes for
//! the envelope id. This module computes no hash.

use alloc::vec::Vec;

use crate::cbor::{self, Decoder, Encoder};
use crate::error::Error;
use crate::ids::{GateKind, ProfileId, SealingMode, SuiteId};
use crate::types::{
    Kid, check_non_empty, check_unique_kids, check_version, read_byte_vec, read_version,
};

/// The `wrap` rule: the content key wrapped for one recipient.
///
/// The lengths of `enc` and `key` are not checked here; Phase 3 parses
/// them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Wrap {
    /// Key 1, `kid`: the recipient key id.
    pub kid: Kid,
    /// Key 2, `enc`: HPKE encapsulated key.
    pub enc: Vec<u8>,
    /// Key 3, `key`: content key sealed with HPKE.
    pub key: Vec<u8>,
}

impl Wrap {
    fn write(&self, e: &mut Encoder) -> Result<(), Error> {
        e.map(|m| {
            m.entry(1, |e| self.kid.write(e))?;
            m.bytes(2, &self.enc)?;
            m.bytes(3, &self.key)
        })
    }

    pub(crate) fn read(d: &mut Decoder<'_>) -> Result<Self, Error> {
        d.map(|m| {
            let kid = m.required(1, Kid::read)?;
            let enc = m.required(2, read_byte_vec)?;
            let key = m.required(3, read_byte_vec)?;
            Ok(Self { kid, enc, key })
        })
    }
}

/// The `gate` rule: `[gate-kind, bstr]` (decision 24).
///
/// The schema names neither array element; `kind` and `data` are this
/// crate's names. The bytes are opaque for now.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Gate {
    /// Element 0: proof of work or invite token.
    pub kind: GateKind,
    /// Element 1: the gate bytes, opaque in wire version 1.
    pub data: Vec<u8>,
}

impl Gate {
    fn write(&self, e: &mut Encoder) -> Result<(), Error> {
        e.array(|e| {
            self.kind.encode(e);
            e.bytes(&self.data);
            Ok(())
        })
    }

    pub(crate) fn read(d: &mut Decoder<'_>) -> Result<Self, Error> {
        // The codec fails the array unless it holds exactly the two items
        // read here.
        d.array(|d, _| {
            let kind = GateKind::decode(d)?;
            let data = read_byte_vec(d)?;
            Ok(Self { kind, data })
        })
    }
}

/// The `header` rule: readable by the carrier and the owner.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Header {
    /// Key 1, `v`: wire version, must be 1.
    pub v: u64,
    /// Key 2, `suite`: the one suite every wrap uses.
    pub suite: SuiteId,
    /// Key 3, `receipt`, optional: receipt id set by the sender (decision
    /// 21). Its size is deferred, so it is not checked.
    pub receipt: Option<Vec<u8>>,
    /// Key 4, `profile`: profile whose rules apply.
    pub profile: ProfileId,
    /// Key 5, `wraps`: `[+ wrap]`, the content key wrapped once per
    /// recipient. No two wraps share a kid (spec/sealing.md, S13).
    pub wraps: Vec<Wrap>,
    /// Key 6, `sizes`: `[* uint]`, padded size of parts 1 to N, bytes
    /// (decision 23). May be empty.
    pub sizes: Vec<u64>,
    /// Key 7, `gate`, optional: proof of work or invite token.
    pub gate: Option<Gate>,
    /// Key 8, `sealed`, optional: present only when the drop sealed the
    /// message on arrival (decision 25).
    pub sealed: Option<SealingMode>,
}

impl Header {
    fn validate(&self) -> Result<(), Error> {
        check_version(self.v)?;
        check_non_empty(self.wraps.len())?;
        // No two wraps share a kid (spec/sealing.md, S13).
        check_unique_kids(self.wraps.iter().map(|w| &w.kid))
    }

    pub(crate) fn write(&self, e: &mut Encoder) -> Result<(), Error> {
        self.validate()?;
        e.map(|m| {
            m.uint(1, self.v)?;
            m.entry(2, |e| {
                self.suite.encode(e);
                Ok(())
            })?;
            if let Some(receipt) = &self.receipt {
                m.bytes(3, receipt)?;
            }
            m.entry(4, |e| {
                self.profile.encode(e);
                Ok(())
            })?;
            m.entry(5, |e| {
                e.array(|e| self.wraps.iter().try_for_each(|w| w.write(e)))
            })?;
            m.entry(6, |e| {
                e.array(|e| {
                    for size in &self.sizes {
                        e.uint(*size);
                    }
                    Ok(())
                })
            })?;
            if let Some(gate) = &self.gate {
                m.entry(7, |e| gate.write(e))?;
            }
            if let Some(sealed) = self.sealed {
                m.entry(8, |e| {
                    sealed.encode(e);
                    Ok(())
                })?;
            }
            Ok(())
        })
    }

    pub(crate) fn read(d: &mut Decoder<'_>) -> Result<Self, Error> {
        let header = d.map(|m| {
            let v = read_version(m)?;
            let suite = m.required(2, SuiteId::decode)?;
            let receipt = m.optional(3, read_byte_vec)?;
            let profile = m.required(4, ProfileId::decode)?;
            let wraps = m.required(5, |d| d.array_of(Wrap::read))?;
            let sizes = m.required(6, |d| d.array_of(|d| d.uint()))?;
            let gate = m.optional(7, Gate::read)?;
            let sealed = m.optional(8, SealingMode::decode)?;
            Ok(Self {
                v,
                suite,
                receipt,
                profile,
                wraps,
                sizes,
                gate,
                sealed,
            })
        })?;
        header.validate()?;
        Ok(header)
    }

    /// The deterministic CBOR of this header. These are exactly the bytes
    /// the envelope id is computed over ("Envelope id"). Fails if a schema
    /// rule does not hold.
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        cbor::encode(|e| self.write(e))
    }

    /// Strictly decodes a header.
    pub fn decode(input: &[u8]) -> Result<Self, Error> {
        cbor::decode(input, Self::read)
    }
}

#[cfg(test)]
mod tests {
    use alloc::vec;
    use alloc::vec::Vec;

    use super::*;
    use crate::types::test_util::{hex, map_of, set, without};

    // Expected bytes from test-vectors/v1/generate.py (hand-rolled CBOR head
    // encoding, no third-party packages), fed the schema's "Header"
    // diagnostic example, whose sizes are Padme of the manifest example's
    // part sizes (spec/sealing.md, S6). The same bytes as
    // test-vectors/v1/valid/header-schema-example.cbor.
    const HEADER_HEX: &str = "a7010102185103442a2b2c2d04010582a30141010244c1c2c3c40344d1d2d3d4\
        a30141020244c5c6c7c80344d5d6d7d806831908001a003700001828078201440f0e0d0c";

    // The same example, one entry per segment.
    const V: &str = "0101";
    const SUITE: &str = "021851";
    const RECEIPT: &str = "03442a2b2c2d";
    const PROFILE: &str = "0401";
    const WRAPS: &str = "0582a30141010244c1c2c3c40344d1d2d3d4a30141020244c5c6c7c80344d5d6d7d8";
    const SIZES: &str = "06831908001a003700001828";
    const GATE: &str = "078201440f0e0d0c";

    const EXAMPLE: [&str; 7] = [V, SUITE, RECEIPT, PROFILE, WRAPS, SIZES, GATE];

    fn example() -> Header {
        Header {
            v: 1,
            suite: SuiteId::MlKem1024P384,
            receipt: Some(hex("2a2b2c2d")),
            profile: ProfileId::Tip,
            wraps: vec![
                Wrap {
                    kid: Kid::new(&[1]).unwrap(),
                    enc: hex("c1c2c3c4"),
                    key: hex("d1d2d3d4"),
                },
                Wrap {
                    kid: Kid::new(&[2]).unwrap(),
                    enc: hex("c5c6c7c8"),
                    key: hex("d5d6d7d8"),
                },
            ],
            // Padme of the manifest example's part sizes (spec/sealing.md, S6).
            sizes: vec![2048, 3_604_480, 40],
            gate: Some(Gate {
                kind: GateKind::Pow,
                data: hex("0f0e0d0c"),
            }),
            sealed: None,
        }
    }

    fn decode_err(segs: &[&str]) -> Error {
        Header::decode(&map_of(segs)).unwrap_err()
    }

    fn round_trip(bytes: &[u8]) -> Header {
        let h = Header::decode(bytes).unwrap();
        assert_eq!(h.encode().unwrap(), bytes);
        h
    }

    #[test]
    fn schema_example() {
        let value = example();
        let bytes = value.encode().unwrap();
        assert_eq!(bytes, hex(HEADER_HEX));
        assert_eq!(map_of(&EXAMPLE), bytes);
        assert_eq!(round_trip(&bytes), value);
    }

    #[test]
    fn round_trip_variants() {
        // No receipt, no gate, empty sizes, edge sealed.
        let minimal: Vec<&str> = without(&without(&EXAMPLE, "03"), "07");
        let h = round_trip(&map_of(&minimal));
        assert_eq!(h.receipt, None);
        assert_eq!(h.gate, None);
        round_trip(&map_of(&set(&minimal, "06", "0680")));
        let sealed = round_trip(&map_of(&set(&EXAMPLE, "08", "0801")));
        assert_eq!(sealed.sealed, Some(SealingMode::Edge));
        // Invite gate, X-Wing suite, empty receipt.
        round_trip(&map_of(&set(&EXAMPLE, "07", "07820240")));
        round_trip(&map_of(&set(&EXAMPLE, "02", "0219647a")));
        round_trip(&map_of(&set(&EXAMPLE, "03", "0340")));
    }

    #[test]
    fn rejects_wrong_version() {
        assert_eq!(
            decode_err(&set(&EXAMPLE, "01", "0102")),
            Error::UnsupportedVersion
        );
        let mut h = example();
        h.v = 2;
        assert_eq!(h.encode(), Err(Error::UnsupportedVersion));
    }

    #[test]
    fn rejects_empty_wraps() {
        assert_eq!(decode_err(&set(&EXAMPLE, "05", "0580")), Error::Empty);
        let mut h = example();
        h.wraps.clear();
        assert_eq!(h.encode(), Err(Error::Empty));
    }

    #[test]
    fn rejects_kid_length() {
        assert_eq!(
            decode_err(&set(&EXAMPLE, "05", "0581a301400241c10341d1")),
            Error::InvalidLength
        );
        let long = alloc::format!("0581a30151{}0241c10341d1", "00".repeat(17));
        assert_eq!(
            decode_err(&set(&EXAMPLE, "05", &long)),
            Error::InvalidLength
        );
    }

    #[test]
    fn rejects_unknown_registry_values() {
        assert_eq!(decode_err(&set(&EXAMPLE, "02", "021850")), Error::UnknownId);
        assert_eq!(decode_err(&set(&EXAMPLE, "04", "0408")), Error::UnknownId);
        assert_eq!(
            decode_err(&set(&EXAMPLE, "07", "07820340")),
            Error::UnknownId
        );
        // Sealing mode 2 does not exist.
        assert_eq!(decode_err(&set(&EXAMPLE, "08", "0802")), Error::UnknownId);
    }

    #[test]
    fn rejects_unknown_keys() {
        assert_eq!(decode_err(&set(&EXAMPLE, "09", "0900")), Error::UnknownKey);
        assert_eq!(
            decode_err(&set(&EXAMPLE, "05", "0581a4014101 0241c1 0341d1 0400")),
            Error::UnknownKey
        );
    }

    #[test]
    fn rejects_missing_keys() {
        for key in ["01", "02", "04", "05", "06"] {
            assert_eq!(
                decode_err(&without(&EXAMPLE, key)),
                Error::MissingKey,
                "{key}"
            );
        }
        assert_eq!(
            decode_err(&set(&EXAMPLE, "05", "0581a20141010241c1")),
            Error::MissingKey
        );
    }

    #[test]
    fn rejects_null_and_false() {
        assert_eq!(decode_err(&set(&EXAMPLE, "03", "03f6")), Error::Null);
        assert_eq!(decode_err(&set(&EXAMPLE, "07", "07f6")), Error::Null);
        assert_eq!(decode_err(&set(&EXAMPLE, "08", "08f6")), Error::Null);
        assert_eq!(decode_err(&set(&EXAMPLE, "08", "08f4")), Error::False);
    }

    #[test]
    fn rejects_keys_out_of_order() {
        // Required keys swapped: key 1 is missing where it is asked for.
        let mut segs = EXAMPLE.to_vec();
        segs.swap(0, 1);
        assert_eq!(decode_err(&segs), Error::MissingKey);
        // Optional `gate` after `sealed`.
        let mut segs = without(&EXAMPLE, "07");
        segs.push("0801");
        segs.push(GATE);
        assert_eq!(decode_err(&segs), Error::UnsortedKeys);
        // Optional `receipt` after `profile`.
        let segs = [V, SUITE, PROFILE, RECEIPT, WRAPS, SIZES];
        assert_eq!(decode_err(&segs), Error::UnsortedKeys);
    }

    #[test]
    fn rejects_bad_gate() {
        // One element, three elements, a map instead of an array.
        assert_eq!(decode_err(&set(&EXAMPLE, "07", "078101")), Error::ItemCount);
        assert_eq!(
            decode_err(&set(&EXAMPLE, "07", "0783014000")),
            Error::ItemCount
        );
        assert_eq!(
            decode_err(&set(&EXAMPLE, "07", "07a10140")),
            Error::UnexpectedType
        );
    }

    #[test]
    fn rejects_trailing_bytes() {
        let mut bytes = hex(HEADER_HEX);
        bytes.push(0);
        assert_eq!(Header::decode(&bytes), Err(Error::TrailingBytes));
    }

    #[test]
    fn rejects_duplicate_kid() {
        // Both wraps under kid 01 (spec/sealing.md, S13).
        let dup = "0582a30141010244c1c2c3c40344d1d2d3d4a30141010244c5c6c7c80344d5d6d7d8";
        assert_eq!(decode_err(&set(&EXAMPLE, "05", dup)), Error::DuplicateKid);
        let mut h = example();
        h.wraps[1].kid = Kid::new(&[1]).unwrap();
        assert_eq!(h.encode(), Err(Error::DuplicateKid));
        // Three wraps, the duplicate not adjacent.
        h.wraps[1].kid = Kid::new(&[2]).unwrap();
        let mut third = h.wraps[0].clone();
        third.enc = hex("e1");
        h.wraps.push(third);
        assert_eq!(h.encode(), Err(Error::DuplicateKid));
    }

    #[test]
    fn kids_sharing_a_prefix_are_distinct() {
        let wraps = "0582a301410102 41c1 0341d1 a30142010202 41c2 0341d2";
        let h = round_trip(&map_of(&set(&EXAMPLE, "05", wraps)));
        assert_eq!(h.wraps[0].kid.as_bytes(), [1]);
        assert_eq!(h.wraps[1].kid.as_bytes(), [1, 2]);
    }
}
