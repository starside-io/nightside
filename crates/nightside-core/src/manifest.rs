// SPDX-License-Identifier: Apache-2.0 OR MIT
//! The manifest, from the "Manifest" section of the wire schema. It is
//! readable by the owner only and sealed as part 0; sealing is Phase 3.

use alloc::string::String;
use alloc::vec::Vec;
use core::num::NonZeroU64;

use crate::cbor::{self, Decoder, Encoder, MapEncoder};
use crate::error::Error;
use crate::ids::PartKind;
use crate::types::{HpkePublic, Sha256, read_string};

/// `part-no = uint .ge 1`: a part number, never 0 (part 0 is the manifest
/// itself, decision 22). A 0 on the wire fails with [`Error::OutOfRange`].
pub type PartNo = NonZeroU64;

/// The `part-entry` rule: the description of one part (decision 28).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PartEntry {
    /// Key 1, `kind`.
    pub kind: PartKind,
    /// Key 2, `name`, optional: file name, or label for a secret.
    pub name: Option<String>,
    /// Key 3, `media`, optional: media type. The text is not validated.
    pub media: Option<String>,
    /// Key 4, `size`: plaintext size before padding, bytes.
    pub size: u64,
    /// Key 5, `sha256`: of the plaintext before padding.
    pub sha256: Sha256,
}

fn write_opt_text(m: &mut MapEncoder, key: i64, value: Option<&String>) -> Result<(), Error> {
    match value {
        Some(text) => m.text(key, text),
        None => Ok(()),
    }
}

impl PartEntry {
    fn write(&self, e: &mut Encoder) -> Result<(), Error> {
        e.map(|m| {
            m.entry(1, |e| {
                self.kind.encode(e);
                Ok(())
            })?;
            write_opt_text(m, 2, self.name.as_ref())?;
            write_opt_text(m, 3, self.media.as_ref())?;
            m.uint(4, self.size)?;
            m.entry(5, |e| {
                self.sha256.write(e);
                Ok(())
            })
        })
    }

    pub(crate) fn read(d: &mut Decoder<'_>) -> Result<Self, Error> {
        d.map(|m| {
            let kind = m.required(1, PartKind::decode)?;
            let name = m.optional(2, read_string)?;
            let media = m.optional(3, read_string)?;
            let size = m.required(4, |d| d.uint())?;
            let sha256 = m.required(5, Sha256::read)?;
            Ok(Self {
                kind,
                name,
                media,
                size,
                sha256,
            })
        })
    }
}

/// The `manifest` rule.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Manifest {
    /// Key 1, `type`: the message type, such as `tip/v1`. Named `msg_type`
    /// because `type` is a Rust keyword. The text is not validated.
    pub msg_type: String,
    /// Key 2, `from`, optional: sender details, only if the sender typed
    /// them.
    pub from: Option<String>,
    /// Key 3, `body`, optional: the part shown as the message body.
    pub body: Option<PartNo>,
    /// Key 4, `reply`, optional: one-time public key the owner seals a
    /// reply to.
    pub reply: Option<HpkePublic>,
    /// Key 5, `parts`: `[* part-entry]`, one entry per part 1 to N. May be
    /// empty.
    pub parts: Vec<PartEntry>,
}

impl Manifest {
    fn write(&self, e: &mut Encoder) -> Result<(), Error> {
        e.map(|m| {
            m.text(1, &self.msg_type)?;
            write_opt_text(m, 2, self.from.as_ref())?;
            if let Some(body) = self.body {
                m.uint(3, body.get())?;
            }
            if let Some(reply) = &self.reply {
                m.entry(4, |e| reply.write(e))?;
            }
            m.entry(5, |e| {
                e.array(|e| self.parts.iter().try_for_each(|p| p.write(e)))
            })
        })
    }

    fn read(d: &mut Decoder<'_>) -> Result<Self, Error> {
        d.map(|m| {
            let msg_type = m.required(1, read_string)?;
            let from = m.optional(2, read_string)?;
            let body = m.optional(3, |d| PartNo::new(d.uint()?).ok_or(Error::OutOfRange))?;
            let reply = m.optional(4, HpkePublic::read)?;
            let parts = m.required(5, |d| d.array_of(PartEntry::read))?;
            Ok(Self {
                msg_type,
                from,
                body,
                reply,
                parts,
            })
        })
    }

    /// The deterministic CBOR of this manifest, the plaintext of part 0.
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        cbor::encode(|e| self.write(e))
    }

    /// Strictly decodes a manifest.
    pub fn decode(input: &[u8]) -> Result<Self, Error> {
        cbor::decode(input, Self::read)
    }
}

#[cfg(test)]
mod tests {
    use alloc::string::{String, ToString};
    use alloc::vec;

    use super::*;
    use crate::ids::SuiteId;
    use crate::types::test_util::{hex, map_of, set, without};

    // Expected bytes from a throwaway Python script with hand-rolled CBOR
    // head encoding (no third-party packages), fed the schema's "Manifest"
    // diagnostic example.
    const MANIFEST_HEX: &str = "a401667469702f7631030104a20118510244e1e2e3e40583a40101036d746578742f6d61726b646f776e0419\
        0800055820a91fa91fa91fa91fa91fa91fa91fa91fa91fa91fa91fa91fa91fa91fa91fa91fa50103026f696e\
        766f696365732d71332e706466036f6170706c69636174696f6e2f706466041a0036666605582007cc07cc07\
        cc07cc07cc07cc07cc07cc07cc07cc07cc07cc07cc07cc07cc07cca40104026f53746167696e672041504920\
        6b65790418280558205e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e";

    const TYPE: &str = "01667469702f7631";
    const BODY: &str = "0301";
    const REPLY: &str = "04a20118510244e1e2e3e4";
    // One text part: {1: 1, 4: 40, 5: h'5e' x 32}.
    const PARTS: &str =
        "0581a3010104182805 58205e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e";

    const BASE: [&str; 4] = [TYPE, BODY, REPLY, PARTS];

    fn sha(pattern: &str) -> Sha256 {
        let bytes = hex(&pattern.repeat(32 / (pattern.len() / 2)));
        Sha256(<[u8; 32]>::try_from(bytes).unwrap())
    }

    fn s(text: &str) -> Option<String> {
        Some(text.to_string())
    }

    fn example() -> Manifest {
        Manifest {
            msg_type: "tip/v1".to_string(),
            from: None,
            body: PartNo::new(1),
            reply: Some(HpkePublic {
                suite: SuiteId::MlKem1024P384,
                key: hex("e1e2e3e4"),
            }),
            parts: vec![
                PartEntry {
                    kind: PartKind::Text,
                    name: None,
                    media: s("text/markdown"),
                    size: 2048,
                    sha256: sha("a91f"),
                },
                PartEntry {
                    kind: PartKind::File,
                    name: s("invoices-q3.pdf"),
                    media: s("application/pdf"),
                    size: 3_565_158,
                    sha256: sha("07cc"),
                },
                PartEntry {
                    kind: PartKind::Secret,
                    name: s("Staging API key"),
                    media: None,
                    size: 40,
                    sha256: sha("5e"),
                },
            ],
        }
    }

    fn decode_err(segs: &[&str]) -> Error {
        Manifest::decode(&map_of(segs)).unwrap_err()
    }

    fn round_trip(bytes: &[u8]) -> Manifest {
        let m = Manifest::decode(bytes).unwrap();
        assert_eq!(m.encode().unwrap(), bytes);
        m
    }

    #[test]
    fn schema_example() {
        let value = example();
        let bytes = value.encode().unwrap();
        assert_eq!(bytes, hex(MANIFEST_HEX));
        assert_eq!(round_trip(&bytes), value);
    }

    #[test]
    fn round_trip_variants() {
        round_trip(&map_of(&BASE));
        // Only the required keys, with no parts.
        let m = round_trip(&map_of(&[TYPE, "0580"]));
        assert!(m.parts.is_empty());
        // `from` set, X-Wing reply key.
        let mut segs = BASE.to_vec();
        segs.insert(1, "02616e");
        let m = round_trip(&map_of(&segs));
        assert_eq!(m.from.as_deref(), Some("n"));
        round_trip(&map_of(&set(&BASE, "04", "04a2011964 7a0240")));
    }

    #[test]
    fn rejects_body_zero() {
        assert_eq!(decode_err(&set(&BASE, "03", "0300")), Error::OutOfRange);
        assert!(PartNo::new(0).is_none());
    }

    #[test]
    fn rejects_sha256_length() {
        let short = alloc::format!("0581a301010418280558 1f{}", "5e".repeat(31));
        assert_eq!(decode_err(&set(&BASE, "05", &short)), Error::InvalidLength);
        let long = alloc::format!("0581a301010418280558 21{}", "5e".repeat(33));
        assert_eq!(decode_err(&set(&BASE, "05", &long)), Error::InvalidLength);
    }

    #[test]
    fn rejects_unknown_registry_values() {
        let bad_kind = PARTS.replacen("a30101", "a30106", 1);
        assert_eq!(decode_err(&set(&BASE, "05", &bad_kind)), Error::UnknownId);
        assert_eq!(
            decode_err(&set(&BASE, "04", "04a20118500244e1e2e3e4")),
            Error::UnknownId
        );
    }

    #[test]
    fn rejects_unknown_keys() {
        assert_eq!(decode_err(&set(&BASE, "06", "0600")), Error::UnknownKey);
        let extra = alloc::format!("{}0600", PARTS.replacen("a30101", "a40101", 1));
        assert_eq!(decode_err(&set(&BASE, "05", &extra)), Error::UnknownKey);
        assert_eq!(
            decode_err(&set(&BASE, "04", "04a30118510244e1e2e3e40300")),
            Error::UnknownKey
        );
    }

    #[test]
    fn rejects_missing_keys() {
        assert_eq!(decode_err(&without(&BASE, "01")), Error::MissingKey);
        assert_eq!(decode_err(&without(&BASE, "05")), Error::MissingKey);
        // A part entry without its hash, a reply key without its key.
        let no_hash = "0581a2010104 1828";
        assert_eq!(decode_err(&set(&BASE, "05", no_hash)), Error::MissingKey);
        assert_eq!(
            decode_err(&set(&BASE, "04", "04a1011851")),
            Error::MissingKey
        );
    }

    #[test]
    fn rejects_null() {
        let mut segs = BASE.to_vec();
        segs.insert(1, "02f6");
        assert_eq!(decode_err(&segs), Error::Null);
        assert_eq!(decode_err(&set(&BASE, "03", "03f6")), Error::Null);
        assert_eq!(decode_err(&set(&BASE, "04", "04f6")), Error::Null);
        let null_name = PARTS.replacen("a30101", "a4010102f6", 1);
        assert_eq!(decode_err(&set(&BASE, "05", &null_name)), Error::Null);
    }

    #[test]
    fn rejects_keys_out_of_order() {
        // `body` before `from`.
        let segs = [TYPE, BODY, "02616e", REPLY, PARTS];
        assert_eq!(decode_err(&segs), Error::UnsortedKeys);
        // `media` before `name` in a part entry.
        let swapped = "0581a50101 036174 02616e 041828 \
            58205e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e";
        let swapped = swapped.replacen("041828 5820", "041828 055820", 1);
        assert_eq!(decode_err(&set(&BASE, "05", &swapped)), Error::UnsortedKeys);
    }
}
