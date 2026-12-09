// SPDX-License-Identifier: Apache-2.0 OR MIT
//! Receipts (spec/sealing.md S17; spec/schema.md, "Receipt", decisions 39
//! and 40; spec/carriers/http.md H32): the constants of the derivation,
//! the receipt id, and the `receipt-state` a drop answers with.
//!
//! Everything here is the wire format only and needs no feature. The
//! phrase is [`crate::ReceiptPhrase`] (feature `receipt`, or `seal` or
//! `open`), and the derivations from it ([`crate::ReceiptSecret`], the
//! token, the id and the reply key) need `seal` or `open`.

use alloc::string::String;
use alloc::vec::Vec;

use crate::base32;
use crate::cbor::{self, Decoder};
use crate::error::Error;
use crate::header::Header;
use crate::reply::ReplyObject;

/// `RECEIPT_SALT`: the HKDF-Extract salt of `PRK_r`, `nightside v1
/// receipt` (20 bytes, spec/sealing.md S17).
pub const RECEIPT_SALT: &[u8; 20] = b"nightside v1 receipt";

/// `TOKEN_INFO`: the HKDF-Expand info of the receipt token, `nightside v1
/// receipt token` (26 bytes, S17).
pub const TOKEN_INFO: &[u8; 26] = b"nightside v1 receipt token";

/// `ID_PREFIX`: what the receipt id hashes in front of the token,
/// `nightside v1 receipt id` (23 bytes, S17).
pub const ID_PREFIX: &[u8; 23] = b"nightside v1 receipt id";

/// `REPLY_INFO`: the HKDF-Expand info prefix of the reply key seed,
/// `nightside v1 reply key` (22 bytes, S18). The suite follows it as two
/// bytes, big-endian.
pub const REPLY_INFO: &[u8; 22] = b"nightside v1 reply key";

/// The number of words in a receipt phrase (decision 39).
pub const PHRASE_WORDS: usize = 10;

/// The number of words in the EFF large wordlist.
pub const WORDLIST_LEN: usize = 7_776;

/// The longest word of the EFF large wordlist, in bytes.
pub const WORD_MAX_LEN: usize = 9;

/// The longest canonical phrase, in bytes: ten words of
/// [`WORD_MAX_LEN`] bytes and nine spaces.
pub const PHRASE_MAX_LEN: usize = PHRASE_WORDS * WORD_MAX_LEN + PHRASE_WORDS - 1;

/// The length of a receipt id, in bytes (decision 40).
pub const RECEIPT_ID_LEN: usize = 32;

/// The length of a receipt token, in bytes (S17).
pub const RECEIPT_TOKEN_LEN: usize = 32;

/// The length of the text form of a receipt token or id, in characters:
/// lowercase base32 without padding (spec/carriers/http.md H3, H32, H33).
pub const RECEIPT_TEXT_LEN: usize = base32::encoded_len(RECEIPT_ID_LEN);

/// A receipt id: `SHA-256(ID_PREFIX || token)`, the header's `receipt`
/// (key 3) when a sender sets one (spec/sealing.md S17, decision 40).
///
/// Public: every carrier of the message sees it. It is a distinct type
/// from [`crate::ReceiptToken`], which is a capability and must never be
/// passed where an id is expected.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ReceiptId(pub [u8; RECEIPT_ID_LEN]);

impl ReceiptId {
    /// Takes the 32 bytes of an id.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidLength`] unless `bytes` is 32 bytes.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
        <[u8; RECEIPT_ID_LEN]>::try_from(bytes)
            .map(Self)
            .map_err(|_| Error::InvalidLength)
    }

    /// The receipt id of a header: its `receipt` when that is exactly 32
    /// bytes. A header without a receipt, or with one of another length
    /// (which decodes, and which a drop ignores: decision 40, H32), has
    /// none.
    pub fn from_header(header: &Header) -> Option<Self> {
        header
            .receipt
            .as_deref()
            .and_then(|r| Self::from_bytes(r).ok())
    }

    /// The 32 id bytes.
    pub const fn as_bytes(&self) -> &[u8; RECEIPT_ID_LEN] {
        &self.0
    }

    /// The text form of `{receipt-id}` in `POST {addr}/replies/{receipt-id}`
    /// (H33): lowercase base32 without padding, 52 characters.
    pub fn to_base32(&self) -> String {
        base32::encode(&self.0)
    }

    /// Parses the text form strictly (H3): uppercase or padded forms are
    /// not the same id.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidLength`] unless `text` is 52 characters, and
    /// [`Error::InvalidBase32`] for any character outside the lowercase
    /// alphabet or non-zero unused trailing bits.
    pub fn from_base32(text: &str) -> Result<Self, Error> {
        parse_text(text).map(Self)
    }
}

/// Strictly parses the 52-character text form of a 32-byte value.
pub(crate) fn parse_text(text: &str) -> Result<[u8; 32], Error> {
    if text.len() != RECEIPT_TEXT_LEN {
        return Err(Error::InvalidLength);
    }
    let bytes = base32::decode(text)?;
    <[u8; 32]>::try_from(bytes.as_slice()).map_err(|_| Error::InvalidLength)
}

/// The `status` of a `receipt-state` (spec/carriers/http.md H32, decision
/// 70).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ReceiptStatus {
    /// `held` (1): the drop has committed the message and the owner has not
    /// acknowledged it.
    Held,
    /// `acknowledged` (2): the owner acknowledged it (H10).
    Acknowledged,
}

impl ReceiptStatus {
    /// The unsigned integer this status has on the wire.
    pub const fn to_wire(self) -> u64 {
        match self {
            Self::Held => 1,
            Self::Acknowledged => 2,
        }
    }

    /// Looks up a status by its wire integer.
    ///
    /// # Errors
    ///
    /// [`Error::UnknownId`] for any integer other than 1 and 2.
    pub const fn from_wire(value: u64) -> Result<Self, Error> {
        match value {
            1 => Ok(Self::Held),
            2 => Ok(Self::Acknowledged),
            _ => Err(Error::UnknownId),
        }
    }

    /// The name spec/carriers/http.md gives it.
    pub const fn name(self) -> &'static str {
        match self {
            Self::Held => "held",
            Self::Acknowledged => "acknowledged",
        }
    }
}

/// The body of a 200 answer to `GET {addr}/receipts/{token}`
/// (spec/carriers/http.md H32):
///
/// ```cddl
/// receipt-state = {
///   1 => &(held: 1, acknowledged: 2),   ; status
///   ? 2 => reply,                       ; the owner's reply, if any (H33)
/// }
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReceiptState {
    /// Key 1, `status`.
    pub status: ReceiptStatus,
    /// Key 2, `reply`, optional: the owner's signed reply, exactly as the
    /// drop stored it.
    pub reply: Option<ReplyObject>,
}

impl ReceiptState {
    /// The deterministic CBOR of `receipt-state`.
    ///
    /// # Errors
    ///
    /// Any error [`ReplyObject::encode`] returns for the reply.
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        cbor::encode(|e| {
            e.map(|m| {
                m.uint(1, self.status.to_wire())?;
                if let Some(reply) = &self.reply {
                    m.entry(2, |e| reply.write(e))?;
                }
                Ok(())
            })
        })
    }

    /// Strictly decodes `receipt-state`.
    ///
    /// # Errors
    ///
    /// Any strict decoding error, [`Error::UnknownId`] for a status other
    /// than 1 or 2, and every error of [`ReplyObject::decode`] for the
    /// reply.
    pub fn decode(input: &[u8]) -> Result<Self, Error> {
        cbor::decode(input, |d: &mut Decoder<'_>| {
            d.map(|m| {
                let status = m.required(1, |d| ReceiptStatus::from_wire(d.uint()?))?;
                let reply = m.optional(2, ReplyObject::read)?;
                Ok(Self { status, reply })
            })
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::test_util::hex;

    /// The constants are the bytes spec/sealing.md S17 gives in hex.
    #[test]
    fn spec_constant_bytes() {
        assert_eq!(
            RECEIPT_SALT.to_vec(),
            hex("6e69676874736964652076312072656365697074")
        );
        assert_eq!(
            TOKEN_INFO.to_vec(),
            hex("6e6967687473696465207631207265636569707420746f6b656e")
        );
        assert_eq!(
            ID_PREFIX.to_vec(),
            hex("6e69676874736964652076312072656365697074206964")
        );
        assert_eq!(
            REPLY_INFO.to_vec(),
            hex("6e6967687473696465207631207265706c79206b6579")
        );
        assert_eq!(PHRASE_MAX_LEN, 99);
        assert_eq!(RECEIPT_TEXT_LEN, 52);
    }

    #[test]
    fn receipt_id_text_form() {
        let id = ReceiptId([0x5a; 32]);
        let text = id.to_base32();
        assert_eq!(text.len(), 52);
        assert_eq!(ReceiptId::from_base32(&text), Ok(id));
        assert_eq!(
            ReceiptId::from_base32(&text.to_ascii_uppercase()),
            Err(Error::InvalidBase32)
        );
        assert_eq!(
            ReceiptId::from_base32(&text[..51]),
            Err(Error::InvalidLength)
        );
        assert_eq!(ReceiptId::from_bytes(&[1; 31]), Err(Error::InvalidLength));
        assert_eq!(ReceiptId::from_bytes(&[1; 33]), Err(Error::InvalidLength));
    }

    #[test]
    fn receipt_id_from_header_takes_32_bytes_only() {
        let bytes: &[u8] =
            include_bytes!("../../../test-vectors/v1/valid/header-schema-example.cbor");
        let mut header = Header::decode(bytes).unwrap();
        // The schema example has a 4-byte receipt: decodes, but is no id.
        assert_eq!(header.receipt.as_deref().map(<[u8]>::len), Some(4));
        assert_eq!(ReceiptId::from_header(&header), None);
        header.receipt = Some(alloc::vec![7; 32]);
        assert_eq!(ReceiptId::from_header(&header), Some(ReceiptId([7; 32])));
        header.receipt = None;
        assert_eq!(ReceiptId::from_header(&header), None);
    }

    #[test]
    fn receipt_state_without_reply() {
        for (status, bytes) in [
            (ReceiptStatus::Held, "a10101"),
            (ReceiptStatus::Acknowledged, "a10102"),
        ] {
            let state = ReceiptState {
                status,
                reply: None,
            };
            assert_eq!(state.encode().unwrap(), hex(bytes));
            assert_eq!(ReceiptState::decode(&hex(bytes)), Ok(state));
        }
        assert_eq!(ReceiptState::decode(&hex("a10103")), Err(Error::UnknownId));
        assert_eq!(ReceiptState::decode(&hex("a10100")), Err(Error::UnknownId));
        assert_eq!(ReceiptState::decode(&hex("a0")), Err(Error::MissingKey));
        assert_eq!(
            ReceiptState::decode(&hex("a2010103f5")),
            Err(Error::UnknownKey)
        );
        assert_eq!(
            ReceiptState::decode(&hex("a1010100")),
            Err(Error::TrailingBytes)
        );
    }
}
