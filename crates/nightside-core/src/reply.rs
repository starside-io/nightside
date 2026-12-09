// SPDX-License-Identifier: Apache-2.0 OR MIT
//! Replies (spec/sealing.md S18, S19; spec/schema.md decision 41;
//! spec/carriers/http.md H33, H35).
//!
//! A reply is an ordinary sealed message to the one-time reply key of a
//! message that carried a receipt, with one wrap of kid `reply`, the
//! profile of the message it answers, and a manifest of type `reply/v1`
//! with no `reply` key of its own. The owner signs it with both owner keys
//! over `reply-to-sign` and posts the `reply` object `[envelope,
//! owner-sig]`.
//!
//! - The wire objects ([`ReplyObject`], [`reply_signing_bytes`]) and the
//!   shape checks need no feature.
//! - [`seal_reply`] needs `seal`; [`verify_reply`] needs `seal` or `open`;
//!   [`sign_reply`], [`open_reply`] and [`open_verified_reply`] need
//!   `open`.

use alloc::vec::Vec;

use crate::cbor::{self, Decoder, Encoder};
use crate::descriptor::OwnerSig;
use crate::envelope::Envelope;
use crate::error::Error;
use crate::header::Header;
use crate::ids::ProfileId;
use crate::manifest::Manifest;
use crate::receipt::ReceiptId;
use crate::types::{
    HpkePublic, Sha256, check_non_empty, read_byte_vec, read_id_map, write_bytes_map,
};

/// The kid of a reply's one wrap: the 5 bytes `reply` (hex `7265706c79`,
/// S18).
pub const REPLY_KID: &[u8; 5] = b"reply";

/// The message type of a reply's manifest (S18).
pub const REPLY_MSG_TYPE: &str = "reply/v1";

/// The context string in front of `reply-to-sign` (S19).
pub const REPLY_CONTEXT: &str = "nightside reply";

/// Whether a profile takes replies: the "Replies" column of the profile
/// table in spec/nightside.md. `tip`, `contact` and `agent` do; `secret`,
/// `file`, `report` and `hook` do not, and a sender sets no receipt and no
/// reply key on them (S18, H35).
pub const fn allows_replies(profile: ProfileId) -> bool {
    matches!(
        profile,
        ProfileId::Tip | ProfileId::Contact | ProfileId::Agent
    )
}

/// The deterministic CBOR of `reply-to-sign` (S19), the bytes both owner
/// signatures cover:
///
/// ```cddl
/// reply-to-sign = [
///   "nightside reply",        ; context
///   bstr .size 32,            ; the receipt id of the message answered
///   bstr .size 32,            ; SHA-256 of the reply's compact envelope bytes
/// ]
/// ```
///
/// # Errors
///
/// None in practice; the encoder's errors are passed through.
pub fn reply_signing_bytes(
    receipt_id: &ReceiptId,
    envelope_hash: &Sha256,
) -> Result<Vec<u8>, Error> {
    cbor::encode(|e| {
        e.array(|e| {
            e.text(REPLY_CONTEXT);
            e.bytes(receipt_id.as_bytes());
            envelope_hash.write(e);
            Ok(())
        })
    })
}

/// The `reply` object (decision 41; H33 body; H32 `receipt-state` key 2):
///
/// ```cddl
/// reply = [
///   envelope,                 ; the reply: a compact envelope (S18)
///   owner-sig,                ; both owner signatures over reply-to-sign (S19)
/// ]
/// ```
///
/// The envelope is held as its exact bytes, which are what S19 hashes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReplyObject {
    /// Element 0: the deterministic CBOR of the reply's compact envelope.
    /// Encoding and decoding check that it is one strictly decoded
    /// envelope.
    pub envelope: Vec<u8>,
    /// Element 1: one signature per owner key algorithm. Decoding checks
    /// that it is not empty and that every key is a known algorithm; the
    /// algorithm set and the lengths are checked when verifying.
    pub sig: OwnerSig,
}

impl ReplyObject {
    pub(crate) fn write(&self, e: &mut Encoder) -> Result<(), Error> {
        check_non_empty(self.sig.len())?;
        Envelope::decode(&self.envelope)?;
        e.array(|e| {
            e.raw_item(&self.envelope);
            write_bytes_map(e, &self.sig)
        })
    }

    pub(crate) fn read(d: &mut Decoder<'_>) -> Result<Self, Error> {
        d.array(|d, len| {
            if len != 2 {
                return Err(Error::ItemCount);
            }
            let ((), raw) = d.raw(|d| {
                d.array(|d, len| {
                    Header::read(d)?;
                    for _ in 1..len {
                        d.array_of(|d| d.bytes())?;
                    }
                    Ok(())
                })
            })?;
            // Every rule of the envelope, once more on its own bytes.
            Envelope::decode(raw)?;
            let sig = read_id_map(d, read_byte_vec)?;
            check_non_empty(sig.len())?;
            Ok(Self {
                envelope: raw.to_vec(),
                sig,
            })
        })
    }

    /// The deterministic CBOR of the `reply` object.
    ///
    /// # Errors
    ///
    /// [`Error::Empty`] if `sig` is empty, and any strict decoding error of
    /// `envelope`.
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        cbor::encode(|e| self.write(e))
    }

    /// Strictly decodes a `reply` object.
    ///
    /// # Errors
    ///
    /// Any strict decoding error of the array, the envelope or the
    /// signature map; [`Error::ItemCount`] for an array that does not hold
    /// exactly two items; [`Error::Empty`] for an empty signature map.
    pub fn decode(input: &[u8]) -> Result<Self, Error> {
        cbor::decode(input, Self::read)
    }

    /// SHA-256 of the envelope bytes, the third element of
    /// `reply-to-sign` (S19).
    ///
    /// # Errors
    ///
    /// [`Error::CryptoLibrary`] if SHA-256 refuses its input, which it
    /// does not.
    #[cfg(any(feature = "seal", feature = "open"))]
    pub fn envelope_hash(&self) -> Result<Sha256, Error> {
        crate::envelope_id::sha256(&self.envelope).map(Sha256)
    }
}

/// Checks a reply's header against S18 (and H33 step 5): exactly one wrap,
/// with kid `reply`, and no `receipt`, `gate` or `sealed` field. Whether
/// the suite is one the descriptor lists is the drop's check.
///
/// # Errors
///
/// [`Error::ReplyShape`] for any difference.
pub fn check_reply_header(header: &Header) -> Result<(), Error> {
    let one_reply_wrap = matches!(header.wraps.as_slice(), [w] if w.kid.as_bytes() == REPLY_KID);
    if !one_reply_wrap
        || header.receipt.is_some()
        || header.gate.is_some()
        || header.sealed.is_some()
    {
        return Err(Error::ReplyShape);
    }
    Ok(())
}

/// Checks a reply's manifest against S18: type `reply/v1` and no `reply`
/// key (a reply cannot be answered in 0.4).
///
/// # Errors
///
/// [`Error::ReplyShape`] for any difference.
pub fn check_reply_manifest(manifest: &Manifest) -> Result<(), Error> {
    if manifest.msg_type != REPLY_MSG_TYPE || manifest.reply.is_some() {
        return Err(Error::ReplyShape);
    }
    Ok(())
}

/// What the owner needs to answer a message (H35, "Owner"): its receipt
/// id, its profile, and its reply key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReplyTarget {
    /// The header's `receipt` of the message answered: the receipt id the
    /// reply is filed and signed under.
    pub receipt_id: ReceiptId,
    /// The header's `profile` of the message answered, which the reply's
    /// header repeats.
    pub profile: ProfileId,
    /// The manifest's `reply` of the message answered. Its suite is the
    /// reply's suite.
    pub reply_key: HpkePublic,
}

impl ReplyTarget {
    /// The reply target of an opened message, or `None` when the message
    /// cannot be answered: no 32-byte `receipt` in the header, no `reply`
    /// in the manifest, a reply key of another suite than the header's
    /// (S18: the reply key is for the message's suite), or a profile
    /// without replies. A message without a receipt, as every 0.3 message
    /// is, simply has none.
    pub fn of(header: &Header, manifest: &Manifest) -> Option<Self> {
        let receipt_id = ReceiptId::from_header(header)?;
        let reply_key = manifest.reply.clone()?;
        if reply_key.suite != header.suite || !allows_replies(header.profile) {
            return None;
        }
        Some(Self {
            receipt_id,
            profile: header.profile,
            reply_key,
        })
    }
}

/// What the owner writes in a reply: the fields of [`crate::Message`] a
/// reply leaves to its author. The rest is fixed by S18: the suite of the
/// reply key, the profile of the message answered, no `receipt`, `gate`
/// or `sealed`, type `reply/v1`, and no `reply` key.
#[cfg(feature = "seal")]
#[derive(Clone, Debug)]
pub struct ReplyMessage<'a> {
    /// Manifest `from`, optional.
    pub from: Option<alloc::string::String>,
    /// Manifest `body`, optional: a part number from 1 to the number of
    /// parts.
    pub body: Option<crate::PartNo>,
    /// Parts 1 to N, in order. May be empty.
    pub parts: &'a [crate::MessagePart<'a>],
}

/// Seals a reply to `target` (S18): an ordinary sealed message
/// ([`crate::seal`]) with one wrap, kid `reply`, to the reply key, in the
/// reply key's suite, with the profile of the message answered, no
/// `receipt`, `gate` or `sealed`, and a manifest of type `reply/v1` with
/// no `reply` key.
///
/// The envelope is then signed with [`sign_reply`] and posted (H33). A
/// reply is compact only in 0.4: the caller checks the compact cap.
///
/// # Errors
///
/// - [`Error::ReceiptNotAllowed`] if `target.profile` has no replies.
/// - [`Error::InvalidLength`] if the reply key is not a public key of its
///   suite's length.
/// - Every error of [`crate::seal`].
#[cfg(feature = "seal")]
pub fn seal_reply(
    target: &ReplyTarget,
    reply: &ReplyMessage<'_>,
    entropy: crate::Entropy,
) -> Result<crate::Sealed, Error> {
    if !allows_replies(target.profile) {
        return Err(Error::ReceiptNotAllowed);
    }
    let message = crate::Message {
        suite: target.reply_key.suite,
        profile: target.profile,
        receipt: None,
        gate: None,
        sealed: None,
        msg_type: REPLY_MSG_TYPE.into(),
        from: reply.from.clone(),
        body: reply.body,
        reply: None,
        parts: reply.parts,
    };
    let recipients = [crate::RecipientPublicKey {
        kid: crate::Kid::new(REPLY_KID)?,
        public_key: &target.reply_key.key,
    }];
    crate::seal(&message, &recipients, entropy)
}

/// Verifies a reply's owner signatures (S19) with the `owner` keys of the
/// drop's verified descriptor, over `reply-to-sign` built from the receipt
/// id of the message answered and SHA-256 of the reply's envelope bytes.
///
/// The sender calls this before opening anything (S19, H35); a drop calls
/// it before storing (H33 step 7).
///
/// # Errors
///
/// [`Error::AlgorithmSet`] or [`Error::InvalidLength`] for the structural
/// checks of the signature map against `owner`, and
/// [`Error::SignatureInvalid`] if either signature does not verify.
#[cfg(any(feature = "seal", feature = "open"))]
pub fn verify_reply(
    owner: &crate::OwnerKey,
    receipt_id: &ReceiptId,
    reply: &ReplyObject,
) -> Result<(), Error> {
    let message = reply_signing_bytes(receipt_id, &reply.envelope_hash()?)?;
    crate::signature::verify(owner, &reply.sig, &message)
}

/// Signs a reply envelope with both owner keys (S19) and returns the
/// `reply` object to post (H33).
///
/// `envelope` is the reply's compact envelope exactly as
/// [`seal_reply`] returned it. `entropy` seeds the crate's generator,
/// which is drawn from once: the 32-byte ML-DSA-87 `rnd`.
///
/// # Errors
///
/// Any strict decoding error of `envelope`, [`Error::ReplyShape`] if its
/// header does not have the reply shape, and [`Error::CryptoLibrary`] if
/// the generator refuses its seed or a library call fails.
#[cfg(feature = "open")]
pub fn sign_reply(
    key: &crate::OwnerPrivateKey,
    receipt_id: &ReceiptId,
    envelope: &[u8],
    entropy: crate::Entropy,
) -> Result<ReplyObject, Error> {
    check_reply_header(Envelope::decode(envelope)?.header())?;
    let hash = Sha256(crate::envelope_id::sha256(envelope)?);
    let message = reply_signing_bytes(receipt_id, &hash)?;
    let sig = key.sign(&message, entropy)?;
    Ok(ReplyObject {
        envelope: envelope.to_vec(),
        sig,
    })
}

/// Opens a reply envelope as the sender (S18): with the one recipient key
/// `reply`, the reply private key re-derived from the phrase for the
/// reply's suite, exactly as S8 opens any message (stage 1; the parts are
/// then opened with [`crate::Opened::open_part`]).
///
/// The header's shape is checked before any cryptography and the
/// manifest's after it opens. This does not check the owner's signature:
/// call [`verify_reply`] first, or use [`open_verified_reply`].
///
/// # Errors
///
/// - [`Error::ReplyShape`] if the header or the manifest does not have the
///   reply shape.
/// - Every error of [`crate::open`], among them [`Error::OpenFailed`] for
///   a reply sealed to another key.
#[cfg(feature = "open")]
pub fn open_reply<'a>(
    envelope: &'a [u8],
    receipt: &crate::ReceiptSecret,
) -> Result<crate::Opened<'a>, Error> {
    let suite = {
        let decoded = Envelope::decode(envelope)?;
        check_reply_header(decoded.header())?;
        decoded.header().suite
    };
    let private_key = receipt.reply_private_key(suite)?;
    let keys = [crate::RecipientKey {
        kid: crate::Kid::new(REPLY_KID)?,
        private_key: &private_key,
    }];
    let opened = crate::open(envelope, &keys)?;
    check_reply_manifest(opened.manifest())?;
    Ok(opened)
}

/// Verifies a signed reply against the drop's owner keys and the receipt
/// id of the phrase, then opens it (S19, then S18): a reply whose
/// signature does not verify is discarded unopened.
///
/// # Errors
///
/// Every error of [`verify_reply`], then of [`open_reply`].
#[cfg(feature = "open")]
pub fn open_verified_reply<'a>(
    reply: &'a ReplyObject,
    owner: &crate::OwnerKey,
    receipt: &crate::ReceiptSecret,
) -> Result<crate::Opened<'a>, Error> {
    verify_reply(owner, &receipt.receipt_id()?, reply)?;
    open_reply(&reply.envelope, receipt)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::test_util::hex;

    #[test]
    fn profiles_with_replies() {
        let yes: Vec<ProfileId> = ProfileId::ALL
            .iter()
            .copied()
            .filter(|p| allows_replies(*p))
            .collect();
        assert_eq!(yes, [ProfileId::Tip, ProfileId::Contact, ProfileId::Agent]);
    }

    #[test]
    fn signing_bytes_shape() {
        let bytes = reply_signing_bytes(&ReceiptId([0x11; 32]), &Sha256([0x22; 32])).unwrap();
        let mut expected = hex("836f6e6967687473696465207265706c795820");
        expected.extend([0x11; 32]);
        expected.extend(hex("5820"));
        expected.extend([0x22; 32]);
        assert_eq!(bytes, expected);
        assert_eq!(REPLY_KID.to_vec(), hex("7265706c79"));
    }

    /// A `reply` object around the schema's compact envelope example.
    #[test]
    fn reply_object_round_trip() {
        let envelope = hex(
            "83a601010219647a04030581a30141010242c1c20342d1d20681190400078201\
             420f0e8144a0a1a2a38144b0b1b2b3",
        );
        let sig: OwnerSig = [
            (crate::SigAlg::Ed25519, alloc::vec![1, 2]),
            (crate::SigAlg::MlDsa87, alloc::vec![3]),
        ]
        .into_iter()
        .collect();
        let reply = ReplyObject {
            envelope: envelope.clone(),
            sig,
        };
        let bytes = reply.encode().unwrap();
        let mut expected = alloc::vec![0x82];
        expected.extend(&envelope);
        expected.extend(hex("a23242010238314103"));
        assert_eq!(bytes, expected);
        assert_eq!(ReplyObject::decode(&bytes), Ok(reply.clone()));

        // An envelope that is not one, inside or out.
        let mut bad = reply.clone();
        bad.envelope.push(0);
        assert_eq!(bad.encode(), Err(Error::TrailingBytes));
        let mut empty = reply.clone();
        empty.sig = OwnerSig::new();
        assert_eq!(empty.encode(), Err(Error::Empty));
        let mut three = bytes.clone();
        three[0] = 0x83;
        three.push(0x01);
        assert_eq!(ReplyObject::decode(&three), Err(Error::ItemCount));
        let mut no_sig = alloc::vec![0x82];
        no_sig.extend(&envelope);
        no_sig.push(0xa0);
        assert_eq!(ReplyObject::decode(&no_sig), Err(Error::Empty));
        // A part with no chunk: the envelope's own rule.
        let mut hollow = alloc::vec![0x82, 0x82];
        hollow.extend(hex(
            "a601010219647a04030581a30141010242c1c20342d1d20681190400078201420f0e",
        ));
        hollow.push(0x80);
        hollow.extend(hex("a23242010238314103"));
        assert_eq!(ReplyObject::decode(&hollow), Err(Error::Empty));
    }

    #[test]
    fn receipt_state_with_reply() {
        use crate::receipt::{ReceiptState, ReceiptStatus};
        let envelope = hex(
            "83a601010219647a04030581a30141010242c1c20342d1d20681190400078201\
             420f0e8144a0a1a2a38144b0b1b2b3",
        );
        let sig: OwnerSig = [(crate::SigAlg::Ed25519, alloc::vec![9])]
            .into_iter()
            .collect();
        let state = ReceiptState {
            status: ReceiptStatus::Acknowledged,
            reply: Some(ReplyObject { envelope, sig }),
        };
        let bytes = state.encode().unwrap();
        assert_eq!(&bytes[..4], &hex("a2010202")[..]);
        assert_eq!(ReceiptState::decode(&bytes), Ok(state));
    }
}
