// SPDX-License-Identifier: Apache-2.0 OR MIT
//! The owner's side of a reply (spec/sealing.md S18, S19;
//! spec/carriers/http.md H33, H35): seal a reply to the reply target of an
//! opened message, sign it with both owner keys, and post it.

use alloc::string::ToString;
use alloc::vec::Vec;

use nightside_carriers::http::{read_reply_post as carrier_read_reply_post, reply_request};
use nightside_core::{
    Entropy, HpkePublic, MessagePart, PartKind, PartNo, ProfileId, ReceiptId, ReplyMessage,
    ReplyObject, ReplyTarget, seal_reply as core_seal_reply, sign_reply as core_sign_reply,
};

use crate::carrier::{choose_address, compact_cap};
use crate::error::{Code, Error};
use crate::layout::Reader;
use crate::owner_carrier::{client, owner_key};
use crate::sender::{parse_profile, parse_suite, verified};

/// A reply target from its layout: `receipt id (32 bytes), text profile,
/// text suite, bytes reply key`, as `open` writes it.
pub(crate) fn read_target(r: &mut Reader<'_>) -> Result<ReplyTarget, Error> {
    let bad = |text: &str| Error::Rule(Code::RequestInvalid, text.into());
    let receipt_id = ReceiptId::from_bytes(r.raw(32)?).map_err(|_| Error::Layout)?;
    let profile: ProfileId =
        parse_profile(r.text()?).map_err(|_| bad("the reply target's profile is unknown"))?;
    let suite = parse_suite(r.text()?).map_err(|_| bad("the reply target's suite is unknown"))?;
    let key = r.bytes()?;
    if key.len() != nightside_core::public_key_len(suite) {
        return Err(bad(
            "the reply target's key is not a public key of its suite",
        ));
    }
    Ok(ReplyTarget {
        receipt_id,
        profile,
        reply_key: HpkePublic {
            suite,
            key: key.to_vec(),
        },
    })
}

/// The `seal_reply` export: seals a reply to a target (S18).
///
/// ```text
/// request = target (as `open` writes it, without its leading u32 1),
///           opt text from, opt message, u32 n, n x (opt text name, bytes data)
/// ```
///
/// Returns the reply's compact envelope. The caller wipes `request`.
pub fn seal_reply(request: &[u8], entropy: Entropy) -> Result<Vec<u8>, Error> {
    let mut r = Reader::new(request);
    let target = read_target(&mut r)?;
    let from = r.opt_text()?;
    let message = r.opt()?;
    let count = r.u32()?;
    let mut files = Vec::new();
    for _ in 0..count {
        let name = r.opt_text()?;
        files.push((name, r.bytes()?));
    }
    r.finish()?;
    let mut parts = Vec::with_capacity(files.len() + 1);
    if let Some(text) = message {
        parts.push(MessagePart {
            kind: PartKind::Text,
            name: None,
            media: None,
            plaintext: text,
        });
    }
    for (name, bytes) in &files {
        parts.push(MessagePart {
            kind: PartKind::File,
            name: name.map(ToString::to_string),
            media: None,
            plaintext: bytes,
        });
    }
    let reply = ReplyMessage {
        from: from.map(ToString::to_string),
        body: message.and_then(|_| PartNo::new(1)),
        parts: &parts,
    };
    let sealed =
        core_seal_reply(&target, &reply, entropy).map_err(crate::receipt::receipt_error)?;
    Ok(sealed.envelope)
}

/// The `sign_reply` export: verifies the descriptor, checks that the seeds
/// are its owner key, and signs the reply envelope for the receipt id
/// (S19). Returns the `reply` object to post (decision 41).
pub fn sign_reply(
    descriptor: &[u8],
    id: &[u8],
    envelope: &[u8],
    seeds: &[u8],
    entropy: Entropy,
) -> Result<Vec<u8>, Error> {
    let d = verified(descriptor)?;
    let key = owner_key(seeds)?;
    if key.public_key() != d.owner {
        return Err(Error::Rule(
            Code::KeyInvalid,
            "the owner seeds are not the descriptor's owner key".into(),
        ));
    }
    let id = ReceiptId::from_bytes(id).map_err(|_| Error::Layout)?;
    let reply = core_sign_reply(&key, &id, envelope, entropy)
        .map_err(Error::core(Code::EnvelopeInvalid))?;
    reply.encode().map_err(Error::core(Code::Internal))
}

/// The request of `POST {addr}/replies/{receipt-id}` (H33) for kind 5 of
/// `owner_request`, from its `bytes receipt id (32 bytes), bytes reply
/// object`. A
/// reply envelope over the compact cap of the address is refused before
/// anything is sent (a reply is compact only, decision 74).
pub fn reply_call(
    key: &nightside_core::OwnerPrivateKey,
    d: &nightside_core::Descriptor,
    address: Option<&str>,
    id: &[u8],
    reply: &[u8],
    time: u64,
    entropy: Entropy,
) -> Result<nightside_carriers::http::ClientRequest, Error> {
    let (addr, carrier) = choose_address(d, address)?;
    let id = ReceiptId::from_bytes(id).map_err(|_| Error::Layout)?;
    let reply = ReplyObject::decode(reply).map_err(Error::core(Code::EnvelopeInvalid))?;
    let cap = compact_cap(d, carrier);
    if reply.envelope.len() as u64 > cap {
        return Err(Error::Rule(
            Code::OverCompactCap,
            alloc::format!(
                "the reply envelope is {} bytes, over the drop's compact cap of {cap} bytes; nothing sent",
                reply.envelope.len()
            ),
        ));
    }
    reply_request(key, addr, &id, &reply, time, entropy).map_err(client)
}

/// The `read_reply_post` export: any 2xx (204) means the reply is filed,
/// or the same bytes already were (H33).
pub fn read_reply_post(status: u16, body: &[u8]) -> Result<Vec<u8>, Error> {
    let mut w = crate::layout::Writer::with_capacity(16);
    match carrier_read_reply_post(status, body) {
        Ok(()) => w.u32(crate::carrier::RESULT_OK),
        Err(_) => crate::carrier::write_status_error(&mut w, body)?,
    }
    Ok(w.finish())
}
