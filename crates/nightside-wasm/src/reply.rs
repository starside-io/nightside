// SPDX-License-Identifier: Apache-2.0 OR MIT
//! The sender's side of a reply, in the receipt build (spec/sealing.md
//! S18, S19; spec/carriers/http.md H35): verify the owner's signature with
//! the owner keys of the verified descriptor, then open the reply with the
//! reply key the phrase gives. A reply that does not verify is never
//! opened, and nothing of it is returned.

use alloc::vec::Vec;

use nightside_core::{
    Error as CoreError, OwnerKey, ReceiptId, ReceiptPhrase, ReceiptSecret, ReplyObject, SigAlg,
    open_reply as core_open_reply, verify_reply as core_verify_reply,
};
use zeroize::Zeroizing;

use crate::common::verified;
use crate::error::{Code, Error};
use crate::opened::write_opened;

/// A core error of a reply, under its code: a refused reply is
/// `reply-invalid`, with the core error's name as its reason.
fn refused(e: CoreError) -> Error {
    Error::Core(Code::ReplyInvalid, e)
}

/// A receipt id given as its 32 bytes.
fn receipt_id(bytes: &[u8]) -> Result<ReceiptId, Error> {
    ReceiptId::from_bytes(bytes).map_err(|_| Error::Layout)
}

/// Verifies `reply` (a `reply` object, decision 41) against `owner` and
/// the receipt id (S19). Returns SHA-256 of the reply envelope (32 bytes),
/// then the envelope's bytes.
fn verify(owner: &OwnerKey, id: &[u8], reply: &[u8]) -> Result<Vec<u8>, Error> {
    let id = receipt_id(id)?;
    let reply = ReplyObject::decode(reply).map_err(refused)?;
    core_verify_reply(owner, &id, &reply).map_err(refused)?;
    let hash = reply.envelope_hash().map_err(refused)?;
    let mut out = Vec::with_capacity(32 + reply.envelope.len());
    out.extend_from_slice(&hash.0);
    out.extend_from_slice(&reply.envelope);
    Ok(out)
}

/// The `verify_reply` export: verifies the descriptor, then the reply with
/// its owner keys (S19, H35).
pub fn verify_reply(descriptor: &[u8], id: &[u8], reply: &[u8]) -> Result<Vec<u8>, Error> {
    let d = verified(descriptor)?;
    verify(&d.owner, id, reply)
}

/// The `verify_reply_with` export: [`verify_reply`] with the two owner
/// public keys given as bytes, Ed25519 then ML-DSA-87, for a caller that
/// holds no descriptor (the test vectors).
pub fn verify_reply_with(
    ed25519: &[u8],
    ml_dsa_87: &[u8],
    id: &[u8],
    reply: &[u8],
) -> Result<Vec<u8>, Error> {
    let mut owner = OwnerKey::new();
    owner.insert(SigAlg::Ed25519, ed25519.to_vec());
    owner.insert(SigAlg::MlDsa87, ml_dsa_87.to_vec());
    verify(&owner, id, reply)
}

/// The `open_reply` export: opens a reply envelope with the reply key of
/// the phrase given as canonical bytes (S18), after its shape is checked;
/// call it only with an envelope [`verify_reply`] returned. Returns the
/// layout of `open`, then `text profile` and `text suite`.
pub fn open_reply(phrase: &[u8], envelope: &[u8]) -> Result<Zeroizing<Vec<u8>>, Error> {
    let phrase =
        ReceiptPhrase::from_canonical_bytes(phrase).map_err(Error::core(Code::PhraseInvalid))?;
    let secret = ReceiptSecret::derive(&phrase).map_err(Error::core(Code::Internal))?;
    let opened = core_open_reply(envelope, &secret).map_err(refused)?;
    let profile = opened.header().profile.name();
    let suite = opened.header().suite.name();
    let mut w = write_opened(&opened, 8 + profile.len() + suite.len()).map_err(|e| match e {
        Error::Core(_, c) => refused(c),
        other => other,
    })?;
    w.text(profile)?;
    w.text(suite)?;
    Ok(Zeroizing::new(w.finish()))
}
