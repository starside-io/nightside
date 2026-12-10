// SPDX-License-Identifier: Apache-2.0 OR MIT
//! The HTTP carrier for owners (spec/carriers/http.md H7 to H10): signed
//! `inbox`, fetch and ack requests, and their responses, through the
//! `client` module of nightside-carriers.

use alloc::string::ToString;
use alloc::vec::Vec;

use nightside_carriers::http::{
    ClientError, ClientRequest, ack_request, chunk_request, fetch_request, head_request,
    inbox_request, read_ack as carrier_read_ack, read_chunk as carrier_read_chunk,
    read_fetch as carrier_read_fetch, read_head as carrier_read_head,
    read_inbox as carrier_read_inbox,
};
use nightside_core::{
    ENVELOPE_ID_LEN, ENVELOPE_ID_TEXT_LEN, Entropy, EnvelopeHead, EnvelopeId, OWNER_SEED_LEN,
    OwnerPrivateKey,
};

use crate::carrier::{RESULT_OK, choose_address, write_request, write_status_error};
use crate::error::{Code, Error};
use crate::layout::{Reader, Writer};
use crate::sender::verified;

/// `call` kind of `GET {addr}/inbox` (H8).
pub const CALL_INBOX: u32 = 0;
/// `call` kind of `GET {addr}/messages/{id}` (H9).
pub const CALL_FETCH: u32 = 1;
/// `call` kind of `POST {addr}/inbox/ack` (H10).
pub const CALL_ACK: u32 = 2;
/// `call` kind of `GET {addr}/messages/{id}/head` (H28).
pub const CALL_HEAD: u32 = 3;
/// `call` kind of `GET {addr}/messages/{id}/{part}/{n}` (H28).
pub const CALL_CHUNK: u32 = 4;
/// `call` kind of `POST {addr}/replies/{receipt-id}` (H33).
pub const CALL_REPLY: u32 = 5;

/// A failure of the `client` module of nightside-carriers, under the code
/// of what failed: the arguments of a request, or a response.
pub fn client(e: ClientError) -> Error {
    let code = match e {
        ClientError::Request(_) => Code::RequestInvalid,
        ClientError::Signature(_) => Code::DescriptorInvalid,
        ClientError::Fingerprint => Code::FingerprintMismatch,
        ClientError::Status { .. } | ClientError::Malformed(_) | ClientError::IdMismatch => {
            Code::ResponseInvalid
        }
    };
    Error::Rule(code, e.to_string())
}

/// An envelope id given as its 32 bytes or as its 52-character text (H3).
pub fn read_id(bytes: &[u8]) -> Result<EnvelopeId, Error> {
    let bad = || {
        Error::Rule(
            Code::RequestInvalid,
            "an envelope id is 32 bytes or its 52-character text".into(),
        )
    };
    match bytes.len() {
        ENVELOPE_ID_LEN => <[u8; ENVELOPE_ID_LEN]>::try_from(bytes)
            .map(EnvelopeId)
            .map_err(|_| bad()),
        ENVELOPE_ID_TEXT_LEN => core::str::from_utf8(bytes)
            .ok()
            .and_then(|t| EnvelopeId::from_base32(t).ok())
            .ok_or_else(bad),
        _ => Err(bad()),
    }
}

fn seed_length() -> Error {
    Error::Rule(Code::KeyInvalid, "each owner seed is 32 bytes".into())
}

/// The owner private key from its two seeds, Ed25519 then ML-DSA-87.
pub fn owner_key(seeds: &[u8]) -> Result<OwnerPrivateKey, Error> {
    let (ed25519, ml_dsa_87) = seeds
        .split_at_checked(OWNER_SEED_LEN)
        .ok_or_else(seed_length)?;
    OwnerPrivateKey::from_bytes(ed25519, ml_dsa_87).map_err(|_| seed_length())
}

/// Builds and signs one owner request (H7): verifies the descriptor,
/// checks that the seeds are its owner key, picks the address, then signs
/// the call at `time` with `entropy` (the nonce and ML-DSA-87's `rnd`).
pub fn owner_request(
    descriptor: &[u8],
    call: &[u8],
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
    let mut r = Reader::new(call);
    let kind = r.u32()?;
    let address = r.opt_text()?;
    let time = r.u64()?;
    let (addr, _) = choose_address(&d, address)?;
    let request = match kind {
        CALL_INBOX => {
            let cursor = r.opt()?;
            r.finish()?;
            inbox_request(&key, addr, cursor, time, entropy)
        }
        CALL_FETCH => {
            let id = read_id(r.bytes()?)?;
            r.finish()?;
            fetch_request(&key, addr, &id, time, entropy)
        }
        CALL_HEAD => {
            let id = read_id(r.bytes()?)?;
            r.finish()?;
            head_request(&key, addr, &id, time, entropy)
        }
        CALL_CHUNK => {
            let id = read_id(r.bytes()?)?;
            let part = r.u64()?;
            let index = r.u64()?;
            r.finish()?;
            chunk_request(&key, addr, &id, part, index, time, entropy)
        }
        CALL_ACK => {
            let count = r.u32()?;
            let mut ids = Vec::new();
            for _ in 0..count {
                ids.push(read_id(r.bytes()?)?);
            }
            r.finish()?;
            ack_request(&key, addr, &ids, time, entropy)
        }
        CALL_REPLY => {
            let id = r.bytes()?;
            let reply = r.bytes()?;
            r.finish()?;
            return finish_request(&crate::owner_reply::reply_call(
                &key, &d, address, id, reply, time, entropy,
            )?);
        }
        _ => return Err(Error::Layout),
    }
    .map_err(client)?;
    finish_request(&request)
}

/// Writes a signed request and its body.
fn finish_request(request: &ClientRequest) -> Result<Vec<u8>, Error> {
    let mut w = Writer::with_capacity(request.url.len() + 7_400 + request.body.len());
    write_request(&mut w, &request.method, &request.url, &request.headers)?;
    w.bytes(&request.body)?;
    Ok(w.finish())
}

/// The result of a reader of nightside-carriers: [`RESULT_OK`] and
/// `payload`, the status result, or an error for anything else.
fn result<T>(
    read: Result<T, ClientError>,
    body: &[u8],
    payload: impl FnOnce(T, &mut Writer) -> Result<(), Error>,
) -> Result<Vec<u8>, Error> {
    let mut w = Writer::with_capacity(64);
    match read {
        Ok(value) => {
            w.u32(RESULT_OK);
            payload(value, &mut w)?;
        }
        Err(ClientError::Status { .. }) => write_status_error(&mut w, body)?,
        Err(e) => return Err(client(e)),
    }
    Ok(w.finish())
}

/// Reads the response to an inbox request (H8).
pub fn read_inbox(status: u16, body: &[u8]) -> Result<Vec<u8>, Error> {
    result(carrier_read_inbox(status, body), body, |inbox, w| {
        w.len(inbox.entries.len())?;
        for entry in &inbox.entries {
            let id = EnvelopeId(entry.id);
            w.raw(&entry.id);
            w.raw(id.to_base32().as_bytes());
            w.u64(entry.size);
            w.u64(entry.time);
        }
        w.bytes(&inbox.next)?;
        w.u32(u32::from(inbox.more));
        Ok(())
    })
}

/// Reads the response to a fetch request (H9): the envelope's computed id
/// must equal `id`. The envelope is the body the caller holds.
pub fn read_fetch(status: u16, body: &[u8], id: &[u8]) -> Result<Vec<u8>, Error> {
    let id = read_id(id)?;
    result(carrier_read_fetch(status, body, &id), body, |(), _| Ok(()))
}

/// Reads the response to an ack request (H10).
pub fn read_ack(status: u16, body: &[u8]) -> Result<Vec<u8>, Error> {
    result(carrier_read_ack(status, body), body, |(), _| Ok(()))
}

/// Reads the response to a head request (H28): 200 and an
/// `envelope-head` whose computed id equals `id`. The head is the body the
/// caller holds.
pub fn read_head(status: u16, body: &[u8], id: &[u8]) -> Result<Vec<u8>, Error> {
    let id = read_id(id)?;
    result(
        carrier_read_head(status, body, &id).map(|_| ()),
        body,
        |(), _| Ok(()),
    )
}

/// The envelope id of an `envelope-head` (SHA-256 of its header bytes),
/// 32 bytes.
pub fn head_id(head: &[u8]) -> Result<Vec<u8>, Error> {
    let head = EnvelopeHead::decode(head).map_err(|e| {
        Error::Rule(
            Code::RequestInvalid,
            alloc::format!("the head given does not decode: {e}"),
        )
    })?;
    let id = EnvelopeId::from_header_bytes(head.header_bytes())
        .map_err(Error::core(Code::RequestInvalid))?;
    Ok(id.as_bytes().to_vec())
}

/// Reads the response to a chunk request (H28): 200 and a body of exactly
/// the length the header of `head` (an `envelope-head`) fixes for chunk
/// `index` of part `part`, checked before the chunk is opened (S8).
pub fn read_chunk(
    status: u16,
    body: &[u8],
    head: &[u8],
    part: u64,
    index: u64,
) -> Result<Vec<u8>, Error> {
    let head = EnvelopeHead::decode(head).map_err(|e| {
        Error::Rule(
            Code::RequestInvalid,
            alloc::format!("the head given does not decode: {e}"),
        )
    })?;
    result(
        carrier_read_chunk(status, body, head.header(), part, index),
        body,
        |(), _| Ok(()),
    )
}
