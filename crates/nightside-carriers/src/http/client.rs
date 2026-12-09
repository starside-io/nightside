// SPDX-License-Identifier: Apache-2.0 OR MIT
//! The client side of the HTTP carrier (spec/carriers/http.md), without
//! I/O: one function builds each request ([`ClientRequest`]: method, URL,
//! headers, body) and one reads each response, so a caller only moves
//! bytes over a socket.
//!
//! The owner calls are signed here (H7): each takes the owner private
//! key, the owner's clock and one [`Entropy`].
//!
//! # Uploads (0.3)
//!
//! A sender with a message whose compact envelope is over the compact cap
//! (see [`send_caps`]) uploads it (H23 to H27): [`upload_open_request`]
//! with the header, [`read_upload_state`] for what the drop holds,
//! [`upload_chunk_request`] for each chunk [`UploadState::missing`] names
//! (in any order, at most 4 in flight), then [`upload_commit_request`]
//! with part 0. Every call is idempotent: after any lost request or
//! response the sender opens again and sends what is missing (H27). The
//! owner reads such a message with [`head_request`] and [`chunk_request`]
//! (H28).
//!
//! # Receipts and replies (0.4)
//!
//! A sender asks about its message with [`receipt_request`], built from
//! the receipt token its phrase gives, and reads the answer with
//! [`read_receipt`]: `None` (404) means the drop knows nothing of that
//! receipt, which a 0.3 drop, a drop without receipts and an expired
//! receipt all answer. A reply in the state is checked with
//! nightside-core's `verify_reply` against the verified descriptor before
//! it is opened (S19, H35). The owner posts a signed reply with
//! [`reply_request`] and reads the answer with [`read_reply_post`] (H33).

use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::fmt;

use nightside_core::{
    CarrierKind, Descriptor, Entropy, Envelope, EnvelopeHead, EnvelopeId, Error, Fingerprint,
    Header, OwnerPrivateKey, ReceiptId, ReceiptState, ReceiptToken, ReplyObject, RequestParts,
    base32, body_hash, owner_request, sealed_chunk_len, sign_owner_request,
};

use super::MEDIA_TYPE;
use super::addr::{
    ACK_PATH, COMMIT_SEGMENT, HEAD_SEGMENT, INBOX_PATH, MESSAGES_PATH, RECEIPTS_PATH, REPLIES_PATH,
    UPLOADS_PATH, check_addr, descriptor_url,
};
use super::error::{ErrorCode, decode_error};
use super::wire::{Ack, CURSOR_MAX_LEN, Inbox, UploadState, encode_part_chunks};

/// `Content-Type` of a bare chunk in `PUT {addr}/uploads/{id}/{part}/{n}`
/// (H25, decision 54).
pub const CHUNK_CONTENT_TYPE: &str = "application/octet-stream";

/// One request to send. The caller adds `Host` and `Content-Length`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClientRequest {
    /// The method.
    pub method: String,
    /// The absolute URL: the carrier address and the endpoint path, with
    /// no normalization (H2).
    pub url: String,
    /// Header fields, name and value.
    pub headers: Vec<(String, String)>,
    /// The body; empty for none.
    pub body: Vec<u8>,
}

/// Why a response is not the one expected.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ClientError {
    /// The status is not the endpoint's success status. `code` is the
    /// error code of the body, when it decodes as an `error` (H4).
    Status {
        /// The HTTP status.
        status: u16,
        /// The error code from the body, if any.
        code: Option<ErrorCode>,
    },
    /// The body does not decode strictly as the endpoint's object.
    Malformed(Error),
    /// The descriptor's owner signatures do not verify (H5).
    Signature(Error),
    /// The descriptor's owner fingerprint is not the pinned one (H5).
    Fingerprint,
    /// The fetched envelope's id is not the id requested (H9).
    IdMismatch,
    /// The address has no origin, or the arguments cannot be encoded: a
    /// cursor outside 1 to 64 bytes, an empty or too long ack, or an
    /// `Authorization` value over 7,168 characters.
    Request(Error),
}

impl fmt::Display for ClientError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Status {
                status,
                code: Some(code),
            } => write!(f, "status {status}, error {code}"),
            Self::Status { status, code: None } => write!(f, "status {status}"),
            Self::Malformed(e) => write!(f, "response body: {e}"),
            Self::Signature(e) => write!(f, "descriptor signature: {e}"),
            Self::Fingerprint => f.write_str("descriptor fingerprint is not the pinned one"),
            Self::IdMismatch => f.write_str("envelope id is not the id requested"),
            Self::Request(e) => write!(f, "request: {e}"),
        }
    }
}

/// The `addrs` of the descriptor's `http` and `onion` carriers that are
/// well formed (H2), in descriptor order. The descriptor must already be
/// verified ([`read_descriptor`]).
pub fn owner_addrs(descriptor: &Descriptor) -> Vec<&str> {
    descriptor
        .carriers
        .iter()
        .filter(|c| matches!(c.kind, CarrierKind::Http | CarrierKind::Onion))
        .flat_map(|c| {
            c.addrs
                .iter()
                .filter(move |a| check_addr(c.kind, a).is_ok())
        })
        .map(String::as_str)
        .collect()
}

fn header(name: &str, value: &str) -> (String, String) {
    (name.to_string(), value.to_string())
}

fn url(addr: &str, target: &str) -> String {
    let mut url = String::with_capacity(addr.len() + target.len());
    url.push_str(addr);
    url.push_str(target);
    url
}

/// `GET /.well-known/nightside` on the origin of `addr` (H5).
///
/// # Errors
///
/// [`ClientError::Request`] if `addr` has no `scheme://`.
pub fn descriptor_request(addr: &str) -> Result<ClientRequest, ClientError> {
    Ok(ClientRequest {
        method: "GET".into(),
        url: descriptor_url(addr).ok_or(ClientError::Request(Error::InvalidLength))?,
        headers: Vec::new(),
        body: Vec::new(),
    })
}

/// `POST {addr}/messages` with one compact envelope (H6).
pub fn send_request(addr: &str, envelope: &[u8]) -> ClientRequest {
    ClientRequest {
        method: "POST".into(),
        url: url(addr, MESSAGES_PATH),
        headers: alloc::vec![header("Content-Type", MEDIA_TYPE)],
        body: envelope.to_vec(),
    }
}

/// An owner call: the target after `addr`, signed (H7).
fn owner_call(
    key: &OwnerPrivateKey,
    addr: &str,
    method: &str,
    target: &str,
    body: Vec<u8>,
    time: u64,
    entropy: Entropy,
) -> Result<ClientRequest, ClientError> {
    let parts = RequestParts {
        addr,
        method,
        target,
        body: body_hash(&body).map_err(ClientError::Request)?,
    };
    let auth = sign_owner_request(key, &parts, time, entropy).map_err(ClientError::Request)?;
    let value = owner_request::authorization_value(&auth).map_err(ClientError::Request)?;
    let mut headers = alloc::vec![header("Authorization", &value)];
    if !body.is_empty() {
        headers.push(header("Content-Type", MEDIA_TYPE));
    }
    Ok(ClientRequest {
        method: method.into(),
        url: url(addr, target),
        headers,
        body,
    })
}

/// `GET {addr}/inbox`, or `GET {addr}/inbox?after={cursor}` with the
/// `next` of the previous page (H8), signed.
///
/// # Errors
///
/// [`ClientError::Request`] for a cursor outside 1 to 64 bytes or a
/// signing failure.
pub fn inbox_request(
    key: &OwnerPrivateKey,
    addr: &str,
    cursor: Option<&[u8]>,
    time: u64,
    entropy: Entropy,
) -> Result<ClientRequest, ClientError> {
    let mut target = String::from(INBOX_PATH);
    if let Some(cursor) = cursor {
        if !(1..=CURSOR_MAX_LEN).contains(&cursor.len()) {
            return Err(ClientError::Request(Error::InvalidLength));
        }
        target.push_str("?after=");
        target.push_str(&base32::encode(cursor));
    }
    owner_call(key, addr, "GET", &target, Vec::new(), time, entropy)
}

/// `GET {addr}/messages/{id}` (H9), signed.
///
/// # Errors
///
/// [`ClientError::Request`] for a signing failure.
pub fn fetch_request(
    key: &OwnerPrivateKey,
    addr: &str,
    id: &EnvelopeId,
    time: u64,
    entropy: Entropy,
) -> Result<ClientRequest, ClientError> {
    let mut target = String::from(MESSAGES_PATH);
    target.push('/');
    target.push_str(&id.to_base32());
    owner_call(key, addr, "GET", &target, Vec::new(), time, entropy)
}

/// `POST {addr}/inbox/ack` with 1 to 256 distinct ids (H10), signed.
///
/// # Errors
///
/// [`ClientError::Request`] for no id, more than 256, a repeated id, or a
/// signing failure.
pub fn ack_request(
    key: &OwnerPrivateKey,
    addr: &str,
    ids: &[EnvelopeId],
    time: u64,
    entropy: Entropy,
) -> Result<ClientRequest, ClientError> {
    let body = Ack(ids.iter().map(|id| id.0).collect())
        .encode()
        .map_err(ClientError::Request)?;
    owner_call(key, addr, "POST", ACK_PATH, body, time, entropy)
}

/// The compact cap `C` and the message cap `M` for sending through
/// `addr` (H6 step 3, H23, decision 51): the descriptor's `limits.compact`
/// and `limits.message`, each lowered to the `max` of the carrier entry
/// that lists `addr`, if it has one. With an address the descriptor does
/// not list, the smallest `max` of its `http` and `onion` entries. A
/// message whose compact envelope is at most `C` is sent whole
/// ([`send_request`]); a larger one, up to `M`, is uploaded.
pub fn send_caps(descriptor: &Descriptor, addr: &str) -> (u64, u64) {
    let api = || {
        descriptor
            .carriers
            .iter()
            .filter(|c| matches!(c.kind, CarrierKind::Http | CarrierKind::Onion))
    };
    let max = match api().find(|c| c.addrs.iter().any(|a| a == addr)) {
        Some(carrier) => carrier.max,
        None => api().filter_map(|c| c.max).min(),
    };
    let cap = |limit: u64| max.map_or(limit, |m| m.min(limit));
    (
        cap(descriptor.limits.compact),
        cap(descriptor.limits.message),
    )
}

/// `POST {addr}/uploads` with the exact header bytes, the first element
/// of the compact envelope (H24). Opening is also how a sender resumes.
pub fn upload_open_request(addr: &str, header_bytes: &[u8]) -> ClientRequest {
    ClientRequest {
        method: "POST".into(),
        url: url(addr, UPLOADS_PATH),
        headers: alloc::vec![header("Content-Type", MEDIA_TYPE)],
        body: header_bytes.to_vec(),
    }
}

fn upload_url(addr: &str, id: &EnvelopeId, tail: &str) -> String {
    let mut target = String::from(UPLOADS_PATH);
    target.push('/');
    target.push_str(&id.to_base32());
    target.push('/');
    target.push_str(tail);
    url(addr, &target)
}

/// `PUT {addr}/uploads/{id}/{part}/{n}` with one sealed chunk of part
/// `part` (1 to N) at `index`, bare (H25). The chunk is not checked here;
/// a chunk of the wrong length gets 422 `layout`.
pub fn upload_chunk_request(
    addr: &str,
    id: &EnvelopeId,
    part: u64,
    index: u64,
    chunk: &[u8],
) -> ClientRequest {
    ClientRequest {
        method: "PUT".into(),
        url: upload_url(addr, id, &alloc::format!("{part}/{index}")),
        headers: alloc::vec![header("Content-Type", CHUNK_CONTENT_TYPE)],
        body: chunk.to_vec(),
    }
}

/// `POST {addr}/uploads/{id}/commit` with part 0, the sealed manifest, as
/// `part-chunks` (H26).
///
/// # Errors
///
/// [`ClientError::Request`] for no chunk.
pub fn upload_commit_request<C: AsRef<[u8]>>(
    addr: &str,
    id: &EnvelopeId,
    part0: &[C],
) -> Result<ClientRequest, ClientError> {
    Ok(ClientRequest {
        method: "POST".into(),
        url: upload_url(addr, id, COMMIT_SEGMENT),
        headers: alloc::vec![header("Content-Type", MEDIA_TYPE)],
        body: encode_part_chunks(part0).map_err(ClientError::Request)?,
    })
}

/// `GET {addr}/messages/{id}/head` (H28), signed.
///
/// # Errors
///
/// [`ClientError::Request`] for a signing failure.
pub fn head_request(
    key: &OwnerPrivateKey,
    addr: &str,
    id: &EnvelopeId,
    time: u64,
    entropy: Entropy,
) -> Result<ClientRequest, ClientError> {
    let target = alloc::format!("{MESSAGES_PATH}/{}/{HEAD_SEGMENT}", id.to_base32());
    owner_call(key, addr, "GET", &target, Vec::new(), time, entropy)
}

/// `GET {addr}/messages/{id}/{part}/{n}` (H28), signed: chunk `index` of
/// part `part`, 1 to N.
///
/// # Errors
///
/// [`ClientError::Request`] for part 0 or a signing failure.
pub fn chunk_request(
    key: &OwnerPrivateKey,
    addr: &str,
    id: &EnvelopeId,
    part: u64,
    index: u64,
    time: u64,
    entropy: Entropy,
) -> Result<ClientRequest, ClientError> {
    if part == 0 {
        return Err(ClientError::Request(Error::OutOfRange));
    }
    let target = alloc::format!("{MESSAGES_PATH}/{}/{part}/{index}", id.to_base32());
    owner_call(key, addr, "GET", &target, Vec::new(), time, entropy)
}

/// The error code of an error response body, if it decodes as `error`.
pub fn read_error(body: &[u8]) -> Option<ErrorCode> {
    decode_error(body).ok()
}

fn expect_status(status: u16, body: &[u8], ok: impl Fn(u16) -> bool) -> Result<(), ClientError> {
    if ok(status) {
        Ok(())
    } else {
        Err(ClientError::Status {
            status,
            code: read_error(body),
        })
    }
}

/// Reads the response to [`descriptor_request`]: 200 and a descriptor
/// whose owner signatures verify, and whose fingerprint is `pin` when the
/// client has one pinned (H5). Use nothing in a descriptor before this
/// passes.
///
/// # Errors
///
/// [`ClientError::Status`], [`ClientError::Malformed`],
/// [`ClientError::Signature`] or [`ClientError::Fingerprint`].
pub fn read_descriptor(
    status: u16,
    body: &[u8],
    pin: Option<&Fingerprint>,
) -> Result<Descriptor, ClientError> {
    expect_status(status, body, |s| s == 200)?;
    let descriptor = Descriptor::decode(body).map_err(ClientError::Malformed)?;
    descriptor.verify().map_err(ClientError::Signature)?;
    if let Some(pin) = pin
        && descriptor.fingerprint().map_err(ClientError::Signature)? != *pin
    {
        return Err(ClientError::Fingerprint);
    }
    Ok(descriptor)
}

/// Reads the response to [`send_request`]: any 2xx is committed, and the
/// body is ignored (H6, "Response").
///
/// # Errors
///
/// [`ClientError::Status`] for any other status.
pub fn read_send(status: u16, body: &[u8]) -> Result<(), ClientError> {
    expect_status(status, body, |s| (200..300).contains(&s))
}

/// Reads the response to [`inbox_request`]: 200 and an `inbox`.
///
/// # Errors
///
/// [`ClientError::Status`] or [`ClientError::Malformed`].
pub fn read_inbox(status: u16, body: &[u8]) -> Result<Inbox, ClientError> {
    expect_status(status, body, |s| s == 200)?;
    Inbox::decode(body).map_err(ClientError::Malformed)
}

/// Reads the response to [`fetch_request`]: 200 and an envelope whose
/// computed id (SHA-256 of its header bytes) equals the id requested
/// (H9). Check this before opening anything; the body is then the
/// envelope to open.
///
/// # Errors
///
/// [`ClientError::Status`], [`ClientError::Malformed`] if the body does
/// not decode as an envelope, or [`ClientError::IdMismatch`].
pub fn read_fetch(status: u16, body: &[u8], id: &EnvelopeId) -> Result<(), ClientError> {
    expect_status(status, body, |s| s == 200)?;
    let envelope = Envelope::decode(body).map_err(ClientError::Malformed)?;
    let computed =
        EnvelopeId::from_header_bytes(envelope.header_bytes()).map_err(ClientError::Malformed)?;
    if computed != *id {
        return Err(ClientError::IdMismatch);
    }
    Ok(())
}

/// Reads the response to [`upload_open_request`]: 200 and an
/// `upload-state` whose bitmaps fit `header`, the header that was sent
/// (one per part, each `ceil(k / 8)` bytes, unused bits 0). Then
/// [`UploadState::missing`] names the chunks still to send, and
/// [`UploadState::is_complete`] says when to commit.
///
/// # Errors
///
/// [`ClientError::Status`] for any other status (404 when the drop takes
/// no uploads, 413, 422 and 503 as H24 says), or
/// [`ClientError::Malformed`] for a body that does not decode or does not
/// fit the header.
pub fn read_upload_state(
    status: u16,
    body: &[u8],
    header: &Header,
) -> Result<UploadState, ClientError> {
    expect_status(status, body, |s| s == 200)?;
    let state = UploadState::decode(body).map_err(ClientError::Malformed)?;
    state.check(&header.sizes).map_err(ClientError::Malformed)?;
    Ok(state)
}

/// Reads the response to [`upload_chunk_request`]: any 2xx (204, H25).
/// A 409 `conflict` means the slot holds other bytes: the message cannot
/// be completed, and the sender seals it again (H23). A 404 means the
/// upload expired: open again.
///
/// # Errors
///
/// [`ClientError::Status`] for any other status.
pub fn read_upload_chunk(status: u16, body: &[u8]) -> Result<(), ClientError> {
    expect_status(status, body, |s| (200..300).contains(&s))
}

/// Reads the response to [`upload_commit_request`]: any 2xx is committed
/// and the body is ignored (H26, as H6). A 409 `incomplete` means a chunk
/// is missing: open again to see which.
///
/// # Errors
///
/// [`ClientError::Status`] for any other status.
pub fn read_upload_commit(status: u16, body: &[u8]) -> Result<(), ClientError> {
    expect_status(status, body, |s| (200..300).contains(&s))
}

/// Reads the response to [`head_request`]: 200 and an `envelope-head`
/// whose computed id (SHA-256 of its header bytes) equals `id` (H28).
/// The head borrows `body`; open its manifest with nightside-core's
/// `open_head`.
///
/// # Errors
///
/// [`ClientError::Status`], [`ClientError::Malformed`] if the body does
/// not decode as an `envelope-head`, or [`ClientError::IdMismatch`].
pub fn read_head<'b>(
    status: u16,
    body: &'b [u8],
    id: &EnvelopeId,
) -> Result<EnvelopeHead<'b>, ClientError> {
    expect_status(status, body, |s| s == 200)?;
    let head = EnvelopeHead::decode(body).map_err(ClientError::Malformed)?;
    let computed =
        EnvelopeId::from_header_bytes(head.header_bytes()).map_err(ClientError::Malformed)?;
    if computed != *id {
        return Err(ClientError::IdMismatch);
    }
    Ok(head)
}

/// Reads the response to [`chunk_request`]: 200 and a body of exactly the
/// length `header` fixes for chunk `index` of part `part` (spec/sealing.md
/// S5), checked before the chunk is opened (S8). The body is then the
/// sealed chunk.
///
/// # Errors
///
/// [`ClientError::Status`], [`ClientError::Request`] for a part or index
/// outside the header, or [`ClientError::Malformed`] with
/// [`Error::ChunkLength`] for a body of another length.
pub fn read_chunk(
    status: u16,
    body: &[u8],
    header: &Header,
    part: u64,
    index: u64,
) -> Result<(), ClientError> {
    expect_status(status, body, |s| s == 200)?;
    let padded = part
        .checked_sub(1)
        .and_then(|p| usize::try_from(p).ok())
        .and_then(|p| header.sizes.get(p))
        .ok_or(ClientError::Request(Error::OutOfRange))?;
    let len = sealed_chunk_len(*padded, index).map_err(ClientError::Request)?;
    if body.len() != len {
        return Err(ClientError::Malformed(Error::ChunkLength));
    }
    Ok(())
}

/// Reads the response to [`ack_request`]: 204 (H10). On a 5xx the owner
/// sends the same ack again.
///
/// # Errors
///
/// [`ClientError::Status`] for any other status.
pub fn read_ack(status: u16, body: &[u8]) -> Result<(), ClientError> {
    expect_status(status, body, |s| s == 204)
}

/// `GET {addr}/receipts/{token}` (H32): the receipt token in its
/// 52-character text form in the path, no body, no authentication. Send it
/// through the address the sender used, and through Tor when the message
/// went through Tor (spec/carriers/onion.md, O4): the request ties whoever
/// asks to the message.
pub fn receipt_request(addr: &str, token: &ReceiptToken) -> ClientRequest {
    let mut target = String::from(RECEIPTS_PATH);
    target.push('/');
    target.push_str(&token.to_base32());
    ClientRequest {
        method: "GET".into(),
        url: url(addr, &target),
        headers: Vec::new(),
        body: Vec::new(),
    }
}

/// Reads the response to [`receipt_request`]: 200 and a `receipt-state`,
/// or `None` for 404, which is not an error: the drop knows nothing of the
/// receipt (never filed, expired, or a drop that keeps no receipts, H32,
/// H35). A reply in the state is not verified here: verify it with
/// nightside-core's `verify_reply`, against the owner keys of the verified
/// descriptor and the receipt id of the token, before opening it (S19).
///
/// # Errors
///
/// [`ClientError::Status`] for any other status, or
/// [`ClientError::Malformed`] for a body that does not decode strictly.
pub fn read_receipt(status: u16, body: &[u8]) -> Result<Option<ReceiptState>, ClientError> {
    if status == 404 {
        return Ok(None);
    }
    expect_status(status, body, |s| s == 200)?;
    ReceiptState::decode(body)
        .map(Some)
        .map_err(ClientError::Malformed)
}

/// `POST {addr}/replies/{receipt-id}` with a signed `reply` object as the
/// body (H33), signed as an owner request (H7). `reply` is what
/// nightside-core's `sign_reply` returned for the message's receipt id;
/// the drop takes it only while that receipt is filed, at most `C + 8,192`
/// bytes with an envelope of at most `C`.
///
/// # Errors
///
/// [`ClientError::Request`] if the reply does not encode or signing fails.
pub fn reply_request(
    key: &OwnerPrivateKey,
    addr: &str,
    receipt_id: &ReceiptId,
    reply: &ReplyObject,
    time: u64,
    entropy: Entropy,
) -> Result<ClientRequest, ClientError> {
    let body = reply.encode().map_err(ClientError::Request)?;
    let mut target = String::from(REPLIES_PATH);
    target.push('/');
    target.push_str(&receipt_id.to_base32());
    owner_call(key, addr, "POST", &target, body, time, entropy)
}

/// Reads the response to [`reply_request`]: any 2xx (204) means the reply
/// is filed, or the same bytes already were. A 404 means no receipt is
/// filed under that id (never, expired, or no receipts at this drop); a
/// 409 `conflict` that another reply is already filed (one per receipt,
/// decision 74).
///
/// # Errors
///
/// [`ClientError::Status`] for any other status.
pub fn read_reply_post(status: u16, body: &[u8]) -> Result<(), ClientError> {
    expect_status(status, body, |s| (200..300).contains(&s))
}
