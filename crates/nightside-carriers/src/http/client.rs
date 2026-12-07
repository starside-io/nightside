// SPDX-License-Identifier: Apache-2.0 OR MIT
//! The client side of the HTTP carrier (spec/carriers/http.md), without
//! I/O: one function builds each request ([`ClientRequest`]: method, URL,
//! headers, body) and one reads each response, so a caller only moves
//! bytes over a socket.
//!
//! The owner calls are signed here (H7): each takes the owner private
//! key, the owner's clock and one [`Entropy`].

use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::fmt;

use nightside_core::{
    CarrierKind, Descriptor, Entropy, Envelope, EnvelopeId, Error, Fingerprint, OwnerPrivateKey,
    RequestParts, base32, body_hash, owner_request, sign_owner_request,
};

use super::MEDIA_TYPE;
use super::addr::{ACK_PATH, INBOX_PATH, MESSAGES_PATH, check_addr, descriptor_url};
use super::error::{ErrorCode, decode_error};
use super::wire::{Ack, CURSOR_MAX_LEN, Inbox};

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

/// Reads the response to [`ack_request`]: 204 (H10). On a 5xx the owner
/// sends the same ack again.
///
/// # Errors
///
/// [`ClientError::Status`] for any other status.
pub fn read_ack(status: u16, body: &[u8]) -> Result<(), ClientError> {
    expect_status(status, body, |s| s == 204)
}
