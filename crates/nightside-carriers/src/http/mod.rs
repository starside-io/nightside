// SPDX-License-Identifier: Apache-2.0 OR MIT
//! The HTTP carrier of spec/carriers/http.md, for carrier kinds `http`
//! and `onion`, without I/O.
//!
//! | Module | Section | Feature |
//! |---|---|---|
//! | [`error`] | H4, error codes and the `error` body | none |
//! | [`addr`] | H1, H2, H3, addresses, endpoints, routing | none |
//! | [`wire`] | H8, H10, `inbox`, `inbox-entry`, `ack` | none |
//! | [`expiry`] | H11, profiles a 0.1 drop takes, ttl, expiry | none |
//! | [`store`] | H13, storage contract, key layout, cursors | none |
//! | `check` | H5, H6, H11, the drop's checks | `drop` |
//! | `handler` | H1, H5 to H10, H15, H17 to H21, H32 to H34, the request handler | `drop` |
//! | [`form`] | H17, H18, `multipart/form-data` of the no-script paths | none |
//! | `page` | H19, H20, the HTML pages | `drop` |
//! | `upload` | H24 to H29, uploads, reading by pieces, the sweep | `drop` |
//! | `client` | H5 to H10, H24 to H28, H32, H33, requests and responses | `client` |
//!
//! A drop is a thin shell around [`HttpDrop`] (feature `drop`): it reads a
//! request, calls [`HttpDrop::start`], performs each store operation the
//! handler asks for, and writes the [`Response`]. A shell whose store is
//! synchronous calls [`HttpDrop::handle`] instead.

pub mod addr;
#[cfg(feature = "drop")]
pub mod check;
#[cfg(feature = "client")]
pub mod client;
#[cfg(feature = "drop")]
mod date;
pub mod error;
pub mod expiry;
pub mod form;
#[cfg(feature = "drop")]
pub mod handler;
#[cfg(feature = "drop")]
pub mod page;
#[cfg(any(feature = "drop", all(feature = "folder", feature = "client")))]
pub(crate) mod public;
pub mod store;
#[cfg(feature = "drop")]
pub mod upload;
pub mod wire;

pub use addr::{
    ACK_PATH, AddrError, COMMIT_SEGMENT, DESCRIPTOR_PATH, FILE_PATH, FORM_DISCOVERY_WASM_PATH,
    FORM_REPLY_WASM_PATH, FORM_SCRIPT_PATH, FORM_WASM_PATH, HEAD_SEGMENT, INBOX_PATH,
    MESSAGES_PATH, PASTE_PATH, RECEIPTS_PATH, REPLIES_PATH, REQUEST_TARGET_MAX_LEN, Route,
    UPLOADS_PATH, check_addr, descriptor_url, origin, parse_number, route,
};
#[cfg(feature = "drop")]
pub use check::{
    Accepted, AcceptedHeader, MAX_UPLOAD_CHUNKS, REPLY_OVERHEAD, StartError, check_descriptor,
    check_message, check_message_via, check_reply, check_upload_header, compact_cap,
    declared_bytes, declared_chunks, descriptor_takes_uploads, message_cap, part0_layout_ok,
    reply_body_cap,
};
#[cfg(feature = "client")]
pub use client::{
    CHUNK_CONTENT_TYPE, ClientError, ClientRequest, ack_request, chunk_request, descriptor_request,
    fetch_request, head_request, inbox_request, owner_addrs, read_ack, read_chunk, read_descriptor,
    read_error, read_fetch, read_head, read_inbox, read_receipt, read_reply_post, read_send,
    read_upload_chunk, read_upload_commit, read_upload_state, receipt_request, reply_request,
    send_caps, send_request, upload_chunk_request, upload_commit_request, upload_open_request,
};
pub use error::{ErrorCode, decode_error, encode_error};
pub use expiry::{
    HOUR, TAKEN_PROFILES, archives, commit_hour, default_ttl, expires_at, is_taken, ttl,
};
pub use form::{FORM_MEDIA_TYPE, Part, boundary, single_part};
#[cfg(feature = "drop")]
pub use handler::{
    ACK_BODY_MAX_LEN, CHUNK_MEDIA_TYPE, ConfigError, DEFAULT_RETRY_AFTER, FORM_OVERHEAD,
    FORM_SCRIPT_MEDIA_TYPE, FORM_WASM_MEDIA_TYPE, HttpDrop, Pending, Request, Response, Step,
    form_body_cap,
};
#[cfg(feature = "drop")]
pub use page::{CSP, HTML_MEDIA_TYPE};
#[cfg(any(test, feature = "test-util"))]
pub use store::MemoryStore;
pub use store::{
    Cursor, GENERATION_LEN, KEY_MAX_LEN, PutOutcome, Store, StoreError, StoreOp, StoreReply,
    StoredBody, StoredMessage, StoredUpload, UPLOAD_TTL, apply, next_cursor, upload_expires_at,
};
#[cfg(feature = "drop")]
pub use upload::{LIST_PAGE, SweepDone, SweepPending, SweepStep, sweep, sweep_sync};
pub use wire::{
    Ack, CURSOR_MAX_LEN, Inbox, InboxEntry, PAGE, UploadState, bitmap_len, decode_part_chunks,
    encode_part_chunks,
};

/// The only media type of the API (H3): every body is sent with
/// `Content-Type: application/cbor`.
pub const MEDIA_TYPE: &str = "application/cbor";
