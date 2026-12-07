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
//! | `handler` | H1, H5 to H10, H15, the request handler | `drop` |
//! | `client` | H5 to H10, requests and responses | `client` |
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
#[cfg(feature = "drop")]
pub mod handler;
pub mod store;
pub mod wire;

pub use addr::{
    ACK_PATH, AddrError, DESCRIPTOR_PATH, INBOX_PATH, MESSAGES_PATH, REQUEST_TARGET_MAX_LEN, Route,
    check_addr, descriptor_url, origin, route,
};
#[cfg(feature = "drop")]
pub use check::{
    Accepted, StartError, check_descriptor, check_message, check_message_via, compact_cap,
};
#[cfg(feature = "client")]
pub use client::{
    ClientError, ClientRequest, ack_request, descriptor_request, fetch_request, inbox_request,
    owner_addrs, read_ack, read_descriptor, read_error, read_fetch, read_inbox, read_send,
    send_request,
};
pub use error::{ErrorCode, decode_error, encode_error};
pub use expiry::{
    HOUR, TAKEN_PROFILES, archives, commit_hour, default_ttl, expires_at, is_taken, ttl,
};
#[cfg(feature = "drop")]
pub use handler::{
    ACK_BODY_MAX_LEN, DEFAULT_RETRY_AFTER, HttpDrop, Pending, Request, Response, Step,
};
#[cfg(any(test, feature = "test-util"))]
pub use store::MemoryStore;
pub use store::{
    Cursor, KEY_MAX_LEN, PutOutcome, Store, StoreError, StoreOp, StoreReply, StoredMessage, apply,
    next_cursor,
};
pub use wire::{Ack, CURSOR_MAX_LEN, Inbox, InboxEntry, PAGE};

/// The only media type of the API (H3): every body is sent with
/// `Content-Type: application/cbor`.
pub const MEDIA_TYPE: &str = "application/cbor";
