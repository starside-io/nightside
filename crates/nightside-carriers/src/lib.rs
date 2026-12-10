// SPDX-License-Identifier: Apache-2.0 OR MIT
//! Carriers: the HTTP carrier, onion addresses included (reached through a
//! Tor the user runs; no Tor library here). A dns carrier is planned; no
//! relay carrier is planned.
//!
//! Only the HTTP carrier exists so far ([`http`], spec/carriers/http.md),
//! shared by the `http` and `onion` carrier kinds. Like nightside-core,
//! this crate does no I/O: no sockets, no files, no clock. Callers pass
//! bytes, strings and the time, and move the bytes themselves.
//!
//! # Features
//!
//! With no feature, the crate is the HTTP carrier's wire objects and pure
//! rules: the error codes and `error` body (H4), carrier addresses (H2),
//! `inbox` and `ack` (H8, H10), ttl and expiry (H11), and the storage
//! contract with its key layout and cursor rule (H13). It depends on
//! nightside-core with no feature, and so on nothing else.
//!
//! - `drop`: the drop side. Checking a descriptor before a drop starts
//!   (H5, H11), the checks on `POST {addr}/messages` (H6), owner request
//!   verification (H7) and the transport-free request handler. Enables
//!   nightside-core's `seal`, which verifies signatures.
//! - `client`: the client side. Building each request, signing owner
//!   requests (H7), and checking each response. Enables nightside-core's
//!   `open`, which signs.
//! - `test-util`: an in-memory store, `http::MemoryStore`, for tests. It
//!   is also compiled for this crate's own unit tests.
//!
//! The 0.5 carriers, each behind its own feature, each with no I/O (not
//! built yet):
//!
//! - `file`: the file carrier, `file` (spec/carriers/file.md).
//! - `qr`: the QR carrier, `qr` (spec/carriers/qr.md).
//! - `dns`: the DNS carrier, `dns` (spec/carriers/dns.md), over the DNS
//!   message codec of nightside-discovery.
//! - `folder`: the folder carrier, `folder` (spec/carriers/folder.md).
//!
//! Rate limiting (429), TLS and reading the request off the network are
//! the caller's.

#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

pub mod http;

#[cfg(feature = "file")]
pub mod file;

#[cfg(feature = "qr")]
pub mod qr;

#[cfg(feature = "dns")]
pub mod dns;

#[cfg(feature = "folder")]
pub mod folder;
