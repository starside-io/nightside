// SPDX-License-Identifier: Apache-2.0 OR MIT
//! The DNS carrier's name server (spec/carriers/dns.md, N4): UDP and TCP
//! listeners for the zone of the descriptor's dns carrier, committing each
//! joined envelope through `HttpDrop::commit_envelope_sync` into the
//! drop's store. Not built yet.

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::thread::JoinHandle;

use crate::Failure;
use crate::log::Log;
use crate::server::Context;

/// Starts the name server on `addr`, UDP and TCP, answering from
/// `context` (its descriptor, handler, store and clock), and returns its
/// threads, which end once `stop` is set. Called by `run_server` before
/// the HTTP server starts, when `--dns-listen` is given.
///
/// # Errors
///
/// [`Failure::Start`] if the name server cannot start.
pub fn spawn(
    addr: SocketAddr,
    context: &Arc<Context>,
    out: &Log,
    stop: &Arc<AtomicBool>,
) -> Result<Vec<JoinHandle<()>>, Failure> {
    let _ = (context, out, stop);
    Err(Failure::Start(format!(
        "cannot listen for DNS on {addr}: the DNS carrier is not built yet"
    )))
}
