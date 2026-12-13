// SPDX-License-Identifier: Apache-2.0 OR MIT
//! The DNS carrier's name server (spec/carriers/dns.md, N4): UDP and TCP
//! listeners for the zones of the descriptor's dns carriers, committing
//! each joined envelope through `HttpDrop::commit_envelope_sync` into the
//! drop's store.
//!
//! Every rule is in `nightside_carriers::dns::NameServer`; this module
//! only moves bytes, cuts the address a query came from to its source
//! key (spec/carriers/dns.md N12, rule 1) and gives the name server that
//! key and the time. The address itself is used to send the answer back
//! and dropped; the key lives in the name server's memory only, at most
//! 600 seconds after its last query. With `--log` it writes one line per
//! frame, the hour and the answer text, as N6 and H14 allow
//! (`2026-12-07T10:00:00Z dns more`): never a query name, a resolver
//! address or key, a tag or any part of a frame. Assemblies live in
//! memory only.
//!
//! # Resource limits
//!
//! - Assemblies: at most [`MAX_OPEN`] open, each at most the zone's cap
//!   `C` (4,096 bytes or less) of data, and at most [`MAX_DONE`] done,
//!   per zone; each lives 600 seconds. One source key opens at most
//!   `--dns-open-per-source` (8) of them per zone, over UDP and TCP
//!   together; a first frame past that gets `busy` (N12, rule 4).
//! - Answers over UDP: at most `--dns-rate` (50) per second per source
//!   key, in bursts of at most `--dns-burst` (200). A query over that is
//!   not processed, and of two in turn the first gets the question alone
//!   with TC set and the second nothing (N12, rule 3). An answer over
//!   UDP is at most 4 times its query (rule 2). At most 4,096 source keys
//!   are kept; past that, the one idle longest is forgotten.
//! - UDP: one thread, one datagram at a time, at most [`QUERY_MAX`]
//!   bytes read; anything longer is dropped unanswered.
//! - TCP: at most [`MAX_CONNECTIONS`] connections at once, one thread
//!   each; further connections are closed at once. Each read and write
//!   has a timeout of [`IO_TIMEOUT`], a connection lasts at most
//!   [`CONNECTION_DEADLINE`] and carries at most [`MAX_QUERIES`] queries
//!   of at most [`QUERY_MAX`] bytes each.
//! - Nothing panics on any input: the codec reads every byte with bounds
//!   checks, and a message that cannot be read gets FORMERR or nothing.

use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use nightside_carriers::dns::codec::{tcp_frame, tcp_length};
use nightside_carriers::dns::{
    Answer, DEFAULT_MAX_DONE, DEFAULT_MAX_OPEN, Limits, NameServer, SourceKey, Transport,
};

use crate::Failure;
use crate::log::Log;
use crate::server::Context;
use crate::time::{hour_of, rfc3339};

/// The most open assemblies per zone.
pub const MAX_OPEN: usize = DEFAULT_MAX_OPEN;
/// The most done assemblies kept per zone.
pub const MAX_DONE: usize = DEFAULT_MAX_DONE;
/// The longest query read, in bytes. A query is one question and an OPT
/// record, a few hundred bytes at most.
pub const QUERY_MAX: usize = 4_096;
/// The most TCP connections served at once.
pub const MAX_CONNECTIONS: usize = 16;
/// The most queries one TCP connection carries.
pub const MAX_QUERIES: usize = 64;
/// The timeout of every read and write on a TCP connection.
pub const IO_TIMEOUT: Duration = Duration::from_secs(10);
/// The longest a TCP connection stays open.
pub const CONNECTION_DEADLINE: Duration = Duration::from_secs(30);
/// How often the listeners look at the stop flag.
const POLL: Duration = Duration::from_millis(100);

/// What the listener threads share.
struct Shared {
    server: Mutex<NameServer>,
    context: Arc<Context>,
    connections: AtomicUsize,
    /// The start of the response rate's clock, which never goes back
    /// (the drop's own clock may be fixed for tests, and a system clock
    /// may step).
    started: Instant,
}

impl Shared {
    /// Milliseconds since the name server started.
    fn now_ms(&self) -> u64 {
        u64::try_from(self.started.elapsed().as_millis()).unwrap_or(u64::MAX)
    }

    fn server(&self) -> std::sync::MutexGuard<'_, NameServer> {
        self.server
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Forgets the source keys idle for 600 seconds.
    fn expire(&self) {
        let now_ms = self.now_ms();
        self.server().expire_sources(now_ms);
    }

    /// Answers one DNS message from `source` over `transport`; logs the
    /// frame's answer and the hour.
    fn answer(&self, msg: &[u8], source: SourceKey, transport: Transport) -> Option<Vec<u8>> {
        let context = &self.context;
        let now = context.clock.now();
        let now_ms = self.now_ms();
        let exchange = {
            let mut server = self.server();
            server.answer_from(msg, now, source, now_ms, transport, |envelope, cap| {
                let response = context.drop.commit_envelope_sync(
                    now,
                    cap,
                    envelope,
                    &mut context.store.clone(),
                );
                Answer::from_commit(response.status, response.code)
            })
        };
        if let (Some(log), Some(frame)) = (&context.log, exchange.frame) {
            log.line(&format!("{} dns {}", rfc3339(hour_of(now)), frame.text()));
        }
        exchange.reply
    }
}

/// Starts the name server on `addr`, UDP and TCP, answering from
/// `context` (its descriptor, handler, store and clock) under `limits`
/// (spec/carriers/dns.md N12), and returns its
/// threads, which end once `stop` is set. Called by `run_server` before
/// the HTTP server starts, when `--dns-listen` is given. With port 0, the
/// TCP listener takes the port the system gave the UDP socket. Writes
/// `dns listening ADDR` to `out`.
///
/// # Errors
///
/// [`Failure::Start`] if the descriptor lists no dns carrier, a zone is
/// not valid, or the name server cannot listen.
pub fn spawn(
    addr: SocketAddr,
    context: &Arc<Context>,
    limits: Limits,
    out: &Log,
    stop: &Arc<AtomicBool>,
) -> Result<Vec<JoinHandle<()>>, Failure> {
    let server = NameServer::from_descriptor(context.drop.descriptor(), MAX_OPEN, MAX_DONE)
        .map_err(|e| Failure::Start(format!("refusing to answer DNS: {e}")))?
        .with_limits(limits);
    let (udp, tcp) = bind(addr)?;
    let local = udp
        .local_addr()
        .map_err(|e| Failure::Start(format!("cannot read the DNS listen address: {e}")))?;
    udp.set_read_timeout(Some(POLL))
        .and_then(|()| tcp.set_nonblocking(true))
        .map_err(|e| Failure::Start(format!("cannot listen for DNS on {local}: {e}")))?;
    let shared = Arc::new(Shared {
        server: Mutex::new(server),
        context: Arc::clone(context),
        connections: AtomicUsize::new(0),
        started: Instant::now(),
    });
    let udp_thread = {
        let shared = Arc::clone(&shared);
        let stop = Arc::clone(stop);
        std::thread::Builder::new()
            .name("nightside-drop-dns-udp".into())
            .spawn(move || serve_udp(&udp, &shared, &stop))
            .map_err(|e| Failure::Start(format!("cannot start the DNS thread: {e}")))?
    };
    let tcp_thread = {
        let stop = Arc::clone(stop);
        std::thread::Builder::new()
            .name("nightside-drop-dns-tcp".into())
            .spawn(move || serve_tcp(&tcp, &shared, &stop))
    };
    let tcp_thread = match tcp_thread {
        Ok(t) => t,
        Err(e) => {
            stop.store(true, Ordering::Relaxed);
            let _ = udp_thread.join();
            return Err(Failure::Start(format!("cannot start the DNS thread: {e}")));
        }
    };
    out.line(&format!("dns listening {local}"));
    Ok(vec![udp_thread, tcp_thread])
}

/// A UDP socket and a TCP listener on the same address and port.
fn bind(addr: SocketAddr) -> Result<(UdpSocket, TcpListener), Failure> {
    let fail = |e: io::Error| Failure::Start(format!("cannot listen for DNS on {addr}: {e}"));
    if addr.port() != 0 {
        let udp = UdpSocket::bind(addr).map_err(fail)?;
        let tcp = TcpListener::bind(addr).map_err(fail)?;
        return Ok((udp, tcp));
    }
    let mut last = None;
    for _ in 0..16 {
        let udp = UdpSocket::bind(addr).map_err(fail)?;
        let port = udp.local_addr().map_err(fail)?.port();
        match TcpListener::bind(SocketAddr::new(addr.ip(), port)) {
            Ok(tcp) => return Ok((udp, tcp)),
            Err(e) => last = Some(e),
        }
    }
    Err(fail(
        last.unwrap_or_else(|| io::Error::other("no free port")),
    ))
}

/// Answers datagrams until `stop` is set. The sender's address is cut to
/// its source key, used to answer, and dropped.
fn serve_udp(socket: &UdpSocket, shared: &Shared, stop: &AtomicBool) {
    let mut buf = vec![0u8; QUERY_MAX + 1];
    while !stop.load(Ordering::Relaxed) {
        match socket.recv_from(&mut buf) {
            Ok((len, from)) => {
                let Some(msg) = buf.get(..len).filter(|m| m.len() <= QUERY_MAX) else {
                    continue;
                };
                let source = SourceKey::of(from.ip());
                if let Some(reply) = shared.answer(msg, source, Transport::Udp) {
                    let _ = socket.send_to(&reply, from);
                }
            }
            // No datagram for a while: forget the idle source keys.
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                ) =>
            {
                shared.expire();
            }
            // An ICMP error reported on the socket, or another passing
            // error: go on, without spinning.
            Err(_) => std::thread::sleep(Duration::from_millis(10)),
        }
    }
}

/// A connection slot, taken before the connection's thread starts and
/// given back when it ends (or when the thread cannot start).
struct Slot(Arc<Shared>);

impl Drop for Slot {
    fn drop(&mut self) {
        self.0.connections.fetch_sub(1, Ordering::Relaxed);
    }
}

/// Accepts connections until `stop` is set, each on its own thread. The
/// client's address is cut to its source key at once and dropped.
fn serve_tcp(listener: &TcpListener, shared: &Arc<Shared>, stop: &Arc<AtomicBool>) {
    while !stop.load(Ordering::Relaxed) {
        let (stream, source) = match listener.accept() {
            Ok((stream, from)) => (stream, SourceKey::of(from.ip())),
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                std::thread::sleep(POLL);
                continue;
            }
            Err(_) => {
                std::thread::sleep(Duration::from_millis(50));
                continue;
            }
        };
        let taken = shared.connections.fetch_add(1, Ordering::Relaxed);
        let slot = Slot(Arc::clone(shared));
        if taken >= MAX_CONNECTIONS {
            // Over the limit: closed unanswered, the slot given back.
            continue;
        }
        let stop = Arc::clone(stop);
        // If no thread can be started, the closure, the stream and the
        // slot are dropped: the connection is closed unanswered.
        let _ = std::thread::Builder::new()
            .name("nightside-drop-dns-conn".into())
            .spawn(move || {
                connection(stream, source, &slot.0, &stop);
                drop(slot);
            });
    }
}

/// Serves one TCP connection: length-prefixed queries, each answered in
/// turn, until the client closes, a limit is reached or `stop` is set.
fn connection(mut stream: TcpStream, source: SourceKey, shared: &Shared, stop: &AtomicBool) {
    let deadline = Instant::now() + CONNECTION_DEADLINE;
    if stream.set_nonblocking(false).is_err() || stream.set_write_timeout(Some(IO_TIMEOUT)).is_err()
    {
        return;
    }
    let mut msg = vec![0u8; QUERY_MAX];
    for _ in 0..MAX_QUERIES {
        if stop.load(Ordering::Relaxed) {
            return;
        }
        let mut prefix = [0u8; 2];
        if read_full(&mut stream, &mut prefix, deadline).is_err() {
            return;
        }
        let len = tcp_length(prefix);
        let Some(body) = msg.get_mut(..len).filter(|_| len >= 12) else {
            return;
        };
        if read_full(&mut stream, body, deadline).is_err() {
            return;
        }
        let Some(reply) = shared.answer(body, source, Transport::Tcp) else {
            return;
        };
        let Ok(framed) = tcp_frame(&reply) else {
            return;
        };
        if stream
            .write_all(&framed)
            .and_then(|()| stream.flush())
            .is_err()
        {
            return;
        }
    }
}

/// Fills `buf` before `deadline`, each read waiting at most
/// [`IO_TIMEOUT`].
fn read_full(stream: &mut TcpStream, buf: &mut [u8], deadline: Instant) -> io::Result<()> {
    let mut filled = 0;
    while filled < buf.len() {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(io::ErrorKind::TimedOut.into());
        }
        stream.set_read_timeout(Some(left.min(IO_TIMEOUT)))?;
        let Some(rest) = buf.get_mut(filled..) else {
            return Err(io::ErrorKind::InvalidInput.into());
        };
        match stream.read(rest) {
            Ok(0) => return Err(io::ErrorKind::UnexpectedEof.into()),
            Ok(n) => filled += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    Ok(())
}
