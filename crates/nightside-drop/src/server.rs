// SPDX-License-Identifier: Apache-2.0 OR MIT
//! The HTTP/1.1 shell around the carriers crate's request handler: one
//! request per connection, read with caps and timeouts, handed to
//! [`HttpDrop::handle`] with the folder store, and the [`Response`]
//! written back unchanged.
//!
//! # What this module does and does not do
//!
//! - Reads the request line and header fields, at most [`HEAD_MAX`]
//!   bytes, CRLF only, no obsolete line folding. Request targets in
//!   origin form only (starting with `/`).
//! - Reads a body framed by `Content-Length` or `Transfer-Encoding:
//!   chunked`, and never more than the handler's
//!   [`HttpDrop::body_limit`] plus one byte. A `Content-Length` over the
//!   limit is passed to the handler with an empty body, unread (H6 step
//!   3).
//! - Answers `Expect: 100-continue` before reading a body it will read.
//! - Writes the handler's status, header fields in order and body,
//!   adding only `Content-Length` (not on 204, 304 or HEAD) and
//!   `Connection: close`. Each connection carries one request.
//! - Never looks at the client address: the accepted address is dropped
//!   at once and appears in no log.
//! - Rate limiting (429) is not implemented.
//!
//! # Resource limits
//!
//! At most [`MAX_CONNECTIONS`] connections are served at once, one thread
//! each; further connections wait in the kernel's accept queue. Every
//! read and write has a timeout of [`IO_TIMEOUT`], and a whole request
//! must arrive within [`REQUEST_DEADLINE`], so a slow client holds its
//! own thread only, and only for a bounded time.

use std::io::{self, Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use nightside_carriers::http::addr::split_target;
use nightside_carriers::http::{
    ErrorCode, GENERATION_LEN, HttpDrop, MEDIA_TYPE, Request, Response, Route, encode_error,
    origin, route,
};
use nightside_core::owner_request::addr_path;

use crate::log::Log;
use crate::store::FolderStore;
use crate::time::{Clock, http_date};

/// The most bytes of a request line and header fields together. Room for
/// an `Authorization` field of 7,168 characters (H7), a 512-byte target
/// and ordinary fields.
pub const HEAD_MAX: usize = 16_384;

/// The most connections served at once.
pub const MAX_CONNECTIONS: usize = 64;

/// The timeout of every read and write on a connection.
pub const IO_TIMEOUT: Duration = Duration::from_secs(10);

/// The time a whole request (head and body) may take to arrive.
pub const REQUEST_DEADLINE: Duration = Duration::from_secs(60);

/// Once the server stops accepting, how long requests in flight have to
/// finish before [`serve`] returns anyway.
pub const DRAIN: Duration = Duration::from_secs(5);

/// The longest chunk size line or trailer field of a chunked body.
const CHUNK_LINE_MAX: usize = 1_024;

/// After the response, at most this long and this many bytes are read
/// and dropped before closing, so that a client still sending a refused
/// body reads the response rather than a reset.
const LINGER: Duration = Duration::from_secs(2);
const LINGER_MAX: u64 = 1 << 20;

/// Everything a connection needs, shared by every connection thread.
pub struct Context {
    /// The request handler and its verified descriptor.
    pub drop: HttpDrop,
    /// The store.
    pub store: FolderStore,
    /// The clock.
    pub clock: Clock,
    /// Where `--log` lines go, if logging is on.
    pub log: Option<Log>,
    /// The path of each address of `drop.addrs()`, in the same order.
    paths: Vec<String>,
}

impl Context {
    /// A context for `drop` and `store`.
    pub fn new(drop: HttpDrop, store: FolderStore, clock: Clock, log: Option<Log>) -> Self {
        let paths = drop
            .addrs()
            .iter()
            .map(|a| addr_path(a).unwrap_or_default().to_owned())
            .collect();
        Self {
            drop,
            store,
            clock,
            log,
            paths,
        }
    }

    /// The H14 endpoint name of a request target, for the log.
    fn endpoint(&self, target: &str) -> &'static str {
        let (path, _) = split_target(target);
        match route(&self.paths, path) {
            Some((Route::Descriptor, _)) => "descriptor",
            Some((Route::Messages, _)) => "messages",
            Some((Route::Message(_), _)) => "message",
            Some((Route::Inbox, _)) => "inbox",
            Some((Route::Ack, _)) => "ack",
            Some((Route::Paste, _)) => "paste",
            Some((Route::File, _)) => "file",
            Some((
                Route::FormScript
                | Route::FormWasm
                | Route::FormReplyWasm
                | Route::FormDiscoveryWasm,
                _,
            )) => "form",
            Some((Route::Uploads, _)) => "uploads",
            Some((Route::UploadChunk { .. }, _)) => "chunk",
            Some((Route::UploadCommit(_), _)) => "commit",
            Some((Route::MessageHead(_), _)) => "head",
            Some((Route::MessageChunk { .. }, _)) => "part",
            Some((Route::Receipt(_), _)) => "receipts",
            Some((Route::Reply(_), _)) => "replies",
            None => "unknown",
        }
    }

    /// The carrier address a request came through, from its `Host` field:
    /// the address whose authority is that host and whose path starts the
    /// request path, the longest such path winning. `None` when no
    /// address matches; the handler then caps the body with the smallest
    /// carrier `max` (H6 step 3).
    fn via<'a>(&'a self, host: Option<&str>, target: &str) -> Option<&'a str> {
        let host = host?;
        let (path, _) = split_target(target);
        self.drop
            .addrs()
            .iter()
            .zip(&self.paths)
            .filter(|(addr, base)| {
                let authority = origin(addr)
                    .and_then(|o| o.split_once("://"))
                    .map(|(_, a)| a);
                authority.is_some_and(|a| a.eq_ignore_ascii_case(host))
                    && path.starts_with(base.as_str())
            })
            .max_by_key(|(_, base)| base.len())
            .map(|(addr, _)| addr.as_str())
    }
}

/// A counting gate for connection threads.
struct Slots {
    count: Mutex<usize>,
    freed: Condvar,
}

impl Slots {
    fn acquire(self: &Arc<Self>) -> Slot {
        let mut count = self
            .count
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        while *count >= MAX_CONNECTIONS {
            count = self
                .freed
                .wait(count)
                .unwrap_or_else(std::sync::PoisonError::into_inner);
        }
        *count += 1;
        Slot(Arc::clone(self))
    }
}

/// One connection's place; released on drop.
struct Slot(Arc<Slots>);

impl Drop for Slot {
    fn drop(&mut self) {
        let mut count = self
            .0
            .count
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *count = count.saturating_sub(1);
        self.0.freed.notify_one();
    }
}

/// Accepts connections on `listener` and serves each on its own thread
/// until `stop` is set (and one more connection arrives to wake the
/// loop), then waits up to [`DRAIN`] for the connections in flight. An
/// accept error is not fatal: the loop waits briefly and goes on, so
/// running out of file descriptors does not stop the drop.
pub fn serve(listener: &TcpListener, context: &Arc<Context>, stop: &AtomicBool) {
    let slots = Arc::new(Slots {
        count: Mutex::new(0),
        freed: Condvar::new(),
    });
    while !stop.load(Ordering::Relaxed) {
        let slot = slots.acquire();
        // The client address is dropped here and never read.
        let stream = match listener.accept() {
            Ok((stream, _)) => stream,
            Err(_) => {
                drop(slot);
                std::thread::sleep(Duration::from_millis(50));
                continue;
            }
        };
        if stop.load(Ordering::Relaxed) {
            break;
        }
        let context = Arc::clone(context);
        let spawned = std::thread::Builder::new()
            .name("nightside-drop-conn".into())
            .spawn(move || {
                let _slot = slot;
                connection(stream, &context);
            });
        // If no thread can be started, the stream and the slot are
        // dropped with the closure: the connection is closed unanswered.
        let _ = spawned;
    }
    let deadline = Instant::now() + DRAIN;
    let mut count = slots
        .count
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    while *count > 0 {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            break;
        }
        count = slots
            .freed
            .wait_timeout(count, left)
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .0;
    }
}

/// A request as read off the connection, before the handler.
struct Head {
    method: String,
    target: String,
    authorization: Vec<String>,
    content_type: Vec<String>,
    content_length: Option<u64>,
    chunked: bool,
    expect_continue: bool,
    host: Option<String>,
}

/// Why a request could not be read.
enum ReadFailure {
    /// Answer with this response, then close.
    Respond(Response),
    /// Close without a response: the client is gone, too slow, or sent
    /// a body that ended early.
    Close,
}

/// The connection's stream and what has been read past the head.
struct Conn {
    stream: TcpStream,
    buf: Vec<u8>,
    deadline: Instant,
}

impl Conn {
    /// Reads more bytes into `buf`. `Ok(false)` at end of stream.
    fn fill(&mut self) -> io::Result<bool> {
        if Instant::now() > self.deadline {
            return Err(io::ErrorKind::TimedOut.into());
        }
        let mut chunk = [0u8; 8_192];
        let n = self.stream.read(&mut chunk)?;
        let Some(read) = chunk.get(..n) else {
            return Ok(false);
        };
        self.buf.extend_from_slice(read);
        Ok(n > 0)
    }

    /// Takes exactly `n` bytes, reading as needed.
    fn take(&mut self, n: usize) -> Result<Vec<u8>, ReadFailure> {
        while self.buf.len() < n {
            match self.fill() {
                Ok(true) => {}
                _ => return Err(ReadFailure::Close),
            }
        }
        let rest = self.buf.split_off(n);
        Ok(std::mem::replace(&mut self.buf, rest))
    }

    /// Takes one CRLF-terminated line of at most `max` bytes, without the
    /// CRLF.
    fn line(&mut self, max: usize) -> Result<Vec<u8>, ReadFailure> {
        loop {
            if let Some(end) = find(&self.buf, b"\r\n") {
                let line = self.take(end + 2)?;
                return Ok(line.get(..end).map(<[u8]>::to_vec).unwrap_or_default());
            }
            if self.buf.len() > max {
                return Err(ReadFailure::Close);
            }
            match self.fill() {
                Ok(true) => {}
                _ => return Err(ReadFailure::Close),
            }
        }
    }
}

fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

/// RFC 9110 `tchar`.
fn is_tchar(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b)
}

/// The fields every response this module builds itself carries (H15),
/// as the handler's own responses do.
fn base_headers(now: u64) -> Vec<(String, String)> {
    [
        ("Date", http_date(now)),
        ("Cache-Control", "no-store".to_owned()),
        ("Access-Control-Allow-Origin", "*".to_owned()),
        (
            "Access-Control-Expose-Headers",
            "Date, Retry-After".to_owned(),
        ),
        ("X-Content-Type-Options", "nosniff".to_owned()),
    ]
    .into_iter()
    .map(|(n, v)| (n.to_owned(), v))
    .collect()
}

/// 400 `malformed` (H4), for a request that is not well-formed HTTP.
fn malformed(now: u64) -> Response {
    let mut headers = base_headers(now);
    headers.push(("Content-Type".to_owned(), MEDIA_TYPE.to_owned()));
    Response {
        status: 400,
        headers,
        body: encode_error(ErrorCode::Malformed),
        code: Some(ErrorCode::Malformed),
    }
}

/// A response with no body, for a transport limit: 431 for a head over
/// [`HEAD_MAX`], 501 for a transfer coding other than chunked.
fn bare(now: u64, status: u16) -> Response {
    Response {
        status,
        headers: base_headers(now),
        body: Vec::new(),
        code: None,
    }
}

/// Reads and parses the request line and header fields.
fn read_head(conn: &mut Conn, now: u64) -> Result<Head, ReadFailure> {
    let end = loop {
        if let Some(end) = find(&conn.buf, b"\r\n\r\n") {
            break end;
        }
        if conn.buf.len() > HEAD_MAX {
            return Err(ReadFailure::Respond(bare(now, 431)));
        }
        match conn.fill() {
            Ok(true) => {}
            _ => return Err(ReadFailure::Close),
        }
    };
    if end + 4 > HEAD_MAX {
        return Err(ReadFailure::Respond(bare(now, 431)));
    }
    let head = conn.take(end + 4)?;
    let text = head
        .get(..end)
        .and_then(|h| std::str::from_utf8(h).ok())
        .ok_or(ReadFailure::Respond(malformed(now)))?;
    parse_head(text).ok_or(ReadFailure::Respond(malformed(now)))
}

/// Parses the head without its final CRLF CRLF. `None` for anything that
/// is not a well-formed HTTP/1.0 or 1.1 request in origin form.
fn parse_head(text: &str) -> Option<Head> {
    // Only printable ASCII, space and tab between the CRLFs: no bare CR
    // or LF, no control bytes, no obs-text.
    if text
        .bytes()
        .any(|b| !(b == b'\r' || b == b'\n' || b == b'\t' || (0x20..0x7f).contains(&b)))
    {
        return None;
    }
    let mut lines = text.split("\r\n");
    let request_line = lines.next()?;
    let mut parts = request_line.split(' ');
    let (method, target, version) = (parts.next()?, parts.next()?, parts.next()?);
    if parts.next().is_some()
        || method.is_empty()
        || !method.bytes().all(is_tchar)
        || !target.starts_with('/')
        || !target.bytes().all(|b| (0x21..0x7f).contains(&b))
        || !matches!(version, "HTTP/1.1" | "HTTP/1.0")
    {
        return None;
    }
    let mut head = Head {
        method: method.to_owned(),
        target: target.to_owned(),
        authorization: Vec::new(),
        content_type: Vec::new(),
        content_length: None,
        chunked: false,
        expect_continue: false,
        host: None,
    };
    let mut transfer_encoding: Vec<&str> = Vec::new();
    let mut hosts = 0;
    for line in lines {
        if line.contains(['\r', '\n']) || line.starts_with([' ', '\t']) {
            return None;
        }
        let (name, value) = line.split_once(':')?;
        if name.is_empty() || !name.bytes().all(is_tchar) {
            return None;
        }
        let value = value.trim_matches([' ', '\t']);
        match name.to_ascii_lowercase().as_str() {
            "authorization" => head.authorization.push(value.to_owned()),
            "content-type" => head.content_type.push(value.to_owned()),
            "content-length" => {
                if value.is_empty() || !value.bytes().all(|b| b.is_ascii_digit()) {
                    return None;
                }
                let n: u64 = value.parse().ok()?;
                if head.content_length.is_some_and(|m| m != n) {
                    return None;
                }
                head.content_length = Some(n);
            }
            "transfer-encoding" => transfer_encoding.push(value),
            "host" => {
                hosts += 1;
                head.host = Some(value.to_owned());
            }
            "expect" => head.expect_continue = value.eq_ignore_ascii_case("100-continue"),
            _ => {}
        }
    }
    if hosts > 1 || (hosts == 0 && version == "HTTP/1.1") {
        return None;
    }
    if !transfer_encoding.is_empty() {
        // RFC 9112, 6.1: both framings at once is an error, not a choice.
        if head.content_length.is_some() {
            return None;
        }
        head.chunked = true;
        if transfer_encoding.len() != 1
            || !transfer_encoding
                .first()
                .is_some_and(|v| v.eq_ignore_ascii_case("chunked"))
        {
            // Signalled by an empty method, answered 501 by the caller.
            head.method.clear();
        }
    }
    Some(head)
}

/// Reads a chunked body, stopping once it holds more than `limit` bytes.
/// Returns at most `limit + 1` bytes.
fn read_chunked(conn: &mut Conn, limit: u64) -> Result<Vec<u8>, ReadFailure> {
    let cap = usize::try_from(limit.saturating_add(1)).unwrap_or(usize::MAX);
    let mut body = Vec::new();
    loop {
        let line = conn.line(CHUNK_LINE_MAX)?;
        let line = std::str::from_utf8(&line).map_err(|_| ReadFailure::Close)?;
        let size_text = line
            .split(';')
            .next()
            .unwrap_or_default()
            .trim_matches([' ', '\t']);
        if size_text.is_empty() || size_text.len() > 16 {
            return Err(ReadFailure::Close);
        }
        let size = u64::from_str_radix(size_text, 16).map_err(|_| ReadFailure::Close)?;
        if size == 0 {
            // Trailer fields, then the empty line.
            let mut trailers = 0usize;
            loop {
                let line = conn.line(CHUNK_LINE_MAX)?;
                if line.is_empty() {
                    return Ok(body);
                }
                trailers += line.len();
                if trailers > HEAD_MAX {
                    return Err(ReadFailure::Close);
                }
            }
        }
        let room = cap.saturating_sub(body.len());
        let wanted = usize::try_from(size).unwrap_or(usize::MAX);
        if wanted >= room {
            // Over the limit: keep one byte more than it and stop.
            let part = conn.take(room)?;
            body.extend_from_slice(&part);
            return Ok(body);
        }
        let data = conn.take(wanted)?;
        body.extend_from_slice(&data);
        if conn.take(2)? != b"\r\n" {
            return Err(ReadFailure::Close);
        }
    }
}

/// Serves one connection: one request, one response.
fn connection(stream: TcpStream, context: &Context) {
    let _ = stream.set_read_timeout(Some(IO_TIMEOUT));
    let _ = stream.set_write_timeout(Some(IO_TIMEOUT));
    let _ = stream.set_nodelay(true);
    let mut conn = Conn {
        stream,
        buf: Vec::new(),
        deadline: Instant::now() + REQUEST_DEADLINE,
    };
    let (endpoint, head_request, response) = match exchange(&mut conn, context) {
        Ok(answer) => answer,
        Err(ReadFailure::Close) => return,
        Err(ReadFailure::Respond(response)) => ("http", false, response),
    };
    let written = write_response(&mut conn.stream, &response, head_request);
    if let Some(log) = &context.log {
        log.request(
            context.clock.now(),
            endpoint,
            response.status,
            response.code,
        );
    }
    if written.is_ok() {
        linger(&mut conn.stream);
    }
}

/// Reads the request and runs the handler. Returns the endpoint name,
/// whether the method was HEAD, and the response.
fn exchange(
    conn: &mut Conn,
    context: &Context,
) -> Result<(&'static str, bool, Response), ReadFailure> {
    let now = context.clock.now();
    let head = read_head(conn, now)?;
    if head.method.is_empty() {
        return Err(ReadFailure::Respond(bare(now, 501)));
    }
    let via = context.via(head.host.as_deref(), &head.target);
    let limit = context.drop.body_limit(&head.method, &head.target, via);
    let mut content_length = head.content_length;
    let body = if head.chunked {
        content_length = None;
        if head.expect_continue {
            send_continue(conn)?;
        }
        read_chunked(conn, limit)?
    } else {
        match head.content_length {
            // Over the limit: unread, and the handler answers without it.
            Some(n) if n > limit => Vec::new(),
            Some(0) | None => Vec::new(),
            Some(n) => {
                let n = usize::try_from(n).map_err(|_| ReadFailure::Close)?;
                if head.expect_continue && conn.buf.len() < n {
                    send_continue(conn)?;
                }
                conn.take(n)?
            }
        }
    };
    let authorization: Vec<&str> = head.authorization.iter().map(String::as_str).collect();
    let content_type: Vec<&str> = head.content_type.iter().map(String::as_str).collect();
    // The generation of an upload this request may open (H29): fresh OS
    // randomness for every request, as the clock is read for every one.
    let mut random = [0u8; GENERATION_LEN];
    if getrandom::fill(&mut random).is_err() {
        return Ok((context.endpoint(&head.target), false, bare(now, 500)));
    }
    let request = Request {
        method: &head.method,
        target: &head.target,
        authorization: &authorization,
        content_type: &content_type,
        content_length,
        body: &body,
        via,
        now: context.clock.now(),
        random,
    };
    let mut store = context.store.clone();
    let response = context.drop.handle(&request, &mut store);
    Ok((
        context.endpoint(&head.target),
        head.method == "HEAD",
        response,
    ))
}

fn send_continue(conn: &mut Conn) -> Result<(), ReadFailure> {
    conn.stream
        .write_all(b"HTTP/1.1 100 Continue\r\n\r\n")
        .map_err(|_| ReadFailure::Close)
}

fn reason(status: u16) -> &'static str {
    match status {
        200 => "OK",
        204 => "No Content",
        304 => "Not Modified",
        409 => "Conflict",
        400 => "Bad Request",
        401 => "Unauthorized",
        404 => "Not Found",
        405 => "Method Not Allowed",
        413 => "Content Too Large",
        414 => "URI Too Long",
        415 => "Unsupported Media Type",
        422 => "Unprocessable Content",
        429 => "Too Many Requests",
        431 => "Request Header Fields Too Large",
        500 => "Internal Server Error",
        501 => "Not Implemented",
        503 => "Service Unavailable",
        _ => "",
    }
}

/// Writes the response: the handler's header fields unchanged and in
/// order, then the framing fields this module owns.
fn write_response(stream: &mut TcpStream, response: &Response, head: bool) -> io::Result<()> {
    let mut out = Vec::with_capacity(512 + response.body.len());
    out.extend_from_slice(
        format!(
            "HTTP/1.1 {} {}\r\n",
            response.status,
            reason(response.status)
        )
        .as_bytes(),
    );
    for (name, value) in &response.headers {
        // The handler's fields are fixed strings and numbers; a field
        // that could break the framing is dropped rather than written.
        if name.bytes().all(is_tchar) && !value.bytes().any(|b| b == b'\r' || b == b'\n') {
            out.extend_from_slice(format!("{name}: {value}\r\n").as_bytes());
        }
    }
    let no_body = head || matches!(response.status, 100..=199 | 204 | 304);
    if !head && !matches!(response.status, 100..=199 | 204 | 304) {
        out.extend_from_slice(format!("Content-Length: {}\r\n", response.body.len()).as_bytes());
    }
    out.extend_from_slice(b"Connection: close\r\n\r\n");
    if !no_body {
        out.extend_from_slice(&response.body);
    }
    stream.write_all(&out)?;
    stream.flush()
}

/// Half-closes, then reads and drops what the client still sends, for a
/// bounded time, before the socket is closed.
fn linger(stream: &mut TcpStream) {
    let _ = stream.shutdown(Shutdown::Write);
    let _ = stream.set_read_timeout(Some(LINGER));
    let _ = io::copy(&mut stream.take(LINGER_MAX), &mut io::sink());
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_heads() {
        let h = parse_head(
            "POST /v1/messages HTTP/1.1\r\nHost: a\r\nContent-Type: application/cbor\r\nContent-Length: 12\r\nAuthorization:  x  \r\nauthorization: y",
        )
        .unwrap();
        assert_eq!(
            (h.method.as_str(), h.target.as_str()),
            ("POST", "/v1/messages")
        );
        assert_eq!(h.content_type, ["application/cbor"]);
        assert_eq!(h.authorization, ["x", "y"]);
        assert_eq!(h.content_length, Some(12));
        assert_eq!(h.host.as_deref(), Some("a"));
        let h = parse_head("GET / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked").unwrap();
        assert!(h.chunked && h.content_length.is_none());
        let h = parse_head("GET / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: gzip").unwrap();
        assert!(h.method.is_empty());
        assert!(parse_head("GET / HTTP/1.0").is_some());
        for bad in [
            "GET / HTTP/1.1",
            "GET / HTTP/1.1\r\nHost: a\r\nHost: b",
            "GET http://a/ HTTP/1.1\r\nHost: a",
            "GET * HTTP/1.1\r\nHost: a",
            "GET / HTTP/2.0\r\nHost: a",
            "GET  / HTTP/1.1\r\nHost: a",
            "GET / HTTP/1.1\r\nHost: a\r\n folded",
            "GET / HTTP/1.1\r\nHost : a",
            "GET / HTTP/1.1\r\nHost: a\r\nContent-Length: 1\r\nContent-Length: 2",
            "GET / HTTP/1.1\r\nHost: a\r\nContent-Length: -1",
            "GET / HTTP/1.1\r\nHost: a\r\nContent-Length: 99999999999999999999999",
            "GET / HTTP/1.1\r\nHost: a\r\nContent-Length: 1\r\nTransfer-Encoding: chunked",
            "GET / HTTP/1.1\r\nHost: a\nX: b",
            "GET / HTTP/1.1\r\nHost: \u{e9}",
        ] {
            assert!(parse_head(bad).is_none(), "{bad:?}");
        }
    }
}
