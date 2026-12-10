// SPDX-License-Identifier: Apache-2.0 OR MIT
//! A DNS over HTTPS server for the end-to-end tests, on 127.0.0.1 with an
//! OS-assigned port, in plain HTTP (the client reaches it with the
//! test-only `--insecure-plain-http-loopback`, or through the fake Tor as
//! an onion address). It answers `POST /dns-query` with an RFC 8484 wire
//! format response, built for the question of each query from the
//! records set with [`DohServer::answer`] (in the layout of the discovery
//! vectors: question echoed, the TXT owner a pointer to it, an OPT
//! record), or with fixed bytes such as a file of
//! test-vectors/v1/discovery/doh. Every other request is forwarded to the
//! port it was started with (the drop), so one listener can stand for a
//! whole host behind the fake Tor, or answered 404 when its path starts
//! with a prefix set by [`DohServer::not_found`]. It counts every
//! connection and records every query.

#![allow(dead_code)]

use std::io::{Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

/// What the server answers to a query.
#[derive(Clone, Debug)]
pub enum Answer {
    /// NOERROR with these TXT records, each as its strings; AD as given.
    Records(Vec<Vec<Vec<u8>>>, bool),
    /// These bytes as the DNS message, whatever the question.
    Fixed(Vec<u8>),
    /// This HTTP status and no body.
    Status(u16),
}

/// One query the server took: the method, the content type and the body.
#[derive(Clone, Debug)]
pub struct Query {
    pub method: String,
    pub content_type: String,
    pub body: Vec<u8>,
}

struct Shared {
    answer: Mutex<Answer>,
    queries: Mutex<Vec<Query>>,
    connections: AtomicUsize,
    not_found: Mutex<Option<String>>,
    forward: Mutex<Option<u16>>,
    stop: AtomicBool,
}

pub struct DohServer {
    pub port: u16,
    shared: Arc<Shared>,
}

impl DohServer {
    /// Starts the server; `forward` is the port other requests go to.
    pub fn start(forward: Option<u16>) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let shared = Arc::new(Shared {
            answer: Mutex::new(Answer::Records(Vec::new(), false)),
            queries: Mutex::new(Vec::new()),
            connections: AtomicUsize::new(0),
            not_found: Mutex::new(None),
            forward: Mutex::new(forward),
            stop: AtomicBool::new(false),
        });
        {
            let shared = Arc::clone(&shared);
            std::thread::spawn(move || {
                for stream in listener.incoming() {
                    if shared.stop.load(Ordering::Relaxed) {
                        break;
                    }
                    let Ok(stream) = stream else { continue };
                    shared.connections.fetch_add(1, Ordering::Relaxed);
                    let shared = Arc::clone(&shared);
                    std::thread::spawn(move || {
                        let _ = serve(stream, &shared);
                    });
                }
            });
        }
        Self { port, shared }
    }

    /// The `--doh` URL of this server on loopback.
    pub fn url(&self) -> String {
        format!("https://127.0.0.1:{}/dns-query", self.port)
    }

    /// Forwards requests that are not queries to `port` from now on.
    pub fn forward_to(&self, port: u16) {
        *self.shared.forward.lock().unwrap() = Some(port);
    }

    pub fn answer(&self, answer: Answer) {
        *self.shared.answer.lock().unwrap() = answer;
    }

    /// Answers 404, with no body, to every request whose path starts
    /// with `prefix` (a 0.3 drop that knows nothing of receipts).
    pub fn not_found(&self, prefix: &str) {
        *self.shared.not_found.lock().unwrap() = Some(prefix.to_owned());
    }

    pub fn queries(&self) -> Vec<Query> {
        self.shared.queries.lock().unwrap().clone()
    }

    /// Every connection accepted so far.
    pub fn connections(&self) -> usize {
        self.shared.connections.load(Ordering::Relaxed)
    }
}

impl Drop for DohServer {
    fn drop(&mut self) {
        self.shared.stop.store(true, Ordering::Relaxed);
        let _ = TcpStream::connect(("127.0.0.1", self.port));
    }
}

/// The DNS wire name of `name`.
pub fn name_bytes(name: &str) -> Vec<u8> {
    let mut out = Vec::new();
    for label in name.split('.') {
        out.push(label.len() as u8);
        out.extend(label.as_bytes());
    }
    out.push(0);
    out
}

/// A response to `query` (its question echoed) with `records` as TXT
/// records owned by the question name (a pointer to offset 12), TTL 300,
/// and an OPT record, as the discovery vectors lay it out.
pub fn response(query: &[u8], records: &[Vec<Vec<u8>>], ad: bool) -> Vec<u8> {
    // The question: the name's labels from offset 12, then type and class.
    let mut end = 12;
    while query[end] != 0 {
        end += 1 + usize::from(query[end]);
    }
    let question = &query[12..end + 5];
    let flags: u16 = 0x8180 | if ad { 0x0020 } else { 0 };
    let mut m = Vec::new();
    for v in [0u16, flags, 1, records.len() as u16, 0, 1] {
        m.extend(v.to_be_bytes());
    }
    m.extend(question);
    for record in records {
        let mut rdata = Vec::new();
        for s in record {
            rdata.push(s.len() as u8);
            rdata.extend(s);
        }
        m.extend([0xc0, 12]);
        m.extend(16u16.to_be_bytes());
        m.extend(1u16.to_be_bytes());
        m.extend(300u32.to_be_bytes());
        m.extend((rdata.len() as u16).to_be_bytes());
        m.extend(rdata);
    }
    m.extend([0, 0, 41, 0x04, 0xd0, 0, 0, 0x80, 0, 0, 0]);
    m
}

/// One record whose text is split into strings of at most 255 bytes.
pub fn record(text: &str) -> Vec<Vec<u8>> {
    text.as_bytes().chunks(255).map(<[u8]>::to_vec).collect()
}

fn serve(mut s: TcpStream, shared: &Shared) -> std::io::Result<()> {
    let mut buf = Vec::new();
    let mut byte = [0u8; 1];
    while !buf.ends_with(b"\r\n\r\n") {
        if s.read(&mut byte)? == 0 {
            return Ok(());
        }
        buf.push(byte[0]);
    }
    let head = String::from_utf8_lossy(&buf).into_owned();
    let mut words = head.split_whitespace();
    let method = words.next().unwrap_or("").to_owned();
    let path = words.next().unwrap_or("").to_owned();
    let field = |name: &str| {
        head.lines()
            .find_map(|l| {
                let (n, v) = l.split_once(':')?;
                n.eq_ignore_ascii_case(name).then(|| v.trim().to_owned())
            })
            .unwrap_or_default()
    };
    if path != "/dns-query" {
        let missing = shared
            .not_found
            .lock()
            .unwrap()
            .as_ref()
            .is_some_and(|p| path.starts_with(p.as_str()));
        if missing {
            s.write_all(
                b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            )?;
            return Ok(());
        }
        let Some(port) = *shared.forward.lock().unwrap() else {
            s.write_all(
                b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            )?;
            return Ok(());
        };
        let mut upstream = TcpStream::connect(("127.0.0.1", port))?;
        upstream.write_all(&buf)?;
        let mut client_read = s.try_clone()?;
        let mut upstream_write = upstream.try_clone()?;
        let up = std::thread::spawn(move || {
            let _ = std::io::copy(&mut client_read, &mut upstream_write);
            let _ = upstream_write.shutdown(Shutdown::Write);
        });
        let _ = std::io::copy(&mut upstream, &mut s);
        let _ = s.shutdown(Shutdown::Write);
        let _ = up.join();
        return Ok(());
    }
    let len: usize = field("content-length").parse().unwrap_or(0);
    let mut body = vec![0u8; len];
    s.read_exact(&mut body)?;
    shared.queries.lock().unwrap().push(Query {
        method,
        content_type: field("content-type"),
        body: body.clone(),
    });
    let answer = shared.answer.lock().unwrap().clone();
    let message = match answer {
        Answer::Records(records, ad) => response(&body, &records, ad),
        Answer::Fixed(bytes) => bytes,
        Answer::Status(status) => {
            s.write_all(
                format!("HTTP/1.1 {status} Nope\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                    .as_bytes(),
            )?;
            return Ok(());
        }
    };
    s.write_all(
        format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            message.len()
        )
        .as_bytes(),
    )?;
    s.write_all(&message)?;
    let _ = s.shutdown(Shutdown::Write);
    Ok(())
}
