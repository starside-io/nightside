// SPDX-License-Identifier: Apache-2.0 OR MIT
//! A fault-injecting HTTP proxy for the end-to-end tests, on 127.0.0.1
//! with an OS-assigned port, in front of the drop. The drop answers every
//! request with `Connection: close`, so each connection carries one
//! request: the proxy reads it whole, numbers it (from 1, in arrival
//! order), applies the fault set for that number or path, forwards it to
//! the drop's current port, and relays the answer. Dropping it stops its
//! listener and releases every held connection.

#![allow(dead_code)]

use std::io::{Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicU16, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// What the proxy does to one request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Fault {
    /// Forward it and relay the answer.
    Pass,
    /// Close the connection without forwarding: the request is lost.
    CutRequest,
    /// Forward it, then close without relaying: the answer is lost.
    CutAnswer,
    /// Never forward or answer it until the proxy is dropped or
    /// [`FaultProxy::release`] is called.
    Hold,
    /// Before forwarding a `PUT`, send the drop a `PUT` of other bytes of
    /// the same length to the same path: a squatter.
    Squat,
    /// Flip one byte of the answer's body.
    Corrupt,
}

/// One request the proxy saw: its number, method and path.
#[derive(Clone, Debug)]
pub struct Seen {
    pub n: usize,
    pub method: String,
    pub path: String,
}

struct Shared {
    target: AtomicU16,
    count: AtomicUsize,
    /// (request number, fault): applies to that request.
    by_number: Mutex<Vec<(usize, Fault)>>,
    /// Applies to every request from this number on.
    from: Mutex<Option<(usize, Fault)>>,
    /// (path suffix, fault): applies to the first request whose path
    /// ends with it, then is used up.
    by_path: Mutex<Vec<(String, Fault)>>,
    /// Every request seen.
    seen: Mutex<Vec<Seen>>,
    /// Requests held right now.
    held: AtomicUsize,
    /// Requests forwarded whose exchange with the drop is over, answered
    /// or failed, since the last reset.
    answered: AtomicUsize,
    release: AtomicBool,
    stop: AtomicBool,
}

pub struct FaultProxy {
    pub port: u16,
    shared: Arc<Shared>,
}

impl FaultProxy {
    /// A proxy that forwards to 127.0.0.1:`target`.
    pub fn start(target: u16) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let shared = Arc::new(Shared {
            target: AtomicU16::new(target),
            count: AtomicUsize::new(0),
            by_number: Mutex::new(Vec::new()),
            from: Mutex::new(None),
            by_path: Mutex::new(Vec::new()),
            seen: Mutex::new(Vec::new()),
            held: AtomicUsize::new(0),
            answered: AtomicUsize::new(0),
            release: AtomicBool::new(false),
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
                    let shared = Arc::clone(&shared);
                    std::thread::spawn(move || {
                        let _ = serve(stream, &shared);
                    });
                }
            });
        }
        Self { port, shared }
    }

    /// Forwards to another port from now on.
    pub fn retarget(&self, target: u16) {
        self.shared.target.store(target, Ordering::Relaxed);
    }

    /// Clears every fault and the request count, and releases held
    /// requests.
    pub fn reset(&self) {
        self.release();
        self.shared.by_number.lock().unwrap().clear();
        *self.shared.from.lock().unwrap() = None;
        self.shared.by_path.lock().unwrap().clear();
        self.shared.seen.lock().unwrap().clear();
        self.shared.count.store(0, Ordering::Relaxed);
        self.shared.answered.store(0, Ordering::Relaxed);
    }

    /// Applies `fault` to request number `n` (from 1).
    pub fn at(&self, n: usize, fault: Fault) {
        self.shared.by_number.lock().unwrap().push((n, fault));
    }

    /// Applies `fault` to every request from number `n` on.
    pub fn from(&self, n: usize, fault: Fault) {
        *self.shared.from.lock().unwrap() = Some((n, fault));
    }

    /// Applies `fault` to the first request whose path ends with `suffix`.
    pub fn on_path(&self, suffix: &str, fault: Fault) {
        self.shared
            .by_path
            .lock()
            .unwrap()
            .push((suffix.to_owned(), fault));
    }

    /// Every request so far.
    pub fn seen(&self) -> Vec<Seen> {
        self.shared.seen.lock().unwrap().clone()
    }

    /// How many forwarded requests the drop is done with (it answered, or
    /// the exchange failed), since the last reset. A request whose client
    /// has gone is still forwarded whole, so this counts it too.
    pub fn answered(&self) -> usize {
        self.shared.answered.load(Ordering::Relaxed)
    }

    /// How many requests are held right now.
    pub fn held(&self) -> usize {
        self.shared.held.load(Ordering::Relaxed)
    }

    /// Lets every held request go (their connections are closed).
    pub fn release(&self) {
        self.shared.release.store(true, Ordering::Relaxed);
        while self.held() > 0 {
            std::thread::sleep(Duration::from_millis(5));
        }
        self.shared.release.store(false, Ordering::Relaxed);
    }
}

impl Drop for FaultProxy {
    fn drop(&mut self) {
        self.shared.stop.store(true, Ordering::Relaxed);
        self.shared.release.store(true, Ordering::Relaxed);
        let _ = TcpStream::connect(("127.0.0.1", self.port));
    }
}

/// Reads one HTTP request: its head and its body by `Content-Length`.
fn read_request(s: &mut TcpStream) -> std::io::Result<(Vec<u8>, Vec<u8>)> {
    let mut head = Vec::new();
    let mut byte = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        if s.read(&mut byte)? == 0 {
            return Err(std::io::ErrorKind::UnexpectedEof.into());
        }
        head.push(byte[0]);
    }
    let text = String::from_utf8_lossy(&head).to_ascii_lowercase();
    let len = text
        .lines()
        .find_map(|l| l.strip_prefix("content-length:"))
        .map_or(0, |v| v.trim().parse::<usize>().unwrap_or(0));
    let mut body = vec![0u8; len];
    s.read_exact(&mut body)?;
    Ok((head, body))
}

fn fault_for(shared: &Shared, n: usize, path: &str) -> Fault {
    if let Some((_, f)) = shared
        .by_number
        .lock()
        .unwrap()
        .iter()
        .find(|(k, _)| *k == n)
    {
        return f.clone();
    }
    {
        let mut by_path = shared.by_path.lock().unwrap();
        if let Some(i) = by_path.iter().position(|(p, _)| path.ends_with(p.as_str())) {
            return by_path.remove(i).1;
        }
    }
    match &*shared.from.lock().unwrap() {
        Some((k, f)) if n >= *k => f.clone(),
        _ => Fault::Pass,
    }
}

/// Sends one request to the drop and reads its whole answer.
fn exchange(port: u16, head: &[u8], body: &[u8]) -> std::io::Result<Vec<u8>> {
    let mut up = TcpStream::connect(("127.0.0.1", port))?;
    up.write_all(head)?;
    up.write_all(body)?;
    let mut answer = Vec::new();
    up.read_to_end(&mut answer)?;
    Ok(answer)
}

fn serve(mut s: TcpStream, shared: &Shared) -> std::io::Result<()> {
    let (head, body) = read_request(&mut s)?;
    let n = shared.count.fetch_add(1, Ordering::Relaxed) + 1;
    let line = String::from_utf8_lossy(&head)
        .lines()
        .next()
        .unwrap_or("")
        .to_owned();
    let mut words = line.split(' ');
    let method = words.next().unwrap_or("").to_owned();
    let path = words.next().unwrap_or("").to_owned();
    shared.seen.lock().unwrap().push(Seen {
        n,
        method: method.clone(),
        path: path.clone(),
    });
    let fault = fault_for(shared, n, &path);
    let port = shared.target.load(Ordering::Relaxed);
    match fault {
        Fault::CutRequest => {
            let _ = s.shutdown(Shutdown::Both);
            return Ok(());
        }
        Fault::Hold => {
            shared.held.fetch_add(1, Ordering::Relaxed);
            while !shared.release.load(Ordering::Relaxed) {
                std::thread::sleep(Duration::from_millis(5));
            }
            let _ = s.shutdown(Shutdown::Both);
            shared.held.fetch_sub(1, Ordering::Relaxed);
            return Ok(());
        }
        Fault::Squat if method == "PUT" => {
            let other: Vec<u8> = body.iter().map(|b| b ^ 0x5a).collect();
            exchange(port, &head, &other)?;
        }
        _ => {}
    }
    let exchanged = exchange(port, &head, &body);
    shared.answered.fetch_add(1, Ordering::Relaxed);
    let mut answer = exchanged?;
    if fault == Fault::CutAnswer {
        let _ = s.shutdown(Shutdown::Both);
        return Ok(());
    }
    if fault == Fault::Corrupt
        && let Some(end) = answer.windows(4).position(|w| w == b"\r\n\r\n")
        && answer.len() > end + 4 + 100
    {
        answer[end + 4 + 100] ^= 0x01;
    }
    s.write_all(&answer)?;
    let _ = s.shutdown(Shutdown::Write);
    Ok(())
}
