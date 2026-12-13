// SPDX-License-Identifier: Apache-2.0 OR MIT
//! Test support: scratch directories, the server binary as a child
//! process, a raw HTTP/1.1 client over a real socket, and a small JSON
//! reader for test-vectors/v1/http.

#![allow(dead_code)]

use std::collections::BTreeMap;
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

pub const BIN: &str = env!("CARGO_BIN_EXE_nightside-drop");

/// test-vectors/v1.
pub fn v1() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../test-vectors/v1")
}

pub fn read_v1(rel: &str) -> Vec<u8> {
    fs::read(v1().join(rel)).unwrap_or_else(|e| panic!("{rel}: {e}"))
}

/// A scratch directory under the system temp directory, removed on drop.
pub struct Scratch(pub PathBuf);

impl Scratch {
    pub fn new(name: &str) -> Self {
        static COUNTER: AtomicU32 = AtomicU32::new(0);
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "nightside-drop-test-{}-{name}-{n}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }

    pub fn path(&self, rel: &str) -> PathBuf {
        self.0.join(rel)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// How long a test waits for something a server is about to do (a log
/// line, its exit) before it fails. Generous on purpose: it bounds a hung
/// test, and a loaded CI runner must never reach it.
pub const PATIENCE: Duration = Duration::from_secs(30);

/// The server binary, started by this test and stopped by its handle.
pub struct Server {
    child: Child,
    pub port: u16,
    /// Everything the server wrote to standard output and error.
    output: Arc<Mutex<Vec<u8>>>,
    /// How many of the two output streams have reached their end.
    closed: Arc<AtomicU32>,
}

impl Server {
    /// Starts `nightside-drop` on 127.0.0.1 with an OS-assigned port and
    /// waits for its two start lines.
    pub fn start(descriptor: &Path, store: &Path, extra: &[&str]) -> Self {
        Self::spawn(Command::new(BIN), descriptor, store, extra)
    }

    /// As [`Server::start`], with `signal` (`INT`, `TERM`) ignored when the
    /// drop is executed, as a non-interactive shell leaves `SIGINT` for a
    /// background job: `sh` sets it to ignored, then `exec`s the drop, so
    /// the process id is the drop's own.
    #[cfg(unix)]
    pub fn start_ignoring(signal: &str, descriptor: &Path, store: &Path, extra: &[&str]) -> Self {
        let mut command = Command::new("sh");
        command
            .arg("-c")
            .arg(format!("trap '' {signal}; exec \"$0\" \"$@\""))
            .arg(BIN);
        Self::spawn(command, descriptor, store, extra)
    }

    fn spawn(mut command: Command, descriptor: &Path, store: &Path, extra: &[&str]) -> Self {
        let mut child = command
            .arg("--descriptor")
            .arg(descriptor)
            .arg("--store")
            .arg(store)
            .args(["--listen", "127.0.0.1:0"])
            .args(extra)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let output = Arc::new(Mutex::new(Vec::new()));
        let closed = Arc::new(AtomicU32::new(0));
        let stderr = child.stderr.take().unwrap();
        let err_sink = Arc::clone(&output);
        let err_closed = Arc::clone(&closed);
        std::thread::spawn(move || {
            let mut stderr = stderr;
            let mut buf = Vec::new();
            let _ = stderr.read_to_end(&mut buf);
            err_sink.lock().unwrap().extend_from_slice(&buf);
            err_closed.fetch_add(1, Ordering::SeqCst);
        });
        let mut stdout = BufReader::new(child.stdout.take().unwrap());
        let mut port = None;
        for _ in 0..2 {
            let mut line = String::new();
            stdout.read_line(&mut line).unwrap();
            output.lock().unwrap().extend_from_slice(line.as_bytes());
            if let Some(addr) = line.trim_end().strip_prefix("listening ") {
                port = Some(addr.rsplit(':').next().unwrap().parse().unwrap());
            }
        }
        let port = port.unwrap_or_else(|| {
            let _ = child.kill();
            panic!(
                "server did not start: {}",
                String::from_utf8_lossy(&output.lock().unwrap())
            )
        });
        let out_sink = Arc::clone(&output);
        let out_closed = Arc::clone(&closed);
        std::thread::spawn(move || {
            let mut line = Vec::new();
            loop {
                line.clear();
                match stdout.read_until(b'\n', &mut line) {
                    Ok(0) | Err(_) => break,
                    Ok(_) => out_sink.lock().unwrap().extend_from_slice(&line),
                }
            }
            out_closed.fetch_add(1, Ordering::SeqCst);
        });
        Self {
            child,
            port,
            output,
            closed,
        }
    }

    /// The output so far, after a moment for the log lines to arrive.
    ///
    /// Kept only for `dns_server.rs`, whose start loop relies on the pause;
    /// every other test waits for what it needs with [`Server::output_when`]
    /// or [`Server::output_lines`].
    pub fn output(&self) -> Vec<u8> {
        std::thread::sleep(Duration::from_millis(200));
        self.output.lock().unwrap().clone()
    }

    /// The output once `done` holds for it. Fails the test, with the
    /// output so far, if that takes longer than [`PATIENCE`].
    #[track_caller]
    pub fn output_when(&self, what: &str, done: impl Fn(&str) -> bool) -> String {
        let deadline = std::time::Instant::now() + PATIENCE;
        loop {
            let text = String::from_utf8(self.output.lock().unwrap().clone()).unwrap();
            if done(&text) {
                return text;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "timed out waiting for {what}; the output so far: {text:?}"
            );
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    /// The output once it holds at least `lines` whole lines: the two
    /// start lines and one line per logged request. A request is logged
    /// right after its response is written, so its line can arrive after
    /// the client has the response.
    #[track_caller]
    pub fn output_lines(&self, lines: usize) -> String {
        self.output_when(&format!("{lines} output lines"), |text| {
            text.matches('\n').count() >= lines
        })
    }

    /// The whole output once the process has ended and both of its
    /// output streams are closed.
    #[track_caller]
    pub fn output_at_exit(&self) -> String {
        self.output_when("the server's output to end", |_| {
            self.closed.load(Ordering::SeqCst) == 2
        });
        // Read again: the snapshot the wait looked at may predate the end.
        String::from_utf8(self.output.lock().unwrap().clone()).unwrap()
    }

    pub fn alive(&mut self) -> bool {
        self.child.try_wait().unwrap().is_none()
    }

    /// The process id of this test's own child, to signal it.
    pub fn pid(&self) -> u32 {
        self.child.id()
    }

    /// Waits up to `timeout` for the process to end; its exit code, or
    /// `None` if it is still running (or ended by a signal: `Some(-1)`).
    pub fn wait_exit(&mut self, timeout: Duration) -> Option<i32> {
        let deadline = std::time::Instant::now() + timeout;
        loop {
            if let Some(status) = self.child.try_wait().unwrap() {
                return Some(status.code().unwrap_or(-1));
            }
            if std::time::Instant::now() > deadline {
                return None;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// Runs the server binary to completion (for start-up refusals).
pub fn run_bin(args: &[&std::ffi::OsStr]) -> (i32, String, String) {
    let output = Command::new(BIN).args(args).output().unwrap();
    (
        output.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&output.stdout).into_owned(),
        String::from_utf8_lossy(&output.stderr).into_owned(),
    )
}

/// One response, as read off the socket.
#[derive(Debug)]
pub struct Reply {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
    /// The client's local port, to check the drop never records it.
    pub client_port: u16,
}

impl Reply {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    pub fn headers_named(&self, name: &str) -> usize {
        self.headers
            .iter()
            .filter(|(n, _)| n.eq_ignore_ascii_case(name))
            .count()
    }
}

/// Sends raw bytes and reads the whole response (the drop closes the
/// connection after one).
pub fn raw(port: u16, request: &[u8]) -> Reply {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(30)))
        .unwrap();
    let client_port = stream.local_addr().unwrap().port();
    // The server may answer and close before reading a refused body.
    let _ = stream.write_all(request);
    let mut bytes = Vec::new();
    let _ = stream.read_to_end(&mut bytes);
    parse_reply(&bytes, client_port)
}

pub fn parse_reply(bytes: &[u8], client_port: u16) -> Reply {
    let end = bytes
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .unwrap_or_else(|| panic!("no head in {:?}", String::from_utf8_lossy(bytes)));
    let head = std::str::from_utf8(&bytes[..end]).unwrap();
    let mut lines = head.split("\r\n");
    let status_line = lines.next().unwrap();
    let status = status_line.split(' ').nth(1).unwrap().parse().unwrap();
    let headers = lines
        .map(|l| {
            let (n, v) = l.split_once(':').unwrap();
            (n.to_owned(), v.trim().to_owned())
        })
        .collect::<Vec<_>>();
    let body = bytes[end + 4..].to_vec();
    Reply {
        status,
        headers,
        body,
        client_port,
    }
}

/// Builds and sends one request with `Content-Length` (when there is a
/// body or the method is POST).
pub fn request(
    port: u16,
    method: &str,
    target: &str,
    headers: &[(&str, &str)],
    body: &[u8],
) -> Reply {
    let mut out = format!("{method} {target} HTTP/1.1\r\n");
    if !headers.iter().any(|(n, _)| n.eq_ignore_ascii_case("host")) {
        out.push_str(&format!("Host: 127.0.0.1:{port}\r\n"));
    }
    for (n, v) in headers {
        out.push_str(&format!("{n}: {v}\r\n"));
    }
    if !body.is_empty() || method == "POST" {
        out.push_str(&format!("Content-Length: {}\r\n", body.len()));
    }
    out.push_str("\r\n");
    let mut bytes = out.into_bytes();
    bytes.extend_from_slice(body);
    raw(port, &bytes)
}

/// H15: every response carries these, and never a cookie or a server
/// banner.
pub fn check_fixed_headers(reply: &Reply) {
    assert_eq!(reply.headers_named("Date"), 1, "{reply:?}");
    assert!(reply.header("Date").unwrap().ends_with(" GMT"));
    assert_eq!(reply.header("Access-Control-Allow-Origin"), Some("*"));
    assert_eq!(reply.header("X-Content-Type-Options"), Some("nosniff"));
    assert!(reply.header("Cache-Control").is_some());
    assert!(reply.header("Server").is_none());
    assert!(reply.header("Set-Cookie").is_none());
    assert!(reply.header("Access-Control-Allow-Credentials").is_none());
    assert!(reply.header("Location").is_none());
    if !reply.body.is_empty() {
        assert_eq!(reply.header("Content-Type"), Some("application/cbor"));
    }
}

pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

pub fn unhex(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
        .collect()
}

/// A JSON value: enough of JSON for the vector index and request files.
#[derive(Clone, Debug, PartialEq)]
pub enum Json {
    Null,
    Bool(bool),
    Num(f64),
    Str(String),
    Arr(Vec<Json>),
    Obj(BTreeMap<String, Json>),
}

impl Json {
    pub fn parse(text: &str) -> Json {
        let bytes = text.as_bytes();
        let mut i = 0;
        let v = value(bytes, &mut i);
        skip_ws(bytes, &mut i);
        assert_eq!(i, bytes.len(), "trailing JSON");
        v
    }

    pub fn get(&self, key: &str) -> &Json {
        match self {
            Json::Obj(m) => m.get(key).unwrap_or(&Json::Null),
            _ => &Json::Null,
        }
    }

    pub fn str(&self) -> Option<&str> {
        match self {
            Json::Str(s) => Some(s),
            _ => None,
        }
    }

    pub fn arr(&self) -> &[Json] {
        match self {
            Json::Arr(a) => a,
            _ => &[],
        }
    }

    pub fn u64(&self) -> Option<u64> {
        match self {
            Json::Num(n) => Some(*n as u64),
            _ => None,
        }
    }

    pub fn bool(&self) -> Option<bool> {
        match self {
            Json::Bool(b) => Some(*b),
            _ => None,
        }
    }
}

fn skip_ws(b: &[u8], i: &mut usize) {
    while *i < b.len() && b[*i].is_ascii_whitespace() {
        *i += 1;
    }
}

fn value(b: &[u8], i: &mut usize) -> Json {
    skip_ws(b, i);
    match b[*i] {
        b'{' => {
            *i += 1;
            let mut m = BTreeMap::new();
            skip_ws(b, i);
            if b[*i] == b'}' {
                *i += 1;
                return Json::Obj(m);
            }
            loop {
                skip_ws(b, i);
                let Json::Str(k) = value(b, i) else {
                    panic!("key")
                };
                skip_ws(b, i);
                assert_eq!(b[*i], b':');
                *i += 1;
                let v = value(b, i);
                m.insert(k, v);
                skip_ws(b, i);
                match b[*i] {
                    b',' => *i += 1,
                    b'}' => {
                        *i += 1;
                        return Json::Obj(m);
                    }
                    c => panic!("unexpected {}", c as char),
                }
            }
        }
        b'[' => {
            *i += 1;
            let mut a = Vec::new();
            skip_ws(b, i);
            if b[*i] == b']' {
                *i += 1;
                return Json::Arr(a);
            }
            loop {
                a.push(value(b, i));
                skip_ws(b, i);
                match b[*i] {
                    b',' => *i += 1,
                    b']' => {
                        *i += 1;
                        return Json::Arr(a);
                    }
                    c => panic!("unexpected {}", c as char),
                }
            }
        }
        b'"' => {
            *i += 1;
            let mut s = String::new();
            loop {
                match b[*i] {
                    b'"' => {
                        *i += 1;
                        return Json::Str(s);
                    }
                    b'\\' => {
                        *i += 1;
                        match b[*i] {
                            b'n' => s.push('\n'),
                            b't' => s.push('\t'),
                            b'u' => {
                                let code = u32::from_str_radix(
                                    std::str::from_utf8(&b[*i + 1..*i + 5]).unwrap(),
                                    16,
                                )
                                .unwrap();
                                s.push(char::from_u32(code).unwrap());
                                *i += 4;
                            }
                            c => s.push(c as char),
                        }
                        *i += 1;
                    }
                    _ => {
                        let start = *i;
                        while b[*i] != b'"' && b[*i] != b'\\' {
                            *i += 1;
                        }
                        s.push_str(std::str::from_utf8(&b[start..*i]).unwrap());
                    }
                }
            }
        }
        b't' => {
            *i += 4;
            Json::Bool(true)
        }
        b'f' => {
            *i += 5;
            Json::Bool(false)
        }
        b'n' => {
            *i += 4;
            Json::Null
        }
        _ => {
            let start = *i;
            while *i < b.len() && (b[*i] == b'-' || b[*i] == b'.' || b[*i].is_ascii_alphanumeric())
            {
                *i += 1;
            }
            Json::Num(std::str::from_utf8(&b[start..*i]).unwrap().parse().unwrap())
        }
    }
}
