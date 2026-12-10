// SPDX-License-Identifier: Apache-2.0 OR MIT
//! End to end over real sockets on 127.0.0.1: `nightside send --via dns`
//! (spec/carriers/dns.md) to the drop server's name server
//! (`--dns-listen`, the `nightside_drop` library run in this process),
//! straight with `--dns-server` and through a DNS over HTTPS bridge with
//! `--doh`; the owner then reads the message through the HTTP inbox.
//! Also: a repeat is `done` with one stored copy, an envelope over the cap
//! is refused before anything is sent, and the refusals of the options.
//! No query leaves the loopback interface.

use std::fs;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::Duration;

use nightside_core::{Envelope, EnvelopeId};
use nightside_drop::log::Log;
use nightside_drop::{Options, prepare, run_server};

const BIN: &str = env!("CARGO_BIN_EXE_nightside");
const SWITCH: &str = "--insecure-plain-http-loopback";
const ZONE: &str = "in.drop.example.com";

struct Scratch(PathBuf);

impl Scratch {
    fn new(name: &str) -> Self {
        static COUNTER: AtomicU32 = AtomicU32::new(0);
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "nightside-cli-dns-{}-{name}-{n}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }

    fn s(&self, rel: &str) -> String {
        self.0.join(rel).to_str().unwrap().to_owned()
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[derive(Debug)]
struct Out {
    code: i32,
    stdout: String,
    stderr: String,
}

impl Out {
    #[track_caller]
    fn ok(self) -> Self {
        assert_eq!(self.code, 0, "stderr: {}", self.stderr);
        self
    }

    #[track_caller]
    fn code(self, code: i32) -> Self {
        assert_eq!(
            self.code, code,
            "stdout: {} stderr: {}",
            self.stdout, self.stderr
        );
        self
    }

    fn last_error(&self) -> &str {
        self.stderr.lines().last().unwrap_or("")
    }
}

/// Runs the binary with HOME and the XDG directories inside the scratch
/// directory.
fn run(dir: &Scratch, args: &[&str]) -> Out {
    let output = Command::new(BIN)
        .args(args)
        .current_dir(&dir.0)
        .env("HOME", dir.0.join("home"))
        .env("XDG_CONFIG_HOME", dir.0.join("xdg"))
        .env("XDG_STATE_HOME", dir.0.join("state"))
        .stdin(Stdio::null())
        .output()
        .unwrap();
    Out {
        code: output.status.code().unwrap_or(-1),
        stdout: String::from_utf8(output.stdout).unwrap(),
        stderr: String::from_utf8(output.stderr).unwrap(),
    }
}

#[derive(Clone, Default)]
struct Sink(Arc<Mutex<Vec<u8>>>);

impl Write for Sink {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// The drop server in this process, HTTP and DNS on real sockets.
struct DropServer {
    port: u16,
    dns: SocketAddr,
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
    output: Sink,
    store: PathBuf,
}

impl DropServer {
    fn start(listener: TcpListener, descriptor: &Path, store: PathBuf) -> Self {
        let port = listener.local_addr().unwrap().port();
        let options = Options {
            log: true,
            dns_listen: Some("127.0.0.1:0".parse().unwrap()),
            ..Options::default()
        };
        let (drop, folder) = prepare(fs::read(descriptor).unwrap(), &store, &options).unwrap();
        let output = Sink::default();
        let log = Log::new(Box::new(output.clone()));
        let stop = Arc::new(AtomicBool::new(false));
        let thread = {
            let stop = Arc::clone(&stop);
            std::thread::spawn(move || {
                run_server(drop, folder, &listener, &options, &log, &stop).unwrap();
            })
        };
        let mut dns = None;
        for _ in 0..100 {
            let text = String::from_utf8(output.0.lock().unwrap().clone()).unwrap();
            if let Some(addr) = text.lines().find_map(|l| l.strip_prefix("dns listening ")) {
                dns = Some(addr.parse().unwrap());
                break;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        Self {
            port,
            dns: dns.expect("the name server did not start"),
            stop,
            thread: Some(thread),
            output,
            store,
        }
    }

    fn output(&self) -> String {
        std::thread::sleep(Duration::from_millis(100));
        String::from_utf8(self.output.0.lock().unwrap().clone()).unwrap()
    }
}

impl Drop for DropServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        let _ = TcpStream::connect(("127.0.0.1", self.port));
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

/// `init`, a descriptor with an http carrier on `port` and a dns carrier
/// for [`ZONE`] (with `dns_max` as its max, if any), and the key file
/// path.
fn setup(dir: &Scratch, port: u16, dns_max: Option<&str>) -> String {
    run(dir, &["init", "--dir", &dir.s("keys")]).ok();
    let key = dir.s("keys/key.cbor");
    let http = format!("http=https://127.0.0.1:{port}/v1");
    let dns = format!("dns={ZONE}");
    let mut args = vec![
        "descriptor",
        "--key",
        &key,
        "--out",
        "d.cbor",
        "--carrier",
        &http,
        "--carrier",
        &dns,
    ];
    if let Some(max) = dns_max {
        args.extend(["--carrier-max", max]);
    }
    args.extend([
        "--limit-compact",
        "262144",
        "--limit-message",
        "1000000",
        "--accept",
        "tip/v1",
        "--profile",
        "tip",
    ]);
    run(dir, &args).ok();
    key
}

fn id_of(envelope: &[u8]) -> String {
    EnvelopeId::from_header_bytes(Envelope::decode(envelope).unwrap().header_bytes())
        .unwrap()
        .to_base32()
}

fn tree_bytes(dir: &Path) -> Vec<u8> {
    let mut out = Vec::new();
    if let Ok(entries) = fs::read_dir(dir) {
        for entry in entries {
            let entry = entry.unwrap();
            if entry.file_type().unwrap().is_dir() {
                out.extend(tree_bytes(&entry.path()));
            } else {
                out.extend(fs::read(entry.path()).unwrap());
            }
        }
    }
    out
}

fn count(hay: &[u8], needle: &[u8]) -> usize {
    hay.windows(needle.len()).filter(|w| *w == needle).count()
}

#[test]
fn send_by_dns_then_read_by_http() {
    let dir = Scratch::new("flow");
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let key = setup(&dir, port, None);
    let server = DropServer::start(listener, &dir.0.join("d.cbor"), dir.0.join("store"));
    let message = b"Gate B, nine sharp.\n";
    fs::write(dir.0.join("m.txt"), message).unwrap();
    let dns = server.dns.to_string();
    let out = run(
        &dir,
        &[
            "send",
            "--to",
            "d.cbor",
            "--via",
            "dns",
            "--dns-server",
            &dns,
            "--message",
            "m.txt",
            "--no-receipt",
            "--out",
            "sent.nightside",
        ],
    )
    .ok();
    let sent = fs::read(dir.0.join("sent.nightside")).unwrap();
    let id = id_of(&sent);
    assert_eq!(out.stdout, format!("{id}\n"));
    assert!(out.stderr.contains(&format!(
        "DNS queries under {ZONE} through the DNS server {dns}"
    )));
    assert!(
        out.stderr
            .contains("every resolver on the way sees the whole sealed message")
    );
    // Stored once, byte for byte.
    assert_eq!(count(&tree_bytes(&server.store), &sent), 1);
    let frames = nightside_carriers::dns::frame_count(sent.len(), ZONE.len()).unwrap();
    let log = server.output();
    assert_eq!(log.matches(" dns more").count(), frames - 1, "{log}");
    assert_eq!(log.matches(" dns done").count(), 1, "{log}");

    // The owner lists and reads it over HTTP: the same id and size, and
    // the same message.
    let base = format!("https://127.0.0.1:{port}/v1");
    let out = run(
        &dir,
        &["inbox", "--at", &base, "--key", &key, "--list", SWITCH],
    )
    .ok();
    let line = out.stdout.lines().next().unwrap().to_owned();
    let fields: Vec<&str> = line.split(' ').collect();
    assert_eq!(
        (fields[0], fields[1]),
        (id.as_str(), sent.len().to_string().as_str())
    );
    run(
        &dir,
        &[
            "inbox",
            "--at",
            &base,
            "--key",
            &key,
            "--out-dir",
            &dir.s("in"),
            SWITCH,
        ],
    )
    .ok();
    assert_eq!(
        fs::read(dir.0.join("in").join(&id).join("part-1")).unwrap(),
        message
    );
}

#[test]
fn a_repeat_is_done_and_stored_once() {
    let dir = Scratch::new("repeat");
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    setup(&dir, port, None);
    let server = DropServer::start(listener, &dir.0.join("d.cbor"), dir.0.join("store"));
    fs::write(dir.0.join("m.txt"), b"once").unwrap();
    let dns = server.dns.to_string();
    run(
        &dir,
        &[
            "send",
            "--to",
            "d.cbor",
            "--via",
            "dns",
            "--dns-server",
            &dns,
            "--message",
            "m.txt",
            "--no-receipt",
            "--out",
            "e.nightside",
        ],
    )
    .ok();
    let envelope = fs::read(dir.0.join("e.nightside")).unwrap();
    // The same frames again: the drop's done assembly answers the first
    // one `done`, and the sender stops.
    let names = nightside_carriers::dns::frame_names(&envelope, ZONE).unwrap();
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    socket
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    for (i, name) in names.iter().enumerate() {
        let query = nightside_discovery::dns::encode_query_with_id(name, i as u16).unwrap();
        socket.send_to(&query, server.dns).unwrap();
        let mut buf = [0u8; 1_024];
        let (len, _) = socket.recv_from(&mut buf).unwrap();
        let answer =
            nightside_discovery::dns::decode_response_with_id(&buf[..len], name, i as u16).unwrap();
        assert_eq!(answer.records, [vec![b"done".to_vec()]]);
    }
    assert_eq!(count(&tree_bytes(&server.store), &envelope), 1);
}

#[test]
fn over_the_cap_is_refused_before_sending() {
    let dir = Scratch::new("cap");
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    // A cap of 1,000 bytes: a short xwing message is about 1,300.
    setup(&dir, port, Some("1000"));
    let server = DropServer::start(listener, &dir.0.join("d.cbor"), dir.0.join("store"));
    fs::write(dir.0.join("m.txt"), b"too big for this zone").unwrap();
    let dns = server.dns.to_string();
    let out = run(
        &dir,
        &[
            "send",
            "--to",
            "d.cbor",
            "--via",
            "dns",
            "--dns-server",
            &dns,
            "--message",
            "m.txt",
            "--no-receipt",
        ],
    )
    .code(1);
    assert!(
        out.last_error()
            .contains("over the DNS carrier's cap of 1000 bytes"),
        "{}",
        out.stderr
    );
    assert!(out.last_error().contains("nothing sealed or sent"));
    assert_eq!(out.stdout, "");
    // Nothing reached the name server.
    assert!(!server.output().contains(" dns "));
    // The 4,096-byte bound holds whatever the descriptor says: a message
    // of 3,000 bytes is refused with the default descriptor too.
    let dir2 = Scratch::new("cap-max");
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    setup(&dir2, port, None);
    fs::write(dir2.0.join("m.txt"), vec![b'x'; 3_000]).unwrap();
    let out = run(
        &dir2,
        &[
            "send",
            "--to",
            "d.cbor",
            "--via",
            "dns",
            "--dns-server",
            &dns,
            "--message",
            "m.txt",
            "--no-receipt",
        ],
    )
    .code(1);
    assert!(
        out.last_error().contains("cap of 4096 bytes"),
        "{}",
        out.stderr
    );
}

#[test]
fn option_refusals() {
    let dir = Scratch::new("options");
    // Never through Tor.
    let out = run(
        &dir,
        &[
            "send",
            "--to",
            "d.cbor",
            "--via",
            "dns",
            "--tor-proxy",
            "socks5h://127.0.0.1:9050",
        ],
    )
    .code(2);
    assert!(
        out.last_error()
            .contains("--via dns is never used with --tor-proxy")
    );
    // --dns-server needs --via dns, and an address and port.
    let out = run(
        &dir,
        &["send", "--to", "d.cbor", "--dns-server", "127.0.0.1:53"],
    )
    .code(2);
    assert!(out.last_error().contains("--dns-server needs --via dns"));
    let out = run(
        &dir,
        &[
            "send",
            "--to",
            "d.cbor",
            "--via",
            "dns",
            "--dns-server",
            "localhost",
        ],
    )
    .code(2);
    assert!(
        out.last_error()
            .contains("must be an IP address and a port")
    );
    // A descriptor without a dns carrier.
    run(&dir, &["init", "--dir", &dir.s("keys")]).ok();
    run(
        &dir,
        &[
            "descriptor",
            "--key",
            &dir.s("keys/key.cbor"),
            "--out",
            "plain.cbor",
            "--carrier",
            "http=https://127.0.0.1:9/v1",
            "--limit-compact",
            "262144",
            "--limit-message",
            "1000000",
            "--accept",
            "tip/v1",
            "--profile",
            "tip",
        ],
    )
    .ok();
    fs::write(dir.0.join("m.txt"), b"x").unwrap();
    let out = run(
        &dir,
        &[
            "send",
            "--to",
            "plain.cbor",
            "--via",
            "dns",
            "--dns-server",
            "127.0.0.1:9",
            "--message",
            "m.txt",
        ],
    )
    .code(1);
    assert!(
        out.last_error().contains("lists no dns carrier"),
        "{}",
        out.stderr
    );
}

/// A DNS over HTTPS server on 127.0.0.1 that forwards each POSTed query
/// to `upstream` over UDP and answers with what came back.
struct DohBridge {
    port: u16,
    stop: Arc<AtomicBool>,
    queries: Arc<AtomicUsize>,
}

impl DohBridge {
    fn start(upstream: SocketAddr) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let stop = Arc::new(AtomicBool::new(false));
        let queries = Arc::new(AtomicUsize::new(0));
        {
            let stop = Arc::clone(&stop);
            let queries = Arc::clone(&queries);
            std::thread::spawn(move || {
                for stream in listener.incoming() {
                    if stop.load(Ordering::Relaxed) {
                        break;
                    }
                    let Ok(mut stream) = stream else { continue };
                    let _ = bridge(&mut stream, upstream);
                    queries.fetch_add(1, Ordering::Relaxed);
                }
            });
        }
        Self {
            port,
            stop,
            queries,
        }
    }
}

impl Drop for DohBridge {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        let _ = TcpStream::connect(("127.0.0.1", self.port));
    }
}

fn bridge(stream: &mut TcpStream, upstream: SocketAddr) -> std::io::Result<()> {
    stream.set_read_timeout(Some(Duration::from_secs(5)))?;
    let mut head = Vec::new();
    let mut byte = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        stream.read_exact(&mut byte)?;
        head.push(byte[0]);
    }
    let text = String::from_utf8_lossy(&head).to_ascii_lowercase();
    assert!(text.starts_with("post /dns-query "), "{text}");
    assert!(text.contains("content-type: application/dns-message"));
    let len: usize = text
        .lines()
        .find_map(|l| l.strip_prefix("content-length: "))
        .unwrap()
        .trim()
        .parse()
        .unwrap();
    let mut body = vec![0u8; len];
    stream.read_exact(&mut body)?;
    let socket = UdpSocket::bind("127.0.0.1:0")?;
    socket.set_read_timeout(Some(Duration::from_secs(2)))?;
    socket.send_to(&body, upstream)?;
    let mut buf = [0u8; 4_096];
    let (n, _) = socket.recv_from(&mut buf)?;
    write!(
        stream,
        "HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\nContent-Length: {n}\r\nConnection: close\r\n\r\n"
    )?;
    stream.write_all(&buf[..n])?;
    stream.flush()
}

#[test]
fn send_by_dns_over_https() {
    let dir = Scratch::new("doh");
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let key = setup(&dir, port, None);
    let server = DropServer::start(listener, &dir.0.join("d.cbor"), dir.0.join("store"));
    let doh = DohBridge::start(server.dns);
    fs::write(dir.0.join("m.txt"), b"through DoH").unwrap();
    let url = format!("https://127.0.0.1:{}/dns-query", doh.port);
    let out = run(
        &dir,
        &[
            "send",
            "--to",
            "d.cbor",
            "--via",
            "dns",
            "--doh",
            &url,
            "--message",
            "m.txt",
            "--no-receipt",
            "--out",
            "e.nightside",
            SWITCH,
        ],
    )
    .ok();
    assert!(
        out.stderr.contains("through the DNS over HTTPS server"),
        "{}",
        out.stderr
    );
    let envelope = fs::read(dir.0.join("e.nightside")).unwrap();
    let frames = nightside_carriers::dns::frame_count(envelope.len(), ZONE.len()).unwrap();
    assert_eq!(doh.queries.load(Ordering::Relaxed), frames);
    assert_eq!(count(&tree_bytes(&server.store), &envelope), 1);
    let base = format!("https://127.0.0.1:{port}/v1");
    let out = run(
        &dir,
        &["inbox", "--at", &base, "--key", &key, "--list", SWITCH],
    )
    .ok();
    assert!(out.stdout.starts_with(&id_of(&envelope)));
}
