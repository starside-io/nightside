// SPDX-License-Identifier: Apache-2.0 OR MIT
//! End to end over real sockets on 127.0.0.1: the `nightside` binary's
//! `send` and `inbox` against the drop server (the `nightside_drop`
//! library the `nightside-drop` binary wraps, run in this process on a
//! listener bound to an OS-assigned port).
//!
//! A drop speaks plain HTTP and expects TLS in front of it; these tests
//! have no TLS. The descriptor's address is `https://127.0.0.1:PORT/v1`,
//! which passes the carriers crate's address check unchanged, and the
//! client runs with its test-only `--insecure-plain-http-loopback`, which
//! sends requests for an https loopback address as plain http.

use std::fs;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use nightside_cli::keyfile::KeyFile;
use nightside_core::{Entropy, Envelope, EnvelopeId};
use nightside_drop::log::Log;
use nightside_drop::time::Clock;
use nightside_drop::{Options, prepare, run_server};

const BIN: &str = env!("CARGO_BIN_EXE_nightside");
const SWITCH: &str = "--insecure-plain-http-loopback";

struct Scratch(PathBuf);

impl Scratch {
    fn new(name: &str) -> Self {
        static COUNTER: AtomicU32 = AtomicU32::new(0);
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "nightside-cli-drop-{}-{name}-{n}",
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

    /// Exit 1, and the last line of standard error is the error.
    #[track_caller]
    fn failed(self) -> Self {
        assert_eq!(
            self.code, 1,
            "stdout: {} stderr: {}",
            self.stdout, self.stderr
        );
        assert!(self.stderr.lines().all(|l| l.starts_with("nightside: ")));
        self
    }

    fn last_error(&self) -> &str {
        self.stderr.lines().last().unwrap_or("")
    }
}

/// Runs the binary with HOME and XDG_CONFIG_HOME inside the scratch
/// directory; every byte of output is appended to `log`.
fn run(dir: &Scratch, log: &mut Vec<u8>, args: &[&str]) -> Out {
    let output = Command::new(BIN)
        .args(args)
        .current_dir(&dir.0)
        .env("HOME", dir.0.join("home"))
        .env("XDG_CONFIG_HOME", dir.0.join("xdg"))
        .stdin(Stdio::null())
        .output()
        .unwrap();
    log.extend_from_slice(&output.stdout);
    log.extend_from_slice(&output.stderr);
    Out {
        code: output.status.code().unwrap_or(-1),
        stdout: String::from_utf8(output.stdout).unwrap(),
        stderr: String::from_utf8(output.stderr).unwrap(),
    }
}

/// A `Write` into shared memory, for the server's output.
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

/// The drop server in this process, on a real socket.
struct DropServer {
    port: u16,
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
    output: Sink,
    store: PathBuf,
}

impl DropServer {
    /// Starts the drop for the descriptor file at `descriptor` on
    /// `listener`, with `--log`.
    fn start(listener: TcpListener, descriptor: &Path, store: PathBuf) -> Self {
        Self::start_with(
            listener,
            descriptor,
            store,
            Options {
                log: true,
                ..Options::default()
            },
        )
    }

    fn start_with(
        listener: TcpListener,
        descriptor: &Path,
        store: PathBuf,
        options: Options,
    ) -> Self {
        let port = listener.local_addr().unwrap().port();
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
        Self {
            port,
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

    /// The per-request log lines, after the two start lines.
    fn log_lines(&self) -> Vec<String> {
        self.output().lines().skip(2).map(str::to_owned).collect()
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

/// `init` into `name`; returns the key file path.
fn init(dir: &Scratch, log: &mut Vec<u8>, name: &str) -> String {
    run(dir, log, &["init", "--dir", &dir.s(name)]).ok();
    dir.s(&format!("{name}/key.cbor"))
}

/// A signed descriptor for `key` whose http carrier is
/// `https://127.0.0.1:PORT/v1`, with the given compact limit.
fn descriptor(dir: &Scratch, log: &mut Vec<u8>, key: &str, out: &str, port: u16, compact: &str) {
    let addr = format!("http=https://127.0.0.1:{port}/v1");
    run(
        dir,
        log,
        &[
            "descriptor",
            "--key",
            key,
            "--out",
            &dir.s(out),
            "--carrier",
            "onion=http://exampleabcxyz.onion/v1",
            "--carrier",
            &addr,
            "--limit-compact",
            compact,
            "--limit-message",
            "1000000",
            "--accept",
            "tip/v1",
            "--profile",
            "tip",
        ],
    )
    .ok();
}

fn bind() -> TcpListener {
    TcpListener::bind("127.0.0.1:0").unwrap()
}

fn pattern(len: usize, salt: u8) -> Vec<u8> {
    (0..len).map(|i| (i % 251) as u8 ^ salt).collect()
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn rfc3339_hour(t: u64) -> String {
    let t = t - t % 3_600;
    let days = t / 86_400;
    let z = days + 719_468;
    let era = z / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + u64::from(month <= 2);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:00:00Z",
        t % 86_400 / 3_600
    )
}

/// One raw HTTP exchange; returns status and body.
fn raw_http(
    port: u16,
    method: &str,
    target: &str,
    headers: &[(&str, &str)],
    body: &[u8],
) -> (u16, Vec<u8>) {
    let mut req = format!("{method} {target} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n");
    for (n, v) in headers {
        req.push_str(&format!("{n}: {v}\r\n"));
    }
    req.push_str(&format!("Content-Length: {}\r\n\r\n", body.len()));
    let mut stream = TcpStream::connect(("127.0.0.1", port)).unwrap();
    stream.write_all(req.as_bytes()).unwrap();
    stream.write_all(body).unwrap();
    let mut bytes = Vec::new();
    stream.read_to_end(&mut bytes).unwrap();
    let end = bytes.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
    let status = std::str::from_utf8(&bytes[9..12]).unwrap().parse().unwrap();
    (status, bytes[end + 4..].to_vec())
}

fn id_of(envelope: &[u8]) -> String {
    EnvelopeId::from_header_bytes(Envelope::decode(envelope).unwrap().header_bytes())
        .unwrap()
        .to_base32()
}

fn contains(hay: &[u8], needle: &[u8]) -> bool {
    hay.windows(needle.len()).any(|w| w == needle)
}

/// Every file under `dir`: names and bytes, concatenated.
fn tree_bytes(dir: &Path) -> Vec<u8> {
    let mut out = Vec::new();
    for entry in fs::read_dir(dir).unwrap() {
        let entry = entry.unwrap();
        out.extend_from_slice(entry.file_name().to_string_lossy().as_bytes());
        if entry.file_type().unwrap().is_dir() {
            out.extend(tree_bytes(&entry.path()));
        } else {
            out.extend(fs::read(entry.path()).unwrap());
        }
    }
    out
}

#[test]
fn send_list_receive_ack() {
    let dir = Scratch::new("flow");
    let mut log = Vec::new();
    let key = init(&dir, &mut log, "keys");
    let listener = bind();
    let port = listener.local_addr().unwrap().port();
    descriptor(&dir, &mut log, &key, "d.cbor", port, "262144");
    let server = DropServer::start(listener, &dir.0.join("d.cbor"), dir.0.join("store"));
    let base = format!("https://127.0.0.1:{port}/v1");
    let fp = run(&dir, &mut log, &["fingerprint", &dir.s("d.cbor")])
        .ok()
        .stdout;
    let fp = fp.trim();

    let message = b"Meet at the usual place.\n".to_vec();
    let file_a = pattern(5_000, 1);
    let file_b = pattern(3_000, 2);
    fs::write(dir.0.join("m.txt"), &message).unwrap();
    fs::write(dir.0.join("a.bin"), &file_a).unwrap();
    fs::write(dir.0.join("b.bin"), &file_b).unwrap();

    // Send to the address, with the pinned fingerprint and --out.
    let out = run(
        &dir,
        &mut log,
        &[
            "send",
            "--to",
            &base,
            "--fingerprint",
            fp,
            "--from",
            "Ada, ada@example.com",
            "--message",
            "m.txt",
            "--file",
            "a.bin",
            "--file",
            "b.bin",
            "--out",
            "sent.nightside",
            SWITCH,
        ],
    )
    .ok();
    let saved = fs::read(dir.0.join("sent.nightside")).unwrap();
    let id = id_of(&saved);
    assert_eq!(out.stdout, format!("{id}\n"));
    assert!(
        out.stderr
            .contains("warning: --insecure-plain-http-loopback is for tests only")
    );
    assert!(
        out.stderr.contains(
            "skipping onion address http://exampleabcxyz.onion/v1: this build has no Tor"
        )
    );
    assert!(out.stderr.contains(&format!(
        "sending to {base}, the descriptor's first http carrier address"
    )));
    assert!(!out.stderr.contains("not checked"));

    // The same envelope posted again: the same answer.
    let (status, body) = raw_http(
        port,
        "POST",
        "/v1/messages",
        &[("Content-Type", "application/cbor")],
        &saved,
    );
    assert_eq!((status, body.len()), (204, 0));

    // A second message, to the local descriptor file, unpinned.
    let out = run(
        &dir,
        &mut log,
        &[
            "send",
            "--to",
            &dir.s("d.cbor"),
            "--message",
            "m.txt",
            SWITCH,
        ],
    )
    .ok();
    assert!(
        out.stderr
            .contains("(not checked; pass --fingerprint to check it)")
    );
    let second = out.stdout.trim().to_owned();
    assert_eq!(second.len(), 52);

    // The listing: two entries, the hour of the commit.
    let before = now();
    let out = run(
        &dir,
        &mut log,
        &["inbox", "--at", &base, "--key", &key, "--list", SWITCH],
    )
    .ok();
    let hours = [rfc3339_hour(before - 60), rfc3339_hour(now())];
    let lines: Vec<&str> = out.stdout.lines().collect();
    assert_eq!(lines.len(), 2, "{}", out.stdout);
    // Within one hour the order is the drop's (here, by id).
    let first: Vec<&str> = lines
        .iter()
        .find(|l| l.starts_with(&id))
        .unwrap()
        .split(' ')
        .collect();
    assert_eq!(first[0], id);
    assert_eq!(first[1], saved.len().to_string());
    assert!(hours.contains(&first[2].to_owned()), "{}", first[2]);
    assert!(lines.iter().any(|l| l.starts_with(&second)));

    // Receive: identical bytes, 0600, manifests, ack.
    let out = run(
        &dir,
        &mut log,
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
    let msg_dir = dir.0.join("in").join(&id);
    assert_eq!(fs::read(msg_dir.join("part-1")).unwrap(), message);
    assert_eq!(fs::read(msg_dir.join("part-2")).unwrap(), file_a);
    assert_eq!(fs::read(msg_dir.join("part-3")).unwrap(), file_b);
    assert_eq!(
        fs::read(dir.0.join("in").join(&second).join("part-1")).unwrap(),
        message
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = |p: &Path| fs::metadata(p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&msg_dir.join("part-2")), 0o600);
        assert_eq!(mode(&msg_dir), 0o700);
    }
    assert!(
        out.stdout
            .contains(&format!("/ message {id}: part n is written to part-n"))
    );
    assert!(out.stdout.contains("/ name / 2: \"a.bin\""));
    // --from on the first message only.
    assert_eq!(
        out.stdout
            .matches("/ from / 2: \"Ada, ada@example.com\"")
            .count(),
        1,
        "{}",
        out.stdout
    );
    assert_eq!(out.stdout.matches("/ from /").count(), 1);
    assert!(out.stderr.contains("acknowledged 2 message(s)"));

    // Empty now.
    let out = run(
        &dir,
        &mut log,
        &["inbox", "--at", &base, "--key", &key, "--list", SWITCH],
    )
    .ok();
    assert_eq!(out.stdout, "");
    // The store holds no message or index entry.
    assert_eq!(fs::read_dir(server.store.join("m")).unwrap().count(), 0);
    assert_eq!(fs::read_dir(server.store.join("i")).unwrap().count(), 0);

    // H14 and secrets: nothing forbidden in the store, the server output
    // or any client output.
    let keys = KeyFile::load(Path::new(&key)).unwrap();
    let mut seeds = vec![
        keys.owner().ed25519_bytes().to_vec(),
        keys.owner().ml_dsa_87_bytes().to_vec(),
    ];
    for device in keys.devices() {
        for k in &device.keys {
            seeds.push(k.private_key.as_bytes().to_vec());
        }
    }
    let server_out = server.output();
    let request_lines = server.log_lines().join("\n");
    let store = tree_bytes(&server.store);
    for seed in &seeds {
        for window in seed.windows(8) {
            let hex: String = window.iter().map(|b| format!("{b:02x}")).collect();
            for (what, hay) in [("client output", &log), ("store", &store)] {
                assert!(!contains(hay, window), "seed bytes in {what}");
                assert!(!contains(hay, hex.as_bytes()), "seed hex in {what}");
            }
            assert!(!server_out.contains(&hex));
        }
    }
    assert!(!contains(&store, &message), "plaintext in the store");
    assert!(!contains(&store, b"127.0.0.1"));
    assert!(!contains(&store, b"a.bin"));
    for line in server.log_lines() {
        let parts: Vec<&str> = line.split(' ').collect();
        assert!(parts.len() == 3 || parts.len() == 4, "{line}");
        assert!(parts[0].ends_with(":00:00Z"), "{line}");
        assert!(
            ["descriptor", "messages", "message", "inbox", "ack"].contains(&parts[1]),
            "{line}"
        );
    }
    assert!(!request_lines.contains("127.0.0.1"));
    assert!(!request_lines.contains(&id));
    assert!(!request_lines.contains(&second));
    assert!(!request_lines.contains(&port.to_string()));
}

#[test]
fn other_key_gets_401() {
    let dir = Scratch::new("401");
    let mut log = Vec::new();
    let key = init(&dir, &mut log, "keys");
    let other = init(&dir, &mut log, "other");
    let listener = bind();
    let port = listener.local_addr().unwrap().port();
    descriptor(&dir, &mut log, &key, "d.cbor", port, "262144");
    let server = DropServer::start(listener, &dir.0.join("d.cbor"), dir.0.join("store"));
    let base = format!("https://127.0.0.1:{port}/v1");

    // The CLI refuses before signing anything.
    let out = run(
        &dir,
        &mut log,
        &["inbox", "--at", &base, "--key", &other, "--list", SWITCH],
    )
    .failed();
    assert_eq!(
        out.last_error(),
        "nightside: the descriptor's owner key is not this key file's owner key; this key file cannot authenticate at that drop"
    );
    // A request signed by the other key file reaches the drop: 401.
    let keys = KeyFile::load(Path::new(&other)).unwrap();
    let request = nightside_carriers::http::inbox_request(
        keys.owner(),
        &base,
        None,
        now(),
        Entropy::new([7; 32]),
    )
    .unwrap();
    let auth = request.headers[0].1.as_str();
    let (status, body) = raw_http(port, "GET", "/v1/inbox", &[("Authorization", auth)], &[]);
    assert_eq!((status, body), (401, vec![0xa1, 0x01, 0x09]));
    assert!(
        server
            .log_lines()
            .contains(&format!("{} inbox 401 auth", rfc3339_hour(now())))
    );
}

/// A fake drop that serves a descriptor with one flipped byte, and counts
/// the requests it gets.
fn fake_drop(bytes: Vec<u8>) -> (u16, Arc<AtomicUsize>) {
    let listener = bind();
    let port = listener.local_addr().unwrap().port();
    let count = Arc::new(AtomicUsize::new(0));
    let seen = Arc::clone(&count);
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { continue };
            seen.fetch_add(1, Ordering::Relaxed);
            let mut buf = [0u8; 4096];
            let _ = stream.read(&mut buf);
            let head = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/cbor\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                bytes.len()
            );
            let _ = stream.write_all(head.as_bytes());
            let _ = stream.write_all(&bytes);
        }
    });
    (port, count)
}

#[test]
fn tampered_descriptor_is_refused_before_sealing() {
    let dir = Scratch::new("tampered");
    let mut log = Vec::new();
    let key = init(&dir, &mut log, "keys");
    // The address names the fake drop's port.
    let listener = bind();
    let port = listener.local_addr().unwrap().port();
    drop(listener);
    descriptor(&dir, &mut log, &key, "d.cbor", port, "262144");
    let mut bytes = fs::read(dir.0.join("d.cbor")).unwrap();
    let at = bytes.len() - 20;
    bytes[at] ^= 0x01;
    let (fake, count) = fake_drop(bytes);
    fs::write(dir.0.join("m.txt"), b"hello").unwrap();
    let out = run(
        &dir,
        &mut log,
        &[
            "send",
            "--to",
            &format!("https://127.0.0.1:{fake}/v1"),
            "--message",
            "m.txt",
            "--out",
            "e.nightside",
            SWITCH,
        ],
    )
    .failed();
    assert!(
        out.last_error()
            .starts_with("nightside: descriptor rejected"),
        "{}",
        out.stderr
    );
    assert!(!dir.0.join("e.nightside").exists());
    assert!(out.stdout.is_empty());
    std::thread::sleep(Duration::from_millis(100));
    assert_eq!(
        count.load(Ordering::Relaxed),
        1,
        "only the descriptor was fetched"
    );

    // A redirect is not followed.
    let listener = bind();
    let redirect_port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { continue };
            let mut buf = [0u8; 4096];
            let _ = stream.read(&mut buf);
            let _ = stream.write_all(
                format!("HTTP/1.1 302 Found\r\nLocation: https://127.0.0.1:{fake}/.well-known/nightside\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").as_bytes(),
            );
        }
    });
    let before = count.load(Ordering::Relaxed);
    let out = run(
        &dir,
        &mut log,
        &[
            "send",
            "--to",
            &format!("https://127.0.0.1:{redirect_port}/v1"),
            "--message",
            "m.txt",
            SWITCH,
        ],
    )
    .failed();
    assert!(out.last_error().contains("status 302"), "{}", out.stderr);
    assert_eq!(count.load(Ordering::Relaxed), before);
}

#[test]
fn wrong_fingerprint_and_oversize_send_nothing() {
    let dir = Scratch::new("oversize");
    let mut log = Vec::new();
    let key = init(&dir, &mut log, "keys");
    let other = init(&dir, &mut log, "other");
    let other_fp = run(&dir, &mut log, &["fingerprint", &other]).ok().stdout;
    let listener = bind();
    let port = listener.local_addr().unwrap().port();
    descriptor(&dir, &mut log, &key, "d.cbor", port, "4096");
    let server = DropServer::start(listener, &dir.0.join("d.cbor"), dir.0.join("store"));
    let base = format!("https://127.0.0.1:{port}/v1");
    fs::write(dir.0.join("m.txt"), b"hello").unwrap();
    fs::write(dir.0.join("big.bin"), pattern(8_000, 3)).unwrap();

    let out = run(
        &dir,
        &mut log,
        &[
            "send",
            "--to",
            &base,
            "--fingerprint",
            other_fp.trim(),
            "--message",
            "m.txt",
            SWITCH,
        ],
    )
    .failed();
    assert!(
        out.last_error()
            .contains("does not match --fingerprint; nothing sealed")
    );

    let out = run(
        &dir,
        &mut log,
        &[
            "send",
            "--to",
            &base,
            "--file",
            "big.bin",
            "--out",
            "big.nightside",
            SWITCH,
        ],
    )
    .failed();
    assert!(
        out.last_error()
            .contains("over the drop's compact cap of 4096 bytes; nothing sent"),
        "{}",
        out.stderr
    );
    assert!(!dir.0.join("big.nightside").exists());
    // The drop saw descriptor fetches only.
    let lines = server.log_lines();
    assert_eq!(lines.len(), 2, "{lines:?}");
    assert!(lines.iter().all(|l| l.ends_with(" descriptor 200")));

    // Within the cap it goes through.
    run(
        &dir,
        &mut log,
        &["send", "--to", &base, "--message", "m.txt", SWITCH],
    )
    .ok();
    assert!(
        server
            .log_lines()
            .last()
            .unwrap()
            .ends_with(" messages 204")
    );
}

#[test]
fn failed_open_is_reported_and_kept_unless_asked() {
    let dir = Scratch::new("failed-open");
    let mut log = Vec::new();
    let key = init(&dir, &mut log, "keys");
    let listener = bind();
    let port = listener.local_addr().unwrap().port();
    descriptor(&dir, &mut log, &key, "d.cbor", port, "262144");
    let server = DropServer::start(listener, &dir.0.join("d.cbor"), dir.0.join("store"));
    let base = format!("https://127.0.0.1:{port}/v1");
    fs::write(dir.0.join("m.txt"), b"hello").unwrap();
    run(
        &dir,
        &mut log,
        &[
            "send",
            "--to",
            &base,
            "--message",
            "m.txt",
            "--out",
            "e.nightside",
            SWITCH,
        ],
    )
    .ok();
    // The same header with a flipped byte in part 1's chunk: the drop
    // cannot tell; the opener can. Post it under a fresh store entry by
    // acking the good copy first.
    let good = fs::read(dir.0.join("e.nightside")).unwrap();
    let id = id_of(&good);
    run(
        &dir,
        &mut log,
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
    fs::remove_dir_all(dir.0.join("in")).unwrap();
    let mut bad = good.clone();
    let at = bad.len() - 5;
    bad[at] ^= 1;
    let (status, _) = raw_http(
        port,
        "POST",
        "/v1/messages",
        &[("Content-Type", "application/cbor")],
        &bad,
    );
    assert_eq!(status, 204);

    let out = run(
        &dir,
        &mut log,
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
    .failed();
    assert!(
        out.stderr
            .contains(&format!("nightside: message {id} did not open: ")),
        "{}",
        out.stderr
    );
    assert!(out.stderr.contains("; not written"));
    assert_eq!(
        out.last_error(),
        "nightside: 1 of 1 message(s) were not written (see above)"
    );
    assert!(!dir.0.join("in").join(&id).exists());
    // Not acknowledged: still listed.
    let out = run(
        &dir,
        &mut log,
        &["inbox", "--at", &base, "--key", &key, "--list", SWITCH],
    )
    .ok();
    assert!(out.stdout.starts_with(&id));
    // --ack-failed acknowledges it.
    let out = run(
        &dir,
        &mut log,
        &[
            "inbox",
            "--at",
            &base,
            "--key",
            &key,
            "--out-dir",
            &dir.s("in"),
            "--ack-failed",
            SWITCH,
        ],
    )
    .failed();
    assert!(out.stderr.contains("acknowledged 1 message(s)"));
    let out = run(
        &dir,
        &mut log,
        &["inbox", "--at", &base, "--key", &key, "--list", SWITCH],
    )
    .ok();
    assert_eq!(out.stdout, "");
    drop(server);
}

#[test]
fn onion_only_and_plain_http_are_refused() {
    let dir = Scratch::new("onion");
    let mut log = Vec::new();
    let key = init(&dir, &mut log, "keys");
    run(
        &dir,
        &mut log,
        &[
            "descriptor",
            "--key",
            &key,
            "--out",
            &dir.s("d.cbor"),
            "--carrier",
            "onion=http://exampleabcxyz.onion/v1",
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
    fs::write(dir.0.join("m.txt"), b"hello").unwrap();
    let out = run(
        &dir,
        &mut log,
        &["send", "--to", &dir.s("d.cbor"), "--message", "m.txt"],
    )
    .failed();
    assert_eq!(
        out.last_error(),
        "nightside: the descriptor has no https address of an http carrier, and this build cannot reach onion addresses"
    );
    let out = run(
        &dir,
        &mut log,
        &[
            "send",
            "--to",
            "http://exampleabcxyz.onion/v1",
            "--message",
            "m.txt",
        ],
    )
    .failed();
    assert!(
        out.last_error()
            .contains("onion address, and this build has no Tor")
    );
    let out = run(
        &dir,
        &mut log,
        &[
            "send",
            "--to",
            "http://127.0.0.1:9/v1",
            "--message",
            "m.txt",
        ],
    );
    assert_eq!(out.code, 2);
}

#[test]
fn clock_skew_401_shows_the_drops_date() {
    let dir = Scratch::new("skew");
    let mut log = Vec::new();
    let key = init(&dir, &mut log, "keys");
    let listener = bind();
    let port = listener.local_addr().unwrap().port();
    descriptor(&dir, &mut log, &key, "d.cbor", port, "262144");
    // The drop's clock is 1,000 seconds behind this one.
    let _server = DropServer::start_with(
        listener,
        &dir.0.join("d.cbor"),
        dir.0.join("store"),
        Options {
            clock: Clock::Fixed(now() - 1_000),
            ..Options::default()
        },
    );
    let base = format!("https://127.0.0.1:{port}/v1");
    let out = run(
        &dir,
        &mut log,
        &["inbox", "--at", &base, "--key", &key, "--list", SWITCH],
    )
    .failed();
    let error = out.last_error();
    assert!(
        error.starts_with("nightside: cannot list the inbox: the drop refused owner authentication (status 401, error auth); a clock more than 300 seconds off causes this: the drop's Date is "),
        "{error}"
    );
    assert!(
        error.contains(" GMT, this computer's clock reads 20"),
        "{error}"
    );
}
