// SPDX-License-Identifier: Apache-2.0 OR MIT
//! End to end on 127.0.0.1 for 0.4: key addresses and name addresses
//! (spec/discovery.md), the DNS over HTTPS lookup, receipts and replies
//! (spec/carriers/http.md H32 to H35), with the `nightside` binary, the
//! drop server in this process, the DNS over HTTPS server of
//! `support/doh.rs` and the fake Tor of `support/fake_tor.rs`. Nothing
//! here reaches any host but 127.0.0.1, and every file goes under
//! `target/`.

use std::fs;
use std::io::Write;
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;

use nightside_core::ReplyObject;
use nightside_drop::log::Log;
use nightside_drop::{Options, prepare, run_server};

#[path = "support/doh.rs"]
mod doh;
#[path = "support/fake_tor.rs"]
#[allow(dead_code)]
mod fake_tor;
#[path = "support/sync.rs"]
mod sync;
use doh::{Answer, DohServer, record};
use fake_tor::{FakeTor, Mode};
use sync::{feed, wait_for};

const BIN: &str = env!("CARGO_BIN_EXE_nightside");
const SWITCH: &str = "--insecure-plain-http-loopback";
const NAME: &str = "tips@example.com";
const ONION: &str = "exampleabcxyz.onion";

fn vectors() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../test-vectors/v1/discovery/doh")
}

struct Scratch(PathBuf);

impl Scratch {
    fn new(name: &str) -> Self {
        static COUNTER: AtomicU32 = AtomicU32::new(0);
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!(
            "nightside-cli-receipts-{}-{name}-{n}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }

    fn s(&self, rel: &str) -> String {
        self.0.join(rel).to_str().unwrap().to_owned()
    }

    fn write(&self, rel: &str, bytes: &[u8]) -> String {
        fs::write(self.0.join(rel), bytes).unwrap();
        self.s(rel)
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
    fn failed(self) -> Self {
        assert_eq!(
            self.code, 1,
            "stdout: {} stderr: {}",
            self.stdout, self.stderr
        );
        self
    }

    fn last_error(&self) -> &str {
        self.stderr.lines().last().unwrap_or("")
    }

    /// The receipt phrase shown on standard error, if any.
    fn phrase(&self) -> Option<String> {
        self.stderr
            .lines()
            .find_map(|l| l.strip_prefix("nightside:     "))
            .map(str::to_owned)
    }
}

fn run_with(dir: &Scratch, args: &[&str], stdin: &[u8]) -> Out {
    let mut child = Command::new(BIN)
        .args(args)
        .current_dir(&dir.0)
        .env("HOME", dir.0.join("home"))
        .env("XDG_CONFIG_HOME", dir.0.join("xdg"))
        .env("XDG_STATE_HOME", dir.0.join("state"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    feed(child.stdin.take().unwrap(), stdin);
    let output = child.wait_with_output().unwrap();
    Out {
        code: output.status.code().unwrap_or(-1),
        stdout: String::from_utf8(output.stdout).unwrap(),
        stderr: String::from_utf8(output.stderr).unwrap(),
    }
}

fn run(dir: &Scratch, args: &[&str]) -> Out {
    run_with(dir, args, b"")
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

/// The drop server in this process, on a real socket, with `--log`.
struct DropServer {
    port: u16,
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
    output: Sink,
    store: PathBuf,
}

impl DropServer {
    fn start(listener: TcpListener, descriptor: &Path, store: PathBuf, receipts: bool) -> Self {
        let options = Options {
            log: true,
            receipts,
            ..Options::default()
        };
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

    /// How many requests the drop has logged so far (after its two start
    /// lines).
    fn requests_now(&self) -> usize {
        let out = String::from_utf8(self.output.0.lock().unwrap().clone()).unwrap();
        out.lines().count().saturating_sub(2)
    }

    /// How many requests the drop has logged, once there are at least `n`.
    /// A request is logged just after its response is written, so its line
    /// can arrive after the client has the response.
    #[track_caller]
    fn requests_from(&self, n: usize) -> usize {
        wait_for(&format!("{n} logged requests"), || self.requests_now() >= n);
        self.requests_now()
    }

    /// Stops the drop and returns how many requests it logged. Stopping
    /// waits for every connection in flight, and a request is logged before
    /// its connection ends, so every request it took is counted.
    fn finish(&mut self) -> usize {
        self.halt();
        self.requests_now()
    }

    fn halt(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        let _ = TcpStream::connect(("127.0.0.1", self.port));
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

impl Drop for DropServer {
    fn drop(&mut self) {
        self.halt();
    }
}

/// A key file, a signed descriptor and a drop.
struct Setup {
    dir: Scratch,
    key: String,
    fp: String,
    base: String,
    drop: DropServer,
}

/// `init` into `name`; returns the key file path and its fingerprint.
fn init(dir: &Scratch, name: &str) -> (String, String) {
    run(dir, &["init", "--dir", &dir.s(name)]).ok();
    let key = dir.s(&format!("{name}/key.cbor"));
    let fp = run(dir, &["fingerprint", &key])
        .ok()
        .stdout
        .trim()
        .to_owned();
    (key, fp)
}

impl Setup {
    /// A drop for a descriptor with `extra` options (suites, carriers,
    /// more profiles), profile tip, the drop's own http address at
    /// `https://127.0.0.1:PORT/v1`, or at the port of `front` when given
    /// (a server in front of the drop).
    fn new(name: &str, extra: &[&str], receipts: bool, front: Option<u16>) -> Self {
        let dir = Scratch::new(name);
        let (key, fp) = init(&dir, "keys");
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = front.unwrap_or_else(|| listener.local_addr().unwrap().port());
        let base = format!("https://127.0.0.1:{port}/v1");
        let http = format!("http={base}");
        let mut args = vec![
            "descriptor",
            "--key",
            &key,
            "--out",
            "d.cbor",
            "--carrier",
            &http,
            "--limit-compact",
            "65536",
            "--limit-message",
            "1000000",
            "--accept",
            "tip/v1",
            "--profile",
            "tip",
        ];
        args.extend_from_slice(extra);
        run(&dir, &args).ok();
        let drop = DropServer::start(
            listener,
            &dir.0.join("d.cbor"),
            dir.0.join("store"),
            receipts,
        );
        Self {
            dir,
            key,
            fp,
            base,
            drop,
        }
    }

    /// The text of a `_nightside` record for this drop.
    fn record(&self, k: &str) -> String {
        format!("v=ns1; k={k}; d={}", self.base)
    }

    fn inbox(&self, out: &str) -> Out {
        run(
            &self.dir,
            &[
                "inbox",
                "--at",
                &self.base,
                "--key",
                &self.key,
                "--out-dir",
                out,
                SWITCH,
            ],
        )
    }

    fn listed(&self) -> usize {
        run(
            &self.dir,
            &[
                "inbox", "--at", &self.base, "--key", &self.key, "--list", SWITCH,
            ],
        )
        .ok()
        .stdout
        .lines()
        .count()
    }
}

/// Every file under `dir`, recursively.
fn files_under(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries {
        let path = entry.unwrap().path();
        if path.is_dir() {
            files_under(&path, out);
        } else {
            out.push(path);
        }
    }
}

/// No file under `dir` holds the phrase's ten words in sequence.
#[track_caller]
fn absent_from_disk(dir: &Path, phrase: &str) {
    let mut files = Vec::new();
    files_under(dir, &mut files);
    assert!(!files.is_empty());
    for file in files {
        let bytes = fs::read(&file).unwrap();
        assert!(
            !bytes.windows(phrase.len()).any(|w| w == phrase.as_bytes()),
            "the phrase is in {}",
            file.display()
        );
    }
}

#[test]
fn name_address_send_inbox_reply_receipt_for_both_suites() {
    for suite in ["mlkem1024-p384", "xwing"] {
        let s = Setup::new(&format!("loop-{suite}"), &["--suite", suite], true, None);
        let doh = DohServer::start(None);
        doh.answer(Answer::Records(vec![record(&s.record(&s.fp))], false));
        let url = doh.url();
        let message = s.dir.write("m.txt", b"The ledger is in the blue folder.\n");
        let sent = run(
            &s.dir,
            &[
                "send",
                "--to",
                NAME,
                "--doh",
                &url,
                SWITCH,
                "--message",
                &message,
            ],
        )
        .ok();
        let id = sent.stdout.trim().to_owned();
        assert_eq!(sent.stdout, format!("{id}\n"), "only the id on stdout");
        assert_eq!(id.len(), 52);
        assert!(
            sent.stderr
                .contains("looking up the TXT record tips._nightside.example.com")
        );
        assert!(sent.stderr.contains("that server learns the name"));
        assert!(
            sent.stderr.contains("not validated with DNSSEC"),
            "{}",
            sent.stderr
        );
        assert!(
            sent.stderr
                .contains("checked against the k of the DNS record"),
            "{}",
            sent.stderr
        );
        assert!(sent.stderr.contains(&format!("drop address: {NAME}")));
        let phrase = sent.phrase().expect("a phrase for tip");
        assert_eq!(phrase.split(' ').count(), 10);
        assert_eq!(sent.stderr.matches(&phrase).count(), 1, "shown once");
        // The query: RFC 8484 wire format, POST, for TXT at the record
        // name, with ID 0 and the DO bit.
        let queries = doh.queries();
        assert_eq!(queries.len(), 1);
        assert_eq!(queries[0].method, "POST");
        assert_eq!(queries[0].content_type, "application/dns-message");
        assert_eq!(
            queries[0].body,
            nightside_discovery::encode_query("tips._nightside.example.com").unwrap()
        );

        let ask = |args: &[&str], stdin: &[u8]| {
            let mut all = vec!["receipt", "--at", NAME, "--doh", &url, SWITCH];
            all.extend_from_slice(args);
            run_with(&s.dir, &all, stdin)
        };
        let typed = format!("  {}  \n", phrase.to_uppercase());
        let held = ask(&[], typed.as_bytes()).ok();
        assert_eq!(
            held.stdout, "status: held\nreply: none\n",
            "{}",
            held.stderr
        );
        assert!(held.stderr.contains("they show as you type"));
        assert!(!held.stderr.contains(&phrase));

        // The owner fetches it: reply-to holds the public facts.
        let inbox = s.dir.s("in");
        s.inbox(&inbox).ok();
        let reply_to = fs::read_to_string(s.dir.0.join("in").join(&id).join("reply-to")).unwrap();
        let lines: Vec<&str> = reply_to.lines().collect();
        assert_eq!(lines.len(), 5, "{reply_to}");
        assert_eq!(lines[0], "nightside reply target 1");
        assert!(lines[1].starts_with("receipt ") && lines[1].len() == 8 + 52);
        assert_eq!(lines[2], "profile tip");
        assert_eq!(lines[3], format!("suite {suite}"));
        assert!(lines[4].starts_with("key "));
        let acked = ask(&[], format!("{phrase}\n").as_bytes()).ok();
        assert_eq!(acked.stdout, "status: acknowledged\nreply: none\n");

        // The owner answers, with a text and a file.
        let answer = b"Thank you. Can you send the second page?\n".to_vec();
        let attached: Vec<u8> = (0..3000u32).map(|i| (i % 251) as u8).collect();
        let r = s.dir.write("r.txt", &answer);
        let f = s.dir.write("page.bin", &attached);
        let replied = run(
            &s.dir,
            &[
                "reply",
                "--at",
                &s.base,
                "--key",
                &s.key,
                "--to-message",
                &format!("{inbox}/{id}"),
                "--message",
                &r,
                "--file",
                &f,
                SWITCH,
            ],
        )
        .ok();
        assert_eq!(replied.stdout.trim().len(), 52);
        assert!(replied.stderr.contains("the drop filed the reply"));

        // The sender reads it: verified, then opened, byte for byte.
        let words: Vec<&str> = phrase.split(' ').collect();
        let read = ask(&words, b"").ok();
        let expected = format!(
            "status: acknowledged\nreply: from the owner, signature verified\n{}",
            String::from_utf8(answer.clone()).unwrap()
        );
        assert_eq!(read.stdout, expected, "{}", read.stderr);
        assert!(read.stderr.contains("1 more part(s)"));
        let got = s.dir.s("got");
        let read = ask(&["--out-dir", &got], phrase.as_bytes()).ok();
        assert!(
            read.stdout.contains("signature verified"),
            "{}",
            read.stdout
        );
        assert_eq!(fs::read(s.dir.0.join("got/part-1")).unwrap(), answer);
        assert_eq!(fs::read(s.dir.0.join("got/part-2")).unwrap(), attached);

        // A second, different reply is refused by the drop.
        let other = s.dir.write("r2.txt", b"Another answer.\n");
        let again = run(
            &s.dir,
            &[
                "reply",
                "--at",
                &s.base,
                "--key",
                &s.key,
                "--to-message",
                &format!("{inbox}/{id}"),
                "--message",
                &other,
                SWITCH,
            ],
        )
        .failed();
        assert!(
            again
                .last_error()
                .contains("already holds a different reply"),
            "{}",
            again.stderr
        );

        // The phrase is in no file of the run: not the drop's store, not
        // the state directory, not the messages or the reply written.
        absent_from_disk(&s.dir.0, &phrase);
    }
}

#[test]
fn tampered_reply_is_refused_and_nothing_written() {
    let s = Setup::new("tampered", &[], true, None);
    let message = s.dir.write("m.txt", b"hello\n");
    let sent = run(
        &s.dir,
        &["send", "--to", &s.base, SWITCH, "--message", &message],
    )
    .ok();
    let id = sent.stdout.trim().to_owned();
    let phrase = sent.phrase().unwrap();
    assert!(sent.stderr.contains(&format!("drop address: {}", s.base)));
    let inbox = s.dir.s("in");
    s.inbox(&inbox).ok();
    let r = s.dir.write("r.txt", b"genuine\n");
    run(
        &s.dir,
        &[
            "reply",
            "--at",
            &s.base,
            "--key",
            &s.key,
            "--to-message",
            &format!("{inbox}/{id}"),
            "--message",
            &r,
            SWITCH,
        ],
    )
    .ok();
    // Flip one byte of the stored reply envelope's last chunk tag.
    let dir = s.drop.store.join("p");
    let file = fs::read_dir(&dir).unwrap().next().unwrap().unwrap().path();
    let bytes = fs::read(&file).unwrap();
    let mut reply = ReplyObject::decode(&bytes[8..]).unwrap();
    let last = reply.envelope.len() - 1;
    reply.envelope[last] ^= 1;
    let mut tampered = bytes[..8].to_vec();
    tampered.extend(reply.encode().unwrap());
    fs::write(&file, tampered).unwrap();
    let got = s.dir.s("got");
    let out = run_with(
        &s.dir,
        &["receipt", "--at", &s.base, SWITCH, "--out-dir", &got],
        phrase.as_bytes(),
    )
    .failed();
    assert!(
        out.last_error().contains("does not verify") && out.last_error().contains("unopened"),
        "{}",
        out.stderr
    );
    assert_eq!(out.stdout, "status: acknowledged\n");
    assert!(!Path::new(&got).exists());
}

#[test]
fn key_address_through_tor_and_its_refusals() {
    let s = Setup::new(
        "key",
        &["--carrier", &format!("onion=http://{ONION}/v1")],
        true,
        None,
    );
    let tor = FakeTor::start(Mode::Forward(s.drop.port));
    let address = format!("ns1:{}@{ONION}", s.fp.to_uppercase());
    let message = s.dir.write("m.txt", b"via the key address\n");
    let sent = run(
        &s.dir,
        &[
            "send",
            "--to",
            &address,
            "--tor-proxy",
            &tor.arg(),
            "--message",
            &message,
        ],
    )
    .ok();
    assert!(
        sent.stderr.contains("checked against the key address"),
        "{}",
        sent.stderr
    );
    let canonical = format!("ns1:{}@{ONION}", s.fp);
    assert!(sent.stderr.contains(&format!("drop address: {canonical}")));
    let phrase = sent.phrase().unwrap();
    let seen = tor.seen();
    assert_eq!(seen.len(), 2, "descriptor and post: {seen:?}");
    for c in &seen {
        assert_eq!((c.atyp, c.host.as_str(), c.port), (3, ONION, 80));
        assert_eq!((&c.user, &c.pass), (&seen[0].user, &seen[0].pass));
    }
    let asked = run_with(
        &s.dir,
        &["receipt", "--at", &canonical, "--tor-proxy", &tor.arg()],
        phrase.as_bytes(),
    )
    .ok();
    assert_eq!(asked.stdout, "status: held\nreply: none\n");
    let pair = tor.seen()[2].user.clone();
    assert_ne!(pair, seen[0].user, "a new circuit for the receipt run");

    // A key address with another owner's fingerprint: the descriptor is
    // fetched and refused, nothing is sealed or posted.
    let (_, other) = init(&s.dir, "other");
    let before = tor.seen().len();
    let out = run(
        &s.dir,
        &[
            "send",
            "--to",
            &format!("ns1:{other}@{ONION}"),
            "--tor-proxy",
            &tor.arg(),
            "--message",
            &message,
        ],
    )
    .failed();
    assert!(
        out.last_error().contains(&s.fp) && out.last_error().contains(&other),
        "{}",
        out.stderr
    );
    assert!(out.phrase().is_none());
    assert_eq!(tor.seen().len(), before + 1, "the descriptor fetch only");

    // --fingerprint that differs from the key address: nothing fetched.
    let before = tor.seen().len();
    let out = run(
        &s.dir,
        &[
            "send",
            "--to",
            &canonical,
            "--fingerprint",
            &other,
            "--tor-proxy",
            &tor.arg(),
            "--message",
            &message,
        ],
    )
    .failed();
    assert!(out.last_error().contains(&s.fp) && out.last_error().contains(&other));
    assert_eq!(tor.seen().len(), before);

    // Without the proxy, an onion key address fails before any request.
    let out = run(&s.dir, &["send", "--to", &canonical, "--message", &message]).failed();
    assert!(out.last_error().contains("--tor-proxy"), "{}", out.stderr);
    assert_eq!(s.listed(), 1);
}

#[test]
fn name_address_through_tor_shares_one_circuit() {
    let s = Setup::new(
        "tor-name",
        &["--carrier", &format!("onion=http://{ONION}/v1")],
        true,
        None,
    );
    // One listener for both onion hosts: DNS over HTTPS on /dns-query,
    // the drop for everything else.
    let front = DohServer::start(Some(s.drop.port));
    front.answer(Answer::Records(
        vec![record(&format!(
            "v=ns1; k={}; d=https://drop.example.net/v1; o=http://{ONION}/v1",
            s.fp
        ))],
        true,
    ));
    let tor = FakeTor::start(Mode::Forward(front.port));
    let message = s.dir.write("m.txt", b"through Tor\n");
    // --via onion: the descriptor's onion address only (H37, 1); its
    // https one would also be tried through Tor without it (H37, 2).
    let sent = run(
        &s.dir,
        &[
            "send",
            "--to",
            NAME,
            "--doh",
            "http://dohexampleabc.onion/dns-query",
            "--tor-proxy",
            &tor.arg(),
            "--via",
            "onion",
            "--message",
            &message,
        ],
    )
    .ok();
    assert!(
        sent.stderr.contains("validated the answer with DNSSEC"),
        "{}",
        sent.stderr
    );
    assert!(
        sent.stderr
            .contains("through the Tor proxy; that server learns")
    );
    let seen = tor.seen();
    assert_eq!(seen.len(), 3, "lookup, descriptor, post: {seen:?}");
    assert_eq!(seen[0].host, "dohexampleabc.onion");
    assert_eq!(seen[1].host, ONION);
    assert_eq!(seen[2].host, ONION);
    for c in &seen {
        assert_eq!(c.atyp, 3);
        assert!(c.user.is_some());
        assert_eq!(
            (&c.user, &c.pass),
            (&seen[0].user, &seen[0].pass),
            "one pair"
        );
    }
    // Nothing went around the proxy: every connection the front took came
    // through the fake Tor.
    assert_eq!(front.connections(), seen.len());
    assert_eq!(front.queries().len(), 1);

    // An onion --doh without a proxy fails before any request.
    let out = run(
        &s.dir,
        &[
            "send",
            "--to",
            NAME,
            "--doh",
            "http://dohexampleabc.onion/dns-query",
            "--message",
            &message,
        ],
    )
    .failed();
    assert!(out.last_error().contains("--tor-proxy"), "{}", out.stderr);
    assert_eq!(front.connections(), seen.len());
}

#[test]
fn name_address_refusals() {
    let s = Setup::new("refusals", &[], true, None);
    let doh = DohServer::start(None);
    let url = doh.url();
    let message = s.dir.write("m.txt", b"x\n");
    let send = |extra: &[&str]| {
        let mut args = vec!["send", "--to", NAME, SWITCH, "--message", &message];
        args.extend_from_slice(extra);
        run(&s.dir, &args)
    };
    let (_, other) = init(&s.dir, "other");

    // No --doh: a usage error before any network activity.
    let out = send(&[]);
    assert_eq!(out.code, 2, "{}", out.stderr);
    assert!(out.last_error().contains("--doh URL"), "{}", out.stderr);
    assert!(out.last_error().contains("the choice is yours"));
    // Counted again, exactly, once the drop has stopped (at the end).
    assert_eq!((doh.connections(), s.drop.requests_now()), (0, 0));

    // A record whose k is not the descriptor's: fetched, refused, both
    // fingerprints shown, nothing sent.
    doh.answer(Answer::Records(vec![record(&s.record(&other))], false));
    let out = send(&["--doh", &url]).failed();
    assert!(
        out.last_error().contains(&s.fp) && out.last_error().contains(&other),
        "{}",
        out.stderr
    );
    assert_eq!(s.drop.requests_from(1), 1, "the descriptor only");

    // --fingerprint that differs from the record's k: stopped before the
    // descriptor is fetched, both shown.
    doh.answer(Answer::Records(vec![record(&s.record(&s.fp))], false));
    let out = send(&["--doh", &url, "--fingerprint", &other]).failed();
    let e = out.last_error();
    assert!(
        e.contains(&s.fp) && e.contains(&other) && e.contains("cannot tell which"),
        "{e}"
    );
    assert_eq!(s.drop.requests_now(), 1);

    // SERVFAIL, the bogus answer of a validating server, from the
    // discovery vectors; and another error code.
    let bin = |name: &str| fs::read(vectors().join(name)).unwrap();
    doh.answer(Answer::Fixed(bin("servfail.bin")));
    let out = send(&["--doh", &url]).failed();
    assert!(
        out.last_error().contains("SERVFAIL") && out.last_error().contains("bogus"),
        "{}",
        out.stderr
    );
    doh.answer(Answer::Fixed(bin("refused.bin")));
    let out = send(&["--doh", &url]).failed();
    assert!(out.last_error().contains("DNS error 5"), "{}", out.stderr);
    doh.answer(Answer::Status(503));
    let out = send(&["--doh", &url]).failed();
    assert!(out.last_error().contains("status 503"), "{}", out.stderr);

    // Zero records: NXDOMAIN from the vectors, and a name with only
    // another TXT record. Two v=ns1 records.
    doh.answer(Answer::Fixed(bin("nxdomain.bin")));
    let out = send(&["--doh", &url]).failed();
    assert!(
        out.last_error().contains("no v=ns1 TXT record"),
        "{}",
        out.stderr
    );
    doh.answer(Answer::Records(vec![record("v=spf1 -all")], false));
    let out = send(&["--doh", &url]).failed();
    assert!(out.last_error().contains("no v=ns1 TXT record"));
    doh.answer(Answer::Records(
        vec![record(&s.record(&s.fp)), record(&s.record(&other))],
        false,
    ));
    let out = send(&["--doh", &url]).failed();
    assert!(
        out.last_error().contains("more than one v=ns1"),
        "{}",
        out.stderr
    );

    // An onion-only record without a proxy: refused, nothing fetched.
    doh.answer(Answer::Records(
        vec![record(&format!("v=ns1; k={}; o=http://{ONION}/v1", s.fp))],
        false,
    ));
    let out = send(&["--doh", &url]).failed();
    assert!(
        out.last_error().contains("only an onion address"),
        "{}",
        out.stderr
    );
    assert!(out.last_error().contains("--tor-proxy"));

    // A record the parser refuses.
    doh.answer(Answer::Records(
        vec![record(&format!("v=ns1; k={}", s.fp))],
        false,
    ));
    let out = send(&["--doh", &url]).failed();
    assert!(out.last_error().contains("invalid"), "{}", out.stderr);
    assert_eq!(
        s.drop.requests_now(),
        1,
        "no request reached the drop after the first"
    );
    assert_eq!(s.listed(), 0);

    // Malformed addresses and --doh values are usage errors.
    for (to, doh_url) in [
        ("tips@exämple.com", url.as_str()),
        ("ti_ps@example.com", url.as_str()),
        ("ns1:abc@example.com", url.as_str()),
        (NAME, "http://127.0.0.1:1/dns-query"),
        (NAME, "https://127.0.0.1:1/dns-query?dns=x"),
    ] {
        let out = run(
            &s.dir,
            &["send", "--to", to, "--doh", doh_url, "--message", &message],
        );
        assert_eq!(out.code, 2, "{to} {doh_url}: {}", out.stderr);
    }
    let out = run(&s.dir, &["send", "--to", "tips@exämple.com", "--doh", &url]);
    assert!(out.last_error().contains("A-label"), "{}", out.stderr);
    // Once the drop has stopped, every request it took is counted: the
    // first refused send's descriptor fetch, then the listing's requests
    // (a descriptor fetch and the inbox), and nothing else.
    let mut s = s;
    assert_eq!(s.drop.finish(), 1 + 2);
}

#[test]
fn receipts_by_profile_and_the_dns_record_line() {
    let s = Setup::new(
        "profiles",
        &["--profile", "contact", "--profile", "file"],
        true,
        None,
    );
    let d = s.dir.s("d.cbor");
    let key = s.key.clone();
    let message = s.dir.write("m.txt", b"local\n");
    let mut n = 0;
    let mut seal = |extra: &[&str]| {
        n += 1;
        let out_file = s.dir.s(&format!("e{n}.nightside"));
        let mut args = vec![
            "seal",
            "--to",
            &d,
            "--out",
            &out_file,
            "--message",
            &message,
        ];
        args.extend_from_slice(extra);
        let out = run(&s.dir, &args).ok();
        let opened = s.dir.s(&format!("o{n}"));
        run(
            &s.dir,
            &["open", &out_file, "--out-dir", &opened, "--key", &key],
        )
        .ok();
        (out, Path::new(&opened).join("reply-to").exists())
    };
    for profile in ["tip", "contact"] {
        let (out, reply_to) = seal(&["--profile", profile]);
        assert!(out.phrase().is_some(), "{profile}: {}", out.stderr);
        // spec/carriers/file.md, Receipts: the note comes before the
        // drop address.
        let works = out
            .stderr
            .find("this receipt works only once the file reaches a drop")
            .expect("the receipt note");
        let address = out.stderr.find("drop address: ").unwrap();
        assert!(works < address, "{}", out.stderr);
        assert!(
            out.stderr
                .contains("this descriptor lists https://127.0.0.1:")
        );
        assert!(reply_to, "{profile}");
        let (out, reply_to) = seal(&["--profile", profile, "--no-receipt"]);
        assert!(out.phrase().is_none());
        assert!(!reply_to);
    }
    let (out, reply_to) = seal(&["--profile", "file"]);
    assert!(out.phrase().is_none() && !reply_to);

    // With the envelope on standard output, the phrase stays on standard
    // error: the armor block is all of standard output.
    let out = run(
        &s.dir,
        &[
            "seal",
            "--to",
            &d,
            "--out",
            "-",
            "--armor",
            "--profile",
            "tip",
            "--message",
            &message,
        ],
    )
    .ok();
    assert!(
        out.stdout
            .starts_with("-----BEGIN NIGHTSIDE MESSAGE-----\n")
    );
    assert!(out.stdout.ends_with("-----END NIGHTSIDE MESSAGE-----\n"));
    let phrase = out.phrase().unwrap();
    assert!(!out.stdout.contains(&phrase));

    // A message without reply-to cannot be answered, said before any
    // request.
    let out = run(
        &s.dir,
        &[
            "reply",
            "--at",
            &s.base,
            "--key",
            &key,
            "--to-message",
            &s.dir.s("o2"),
            "--message",
            &message,
            SWITCH,
        ],
    )
    .failed();
    assert!(
        out.last_error().contains("has no reply-to file"),
        "{}",
        out.stderr
    );
    // Counted again, exactly, once the drop has stopped (at the end).
    assert_eq!(s.drop.requests_now(), 0);

    // The TXT record line for the owner's DNS provider.
    let out = run(&s.dir, &["descriptor", "--print-dns", &d]).ok();
    let line = out.stdout.trim_end();
    let (name, text) = line.split_once("  3600  IN  TXT  ").unwrap();
    assert_eq!(name, "LOCAL._nightside.DOMAIN.");
    let text = text.strip_prefix('"').unwrap().strip_suffix('"').unwrap();
    assert_eq!(text, format!("v=ns1; k={}; d={}", s.fp, s.base));
    let parsed = nightside_discovery::Record::parse(text.as_bytes()).unwrap();
    assert_eq!(parsed.fingerprint.to_base32(), s.fp);
    let out = run(&s.dir, &["descriptor", "--print-dns", &d, "--out", "x"]);
    assert_eq!(out.code, 2);
    // Nothing in this test reached the drop.
    let mut s = s;
    assert_eq!(s.drop.finish(), 0);
}

#[test]
fn drops_without_receipts() {
    // A 0.4 drop with receipts off: the send succeeds, and asking says no
    // receipt is known (H35). The owner's reply is refused with 404.
    let s = Setup::new("off", &[], false, None);
    let message = s.dir.write("m.txt", b"no receipts here\n");
    let sent = run(
        &s.dir,
        &["send", "--to", &s.base, SWITCH, "--message", &message],
    )
    .ok();
    let id = sent.stdout.trim().to_owned();
    let phrase = sent.phrase().unwrap();
    let asked = run_with(
        &s.dir,
        &["receipt", "--at", &s.base, SWITCH],
        phrase.as_bytes(),
    )
    .ok();
    assert_eq!(asked.stdout, "status: nothing known\n");
    assert!(
        asked
            .stderr
            .contains("no receipt at this drop: it may not keep receipts")
    );
    let inbox = s.dir.s("in");
    s.inbox(&inbox).ok();
    let r = s.dir.write("r.txt", b"answer\n");
    let out = run(
        &s.dir,
        &[
            "reply",
            "--at",
            &s.base,
            "--key",
            &s.key,
            "--to-message",
            &format!("{inbox}/{id}"),
            "--message",
            &r,
            SWITCH,
        ],
    )
    .failed();
    assert!(
        out.last_error().contains("has no receipt for this message"),
        "{}",
        out.stderr
    );

    // A 0.3-style drop, which knows no receipt path: a plain 404 with no
    // body, from a server in front of the drop that forwards the rest.
    let front = DohServer::start(None);
    let old = Setup::new("old", &[], true, Some(front.port));
    front.forward_to(old.drop.port);
    front.not_found("/v1/receipts/");
    let message = old.dir.write("m.txt", b"old drop\n");
    let sent = run(
        &old.dir,
        &["send", "--to", &old.base, SWITCH, "--message", &message],
    )
    .ok();
    let phrase = sent.phrase().unwrap();
    let asked = run_with(
        &old.dir,
        &["receipt", "--at", &old.base, SWITCH],
        phrase.as_bytes(),
    )
    .ok();
    assert_eq!(asked.stdout, "status: nothing known\n");
    assert!(asked.stderr.contains("no receipt at this drop"));
    assert_eq!(old.listed(), 1);
}
