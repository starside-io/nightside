// SPDX-License-Identifier: Apache-2.0 OR MIT
//! Several drops, one inbox (spec/carriers/http.md, H36 to H43), end to
//! end: the `nightside` binary against several drop servers run in this
//! process on 127.0.0.1, each with its own store and a fault-injecting
//! proxy in front of it (tests/support/fault_proxy.rs). The descriptor
//! lists the proxies' addresses, `https://127.0.0.1:PORT/v1`, and the
//! client runs with its test-only `--insecure-plain-http-loopback`. Every
//! file lives under Cargo's temporary directory in `target/`; nothing
//! leaves loopback.

use std::fs;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use nightside_core::{Envelope, EnvelopeId};
use nightside_drop::log::Log;
use nightside_drop::{Options, prepare, run_server};

#[path = "support/fake_tor.rs"]
#[allow(dead_code)]
mod fake_tor;
#[path = "support/fault_proxy.rs"]
mod fault_proxy;
use fake_tor::{FakeTor, Mode};
use fault_proxy::{Fault, FaultProxy};

#[path = "support/sync.rs"]
mod sync;
use sync::{DeadPort, dead_port, feed};

const BIN: &str = env!("CARGO_BIN_EXE_nightside");
const SWITCH: &str = "--insecure-plain-http-loopback";
const COMPACT: u64 = 262_144;
const MESSAGE: u64 = 64 << 20;

struct Scratch(PathBuf);

impl Scratch {
    fn new(name: &str) -> Self {
        static COUNTER: AtomicU32 = AtomicU32::new(0);
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!(
            "nightside-several-{}-{name}-{n}",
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
    fn failed(self) -> Self {
        assert_eq!(
            self.code, 1,
            "stdout: {} stderr: {}",
            self.stdout, self.stderr
        );
        assert!(self.stderr.lines().all(|l| l.starts_with("nightside:")));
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

fn command(dir: &Scratch, args: &[&str]) -> Command {
    let mut cmd = Command::new(BIN);
    cmd.args(args)
        .current_dir(&dir.0)
        .env("HOME", dir.0.join("home"))
        .env("XDG_CONFIG_HOME", dir.0.join("xdg"))
        .env("XDG_STATE_HOME", dir.0.join("xdg-state"))
        .stdin(Stdio::null());
    cmd
}

fn output(child: Child) -> Out {
    let output = child.wait_with_output().unwrap();
    Out {
        code: output.status.code().unwrap_or(-1),
        stdout: String::from_utf8(output.stdout).unwrap(),
        stderr: String::from_utf8(output.stderr).unwrap(),
    }
}

fn spawn(dir: &Scratch, args: &[&str]) -> Child {
    command(dir, args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap()
}

fn run(dir: &Scratch, args: &[&str]) -> Out {
    output(spawn(dir, args))
}

/// Runs with `stdin` on standard input.
fn run_with(dir: &Scratch, args: &[&str], stdin: &[u8]) -> Out {
    let mut child = command(dir, args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    feed(child.stdin.take().unwrap(), stdin);
    output(child)
}

/// Waits until `cond` holds, for at most a minute.
#[track_caller]
fn wait_for(what: &str, cond: impl Fn() -> bool) {
    let start = Instant::now();
    while !cond() {
        assert!(
            start.elapsed() < Duration::from_secs(60),
            "timed out: {what}"
        );
        std::thread::sleep(Duration::from_millis(10));
    }
}

/// A loopback address with nothing listening: a dead drop, dead for as
/// long as the returned port is held.
fn dead_addr() -> (DeadPort, String) {
    let dead = dead_port();
    let addr = format!("https://127.0.0.1:{}/v1", dead.port);
    (dead, addr)
}

fn id_of(envelope: &[u8]) -> String {
    EnvelopeId::from_header_bytes(Envelope::decode(envelope).unwrap().header_bytes())
        .unwrap()
        .to_base32()
}

/// `POST /v1/messages` with `body`, straight to a drop; the status.
fn post(port: u16, body: &[u8]) -> u16 {
    let mut s = TcpStream::connect(("127.0.0.1", port)).unwrap();
    write!(
        s,
        "POST /v1/messages HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nContent-Type: application/cbor\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    )
    .unwrap();
    s.write_all(body).unwrap();
    let mut answer = String::new();
    let _ = s.read_to_string(&mut answer);
    answer
        .split(' ')
        .nth(1)
        .and_then(|code| code.parse().ok())
        .unwrap_or(0)
}

/// The drop server in this process, on its own listener and store.
struct DropServer {
    port: u16,
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl DropServer {
    fn start(descriptor: &Path, store: &Path, receipts: bool) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let options = Options {
            receipts,
            ..Options::default()
        };
        let (drop, folder) = prepare(fs::read(descriptor).unwrap(), store, &options).unwrap();
        let log = Log::new(Box::new(std::io::sink()));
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
        }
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

/// A key, `n` drops each behind its own proxy, and a descriptor listing
/// every proxy's address in one http carrier, given to every drop.
struct Net {
    dir: Scratch,
    key: String,
    proxies: Vec<FaultProxy>,
    drops: Vec<Option<DropServer>>,
    addrs: Vec<String>,
    /// Where the proxy of a stopped drop forwards to: a port that refuses
    /// connections, where the stopped drop's own port, once free, could be
    /// taken by any other test's listener.
    dead: DeadPort,
}

impl Net {
    fn new(name: &str, n: usize) -> Self {
        Self::with(name, n, COMPACT, &[])
    }

    /// `compact` is the descriptor's compact cap; `no_receipts` the drops
    /// that keep no receipts.
    fn with(name: &str, n: usize, compact: u64, no_receipts: &[usize]) -> Self {
        let dir = Scratch::new(name);
        run(&dir, &["init", "--dir", &dir.s("keys")]).ok();
        let key = dir.s("keys/key.cbor");
        let proxies: Vec<FaultProxy> = (0..n).map(|_| FaultProxy::start(0)).collect();
        let addrs: Vec<String> = proxies
            .iter()
            .map(|p| format!("https://127.0.0.1:{}/v1", p.port))
            .collect();
        let mut net = Self {
            dir,
            key,
            proxies,
            drops: Vec::new(),
            addrs,
            dead: dead_port(),
        };
        let carriers = net.http_carrier(&net.addrs.clone());
        net.descriptor("d.cbor", &carriers, compact);
        for i in 0..n {
            let server = DropServer::start(
                &net.dir.0.join("d.cbor"),
                &net.dir.0.join(format!("store-{i}")),
                !no_receipts.contains(&i),
            );
            net.proxies[i].retarget(server.port);
            net.drops.push(Some(server));
        }
        fs::write(net.dir.0.join("m.txt"), b"one message, several drops\n").unwrap();
        net
    }

    /// The `--carrier` arguments of one http carrier with `addrs`.
    fn http_carrier(&self, addrs: &[String]) -> Vec<String> {
        let mut args = vec!["--carrier".to_owned(), format!("http={}", addrs[0])];
        for addr in &addrs[1..] {
            args.push("--carrier-addr".to_owned());
            args.push(addr.clone());
        }
        args
    }

    /// Signs a descriptor into `out` with `carriers` and the compact cap
    /// `compact`.
    fn descriptor(&self, out: &str, carriers: &[String], compact: u64) {
        let compact = compact.to_string();
        let message = MESSAGE.to_string();
        let out = self.dir.s(out);
        let _ = fs::remove_file(&out);
        let mut args = vec!["descriptor", "--key", &self.key, "--out", &out];
        args.extend(carriers.iter().map(String::as_str));
        args.extend([
            "--limit-compact",
            &compact,
            "--limit-message",
            &message,
            "--accept",
            "tip/v1",
            "--profile",
            "tip",
        ]);
        run(&self.dir, &args).ok();
    }

    fn stop(&mut self, i: usize) {
        self.proxies[i].retarget(self.dead.port);
        self.drops[i] = None;
    }

    /// Starts drop `i` again on a new port, with its store, behind its
    /// proxy.
    fn start(&mut self, i: usize) {
        let server = DropServer::start(
            &self.dir.0.join("d.cbor"),
            &self.dir.0.join(format!("store-{i}")),
            true,
        );
        self.proxies[i].retarget(server.port);
        self.drops[i] = Some(server);
    }

    fn drop_port(&self, i: usize) -> u16 {
        self.drops[i].as_ref().unwrap().port
    }

    /// `send` of m.txt to the first address, without a receipt unless
    /// `extra` asks otherwise.
    fn send(&self, extra: &[&str]) -> Out {
        run(&self.dir, &self.send_args(extra))
    }

    fn send_args<'a>(&'a self, extra: &[&'a str]) -> Vec<&'a str> {
        let mut args = vec![
            "send",
            "--to",
            &self.addrs[0],
            "--message",
            "m.txt",
            "--state-dir",
            "state",
            SWITCH,
        ];
        args.extend_from_slice(extra);
        args
    }

    /// `inbox` from the descriptor file into `out`.
    fn inbox(&self, out: &str, extra: &[&str]) -> Out {
        let out = self.dir.s(out);
        let mut args = vec![
            "inbox",
            "--at",
            "d.cbor",
            "--key",
            &self.key,
            "--out-dir",
            &out,
            SWITCH,
        ];
        args.extend_from_slice(extra);
        run(&self.dir, &args)
    }

    /// What the drop at address `i` lists: one line per message.
    fn listed(&self, i: usize) -> Vec<String> {
        let one = self.dir.s(&format!("one-{i}.cbor"));
        if !Path::new(&one).exists() {
            self.descriptor(
                &format!("one-{i}.cbor"),
                &self.http_carrier(&[self.addrs[i].clone()]),
                COMPACT,
            );
        }
        run(
            &self.dir,
            &["inbox", "--at", &one, "--key", &self.key, "--list", SWITCH],
        )
        .ok()
        .stdout
        .lines()
        .map(str::to_owned)
        .collect()
    }

    /// How many times address `i` was sent `method` `path`.
    fn requests(&self, i: usize, method: &str, path: &str) -> usize {
        self.proxies[i]
            .seen()
            .iter()
            .filter(|s| s.method == method && s.path == path)
            .count()
    }
}

#[test]
fn three_of_three_commit_and_the_owner_takes_one_copy() {
    let net = Net::new("three", 3);
    let out = net.send(&["--no-receipt"]).ok();
    let id = out.stdout.trim().to_owned();
    assert_eq!(id.len(), 52);
    assert!(
        out.stderr
            .contains("nightside: 3 of 3 addresses committed\n"),
        "{}",
        out.stderr
    );
    for (i, addr) in net.addrs.iter().enumerate() {
        assert!(
            out.stderr
                .contains(&format!("nightside: sending to {addr}\n"))
        );
        assert_eq!(net.requests(i, "POST", "/v1/messages"), 1);
        let listed = net.listed(i);
        assert_eq!(listed.len(), 1);
        assert!(listed[0].starts_with(&id));
    }

    // One message, acknowledged at every address that listed it.
    let out = net.inbox("got", &[]).ok();
    assert_eq!(out.stdout.matches("part n is written to part-n").count(), 1);
    assert_eq!(
        fs::read(net.dir.0.join("got").join(&id).join("part-1")).unwrap(),
        b"one message, several drops\n"
    );
    for (i, addr) in net.addrs.iter().enumerate() {
        assert!(
            out.stderr
                .contains(&format!("acknowledged 1 message(s) at {addr}")),
            "{}",
            out.stderr
        );
        assert!(net.listed(i).is_empty());
    }
    // Fetched from one address only.
    let fetches: usize = (0..3)
        .map(|i| net.requests(i, "GET", &format!("/v1/messages/{id}")))
        .sum();
    assert_eq!(fetches, 1);
}

#[test]
fn a_dead_and_a_slow_address_do_not_hold_the_send() {
    let mut net = Net::new("dead-slow", 3);
    // Address 1 is dead: nothing listens there. Address 2 accepts and
    // never answers while it is held.
    let (_dead_port, dead) = dead_addr();
    net.addrs[1] = dead.clone();
    let carriers = net.http_carrier(&net.addrs.clone());
    net.descriptor("d.cbor", &carriers, COMPACT);
    for i in 0..3 {
        net.stop(i);
        net.start(i);
    }
    net.proxies[2].from(1, Fault::Hold);
    let child = spawn(&net.dir, &net.send_args(&["--no-receipt"]));
    // The first address commits while the third is still held.
    wait_for("the first address", || {
        net.requests(0, "POST", "/v1/messages") == 1
    });
    wait_for("the held address", || net.proxies[2].held() > 0);
    wait_for("the first drop's copy", || net.listed(0).len() == 1);
    assert_eq!(net.proxies[2].held(), 1);
    // The slow address gives up (its connection closes), and the send
    // succeeds with 1 of 3.
    net.proxies[2].release();
    let out = output(child).ok();
    assert_eq!(out.stdout.trim().len(), 52);
    assert!(
        out.stderr
            .contains("nightside: 1 of 3 addresses committed\n"),
        "{}",
        out.stderr
    );
    assert!(
        out.stderr.contains(&format!(
            "nightside: {dead}: cannot reach https://127.0.0.1:"
        )),
        "{}",
        out.stderr
    );
    assert!(
        out.stderr
            .contains(&format!("nightside: {}: cannot reach", net.addrs[2])),
        "{}",
        out.stderr
    );
}

#[test]
fn min_drops_fails_names_the_addresses_and_shows_the_phrase() {
    let mut net = Net::new("min", 3);
    net.stop(1);
    net.stop(2);
    let out = net.send(&["--min-drops", "2"]).failed();
    let first = &net.addrs[0];
    assert_eq!(
        out.last_error(),
        format!(
            "nightside: only 1 of 3 addresses committed, fewer than --min-drops 2; the message stays at {first} until the owner reads it there or it expires"
        )
    );
    assert!(
        out.stderr
            .contains("nightside: 1 of 3 addresses committed\n")
    );
    // The id is printed and the phrase shown: one drop holds the message.
    let id = out.stdout.trim();
    assert_eq!(id.len(), 52);
    assert_eq!(out.phrase().unwrap().split(' ').count(), 10);
    let shown = out.stderr.find("receipt phrase").unwrap();
    assert!(shown > out.stderr.find("1 of 3 addresses committed").unwrap());
    assert!(net.listed(0)[0].starts_with(id));

    // With the default of 1 the same send succeeds.
    net.send(&["--no-receipt"]).ok();
    // 0 is refused before anything is sent.
    let before = net.requests(0, "POST", "/v1/messages");
    let out = net.send(&["--min-drops", "0"]);
    assert_eq!(out.code, 2, "{}", out.stderr);
    assert!(
        out.last_error()
            .contains("--min-drops must be a whole number")
    );
    assert_eq!(net.requests(0, "POST", "/v1/messages"), before);
}

#[test]
fn a_smaller_cap_refuses_while_the_others_commit() {
    let mut net = Net::new("caps", 3);
    // Drop 2 runs a descriptor with a compact cap of 1,024 bytes (one the
    // owner has not given every drop yet, H42): it answers 413.
    let carriers = net.http_carrier(&net.addrs.clone());
    net.descriptor("small.cbor", &carriers, 1_024);
    net.stop(2);
    let server = DropServer::start(
        &net.dir.0.join("small.cbor"),
        &net.dir.0.join("store-2"),
        true,
    );
    net.proxies[2].retarget(server.port);
    // A fourth address whose own carrier caps it at 1,024 bytes in the
    // sender's descriptor: never sent to.
    let capped = FaultProxy::start(net.drop_port(0));
    let capped_addr = format!("https://127.0.0.1:{}/c/v1", capped.port);
    let mut carriers = net.http_carrier(&net.addrs.clone());
    carriers.extend([
        "--carrier".to_owned(),
        format!("http={capped_addr}"),
        "--carrier-max".to_owned(),
        "1024".to_owned(),
    ]);
    net.descriptor("d.cbor", &carriers, COMPACT);
    for i in 0..2 {
        net.stop(i);
        net.start(i);
    }
    capped.retarget(net.drop_port(0));

    let out = net.send(&["--no-receipt"]).ok();
    assert!(
        out.stderr
            .contains("nightside: 2 of 4 addresses committed\n"),
        "{}",
        out.stderr
    );
    assert!(
        out.stderr.contains(&format!(
            "nightside: {}: the drop did not take the envelope: status 413, error too-large",
            net.addrs[2]
        )),
        "{}",
        out.stderr
    );
    assert!(
        out.stderr
            .contains(&format!("nightside: {capped_addr}: the envelope would be "))
            && out
                .stderr
                .contains("over the drop's message cap of 1024 bytes"),
        "{}",
        out.stderr
    );
    assert!(capped.seen().is_empty(), "never sent to");
    assert_eq!(net.listed(0).len(), 1);
    assert_eq!(net.listed(1).len(), 1);
    drop(server);
}

#[test]
fn an_upload_to_each_address_resumes_only_where_it_is_pending() {
    let net = Net::with("uploads", 3, 16_384, &[]);
    let big: Vec<u8> = (0..100_000u32).map(|i| (i % 251) as u8).collect();
    fs::write(net.dir.0.join("big.bin"), &big).unwrap();
    // The third address holds the first chunk it is sent: its pre-seal
    // open is request 1, the upload's open request 2.
    net.proxies[2].from(3, Fault::Hold);
    let child = spawn(
        &net.dir,
        &net.send_args(&["--no-receipt", "--file", "big.bin"]),
    );
    wait_for("the third upload", || net.proxies[2].held() > 0);
    child_kill(child);
    net.proxies[2].reset();
    let state = net.dir.0.join("state");
    let mut names: Vec<String> = fs::read_dir(&state)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    assert_eq!(names.len(), 2, "{names:?}");
    let id = names[0].strip_suffix(".drop").unwrap().to_owned();
    // Only the third address is still pending.
    let info = fs::read_to_string(state.join(format!("{id}.drop"))).unwrap();
    assert!(
        info.contains(&format!("\naddr {}\n", net.addrs[2])),
        "{info}"
    );
    assert_eq!(info.matches("\naddr ").count(), 1, "{info}");
    let commits = |i: usize| net.requests(i, "POST", &format!("/v1/uploads/{id}/commit"));
    assert_eq!((commits(0), commits(1), commits(2)), (1, 1, 0));
    let pending = run(&net.dir, &["send", "--pending", "--state-dir", "state"]).ok();
    assert_eq!(pending.stdout.lines().count(), 1);
    assert!(pending.stdout.contains(&net.addrs[2]));

    // The resume goes to the third address only.
    let seen = (net.proxies[0].seen().len(), net.proxies[1].seen().len());
    let out = run(
        &net.dir,
        &["send", "--resume", &id, "--state-dir", "state", SWITCH],
    )
    .ok();
    assert_eq!(out.stdout.trim(), id);
    assert!(
        out.stderr
            .contains(&format!("resuming the upload of {id} ("))
    );
    assert!(out.stderr.contains(&format!(") to {}\n", net.addrs[2])));
    assert_eq!(
        (net.proxies[0].seen().len(), net.proxies[1].seen().len()),
        seen
    );
    assert_eq!(commits(2), 1);
    assert_eq!(fs::read_dir(&state).unwrap().count(), 0);
    for i in 0..3 {
        assert!(net.listed(i)[0].starts_with(&id));
    }
    // The owner reads it in pieces from one drop, and acknowledges all.
    let out = net.inbox("got", &[]).ok();
    assert_eq!(
        fs::read(net.dir.0.join("got").join(&id).join("part-1")).unwrap(),
        b"one message, several drops\n"
    );
    assert_eq!(
        fs::read(net.dir.0.join("got").join(&id).join("part-2")).unwrap(),
        big
    );
    assert_eq!(
        out.stderr.matches("acknowledged 1 message(s) at").count(),
        3
    );
}

fn child_kill(mut child: Child) {
    child.kill().unwrap();
    let _ = child.wait();
}

#[test]
fn two_addresses_of_one_drop() {
    let net = Net::new("one-drop", 2);
    // Both addresses lead to the first drop.
    net.proxies[1].retarget(net.drop_port(0));
    let out = net.send(&["--no-receipt"]).ok();
    let id = out.stdout.trim().to_owned();
    assert!(
        out.stderr
            .contains("nightside: 2 of 2 addresses committed\n"),
        "{}",
        out.stderr
    );
    // One copy at the drop, listed through either address.
    assert_eq!(net.listed(0).len(), 1);
    assert_eq!(net.listed(1).len(), 1);
    let list = run(
        &net.dir,
        &[
            "inbox", "--at", "d.cbor", "--key", &net.key, "--list", SWITCH,
        ],
    )
    .ok();
    assert_eq!(list.stdout.lines().count(), 1);
    assert!(list.stdout.starts_with(&id));
    let out = net.inbox("got", &[]).ok();
    assert_eq!(out.stdout.matches("part n is written").count(), 1);
    assert!(net.listed(0).is_empty());
}

#[test]
fn two_drops_stopped_then_started_again() {
    let mut net = Net::new("restart", 3);
    let id = net.send(&["--no-receipt"]).ok().stdout.trim().to_owned();
    net.stop(1);
    net.stop(2);

    // The owner reads the one drop left; the others are reported.
    let out = net.inbox("got", &[]).ok();
    assert_eq!(out.stdout.matches("part n is written").count(), 1);
    for addr in &net.addrs[1..] {
        assert!(
            out.stderr
                .contains(&format!("nightside: {addr}: cannot reach")),
            "{}",
            out.stderr
        );
    }
    assert!(
        out.stderr
            .contains(&format!("acknowledged 1 message(s) at {}", net.addrs[0]))
    );
    assert_eq!(out.stderr.matches("acknowledged").count(), 1);

    // Started again: their copies are recognised by id, not delivered
    // again, and acknowledged.
    net.start(1);
    net.start(2);
    let out = net.inbox("got", &[]).ok();
    assert_eq!(out.stdout, "", "nothing delivered again");
    assert!(out.stderr.contains(&format!("message {id} is already in")));
    for addr in &net.addrs[1..] {
        assert!(
            out.stderr
                .contains(&format!("acknowledged 1 message(s) at {addr}")),
            "{}",
            out.stderr
        );
    }
    assert_eq!(
        net.requests(1, "GET", &format!("/v1/messages/{id}"))
            + net.requests(2, "GET", &format!("/v1/messages/{id}")),
        0
    );
    for i in 0..3 {
        assert!(net.listed(i).is_empty());
    }
}

/// Seals m.txt to the descriptor once, and returns the envelope and a
/// copy with the same header and its last byte changed (a chunk).
fn sealed_and_changed(net: &Net) -> (Vec<u8>, Vec<u8>) {
    let out = net.dir.s("sealed.nightside");
    run(
        &net.dir,
        &[
            "seal",
            "--to",
            "d.cbor",
            "--out",
            &out,
            "--message",
            "m.txt",
            "--no-receipt",
        ],
    )
    .ok();
    let envelope = fs::read(&out).unwrap();
    let mut changed = envelope.clone();
    *changed.last_mut().unwrap() ^= 0x01;
    assert_eq!(id_of(&changed), id_of(&envelope));
    (envelope, changed)
}

#[test]
fn a_copy_with_changed_chunks_is_passed_over() {
    let net = Net::new("changed", 3);
    let (envelope, changed) = sealed_and_changed(&net);
    let id = id_of(&envelope);
    assert_eq!(post(net.drop_port(0), &changed), 204);
    assert_eq!(post(net.drop_port(1), &envelope), 204);
    assert_eq!(post(net.drop_port(2), &envelope), 204);

    let out = net.inbox("got", &[]).ok();
    assert!(
        out.stderr.contains(&format!(
            "nightside: message {id} at {} did not open: ",
            net.addrs[0]
        )),
        "{}",
        out.stderr
    );
    assert_eq!(out.stdout.matches("part n is written").count(), 1);
    assert_eq!(
        fs::read(net.dir.0.join("got").join(&id).join("part-1")).unwrap(),
        b"one message, several drops\n"
    );
    // Every copy is acknowledged, the changed one included.
    for (i, addr) in net.addrs.iter().enumerate() {
        assert!(
            out.stderr
                .contains(&format!("acknowledged 1 message(s) at {addr}")),
            "{}",
            out.stderr
        );
        assert!(net.listed(i).is_empty());
    }
    assert_eq!(net.requests(2, "GET", &format!("/v1/messages/{id}")), 0);
}

#[test]
fn a_lying_drop_alone_then_an_honest_one() {
    let mut net = Net::new("lying", 2);
    let (envelope, changed) = sealed_and_changed(&net);
    let id = id_of(&envelope);
    assert_eq!(post(net.drop_port(0), &changed), 204);
    assert_eq!(post(net.drop_port(1), &envelope), 204);
    net.stop(1);

    // Run one: only the lying drop. Nothing delivered; with --ack-failed
    // the failed copy is acknowledged there, and only there.
    let out = net.inbox("got", &["--ack-failed"]).failed();
    assert!(out.stderr.contains("did not open"), "{}", out.stderr);
    assert_eq!(
        out.last_error(),
        "nightside: 1 of 1 message(s) were not written (see above)"
    );
    assert_eq!(out.stdout, "");
    assert!(!net.dir.0.join("got").join(&id).exists());
    assert!(
        out.stderr
            .contains(&format!("acknowledged 1 message(s) at {}", net.addrs[0]))
    );
    assert_eq!(out.stderr.matches("acknowledged").count(), 1);

    // Run two: the honest drop is back. Delivered once, and acknowledged.
    net.start(1);
    assert_eq!(net.listed(1).len(), 1, "its copy was never acknowledged");
    let out = net.inbox("got", &[]).ok();
    assert_eq!(out.stdout.matches("part n is written").count(), 1);
    assert_eq!(
        fs::read(net.dir.0.join("got").join(&id).join("part-1")).unwrap(),
        b"one message, several drops\n"
    );
    assert!(
        out.stderr
            .contains(&format!("acknowledged 1 message(s) at {}", net.addrs[1]))
    );
    assert!(net.listed(0).is_empty() && net.listed(1).is_empty());
    let out = net.inbox("got", &[]).ok();
    assert_eq!(out.stdout, "");
}

#[test]
fn receipts_and_one_reply_read_back_from_any_drop() {
    // The third drop keeps no receipts: it answers 404 for them.
    let mut net = Net::with("receipts", 3, COMPACT, &[2]);
    let out = net.send(&[]).ok();
    let id = out.stdout.trim().to_owned();
    let phrase = out.phrase().unwrap();
    let ask = |net: &Net| {
        run_with(
            &net.dir,
            &["receipt", "--at", "d.cbor", SWITCH],
            phrase.as_bytes(),
        )
    };
    let held = ask(&net).ok();
    assert_eq!(
        held.stdout, "status: held\nreply: none\n",
        "{}",
        held.stderr
    );

    // The owner reads it once and acknowledges every copy.
    net.inbox("got", &[]).ok();
    let acked = ask(&net).ok();
    assert_eq!(acked.stdout, "status: acknowledged\nreply: none\n");

    // One reply, posted to every address; the drop without receipts has
    // none for it, which is reported and is not a failure.
    fs::write(net.dir.0.join("r.txt"), b"thank you\n").unwrap();
    let msg = net.dir.s(&format!("got/{id}"));
    let out = run(
        &net.dir,
        &[
            "reply",
            "--at",
            "d.cbor",
            "--key",
            &net.key,
            "--to-message",
            &msg,
            "--message",
            "r.txt",
            SWITCH,
        ],
    )
    .ok();
    assert_eq!(out.stdout.trim().len(), 52);
    assert!(
        out.stderr.contains("2 of 3 addresses filed the reply"),
        "{}",
        out.stderr
    );
    assert!(out.stderr.contains(&format!(
        "nightside: {}: the drop has no receipt for this message",
        net.addrs[2]
    )));
    let posts = |i: usize| {
        net.proxies[i]
            .seen()
            .iter()
            .filter(|s| s.method == "POST" && s.path.starts_with("/v1/replies/"))
            .count()
    };
    assert_eq!((posts(0), posts(1), posts(2)), (1, 1, 1));

    // Read back from any one drop.
    for keep in [0, 1] {
        for i in 0..3 {
            net.stop(i);
        }
        net.start(keep);
        let out = ask(&net).ok();
        assert_eq!(
            out.stdout,
            "status: acknowledged\nreply: from the owner, signature verified\nthank you\n",
            "{}",
            out.stderr
        );
        assert!(out.stderr.contains("cannot reach"), "{}", out.stderr);
    }
}

#[test]
fn route_rules_hold_for_every_address() {
    let net = Net::new("route", 1);
    // Only onion addresses and no proxy: fails before any request.
    net.descriptor(
        "onion.cbor",
        &[
            "--carrier".to_owned(),
            "onion=http://exampleabcxyz.onion/v1".to_owned(),
            "--carrier-addr".to_owned(),
            "http://otherexampleabc.onion/v1".to_owned(),
        ],
        COMPACT,
    );
    let out = run(
        &net.dir,
        &[
            "send",
            "--to",
            "onion.cbor",
            "--message",
            "m.txt",
            "--no-receipt",
        ],
    )
    .failed();
    assert_eq!(
        out.last_error(),
        "nightside: the descriptor lists only onion addresses, reachable only through Tor: pass --tor-proxy socks5h://HOST:PORT with the SOCKS port of a Tor you run; nothing was sent"
    );

    // --via onion through Tor: both onion addresses, and never the http
    // one. The fake Tor forwards both to the one drop.
    let mut carriers = vec![
        "--carrier".to_owned(),
        "onion=http://exampleabcxyz.onion/v1".to_owned(),
        "--carrier-addr".to_owned(),
        "http://otherexampleabc.onion/v1".to_owned(),
    ];
    carriers.extend(net.http_carrier(&net.addrs.clone()));
    net.descriptor("mixed.cbor", &carriers, COMPACT);
    let mixed = DropServer::start(
        &net.dir.0.join("mixed.cbor"),
        &net.dir.0.join("store-mixed"),
        true,
    );
    let tor = FakeTor::start(Mode::Forward(mixed.port));
    let out = run(
        &net.dir,
        &[
            "send",
            "--to",
            "mixed.cbor",
            "--tor-proxy",
            &tor.arg(),
            "--via",
            "onion",
            "--message",
            "m.txt",
            "--no-receipt",
        ],
    )
    .ok();
    assert!(
        out.stderr
            .contains("nightside: 2 of 2 addresses committed\n"),
        "{}",
        out.stderr
    );
    let mut hosts: Vec<String> = tor.seen().into_iter().map(|c| c.host).collect();
    hosts.sort();
    assert_eq!(hosts, ["exampleabcxyz.onion", "otherexampleabc.onion"]);
    assert!(
        net.proxies[0].seen().is_empty(),
        "no http address contacted"
    );
}

/// A key file with the owner keys of `owner` and the device keys of
/// `devices`: it signs as that owner, and holds no key any recipient of
/// that owner's descriptor names. Both files are
/// `{1: 1, 2: {owner seeds}, 3: [devices]}`, the owner map 72 bytes.
fn mixed_key_file(owner: &Path, devices: &Path, out: &Path) {
    let (a, b) = (fs::read(owner).unwrap(), fs::read(devices).unwrap());
    assert_eq!(&a[..4], [0xa3, 0x01, 0x01, 0x02]);
    assert_eq!((a[76], b[76]), (0x03, 0x03));
    let mut mixed = a[..76].to_vec();
    mixed.extend_from_slice(&b[76..]);
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options.open(out).unwrap().write_all(&mixed).unwrap();
}

#[test]
fn a_key_file_for_no_recipient_never_acknowledges() {
    let net = Net::new("wrong-key", 2);
    let id = net.send(&["--no-receipt"]).ok().stdout.trim().to_owned();
    run(&net.dir, &["init", "--dir", &net.dir.s("other")]).ok();
    let mixed = net.dir.0.join("mixed.cbor");
    mixed_key_file(
        Path::new(&net.key),
        &net.dir.0.join("other/key.cbor"),
        &mixed,
    );

    // The owner's keys, a device that is not a recipient: reported as not
    // for this key file, tried at one address only, and acknowledged
    // nowhere, not even with --ack-failed.
    let out = run(
        &net.dir,
        &[
            "inbox",
            "--at",
            "d.cbor",
            "--key",
            mixed.to_str().unwrap(),
            "--out-dir",
            &net.dir.s("got"),
            "--ack-failed",
            SWITCH,
        ],
    )
    .failed();
    assert!(
        out.stderr.contains(&format!(
            "nightside: message {id} at {} is not for this key file: the key file matches no recipient of this message (no wrap for any of the owner's kids); not written, and not acknowledged",
            net.addrs[0]
        )),
        "{}",
        out.stderr
    );
    assert!(!out.stderr.contains("acknowledged 1"), "{}", out.stderr);
    assert!(!out.stderr.contains("did not open"), "{}", out.stderr);
    assert_eq!(net.requests(1, "GET", &format!("/v1/messages/{id}")), 0);
    assert!(!net.dir.0.join("got").join(&id).exists());

    // The right key file still finds it on both drops, and reads it.
    assert_eq!(net.listed(0).len(), 1);
    assert_eq!(net.listed(1).len(), 1);
    let out = net.inbox("got", &[]).ok();
    assert_eq!(out.stdout.matches("part n is written").count(), 1);
    assert_eq!(
        out.stderr.matches("acknowledged 1 message(s) at").count(),
        2
    );
}
