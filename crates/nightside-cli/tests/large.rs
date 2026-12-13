// SPDX-License-Identifier: Apache-2.0 OR MIT
//! Large messages end to end (spec/carriers/http.md H23 to H30): the
//! `nightside` binary's `send` uploading, resuming and failing cleanly,
//! and `inbox` reading in pieces, against the drop server run in this
//! process on 127.0.0.1, with a fault-injecting proxy in front of it
//! (tests/support/fault_proxy.rs). Every file lives under Cargo's
//! temporary directory in `target/`.
//!
//! The descriptor's address is the proxy's, `https://127.0.0.1:PORT/v1`,
//! and the client runs with its test-only `--insecure-plain-http-loopback`.

use std::fs;
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::thread::JoinHandle;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use nightside_core::{EnvelopeId, chunk_count, padme};
use nightside_drop::log::Log;
use nightside_drop::time::Clock;
use nightside_drop::{Options, prepare, run_server};

#[path = "support/fake_tor.rs"]
#[allow(dead_code)]
mod fake_tor;
#[path = "support/fault_proxy.rs"]
mod fault_proxy;
use fake_tor::{FakeTor, Mode};
use fault_proxy::{Fault, FaultProxy};

const BIN: &str = env!("CARGO_BIN_EXE_nightside");
const SWITCH: &str = "--insecure-plain-http-loopback";
const COMPACT: u64 = 262_144;
const MESSAGE: u64 = 64 << 20;
const MIB: usize = 1 << 20;
const ONION: &str = "http://exampleabcxyz.onion/v1";

struct Scratch(PathBuf);

impl Scratch {
    fn new(name: &str) -> Self {
        static COUNTER: AtomicU32 = AtomicU32::new(0);
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
            .join(format!("nightside-large-{}-{name}-{n}", std::process::id()));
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
        self
    }

    fn last_error(&self) -> &str {
        self.stderr.lines().last().unwrap_or("")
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

fn run(dir: &Scratch, args: &[&str]) -> Out {
    let output = command(dir, args).output().unwrap();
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

/// Kills `child` and returns its standard error so far.
fn kill(mut child: Child) -> String {
    child.kill().unwrap();
    let output = child.wait_with_output().unwrap();
    String::from_utf8(output.stderr).unwrap()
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

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn pattern(len: usize, salt: u8) -> Vec<u8> {
    (0..len)
        .map(|i| ((i / 7) % 251) as u8 ^ salt ^ (i >> 20) as u8)
        .collect()
}

/// The drop server in this process.
struct DropServer {
    port: u16,
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl DropServer {
    fn start(descriptor: &Path, store: &Path, clock: Clock) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let options = Options {
            clock,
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

/// A key, a descriptor whose http address is a fault proxy, the drop
/// behind it, and the paths the tests use.
struct Setup {
    dir: Scratch,
    key: String,
    base: String,
    proxy: FaultProxy,
    server: Option<DropServer>,
    state: String,
}

impl Setup {
    fn new(name: &str) -> Self {
        Self::with_clock(name, Clock::System)
    }

    fn with_clock(name: &str, clock: Clock) -> Self {
        let dir = Scratch::new(name);
        run(&dir, &["init", "--dir", &dir.s("keys")]).ok();
        let key = dir.s("keys/key.cbor");
        let proxy = FaultProxy::start(0);
        let base = format!("https://127.0.0.1:{}/v1", proxy.port);
        run(
            &dir,
            &[
                "descriptor",
                "--key",
                &key,
                "--out",
                &dir.s("d.cbor"),
                "--carrier",
                &format!("onion={ONION}"),
                "--carrier",
                &format!("http={base}"),
                "--limit-compact",
                &COMPACT.to_string(),
                "--limit-message",
                &MESSAGE.to_string(),
                "--accept",
                "tip/v1",
                "--profile",
                "tip",
            ],
        )
        .ok();
        let server = DropServer::start(&dir.0.join("d.cbor"), &dir.0.join("store"), clock);
        proxy.retarget(server.port);
        let state = dir.s("state");
        Self {
            dir,
            key,
            base,
            proxy,
            server: Some(server),
            state,
        }
    }

    fn file(&self, name: &str, bytes: &[u8]) -> String {
        fs::write(self.dir.0.join(name), bytes).unwrap();
        name.to_owned()
    }

    /// `send` of `files` to the drop, with the state directory.
    fn send_args<'a>(&'a self, files: &'a [String]) -> Vec<&'a str> {
        let mut args = vec![
            "send",
            "--to",
            &self.base,
            "--state-dir",
            &self.state,
            SWITCH,
        ];
        for f in files {
            args.push("--file");
            args.push(f);
        }
        args
    }

    fn send(&self, files: &[String]) -> Out {
        run(&self.dir, &self.send_args(files))
    }

    fn list(&self) -> Vec<String> {
        run(
            &self.dir,
            &[
                "inbox", "--at", &self.base, "--key", &self.key, "--list", SWITCH,
            ],
        )
        .ok()
        .stdout
        .lines()
        .map(str::to_owned)
        .collect()
    }

    fn inbox_args<'a>(&'a self, out: &'a str) -> Vec<&'a str> {
        vec![
            "inbox",
            "--at",
            &self.base,
            "--key",
            &self.key,
            "--out-dir",
            out,
            SWITCH,
        ]
    }

    fn state_files(&self) -> Vec<String> {
        match fs::read_dir(&self.state) {
            Ok(entries) => {
                let mut names: Vec<String> = entries
                    .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
                    .collect();
                names.sort();
                names
            }
            Err(_) => Vec::new(),
        }
    }

    /// The paths of the chunk requests the proxy has seen.
    fn chunk_gets(&self) -> Vec<String> {
        self.proxy
            .seen()
            .into_iter()
            .filter(|s| {
                s.method == "GET"
                    && s.path.starts_with("/v1/messages/")
                    && !s.path.ends_with("/head")
                    && s.path.matches('/').count() == 5
            })
            .map(|s| s.path)
            .collect()
    }
}

/// The envelope id `send` printed in its "sealed message ID" note.
fn sealed_id(stderr: &str) -> String {
    let at = stderr.find("sealed message ").expect(stderr) + "sealed message ".len();
    stderr[at..at + 52].to_owned()
}

/// A message of two files: 2.5 MiB (3 chunks once padded) and 1.2 MiB
/// (2 chunks).
fn two_files(setup: &Setup) -> (Vec<String>, Vec<Vec<u8>>) {
    let a = pattern(5 * MIB / 2, 1);
    let b = pattern(MIB + MIB / 5, 2);
    assert_eq!(chunk_count(padme(a.len() as u64).unwrap()), 3);
    assert_eq!(chunk_count(padme(b.len() as u64).unwrap()), 2);
    let names = vec![setup.file("a.bin", &a), setup.file("b.bin", &b)];
    (names, vec![a, b])
}

#[cfg(unix)]
fn mode(path: &Path) -> u32 {
    use std::os::unix::fs::PermissionsExt;
    fs::metadata(path).unwrap().permissions().mode() & 0o777
}

#[test]
fn compact_up_to_the_cap_and_upload_above_it() {
    let setup = Setup::new("cap");
    // The largest single file whose envelope fits the compact cap, found
    // by sealing locally (the envelope length depends only on the sizes).
    let envelope_len = |len: usize| {
        let name = setup.file("probe.bin", &pattern(len, 9));
        let out = setup.dir.s("probe.nightside");
        let _ = fs::remove_file(&out);
        run(
            &setup.dir,
            &[
                "seal",
                "--to",
                &setup.dir.s("d.cbor"),
                "--file",
                &name,
                "--out",
                &out,
            ],
        )
        .ok();
        fs::metadata(&out).unwrap().len()
    };
    let (mut lo, mut hi) = (200_000usize, COMPACT as usize);
    while hi - lo > 1 {
        let mid = (lo + hi) / 2;
        if envelope_len(mid) <= COMPACT {
            lo = mid;
        } else {
            hi = mid;
        }
    }
    assert!(envelope_len(lo) <= COMPACT && envelope_len(hi) > COMPACT);

    let under = vec![setup.file("under.bin", &pattern(lo, 3))];
    let id = setup.send(&under).ok().stdout.trim().to_owned();
    let paths: Vec<String> = setup.proxy.seen().into_iter().map(|s| s.path).collect();
    assert!(paths.iter().any(|p| p == "/v1/messages"), "{paths:?}");
    assert!(
        !paths.iter().any(|p| p.starts_with("/v1/uploads")),
        "{paths:?}"
    );
    assert_eq!(id.len(), 52);

    setup.proxy.reset();
    let over = vec![setup.file("over.bin", &pattern(hi, 4))];
    let out = setup.send(&over).ok();
    let paths: Vec<String> = setup.proxy.seen().into_iter().map(|s| s.path).collect();
    assert!(!paths.iter().any(|p| p == "/v1/messages"), "{paths:?}");
    let id2 = out.stdout.trim();
    assert!(
        paths
            .iter()
            .any(|p| p == &format!("/v1/uploads/{id2}/commit")),
        "{paths:?}"
    );
    assert_eq!(setup.list().len(), 2);
    assert!(setup.state_files().is_empty());

    // Over the message cap: refused before sealing, nothing sent.
    setup.proxy.reset();
    let huge = setup.dir.0.join("huge.bin");
    let f = fs::File::create(&huge).unwrap();
    f.set_len(MESSAGE + 1).unwrap();
    drop(f);
    let out = setup.send(&["huge.bin".to_owned()]).failed();
    assert!(
        out.last_error().contains(&format!(
            "over the drop's message cap of {MESSAGE} bytes; nothing sealed or sent"
        )),
        "{}",
        out.stderr
    );
    assert!(
        setup
            .proxy
            .seen()
            .iter()
            .all(|s| s.path.contains("well-known"))
    );
    assert!(setup.state_files().is_empty());

    // `seal` of an envelope over the compact limit: to a file, yes; as an
    // armor block or to standard output, refused before sealing.
    let d = setup.dir.s("d.cbor");
    let out = run(
        &setup.dir,
        &[
            "seal",
            "--to",
            &d,
            "--file",
            "over.bin",
            "--out",
            "o.nightside",
        ],
    )
    .ok();
    assert!(out.stderr.is_empty() || !out.stderr.contains("error"));
    assert!(fs::metadata(setup.dir.0.join("o.nightside")).unwrap().len() > COMPACT);
    for args in [
        &[
            "seal", "--to", &d, "--file", "over.bin", "--out", "o.txt", "--armor",
        ][..],
        &["seal", "--to", &d, "--file", "over.bin", "--out", "-"],
    ] {
        let out = run(&setup.dir, args).failed();
        assert!(
            out.last_error().contains(&format!(
                "over the descriptor's compact limit of {COMPACT} bytes"
            )) && out.last_error().ends_with("nothing sealed"),
            "{}",
            out.stderr
        );
        assert!(out.stdout.is_empty());
    }
    assert!(!setup.dir.0.join("o.txt").exists());
    let out = run(
        &setup.dir,
        &[
            "seal",
            "--to",
            &d,
            "--file",
            "huge.bin",
            "--out",
            "h.nightside",
        ],
    )
    .failed();
    assert!(
        out.last_error()
            .contains("over the descriptor's message limit"),
        "{}",
        out.stderr
    );
    assert!(!setup.dir.0.join("h.nightside").exists());
}

#[test]
fn multi_chunk_message_round_trips_and_opens_from_its_file() {
    let setup = Setup::new("round");
    let (files, bytes) = two_files(&setup);
    let mut args = setup.send_args(&files);
    let saved = setup.dir.s("sent.nightside");
    args.extend(["--out", &saved]);
    let out = run(&setup.dir, &args).ok();
    let id = out.stdout.trim().to_owned();
    assert_eq!(sealed_id(&out.stderr), id);
    // Nothing left in the state directory, which was made owner-only.
    assert!(setup.state_files().is_empty());
    #[cfg(unix)]
    assert_eq!(mode(Path::new(&setup.state)), 0o700);
    // The saved file is the compact envelope of the message.
    let envelope = fs::read(&saved).unwrap();
    let parsed = nightside_core::Envelope::decode(&envelope).unwrap();
    assert_eq!(
        EnvelopeId::from_header_bytes(parsed.header_bytes())
            .unwrap()
            .to_base32(),
        id
    );
    let listed = setup.list();
    assert_eq!(listed.len(), 1);
    assert_eq!(
        listed[0].split(' ').nth(1).unwrap(),
        envelope.len().to_string(),
        "the inbox size is the compact envelope length"
    );

    let inbox = setup.dir.s("in");
    let out = run(&setup.dir, &setup.inbox_args(&inbox)).ok();
    assert!(
        out.stderr.contains("acknowledged 1 message(s)"),
        "{}",
        out.stderr
    );
    let msg = setup.dir.0.join("in").join(&id);
    assert_eq!(fs::read(msg.join("part-1")).unwrap(), bytes[0]);
    assert_eq!(fs::read(msg.join("part-2")).unwrap(), bytes[1]);
    assert!(
        !setup
            .dir
            .0
            .join("in")
            .join(format!("{id}.partial"))
            .exists()
    );
    #[cfg(unix)]
    assert_eq!(mode(&msg.join("part-1")), 0o600);
    assert_eq!(setup.chunk_gets().len(), 5, "3 + 2 chunks, each once");
    assert!(setup.list().is_empty());

    // `open` reads the saved file in chunks and gives the same parts.
    let opened = setup.dir.s("opened");
    run(
        &setup.dir,
        &["open", &saved, "--out-dir", &opened, "--key", &setup.key],
    )
    .ok();
    assert_eq!(
        fs::read(setup.dir.0.join("opened/part-1")).unwrap(),
        bytes[0]
    );
    assert_eq!(
        fs::read(setup.dir.0.join("opened/part-2")).unwrap(),
        bytes[1]
    );
    let mut names: Vec<String> = fs::read_dir(&opened)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    assert_eq!(names, ["part-1", "part-2", "reply-to"]);
    // A flipped byte in part 2: nothing is written, not even part 1.
    let mut bad = envelope.clone();
    let at = bad.len() - 100;
    bad[at] ^= 1;
    fs::write(setup.dir.0.join("bad.nightside"), &bad).unwrap();
    let out = run(
        &setup.dir,
        &[
            "open",
            "bad.nightside",
            "--out-dir",
            &setup.dir.s("bad"),
            "--key",
            &setup.key,
        ],
    )
    .failed();
    assert_eq!(
        out.last_error(),
        "nightside: cannot open the envelope: open failed"
    );
    assert_eq!(fs::read_dir(setup.dir.0.join("bad")).unwrap().count(), 0);
}

#[test]
fn upload_survives_a_cut_at_every_request() {
    let setup = Setup::new("cuts");
    let (files, _) = two_files(&setup);
    // A clean run, to count its requests: descriptor, open (before
    // sealing), open, 5 chunks, commit.
    setup.send(&files).ok();
    let requests = setup.proxy.seen().len();
    assert_eq!(requests, 9, "{:?}", setup.proxy.seen());
    let mut sent = 1;
    for k in 2..=requests {
        for fault in [Fault::CutRequest, Fault::CutAnswer] {
            setup.proxy.reset();
            setup.proxy.at(k, fault.clone());
            let out = setup.send(&files);
            assert_eq!(out.code, 0, "request {k} {fault:?}: {}", out.stderr);
            sent += 1;
            assert!(setup.state_files().is_empty());
        }
    }
    assert_eq!(setup.list().len(), sent);
}

#[test]
fn killed_send_resumes_without_sealing_again() {
    let setup = Setup::new("kill");
    let (files, bytes) = two_files(&setup);
    // Requests from the 6th on (after the descriptor, two opens and some
    // chunks) are held: the upload stalls, and the process is killed.
    setup.proxy.from(6, Fault::Hold);
    let child = spawn(&setup.dir, &setup.send_args(&files));
    wait_for("a held request", || setup.proxy.held() > 0);
    // Chunks go up in parallel: the five requests before the held ones
    // may still be on their way to the drop. Kill once the drop is done
    // with all five.
    wait_for("the drop's answers to the first five requests", || {
        setup.proxy.answered() >= 5
    });
    let stderr = kill(child);
    let id = sealed_id(&stderr);
    setup.proxy.reset();
    // A tip message carries a receipt: its phrase was shown before the
    // upload started, since a resume cannot show it.
    let phrase = stderr
        .lines()
        .find_map(|l| l.strip_prefix("nightside:     "))
        .expect("the phrase, shown before the upload")
        .to_owned();
    assert_eq!(phrase.split(' ').count(), 10);
    assert!(stderr.contains("before the upload starts"), "{stderr}");
    let sealed_at = stderr.find("sealed message").unwrap();
    assert!(stderr.find(&phrase).unwrap() > sealed_at);

    // What the state directory holds: the sealed file and its address.
    assert_eq!(
        setup.state_files(),
        [format!("{id}.drop"), format!("{id}.nightside")]
    );
    let info = fs::read_to_string(Path::new(&setup.state).join(format!("{id}.drop"))).unwrap();
    let fp = run(&setup.dir, &["fingerprint", &setup.dir.s("d.cbor")])
        .ok()
        .stdout;
    assert_eq!(
        info,
        format!(
            "nightside pending upload 1\naddr {}\nfingerprint {}\n",
            setup.base,
            fp.trim()
        )
    );
    #[cfg(unix)]
    {
        assert_eq!(mode(Path::new(&setup.state)), 0o700);
        for name in setup.state_files() {
            assert_eq!(mode(&Path::new(&setup.state).join(name)), 0o600);
        }
    }
    // No plaintext in it, and no receipt phrase in either file.
    let sealed = fs::read(Path::new(&setup.state).join(format!("{id}.nightside"))).unwrap();
    assert!(!sealed.windows(phrase.len()).any(|w| w == phrase.as_bytes()));
    assert!(!info.contains(&phrase));
    assert!(!sealed.windows(64).any(|w| w == &bytes[0][1000..1064]));
    let pending = run(
        &setup.dir,
        &["send", "--pending", "--state-dir", &setup.state],
    )
    .ok();
    assert!(
        pending
            .stdout
            .starts_with(&format!("{id} {} {}", sealed.len(), setup.base))
    );

    // The same command again seals nothing.
    let out = setup.send(&files).failed();
    assert!(
        out.last_error().contains(&format!(
            "a pending upload to this drop is waiting in {}: {id}",
            setup.state
        )),
        "{}",
        out.stderr
    );
    assert_eq!(setup.state_files().len(), 2);

    // Resume: the same id, one message on the drop.
    let out = run(
        &setup.dir,
        &["send", "--resume", &id, "--state-dir", &setup.state, SWITCH],
    )
    .ok();
    assert_eq!(out.stdout.trim(), id);
    assert!(
        out.stderr.contains("the drop already holds"),
        "{}",
        out.stderr
    );
    // The resume shows no phrase: none was kept to show.
    assert!(!out.stderr.contains("receipt phrase"), "{}", out.stderr);
    assert!(!out.stderr.contains(&phrase));
    assert!(setup.state_files().is_empty());
    let listed = setup.list();
    assert_eq!(listed.len(), 1);
    assert!(listed[0].starts_with(&id));
    let inbox = setup.dir.s("in");
    run(&setup.dir, &setup.inbox_args(&inbox)).ok();
    assert_eq!(
        fs::read(setup.dir.0.join("in").join(&id).join("part-1")).unwrap(),
        bytes[0]
    );

    // --discard deletes a pending upload; --resume of an unknown one fails.
    setup.proxy.reset();
    setup.proxy.from(6, Fault::Hold);
    let child = spawn(&setup.dir, &setup.send_args(&files));
    wait_for("a held request", || setup.proxy.held() > 0);
    let id = sealed_id(&kill(child));
    setup.proxy.reset();
    run(
        &setup.dir,
        &["send", "--discard", &id, "--state-dir", &setup.state],
    )
    .ok();
    assert!(setup.state_files().is_empty());
    let out = run(
        &setup.dir,
        &["send", "--resume", &id, "--state-dir", &setup.state, SWITCH],
    )
    .failed();
    assert!(
        out.last_error().contains("no pending upload"),
        "{}",
        out.stderr
    );
    // --resume takes no message options.
    let out = run(&setup.dir, &["send", "--resume", &id, "--file", "a.bin"]);
    assert_eq!(out.code, 2);
}

#[test]
fn expired_pending_upload_is_sent_again() {
    // The first drop's clock is 26 hours back: the upload it opens has
    // expired by the time the second drop, on the same store, runs.
    let mut setup = Setup::with_clock("expired", Clock::Fixed(now() - 26 * 3_600));
    let (files, _) = two_files(&setup);
    setup.proxy.from(6, Fault::Hold);
    let child = spawn(&setup.dir, &setup.send_args(&files));
    wait_for("a held request", || setup.proxy.held() > 0);
    // The five requests before the held ones reach the first drop before
    // it is stopped, never the second one.
    wait_for("the drop's answers to the first five requests", || {
        setup.proxy.answered() >= 5
    });
    let id = sealed_id(&kill(child));
    setup.proxy.reset();
    setup.server = None;
    let server = DropServer::start(
        &setup.dir.0.join("d.cbor"),
        &setup.dir.0.join("store"),
        Clock::System,
    );
    setup.proxy.retarget(server.port);
    setup.server = Some(server);

    let out = run(
        &setup.dir,
        &["send", "--resume", &id, "--state-dir", &setup.state, SWITCH],
    )
    .ok();
    assert!(
        out.stderr
            .contains("the drop holds none of this upload's chunks"),
        "{}",
        out.stderr
    );
    assert_eq!(out.stdout.trim(), id);
    assert!(setup.state_files().is_empty());
    let listed = setup.list();
    assert_eq!(listed.len(), 1);
    assert!(listed[0].starts_with(&id));
}

#[test]
fn conflict_on_a_chunk_is_fatal_and_clear() {
    let setup = Setup::new("conflict");
    let (files, _) = two_files(&setup);
    setup.proxy.on_path("/1/1", Fault::Squat);
    let out = setup.send(&files).failed();
    assert!(
        out.last_error()
            .contains("already holds other bytes for chunk 1 of part 1")
            && out.last_error().contains("(409 conflict)")
            && out
                .last_error()
                .contains("seal and send it again as a new message"),
        "{}",
        out.stderr
    );
    assert!(out.stderr.contains("it cannot be completed"));
    assert!(setup.state_files().is_empty());
    assert!(setup.list().is_empty());
}

#[test]
fn inbox_resumes_after_an_interruption_at_every_chunk() {
    let setup = Setup::new("inbox-resume");
    let (files, bytes) = two_files(&setup);
    let id = setup.send(&files).ok().stdout.trim().to_owned();
    let inbox = setup.dir.s("in");
    let chunks = ["1/0", "1/1", "1/2", "2/0", "2/1"];
    for (k, chunk) in chunks.iter().enumerate() {
        setup.proxy.reset();
        setup.proxy.on_path(&format!("{id}/{chunk}"), Fault::Hold);
        let child = spawn(&setup.dir, &setup.inbox_args(&inbox));
        wait_for("a held chunk", || setup.proxy.held() > 0);
        kill(child);
        // Only the chunks after those already verified were asked for.
        // The chunk held in the run before was never answered, so it is
        // asked for again, then the next one; nothing verified before is.
        let gets = setup.chunk_gets();
        if k == 0 {
            assert_eq!(gets.len(), 1, "run {k}: {gets:?}");
        } else {
            assert_eq!(gets.len(), 2, "run {k}: {gets:?}");
            assert!(gets[0].ends_with(chunks[k - 1]));
        }
        assert!(gets.last().unwrap().ends_with(chunk));
        assert!(!setup.dir.0.join("in").join(&id).exists());
        assert!(
            setup
                .dir
                .0
                .join("in")
                .join(format!("{id}.partial"))
                .is_dir()
        );
        assert_eq!(setup.list().len(), 1, "not acknowledged");
    }
    setup.proxy.reset();
    let out = run(&setup.dir, &setup.inbox_args(&inbox)).ok();
    assert!(out.stderr.contains("acknowledged 1 message(s)"));
    let gets = setup.chunk_gets();
    assert_eq!(gets.len(), 1, "only the chunk held last: {gets:?}");
    assert!(gets[0].ends_with("2/1"));
    let msg = setup.dir.0.join("in").join(&id);
    assert_eq!(fs::read(msg.join("part-1")).unwrap(), bytes[0]);
    assert_eq!(fs::read(msg.join("part-2")).unwrap(), bytes[1]);
    assert!(
        !setup
            .dir
            .0
            .join("in")
            .join(format!("{id}.partial"))
            .exists()
    );
    assert!(setup.list().is_empty());
}

#[test]
fn corrupted_chunk_leaves_no_file_and_no_ack() {
    let setup = Setup::new("corrupt");
    let (files, _) = two_files(&setup);
    let id = setup.send(&files).ok().stdout.trim().to_owned();
    setup.proxy.reset();
    setup.proxy.on_path(&format!("{id}/1/1"), Fault::Corrupt);
    let inbox = setup.dir.s("in");
    let out = run(&setup.dir, &setup.inbox_args(&inbox)).failed();
    assert!(
        out.stderr.contains(&format!(
            "message {id} did not open: part 1: open failed; not written"
        )),
        "{}",
        out.stderr
    );
    assert!(!out.stderr.contains("acknowledged"));
    assert_eq!(fs::read_dir(&inbox).unwrap().count(), 0, "no file at all");
    assert_eq!(setup.list().len(), 1, "not acknowledged");
}

#[test]
fn upload_through_tor_keeps_one_pair_per_message() {
    let setup = Setup::new("tor");
    let tor = FakeTor::start(Mode::Forward(setup.proxy.port));
    let (files, _) = two_files(&setup);
    let proxy_arg = tor.arg();
    let send = |files: &[String]| {
        let mut args = vec![
            "send",
            "--to",
            ONION,
            "--tor-proxy",
            &proxy_arg,
            "--state-dir",
            &setup.state,
        ];
        for f in files {
            args.push("--file");
            args.push(f);
        }
        run(&setup.dir, &args).ok()
    };
    send(&files);
    let first = tor.seen();
    assert_eq!(first.len(), 9, "{first:?}");
    assert!(
        first
            .iter()
            .all(|c| c.atyp == 3 && c.host == "exampleabcxyz.onion")
    );
    assert!(
        first
            .iter()
            .all(|c| c.user == first[0].user && c.pass == first[0].pass)
    );
    send(&files);
    let second = &tor.seen()[9..];
    assert_eq!(second.len(), 9);
    assert!(
        second
            .iter()
            .all(|c| c.user == second[0].user && c.pass == second[0].pass)
    );
    assert_ne!(
        second[0].user, first[0].user,
        "a new pair for the next message"
    );
    assert_eq!(setup.list().len(), 2);
}
