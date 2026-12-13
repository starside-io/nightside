// SPDX-License-Identifier: Apache-2.0 OR MIT
//! Two writers on one messages folder (spec/plugins.md, P10, "Two writers
//! on one folder"), the CLI's side: a message gets its `DIR/<id>` only by
//! one rename of a whole working directory, so a CLI killed between two
//! part writes leaves no `DIR/<id>`, and a CLI whose rename loses counts
//! the id as taken. Against the drop server run in this process on
//! 127.0.0.1; every file lives under Cargo's temporary directory in
//! `target/`, with HOME and the XDG variables pointed there.
//!
//! The pause between two part writes is the debug-build hook
//! `NIGHTSIDE_TEST_PAUSE_BETWEEN_PARTS` (src/cmd_open.rs): the CLI creates
//! the named file after its first part is written and waits until the
//! file is gone. A release build has no such hook, so these tests run
//! only in a debug build.

use std::fs;
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use nightside_drop::log::Log;
use nightside_drop::{Options, prepare, run_server};

const BIN: &str = env!("CARGO_BIN_EXE_nightside");
const SWITCH: &str = "--insecure-plain-http-loopback";
const PAUSE: &str = "NIGHTSIDE_TEST_PAUSE_BETWEEN_PARTS";

struct Scratch(PathBuf);

impl Scratch {
    fn new(name: &str) -> Self {
        static COUNTER: AtomicU32 = AtomicU32::new(0);
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!(
            "nightside-writers-{}-{name}-{n}",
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

struct Out {
    code: i32,
    stdout: String,
    stderr: String,
}

impl Out {
    #[track_caller]
    fn ok(self) -> Self {
        assert_eq!(
            self.code, 0,
            "stdout: {} stderr: {}",
            self.stdout, self.stderr
        );
        self
    }
}

fn command(dir: &Scratch, args: &[&str]) -> Command {
    let mut cmd = Command::new(BIN);
    cmd.args(args)
        .current_dir(&dir.0)
        .env("HOME", dir.0.join("home"))
        .env("XDG_CONFIG_HOME", dir.0.join("xdg"))
        .env("XDG_STATE_HOME", dir.0.join("xdg-state"))
        .env("XDG_DATA_HOME", dir.0.join("xdg-data"))
        .env("XDG_CACHE_HOME", dir.0.join("xdg-cache"))
        .env_remove(PAUSE)
        .stdin(Stdio::null());
    cmd
}

fn finish(child: Child) -> Out {
    let output = child.wait_with_output().unwrap();
    Out {
        code: output.status.code().unwrap_or(-1),
        stdout: String::from_utf8(output.stdout).unwrap(),
        stderr: String::from_utf8(output.stderr).unwrap(),
    }
}

fn run(dir: &Scratch, args: &[&str]) -> Out {
    finish(
        command(dir, args)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap(),
    )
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

/// The drop server in this process, on a listener bound before the
/// descriptor is written.
struct DropServer {
    port: u16,
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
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

/// A key, a descriptor whose http address is the drop in this process,
/// the drop, and a messages folder.
struct Setup {
    dir: Scratch,
    key: String,
    base: String,
    out: PathBuf,
    _server: DropServer,
}

impl Setup {
    fn new(name: &str) -> Self {
        let dir = Scratch::new(name);
        run(&dir, &["init", "--dir", &dir.s("keys")]).ok();
        let key = dir.s("keys/key.cbor");
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let base = format!("https://127.0.0.1:{port}/v1");
        run(
            &dir,
            &[
                "descriptor",
                "--key",
                &key,
                "--out",
                &dir.s("d.cbor"),
                "--carrier",
                &format!("http={base}"),
                "--limit-compact",
                "262144",
                "--limit-message",
                "10000000",
                "--accept",
                "tip/v1",
                "--profile",
                "tip",
            ],
        )
        .ok();
        let options = Options::default();
        let (drop, folder) = prepare(
            fs::read(dir.0.join("d.cbor")).unwrap(),
            &dir.0.join("store"),
            &options,
        )
        .unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let thread = {
            let stop = Arc::clone(&stop);
            std::thread::spawn(move || {
                let log = Log::new(Box::new(std::io::sink()));
                run_server(drop, folder, &listener, &options, &log, &stop).unwrap();
            })
        };
        let out = dir.0.join("messages");
        Self {
            dir,
            key,
            base,
            out,
            _server: DropServer {
                port,
                stop,
                thread: Some(thread),
            },
        }
    }

    /// Writes a compact message of two files into the folder `box`
    /// (spec/carriers/folder.md); returns its id and the files.
    fn send_to_folder(&self) -> (String, Vec<Vec<u8>>) {
        let files = vec![vec![b'c'; 4_000], vec![b'd'; 6_000]];
        fs::write(self.dir.0.join("c.txt"), &files[0]).unwrap();
        fs::write(self.dir.0.join("d.txt"), &files[1]).unwrap();
        fs::create_dir_all(self.dir.0.join("box")).unwrap();
        let out = run(
            &self.dir,
            &[
                "send", "--folder", "box", "--to", "d.cbor", "--file", "c.txt", "--file", "d.txt",
            ],
        )
        .ok();
        let id = out.stdout.trim().to_owned();
        assert_eq!(id.len(), 52, "{}", out.stdout);
        (id, files)
    }

    /// `inbox --folder box --out-dir OUT`.
    fn inbox_folder(&self, out: &Path, more: &[&str]) -> Command {
        let mut args = vec![
            "inbox",
            "--folder",
            "box",
            "--key",
            &self.key,
            "--out-dir",
            out.to_str().unwrap(),
        ];
        args.extend_from_slice(more);
        let mut cmd = command(&self.dir, &args);
        cmd.stdout(Stdio::piped()).stderr(Stdio::piped());
        cmd
    }

    /// The names in the folder `box`.
    fn in_box(&self) -> Vec<String> {
        names(&self.dir.0.join("box"))
    }

    /// Sends a compact message of two files; returns its id and the files.
    fn send_two_parts(&self) -> (String, Vec<Vec<u8>>) {
        let files = vec![vec![b'a'; 3_000], vec![b'b'; 5_000]];
        fs::write(self.dir.0.join("a.txt"), &files[0]).unwrap();
        fs::write(self.dir.0.join("b.txt"), &files[1]).unwrap();
        let out = run(
            &self.dir,
            &[
                "send", "--to", &self.base, "--file", "a.txt", "--file", "b.txt", SWITCH,
            ],
        )
        .ok();
        let id = out.stdout.trim().to_owned();
        assert_eq!(id.len(), 52, "{}", out.stdout);
        (id, files)
    }

    fn inbox(&self, out: &Path, more: &[&str]) -> Command {
        let mut args = vec![
            "inbox",
            "--at",
            &self.base,
            "--key",
            &self.key,
            "--out-dir",
            out.to_str().unwrap(),
            SWITCH,
        ];
        args.extend_from_slice(more);
        let mut cmd = command(&self.dir, &args);
        cmd.stdout(Stdio::piped()).stderr(Stdio::piped());
        cmd
    }

    /// The ids the drop still lists.
    fn listed(&self) -> Vec<String> {
        run(
            &self.dir,
            &[
                "inbox", "--at", &self.base, "--key", &self.key, "--list", SWITCH,
            ],
        )
        .ok()
        .stdout
        .lines()
        .map(|l| l[..52].to_owned())
        .collect()
    }
}

/// Every name in `dir`, sorted.
fn names(dir: &Path) -> Vec<String> {
    let mut names: Vec<String> = fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    names
}

/// Asserts that `dir` holds the whole message: both parts as sent, and
/// the reply-to file.
#[track_caller]
fn assert_whole(dir: &Path, files: &[Vec<u8>]) {
    assert_eq!(names(dir), ["part-1", "part-2", "reply-to"]);
    for (n, bytes) in files.iter().enumerate() {
        assert_eq!(
            &fs::read(dir.join(format!("part-{}", n + 1))).unwrap(),
            bytes
        );
    }
}

/// Asserts that `dir` holds both parts as sent and nothing else: a
/// message written into a folder carries no receipt here, so no reply-to.
#[track_caller]
fn assert_parts(dir: &Path, files: &[Vec<u8>]) {
    assert_eq!(names(dir), ["part-1", "part-2"]);
    for (n, bytes) in files.iter().enumerate() {
        assert_eq!(
            &fs::read(dir.join(format!("part-{}", n + 1))).unwrap(),
            bytes
        );
    }
}

/// Starts `cmd` with the pause hook and waits until it holds between
/// the first and the second part write.
fn paused(setup: &Setup, mut cmd: Command) -> (Child, PathBuf) {
    let marker = setup.dir.0.join("paused");
    let _ = fs::remove_file(&marker);
    let child = cmd.env(PAUSE, &marker).spawn().unwrap();
    wait_for("the pause between two part writes", || marker.exists());
    (child, marker)
}

#[test]
fn a_cli_killed_between_two_part_writes_leaves_no_message() {
    if !cfg!(debug_assertions) {
        return;
    }
    let setup = Setup::new("killed");
    let (id, files) = setup.send_two_parts();
    let (mut child, _marker) = paused(&setup, setup.inbox(&setup.out, &[]));
    let final_dir = setup.out.join(&id);
    let work = setup.out.join(format!("{id}.partial"));
    // Part 1 is written, part 2 is not: only the CLI's working
    // directory holds them, and no DIR/<id> exists.
    assert!(!final_dir.exists(), "{:?}", names(&setup.out));
    assert_eq!(fs::read(work.join("part-1")).unwrap(), files[0]);
    child.kill().unwrap();
    let killed = finish(child);
    assert_ne!(killed.code, 0);
    assert!(!final_dir.exists());
    // Nothing was acknowledged.
    assert_eq!(setup.listed(), std::slice::from_ref(&id));

    // The next run stores the whole message, acknowledges it, and leaves
    // no working directory.
    let out = finish(setup.inbox(&setup.out, &[]).spawn().unwrap()).ok();
    assert!(
        out.stdout.contains(&format!("message {id}")),
        "{}",
        out.stdout
    );
    assert_whole(&final_dir, &files);
    assert_eq!(names(&setup.out), [id]);
    assert!(setup.listed().is_empty());
}

#[test]
fn a_cli_whose_rename_loses_counts_the_id_as_taken() {
    if !cfg!(debug_assertions) {
        return;
    }
    let setup = Setup::new("loses");
    let (id, files) = setup.send_two_parts();
    // A whole copy, as another writer would store it.
    let other = setup.dir.0.join("other");
    finish(setup.inbox(&other, &["--no-ack"]).spawn().unwrap()).ok();
    assert_whole(&other.join(&id), &files);

    let (child, marker) = paused(&setup, setup.inbox(&setup.out, &[]));
    // Another writer renames its whole copy to DIR/<id> first.
    let final_dir = setup.out.join(&id);
    let theirs = setup.dir.0.join("theirs");
    fs::create_dir(&theirs).unwrap();
    for name in names(&other.join(&id)) {
        fs::copy(other.join(&id).join(&name), theirs.join(&name)).unwrap();
    }
    fs::rename(&theirs, &final_dir).unwrap();
    fs::remove_file(&marker).unwrap();

    // The CLI's rename loses: not an error of the run; it removes its own
    // working directory, says the message is already in the folder, and
    // acknowledges it (H39, H40).
    let out = finish(child).ok();
    assert!(
        out.stderr.contains(&format!("message {id} is already in")),
        "{}",
        out.stderr
    );
    assert!(
        !out.stdout.contains(&format!("message {id}")),
        "{}",
        out.stdout
    );
    assert_whole(&final_dir, &files);
    assert_eq!(names(&setup.out), [id]);
    assert!(setup.listed().is_empty());
}

#[test]
fn a_working_directory_left_for_a_taken_id_is_removed() {
    let setup = Setup::new("leftover");
    let (id, files) = setup.send_two_parts();
    let other = setup.dir.0.join("other");
    finish(setup.inbox(&other, &["--no-ack"]).spawn().unwrap()).ok();
    // An interrupted run's working directory, then another writer's whole
    // copy under DIR/<id>.
    fs::create_dir_all(setup.out.join(format!("{id}.partial"))).unwrap();
    fs::write(
        setup
            .out
            .join(format!("{id}.partial"))
            .join("part-1.sealed"),
        b"x",
    )
    .unwrap();
    fs::rename(other.join(&id), setup.out.join(&id)).unwrap();
    let out = finish(setup.inbox(&setup.out, &[]).spawn().unwrap()).ok();
    assert!(out.stderr.contains("is already in"), "{}", out.stderr);
    assert_whole(&setup.out.join(&id), &files);
    assert_eq!(names(&setup.out), [id]);
    assert!(setup.listed().is_empty());
}

#[test]
fn inbox_folder_killed_between_two_part_writes_leaves_no_message() {
    if !cfg!(debug_assertions) {
        return;
    }
    let setup = Setup::new("folder-killed");
    let (id, files) = setup.send_to_folder();
    let file = format!("{id}.nightside");
    let (mut child, _marker) = paused(&setup, setup.inbox_folder(&setup.out, &[]));
    let final_dir = setup.out.join(&id);
    // Part 1 is written, part 2 is not: no DIR/<id> exists, and the
    // message file is still in the folder.
    assert!(!final_dir.exists(), "{:?}", names(&setup.out));
    child.kill().unwrap();
    assert_ne!(finish(child).code, 0);
    assert!(!final_dir.exists());
    assert_eq!(setup.in_box(), std::slice::from_ref(&file));

    // The next run stores the whole message and removes the file, its
    // only acknowledgement; no working directory is left.
    let out = finish(setup.inbox_folder(&setup.out, &[]).spawn().unwrap()).ok();
    assert!(
        out.stdout.contains(&format!("message {id}")),
        "{}",
        out.stdout
    );
    assert_parts(&final_dir, &files);
    assert_eq!(names(&setup.out), [id]);
    assert!(setup.in_box().is_empty());
}

#[test]
fn inbox_folder_whose_rename_loses_counts_the_id_as_taken() {
    if !cfg!(debug_assertions) {
        return;
    }
    let setup = Setup::new("folder-loses");
    let (id, files) = setup.send_to_folder();
    let other = setup.dir.0.join("other");
    finish(setup.inbox_folder(&other, &["--no-ack"]).spawn().unwrap()).ok();
    assert_parts(&other.join(&id), &files);

    let (child, marker) = paused(&setup, setup.inbox_folder(&setup.out, &[]));
    let final_dir = setup.out.join(&id);
    let theirs = setup.dir.0.join("theirs");
    fs::create_dir(&theirs).unwrap();
    for name in names(&other.join(&id)) {
        fs::copy(other.join(&id).join(&name), theirs.join(&name)).unwrap();
    }
    fs::rename(&theirs, &final_dir).unwrap();
    fs::remove_file(&marker).unwrap();

    // Not an error of the run: the CLI removes its working directory,
    // says the message is already in the folder, counts it as held and
    // removes the message file.
    let out = finish(child).ok();
    assert!(
        out.stderr.contains(&format!(
            "message {id} is already in {}; another writer stored it first",
            final_dir.display()
        )),
        "{}",
        out.stderr
    );
    assert!(
        out.stderr.contains("0 opened, 1 already held"),
        "{}",
        out.stderr
    );
    assert_parts(&final_dir, &files);
    assert_eq!(names(&setup.out), [id]);
    assert!(setup.in_box().is_empty());
}
