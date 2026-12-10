// SPDX-License-Identifier: Apache-2.0 OR MIT
//! End-to-end tests of the folder carrier (spec/carriers/folder.md):
//! `nightside send --folder` and `nightside inbox --folder`, run as the
//! built binary in a fresh scratch directory per test, each with its own
//! keys, descriptor and folder, removed again at the end.

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{Duration, SystemTime};

const BIN: &str = env!("CARGO_BIN_EXE_nightside");

/// A scratch directory under the system temp directory, removed on drop.
struct Scratch(PathBuf);

impl Scratch {
    fn new(name: &str) -> Self {
        static COUNTER: AtomicU32 = AtomicU32::new(0);
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "nightside-folder-test-{}-{name}-{n}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }

    fn path(&self, rel: &str) -> PathBuf {
        self.0.join(rel)
    }

    fn s(&self, rel: &str) -> String {
        self.path(rel).to_str().unwrap().to_owned()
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
        assert_eq!(self.code, 0, "stderr: {}", self.stderr);
        self
    }

    #[track_caller]
    fn code(self, code: i32) -> Self {
        assert_eq!(
            self.code, code,
            "stdout: {}\nstderr: {}",
            self.stdout, self.stderr
        );
        self
    }
}

/// An owner (key file and descriptor) and a folder, in a scratch
/// directory. HOME and XDG directories point into it, so the user's own
/// key directory is never touched.
struct Env {
    dir: Scratch,
}

impl Env {
    fn new(name: &str) -> Self {
        let env = Self {
            dir: Scratch::new(name),
        };
        env.run(&["init", "--dir", &env.dir.s("keys")]).ok();
        env.run(&[
            "descriptor",
            "--key",
            &env.dir.s("keys/key.cbor"),
            "--out",
            &env.dir.s("descriptor.cbor"),
            "--carrier",
            "http=https://drop.example.com/v1",
            "--limit-compact",
            "262144",
            "--limit-message",
            "100000000",
            "--accept",
            "tip/v1",
            "--profile",
            "tip",
        ])
        .ok();
        fs::create_dir_all(env.dir.path("box")).unwrap();
        env
    }

    fn run(&self, args: &[&str]) -> Out {
        let mut child = Command::new(BIN)
            .args(args)
            .current_dir(&self.dir.0)
            .env("HOME", self.dir.path("home"))
            .env("XDG_CONFIG_HOME", self.dir.path("xdg"))
            .env("XDG_STATE_HOME", self.dir.path("state"))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child.stdin.take().unwrap().write_all(b"").unwrap();
        let output = child.wait_with_output().unwrap();
        Out {
            code: output.status.code().unwrap_or(-1),
            stdout: String::from_utf8(output.stdout).unwrap(),
            stderr: String::from_utf8(output.stderr).unwrap(),
        }
    }

    fn write(&self, rel: &str, bytes: &[u8]) -> String {
        let path = self.dir.path(rel);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(&path, bytes).unwrap();
        self.dir.s(rel)
    }

    /// `send --folder box --to descriptor.cbor` with a message text and
    /// any extra arguments; returns the envelope id.
    fn send(&self, text: &str, extra: &[&str]) -> String {
        let message = self.write("message.txt", text.as_bytes());
        let mut args = vec![
            "send",
            "--folder",
            "box",
            "--to",
            "descriptor.cbor",
            "--message",
            &message,
        ];
        args.extend_from_slice(extra);
        let out = self.run(&args).ok();
        let id = out.stdout.trim().to_owned();
        assert_eq!(id.len(), 52, "{}", out.stdout);
        id
    }

    fn inbox(&self, extra: &[&str]) -> Out {
        let mut args = vec![
            "inbox",
            "--folder",
            "box",
            "--out-dir",
            "out",
            "--key",
            "keys/key.cbor",
        ];
        args.extend_from_slice(extra);
        self.run(&args)
    }

    /// The names in the folder, sorted.
    fn folder(&self) -> Vec<String> {
        let mut names: Vec<String> = fs::read_dir(self.dir.path("box"))
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        names.sort();
        names
    }
}

fn message(id: &str) -> String {
    format!("{id}.nightside")
}

/// Sets a file's modification time to `secs` seconds ago.
fn age(path: &Path, secs: u64) {
    let file = fs::File::options().write(true).open(path).unwrap();
    file.set_modified(SystemTime::now() - Duration::from_secs(secs))
        .unwrap();
}

#[test]
fn send_then_inbox_opens_and_removes() {
    let env = Env::new("roundtrip");
    let id = env.send("Meet at the north gate at nine.", &[]);
    assert_eq!(env.folder(), vec![message(&id)]);
    // F3 step 5: the modification time is the start of an hour.
    let modified = fs::metadata(env.dir.path("box").join(message(&id)))
        .unwrap()
        .modified()
        .unwrap()
        .duration_since(SystemTime::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    assert_eq!(modified % 3_600, 0);
    let out = env.inbox(&[]).ok();
    assert!(
        out.stdout.contains(&format!("message {id}")),
        "{}",
        out.stdout
    );
    assert_eq!(
        fs::read(env.dir.path(&format!("out/{id}/part-1"))).unwrap(),
        b"Meet at the north gate at nine."
    );
    assert!(env.folder().is_empty(), "{:?}", env.folder());
    // A second run finds nothing, and the same envelope written again is
    // recognized as held and not opened twice.
    env.inbox(&[]).ok();
}

#[test]
fn a_held_message_is_skipped_and_removed() {
    let env = Env::new("held");
    let id = env.send("once", &[]);
    let file = env.dir.path("box").join(message(&id));
    let bytes = fs::read(&file).unwrap();
    env.inbox(&["--no-ack"]).ok();
    assert_eq!(env.folder(), vec![message(&id)], "--no-ack removes nothing");
    let out = env.inbox(&[]).ok();
    assert!(out.stderr.contains("already in"), "{}", out.stderr);
    assert!(!out.stdout.contains("message"), "{}", out.stdout);
    assert!(env.folder().is_empty());
    // Written again after it was removed: recognized, not opened twice.
    fs::write(&file, &bytes).unwrap();
    let out = env.inbox(&[]).ok();
    assert!(out.stderr.contains("already in"), "{}", out.stderr);
    assert!(env.folder().is_empty());
}

#[test]
fn a_truncated_file_is_left_alone() {
    let env = Env::new("truncated");
    let id = env.send("cut short", &[]);
    let file = env.dir.path("box").join(message(&id));
    let bytes = fs::read(&file).unwrap();
    fs::write(&file, &bytes[..bytes.len() / 2]).unwrap();
    let out = env.inbox(&[]).ok();
    assert!(out.stderr.contains("does not decode"), "{}", out.stderr);
    assert_eq!(env.folder(), vec![message(&id)]);
    assert!(!env.dir.path(&format!("out/{id}")).exists());
    // Still failing after a day: reported, and still left.
    age(&file, 90_000);
    let out = env.inbox(&[]).code(1);
    assert!(
        out.stderr.contains("still does not decode"),
        "{}",
        out.stderr
    );
    assert_eq!(env.folder(), vec![message(&id)]);
    // Once the rest arrives, it opens.
    fs::write(&file, &bytes).unwrap();
    env.inbox(&[]).ok();
    assert!(env.folder().is_empty());
    assert!(env.dir.path(&format!("out/{id}/part-1")).exists());
}

#[test]
fn a_file_under_a_wrong_name_is_reported_and_not_opened() {
    let env = Env::new("misnamed");
    let real = env.send("not mine to name", &[]);
    let wrong = "a".repeat(52);
    fs::rename(
        env.dir.path("box").join(message(&real)),
        env.dir.path("box").join(message(&wrong)),
    )
    .unwrap();
    let out = env.inbox(&[]).code(1);
    assert!(
        out.stderr
            .contains(&format!("its bytes are the envelope {real}")),
        "{}",
        out.stderr
    );
    assert!(out.stdout.is_empty(), "{}", out.stdout);
    assert_eq!(env.folder(), vec![message(&wrong)]);
    assert!(!env.dir.path(&format!("out/{real}")).exists());
    assert!(!env.dir.path(&format!("out/{wrong}")).exists());
}

#[test]
fn conflict_copies_and_other_names_are_ignored() {
    let env = Env::new("ignored");
    let id = env.send("conflicted", &[]);
    let bytes = fs::read(env.dir.path("box").join(message(&id))).unwrap();
    fs::remove_file(env.dir.path("box").join(message(&id))).unwrap();
    let others = [
        format!("{id} (1).nightside"),
        format!("{id}.sync-conflict-20261210-120000-ABCDEFG.nightside"),
        format!("{id}.nightside.tmp"),
        format!("{}.nightside", id.to_uppercase()),
        "notes.txt".to_owned(),
    ];
    for name in &others {
        fs::write(env.dir.path("box").join(name), &bytes).unwrap();
    }
    fs::create_dir(env.dir.path("box").join(message(&"b".repeat(52)))).unwrap();
    let before = env.folder();
    let out = env.inbox(&[]).ok();
    assert!(
        out.stderr.contains("ignored 6 other name(s)"),
        "{}",
        out.stderr
    );
    assert!(out.stdout.is_empty(), "{}", out.stdout);
    assert_eq!(env.folder(), before);
}

#[test]
fn temporary_files_older_than_a_day_are_removed() {
    let env = Env::new("temps");
    let id = "c".repeat(52);
    let old = env.write(&format!("box/.{id}.abcdefgh.tmp"), b"half");
    let young = format!(".{id}.qrstuvwx.tmp");
    env.write(&format!("box/{young}"), b"half");
    age(Path::new(&old), 90_000);
    env.inbox(&["--no-ack"]).ok();
    assert_eq!(env.folder().len(), 2, "--no-ack removes nothing");
    let out = env.inbox(&[]).ok();
    assert!(out.stderr.contains("never finished"), "{}", out.stderr);
    assert_eq!(env.folder(), vec![young]);
}

#[test]
fn a_message_that_fails_to_open_is_stored_and_removed() {
    let env = Env::new("unopened");
    let id = env.send("for someone else", &[]);
    env.run(&["init", "--dir", &env.dir.s("other")]).ok();
    let out = env
        .run(&[
            "inbox",
            "--folder",
            "box",
            "--out-dir",
            "out",
            "--key",
            "other/key.cbor",
        ])
        .code(1);
    assert!(out.stderr.contains("did not open"), "{}", out.stderr);
    assert!(env.folder().is_empty());
    let kept = env.dir.path(&format!("out/{id}.nightside"));
    assert!(kept.exists());
    // Held: never opened twice, and `open` reads it with the right key.
    env.write(&format!("box/{}", message(&id)), &fs::read(&kept).unwrap());
    let out = env.inbox(&[]).ok();
    assert!(out.stderr.contains("already in"), "{}", out.stderr);
    env.run(&[
        "open",
        kept.to_str().unwrap(),
        "--out-dir",
        "opened",
        "--key",
        "keys/key.cbor",
    ])
    .ok();
}

#[test]
fn a_multi_megabyte_message_is_read_chunk_by_chunk() {
    let env = Env::new("large");
    let data: Vec<u8> = (0..20_000_000u32).map(|i| (i % 251) as u8).collect();
    let file = env.write("big.bin", &data);
    let id = env.send("with a large file", &["--file", &file]);
    let size = fs::metadata(env.dir.path("box").join(message(&id)))
        .unwrap()
        .len();
    assert!(size > 20_000_000, "{size}");
    let out = env.inbox(&[]).ok();
    assert!(
        out.stdout.contains(&format!("message {id}")),
        "{}",
        out.stdout
    );
    assert_eq!(
        fs::read(env.dir.path(&format!("out/{id}/part-2"))).unwrap(),
        data
    );
    assert!(env.folder().is_empty());
}

#[test]
fn the_descriptor_in_the_folder_is_verified_and_pinned() {
    let env = Env::new("descriptor");
    let descriptor = fs::read(env.dir.path("descriptor.cbor")).unwrap();
    let message_path = env.write("message.txt", b"hello");
    let send = |extra: &[&str]| {
        let mut args = vec!["send", "--folder", "box", "--message", &message_path];
        args.extend_from_slice(extra);
        env.run(&args)
    };
    // No descriptor anywhere.
    let out = send(&[]).code(1);
    assert!(
        out.stderr.contains("nightside-descriptor.cbor"),
        "{}",
        out.stderr
    );
    // A changed signature byte.
    let mut bad = descriptor.clone();
    let last = bad.len() - 1;
    bad[last] ^= 1;
    env.write("box/nightside-descriptor.cbor", &bad);
    let out = send(&[]).code(1);
    assert!(out.stderr.contains("do not verify"), "{}", out.stderr);
    assert_eq!(env.folder(), vec!["nightside-descriptor.cbor".to_owned()]);
    // A descriptor that verifies, against another pin.
    env.write("box/nightside-descriptor.cbor", &descriptor);
    let other = "a".repeat(52);
    let out = send(&["--fingerprint", &other]).code(1);
    assert!(out.stderr.contains("not the pinned one"), "{}", out.stderr);
    assert_eq!(env.folder(), vec!["nightside-descriptor.cbor".to_owned()]);
    // Unpinned: said so, and written.
    let out = send(&[]).ok();
    assert!(out.stderr.contains("unpinned"), "{}", out.stderr);
    assert_eq!(env.folder().len(), 2);
    // Pinned with the right fingerprint.
    let fp = env.run(&["fingerprint", "descriptor.cbor"]).ok().stdout;
    send(&["--fingerprint", fp.trim()]).ok();
    assert_eq!(env.folder().len(), 3);
}

#[test]
fn folder_options_are_checked() {
    let env = Env::new("options");
    let out = env
        .run(&[
            "send",
            "--folder",
            "box",
            "--via",
            "onion",
            "--to",
            "descriptor.cbor",
        ])
        .code(2);
    assert!(
        out.stderr.contains("--folder does not take --via"),
        "{}",
        out.stderr
    );
    let out = env.inbox(&["--list"]).code(2);
    assert!(
        out.stderr.contains("--folder does not take --list"),
        "{}",
        out.stderr
    );
    let out = env
        .run(&[
            "inbox",
            "--folder",
            "box",
            "--out-dir",
            "box/out",
            "--key",
            "keys/key.cbor",
        ])
        .code(1);
    assert!(out.stderr.contains("inside the folder"), "{}", out.stderr);
    let out = env
        .run(&["send", "--folder", "missing", "--to", "descriptor.cbor"])
        .code(1);
    assert!(
        out.stderr.contains("cannot read the folder"),
        "{}",
        out.stderr
    );
    // A message over the descriptor's limits.message is refused before
    // anything is written.
    env.run(&[
        "descriptor",
        "--key",
        &env.dir.s("keys/key.cbor"),
        "--out",
        &env.dir.s("small.cbor"),
        "--carrier",
        "http=https://drop.example.com/v1",
        "--limit-compact",
        "4096",
        "--limit-message",
        "4096",
        "--accept",
        "tip/v1",
        "--profile",
        "tip",
    ])
    .ok();
    let big = env.write("big.bin", &[7u8; 10_000]);
    let out = env
        .run(&[
            "send",
            "--folder",
            "box",
            "--to",
            "small.cbor",
            "--file",
            &big,
        ])
        .code(1);
    assert!(out.stderr.contains("message limit"), "{}", out.stderr);
    assert!(env.folder().is_empty());
}
