// SPDX-License-Identifier: Apache-2.0 OR MIT
//! The file carrier in the `nightside` binary (spec/carriers/file.md):
//! `seal --out DIR` (E2, E4), the first-byte rule for `open` and for a
//! descriptor file (E3), and a large envelope opened chunk by chunk and
//! whole (E5). Every test works in a scratch directory under the system
//! temp directory that it removes again, with HOME and the XDG directories
//! pointing into it.

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::UNIX_EPOCH;

use nightside_carriers::file::{FileKind, read_message};

const BIN: &str = env!("CARGO_BIN_EXE_nightside");

/// A scratch directory, removed on drop.
struct Scratch(PathBuf);

impl Scratch {
    fn new(name: &str) -> Self {
        static COUNTER: AtomicU32 = AtomicU32::new(0);
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "nightside-file-test-{}-{name}-{n}",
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

    fn write(&self, rel: &str, bytes: &[u8]) -> String {
        let path = self.path(rel);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(&path, bytes).unwrap();
        self.s(rel)
    }

    fn files_in(&self, rel: &str) -> Vec<String> {
        let mut names: Vec<String> = fs::read_dir(self.path(rel))
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        names.sort();
        names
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
    stdout: Vec<u8>,
    stderr: String,
}

impl Out {
    #[track_caller]
    fn ok(self) -> Self {
        assert_eq!(self.code, 0, "stderr: {}", self.stderr);
        self
    }

    /// A failure: exit 1, and the error is the last `nightside:` line.
    #[track_caller]
    fn failed(self) -> String {
        assert_eq!(self.code, 1, "stderr: {}", self.stderr);
        self.stderr.lines().last().unwrap_or_default().to_owned()
    }
}

fn run(dir: &Scratch, args: &[&str], stdin: &[u8]) -> Out {
    let mut child = Command::new(BIN)
        .args(args)
        .current_dir(&dir.0)
        .env("HOME", dir.path("home"))
        .env("XDG_CONFIG_HOME", dir.path("xdg"))
        .env("XDG_STATE_HOME", dir.path("state"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut input = child.stdin.take().unwrap();
    let data = stdin.to_vec();
    let feeder = std::thread::spawn(move || {
        let _ = input.write_all(&data);
    });
    let output = child.wait_with_output().unwrap();
    feeder.join().unwrap();
    Out {
        code: output.status.code().unwrap_or(-1),
        stdout: output.stdout,
        stderr: String::from_utf8(output.stderr).unwrap(),
    }
}

/// Keys in `keys/` and a descriptor `d.cbor` for the `file` profile (no
/// receipt), with a message limit of 64 MiB.
fn owner(dir: &Scratch) {
    let keys = dir.s("keys");
    run(dir, &["init", "--dir", &keys], &[]).ok();
    let key = dir.s("keys/key.cbor");
    let d = dir.s("d.cbor");
    run(
        dir,
        &[
            "descriptor",
            "--key",
            &key,
            "--out",
            &d,
            "--carrier",
            "http=https://drop.example.com/v1",
            "--limit-compact",
            "262144",
            "--limit-message",
            "67108864",
            "--accept",
            "file/v1",
            "--profile",
            "file",
        ],
        &[],
    )
    .ok();
}

/// Seals `message` (and the file `attach`, if any) into `out`.
fn seal(dir: &Scratch, out: &str, message: &[u8], attach: Option<&[u8]>, armor: bool) -> Out {
    let d = dir.s("d.cbor");
    let m = dir.write("in/message.txt", message);
    let mut args = vec!["seal", "--to", &d, "--out", out, "--message", &m];
    let a;
    if let Some(bytes) = attach {
        a = dir.write("in/attached.bin", bytes);
        args.extend(["--file", &a]);
    }
    if armor {
        args.push("--armor");
    }
    run(dir, &args, &[])
}

/// The one `.nightside` file in `rel`, with no other file beside it.
fn only_file(dir: &Scratch, rel: &str) -> PathBuf {
    let names = dir.files_in(rel);
    assert_eq!(names.len(), 1, "{names:?}");
    let name = &names[0];
    assert_eq!(name.len(), 52 + ".nightside".len(), "{name}");
    assert!(name.ends_with(".nightside"), "{name}");
    assert!(
        name[..52]
            .bytes()
            .all(|b| b.is_ascii_lowercase() || (b'2'..=b'7').contains(&b)),
        "{name}"
    );
    dir.path(rel).join(name)
}

fn mtime_secs(path: &Path) -> u64 {
    fs::metadata(path)
        .unwrap()
        .modified()
        .unwrap()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

#[test]
fn seal_into_a_directory_writes_id_dot_nightside() {
    let dir = Scratch::new("seal-dir");
    owner(&dir);
    fs::create_dir_all(dir.path("outbox")).unwrap();
    let out = seal(&dir, &dir.s("outbox"), b"Meet at nine.", None, false).ok();
    assert!(out.stdout.is_empty());

    let path = only_file(&dir, "outbox");
    assert!(
        out.stderr.contains(&format!("wrote {}", path.display())),
        "{}",
        out.stderr
    );
    let bytes = fs::read(&path).unwrap();
    assert_eq!(FileKind::of(&bytes), FileKind::Envelope);
    // E2: the name is the envelope id the file's header gives.
    let read = read_message(&bytes, u64::MAX).unwrap();
    assert_eq!(
        path.file_name().unwrap().to_str().unwrap(),
        read.file_name().unwrap()
    );
    // E4: the modification time is the start of an hour.
    assert_eq!(mtime_secs(&path) % 3_600, 0);

    // The owner opens it.
    let key = dir.s("keys/key.cbor");
    let opened = dir.s("opened");
    run(
        &dir,
        &[
            "open",
            path.to_str().unwrap(),
            "--out-dir",
            &opened,
            "--key",
            &key,
        ],
        &[],
    )
    .ok();
    assert_eq!(
        fs::read(dir.path("opened/part-1")).unwrap(),
        b"Meet at nine."
    );

    // A second message gets a second name; nothing is overwritten.
    seal(&dir, &dir.s("outbox"), b"Meet at ten.", None, false).ok();
    assert_eq!(dir.files_in("outbox").len(), 2);
}

#[test]
fn seal_armored_into_a_directory() {
    let dir = Scratch::new("seal-dir-armor");
    owner(&dir);
    fs::create_dir_all(dir.path("outbox")).unwrap();
    seal(&dir, &dir.s("outbox"), b"Armored.", None, true).ok();
    let path = only_file(&dir, "outbox");
    let bytes = fs::read(&path).unwrap();
    assert!(bytes.starts_with(b"-----BEGIN NIGHTSIDE MESSAGE-----\n"));
    let read = read_message(&bytes, u64::MAX).unwrap();
    assert_eq!(
        path.file_name().unwrap().to_str().unwrap(),
        read.file_name().unwrap()
    );
    assert_eq!(mtime_secs(&path) % 3_600, 0);
}

#[test]
fn a_file_path_still_takes_any_name() {
    let dir = Scratch::new("seal-file");
    owner(&dir);
    let out = dir.s("chosen-name.bin");
    seal(&dir, &out, b"Named by hand.", None, false).ok();
    assert_eq!(FileKind::of(&fs::read(&out).unwrap()), FileKind::Envelope);
    // Given again, the file is not overwritten.
    let err = seal(&dir, &out, b"Again.", None, false).failed();
    assert!(err.contains("already exists"), "{err}");
}

#[test]
fn open_refuses_a_descriptor() {
    let dir = Scratch::new("open-descriptor");
    owner(&dir);
    let d = dir.s("d.cbor");
    let key = dir.s("keys/key.cbor");
    let opened = dir.s("opened");
    for args in [
        vec!["open", d.as_str(), "--out-dir", &opened, "--key", &key],
        vec!["open", "-", "--out-dir", &opened, "--key", &key],
    ] {
        let err = run(&dir, &args, &fs::read(&d).unwrap()).failed();
        assert!(err.contains("a descriptor, not a message"), "{err}");
    }
    assert!(!dir.path("opened/part-1").exists());
}

#[test]
fn seal_to_refuses_a_message_or_an_empty_file() {
    let dir = Scratch::new("seal-to");
    owner(&dir);
    seal(&dir, &dir.s("m.nightside"), b"A message.", None, false).ok();
    seal(&dir, &dir.s("a.nightside"), b"A message.", None, true).ok();
    dir.write("empty.cbor", b"");
    let m = dir.write("in/m.txt", b"x");
    for (file, found) in [
        ("m.nightside", "a binary envelope"),
        ("a.nightside", "armor block"),
        ("empty.cbor", "empty"),
    ] {
        let to = dir.s(file);
        let out = dir.s("never.nightside");
        let err = run(
            &dir,
            &["seal", "--to", &to, "--out", &out, "--message", &m],
            &[],
        )
        .failed();
        assert!(err.contains(found), "{file}: {err}");
        assert!(err.contains("not a descriptor"), "{file}: {err}");
        assert!(!dir.path("never.nightside").exists());
    }
}

#[test]
fn a_large_envelope_opens_the_same_chunk_by_chunk_and_whole() {
    let dir = Scratch::new("large");
    owner(&dir);
    fs::create_dir_all(dir.path("outbox")).unwrap();
    // Three chunks: 2 MiB and one byte pads past two full chunks.
    let big: Vec<u8> = (0..(2 << 20) + 1).map(|i| (i % 251) as u8).collect();
    seal(
        &dir,
        &dir.s("outbox"),
        b"With a large file.",
        Some(&big),
        false,
    )
    .ok();
    let path = only_file(&dir, "outbox");
    let bytes = fs::read(&path).unwrap();
    assert!(bytes.len() > 2 << 20);
    let key = dir.s("keys/key.cbor");

    // A binary file is read chunk by chunk (E5); standard input is read
    // whole. Both give the same parts.
    let streamed = dir.s("streamed");
    let s = run(
        &dir,
        &[
            "open",
            path.to_str().unwrap(),
            "--out-dir",
            &streamed,
            "--key",
            &key,
        ],
        &[],
    )
    .ok();
    let whole = dir.s("whole");
    let w = run(
        &dir,
        &["open", "-", "--out-dir", &whole, "--key", &key],
        &bytes,
    )
    .ok();
    assert_eq!(s.stdout, w.stdout);
    for part in ["part-1", "part-2"] {
        assert_eq!(
            fs::read(dir.path("streamed").join(part)).unwrap(),
            fs::read(dir.path("whole").join(part)).unwrap(),
            "{part}"
        );
    }
    assert_eq!(fs::read(dir.path("streamed/part-2")).unwrap(), big);
}
