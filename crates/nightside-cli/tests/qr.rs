// SPDX-License-Identifier: Apache-2.0 OR MIT
//! `nightside qr` through the binary (spec/carriers/qr.md): showing a
//! message or a descriptor as codes on the terminal, as SVG files and as
//! frame texts, and `--read` rebuilding the payload from frame lines in
//! any order, writing nothing until a set is complete and checked.
//!
//! Scratch directories live under Cargo's target directory.

use std::fs;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU32, Ordering};

use nightside_carriers::qr::{Kind, Level, encode, frames, to_svg};

const BIN: &str = env!("CARGO_BIN_EXE_nightside");

/// A scratch directory under the target directory, removed on drop.
struct Scratch(PathBuf);

impl Scratch {
    fn new(name: &str) -> Self {
        static COUNTER: AtomicU32 = AtomicU32::new(0);
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!(
            "nightside-cli-qr-{}-{name}-{n}",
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
    stdout: Vec<u8>,
    stderr: String,
}

impl Out {
    fn text(&self) -> String {
        String::from_utf8(self.stdout.clone()).unwrap()
    }
}

fn run(args: &[&str], stdin: &[u8]) -> Out {
    let mut child = Command::new(BIN)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    // `qr --read` may exit before reading all its input (a set is complete,
    // or the output is refused first); a closed pipe is then not a failure,
    // since each test still checks the exit code and the output.
    if let Err(e) = child.stdin.take().unwrap().write_all(stdin) {
        assert_eq!(e.kind(), std::io::ErrorKind::BrokenPipe, "{e}");
    }
    let output = child.wait_with_output().unwrap();
    Out {
        code: output.status.code().unwrap_or(-1),
        stdout: output.stdout,
        stderr: String::from_utf8(output.stderr).unwrap(),
    }
}

fn vector(rel: &str) -> String {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../test-vectors/v1")
        .join(rel)
        .to_str()
        .unwrap()
        .to_owned()
}

const XWING: &str = "sealed/xwing-one-recipient.cbor";
const MINIMAL: &str = "signed/minimal.cbor";

fn sha256(data: &[u8]) -> [u8; 32] {
    nightside_core::body_hash(data).unwrap().0
}

fn frames_of(rel: &str, kind: Kind, f: usize) -> Vec<String> {
    frames(kind, &fs::read(vector(rel)).unwrap(), f, sha256).unwrap()
}

fn lines(frames: &[String], order: &[usize]) -> Vec<u8> {
    let mut out = String::new();
    for &i in order {
        out.push_str(&frames[i - 1]);
        out.push('\n');
    }
    out.into_bytes()
}

#[test]
fn help() {
    let out = run(&["qr", "--help"], b"");
    assert_eq!(out.code, 0);
    assert!(out.text().starts_with("Usage: nightside qr FILE"));
}

#[test]
fn text_is_the_frames_of_q3() {
    let out = run(&["qr", &vector(XWING), "--text"], b"");
    assert_eq!(out.code, 0, "{}", out.stderr);
    let want = frames_of(XWING, Kind::Message, 1_000).join("\n") + "\n";
    assert_eq!(out.text(), want);
    let out = run(
        &["qr", &vector(MINIMAL), "--text", "--frame-bytes", "2101"],
        b"",
    );
    assert_eq!(out.code, 0, "{}", out.stderr);
    assert_eq!(out.text().lines().count(), 5);
    assert!(out.text().starts_with("NS1D/1/5/"));
}

#[test]
fn armor_is_read_as_the_envelope() {
    let out = run(
        &[
            "qr",
            &vector("armor/encode/xwing-one-recipient.txt"),
            "--text",
        ],
        b"",
    );
    assert_eq!(out.code, 0, "{}", out.stderr);
    assert_eq!(
        out.text(),
        frames_of(XWING, Kind::Message, 1_000).join("\n") + "\n"
    );
}

#[test]
fn terminal_codes() {
    let out = run(&["qr", "-"], &fs::read(vector(XWING)).unwrap());
    assert_eq!(out.code, 0, "{}", out.stderr);
    let text = out.text();
    assert!(text.starts_with("message code 1 of 2 (version 22, level M)\n"));
    assert!(text.contains("\nmessage code 2 of 2 (version 22, level M)\n"));
    let out = run(&["qr", &vector(XWING), "--level", "q"], b"");
    assert!(
        out.text()
            .starts_with("message code 1 of 2 (version 26, level Q)\n")
    );
}

#[test]
fn svg_files() {
    let dir = Scratch::new("svg");
    let out = run(&["qr", &vector(XWING), "--svg", &dir.s("codes")], b"");
    assert_eq!(out.code, 0, "{}", out.stderr);
    let fs_ = frames_of(XWING, Kind::Message, 1_000);
    let tag = fs_[0].split('/').nth(3).unwrap().to_ascii_lowercase();
    for (i, frame) in fs_.iter().enumerate() {
        let path = dir
            .0
            .join("codes")
            .join(format!("{tag}-{}-of-2.svg", i + 1));
        let svg = fs::read_to_string(&path).unwrap();
        assert_eq!(svg, to_svg(&encode(frame, Level::M).unwrap()));
        // The SVG vector of the same frame.
        let v = fs::read_to_string(vector(&format!(
            "qr/svg/xwing-one-recipient-f1000-M-{}.svg",
            i + 1
        )))
        .unwrap();
        assert_eq!(svg, v);
    }
    // Never overwritten.
    let out = run(&["qr", &vector(XWING), "--svg", &dir.s("codes")], b"");
    assert_eq!(out.code, 1);
    assert!(out.stderr.contains("never overwritten"), "{}", out.stderr);
}

#[test]
fn options_are_checked() {
    let x = vector(XWING);
    for (args, needle) in [
        (vec!["qr", &x, "--frame-bytes", "15"], "16 to 2667"),
        (vec!["qr", &x, "--frame-bytes", "2668"], "16 to 2667"),
        (vec!["qr", &x, "--frame-bytes", "2102"], "at most 2101"),
        (
            vec!["qr", &x, "--frame-bytes", "1496", "--level", "Q"],
            "at most 1495",
        ),
        (
            vec!["qr", &x, "--frame-bytes", "1141", "--level", "H"],
            "at most 1140",
        ),
        (vec!["qr", &x, "--level", "X"], "L, M, Q or H"),
        (vec!["qr", &x, "--svg", "d", "--text"], "together"),
        (vec!["qr", &x, "--out", "f"], "--out is for --read"),
        (vec!["qr", "--read"], "--out"),
        (
            vec!["qr", "--read", "--out", "f", "--level", "M"],
            "--level",
        ),
        (vec!["qr", "--read", "--out", "f", &x], "too many"),
        (vec!["qr"], "missing FILE"),
    ] {
        let out = run(&args, b"");
        assert_eq!(out.code, 2, "{args:?}: {}", out.stderr);
        assert!(out.stderr.contains(needle), "{args:?}: {}", out.stderr);
    }
    let out = run(
        &["qr", &x, "--frame-bytes", "2667", "--level", "L", "--text"],
        b"",
    );
    assert_eq!(out.code, 0, "{}", out.stderr);
    assert_eq!(out.text().lines().count(), 1);
}

#[test]
fn not_a_message_or_descriptor() {
    let out = run(&["qr", "-"], b"hello");
    assert_eq!(out.code, 1);
    assert!(
        out.stderr
            .contains("neither a sealed message nor a signed descriptor")
    );
}

#[test]
fn read_in_any_order() {
    let dir = Scratch::new("read");
    let fs_ = frames_of(MINIMAL, Kind::Descriptor, 1_000);
    let mut input = b"\n  \nhello\n".to_vec();
    input.extend(lines(&fs_, &[9, 3, 3, 1, 7, 2, 8, 4, 6]));
    input.extend(b"ns1:rr6gbckj44s6mx7eo5bwzfzaeykj4q43q2xi5fsqnzlib3wadfhq@exampleabcxyz.onion\n");
    input.extend(fs_[4].to_ascii_lowercase().as_bytes());
    input.extend(b"\r\n");
    let out = run(&["qr", "--read", "--out", &dir.s("d.cbor")], &input);
    assert_eq!(out.code, 0, "{}", out.stderr);
    assert_eq!(
        fs::read(dir.0.join("d.cbor")).unwrap(),
        fs::read(vector(MINIMAL)).unwrap()
    );
    assert!(out.stderr.contains("not a Nightside code"));
    assert!(out.stderr.contains("already read"));
    assert!(
        out.stderr
            .contains("this code holds an address, not a frame")
    );
    assert!(out.stderr.contains("8 of 9 codes read, missing 5\n"));
    // Never overwritten, refused before reading.
    let out = run(&["qr", "--read", "--out", &dir.s("d.cbor")], &input);
    assert_eq!(out.code, 1);
    assert!(out.stderr.contains("never overwritten"));
}

#[test]
fn read_to_standard_output() {
    let fs_ = frames_of(XWING, Kind::Message, 1_000);
    let out = run(&["qr", "--read", "--out", "-"], &lines(&fs_, &[2, 1]));
    assert_eq!(out.code, 0, "{}", out.stderr);
    assert_eq!(out.stdout, fs::read(vector(XWING)).unwrap());
}

#[test]
fn nothing_written_until_complete() {
    let dir = Scratch::new("partial");
    let fs_ = frames_of(MINIMAL, Kind::Descriptor, 1_000);
    let out = run(
        &["qr", "--read", "--out", &dir.s("d.cbor")],
        &lines(&fs_, &[1, 2, 4]),
    );
    assert_eq!(out.code, 1);
    assert!(
        out.stderr.ends_with("missing 3, 5, 6, 7, 8, 9\n"),
        "{}",
        out.stderr
    );
    assert!(!dir.0.join("d.cbor").exists());
    assert_eq!(fs::read_dir(&dir.0).unwrap().count(), 0);
}

#[test]
fn wrong_kind_is_refused() {
    let dir = Scratch::new("kind");
    // A descriptor sent as M frames (Q5).
    let fs_ = frames_of(MINIMAL, Kind::Message, 2_667);
    let out = run(
        &["qr", "--read", "--out", &dir.s("m.cbor")],
        &lines(&fs_, &[1, 2, 3, 4]),
    );
    assert_eq!(out.code, 1);
    assert!(out.stderr.contains("refused message"), "{}", out.stderr);
    assert!(!dir.0.join("m.cbor").exists());
}

#[test]
fn damaged_set_is_dropped_then_rescanned() {
    let dir = Scratch::new("damaged");
    let fs_ = frames_of(XWING, Kind::Message, 1_000);
    let (head, data) = fs_[1].rsplit_once('/').unwrap();
    let flipped = if data.starts_with('A') { 'B' } else { 'A' };
    let wrong = format!("{head}/{flipped}{}\n", &data[1..]);
    let mut input = wrong.into_bytes();
    input.extend(lines(&fs_, &[2, 1, 2, 1]));
    let out = run(&["qr", "--read", "--out", &dir.s("m.cbor")], &input);
    assert_eq!(out.code, 0, "{}", out.stderr);
    assert!(out.stderr.contains("kept aside"));
    assert!(out.stderr.contains("do not rebuild it"));
    assert_eq!(
        fs::read(dir.0.join("m.cbor")).unwrap(),
        fs::read(vector(XWING)).unwrap()
    );
}

/// Q8: a message with a receipt id gets one note on standard error, and
/// its codes are still drawn; a message without one gets no note.
#[test]
fn receipt_note() {
    let with = vector("reply/xwing/message.cbor");
    let out = run(&["qr", &with], b"");
    assert_eq!(out.code, 0, "{}", out.stderr);
    assert_eq!(
        out.stderr,
        "nightside: this message carries a receipt, which cannot be checked over QR codes (Q8); sealing it with --no-receipt gives fewer codes\n"
    );
    assert!(out.text().starts_with("message code 1 of "));
    let out = run(&["qr", &with, "--text"], b"");
    assert_eq!(out.stderr.lines().count(), 1);
    assert!(out.text().starts_with("NS1M/1/"));
    for file in [vector(XWING), vector(MINIMAL)] {
        let out = run(&["qr", &file, "--text"], b"");
        assert_eq!((out.code, out.stderr.as_str()), (0, ""));
    }
}
