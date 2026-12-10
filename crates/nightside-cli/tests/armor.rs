// SPDX-License-Identifier: Apache-2.0 OR MIT
//! The armor text form through the `nightside` binary (spec/armor.md):
//! `seal --armor` writes the canonical block, and `open` and `inspect`
//! read every valid block of `test-vectors/v1/armor/` and refuse every
//! invalid one with exit 1, one error line and nothing written.
//!
//! Scratch directories live under Cargo's target directory.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU32, Ordering};

use nightside_core::cbor;

const BIN: &str = env!("CARGO_BIN_EXE_nightside");

/// A scratch directory under the target directory, removed on drop.
struct Scratch(PathBuf);

impl Scratch {
    fn new(name: &str) -> Self {
        static COUNTER: AtomicU32 = AtomicU32::new(0);
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!(
            "nightside-cli-armor-{}-{name}-{n}",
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
    #[track_caller]
    fn ok(self) -> Self {
        assert_eq!(self.code, 0, "stderr: {}", self.stderr);
        self
    }

    /// Exit 1, exactly one `nightside:` line on standard error, nothing on
    /// standard output.
    #[track_caller]
    fn failed(self) -> Self {
        assert_eq!(self.code, 1, "stderr: {}", self.stderr);
        assert!(self.stderr.starts_with("nightside: "), "{}", self.stderr);
        assert_eq!(self.stderr.lines().count(), 1, "{}", self.stderr);
        assert!(self.stdout.is_empty());
        self
    }

    fn text(&self) -> String {
        String::from_utf8(self.stdout.clone()).unwrap()
    }
}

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
        stdout: output.stdout,
        stderr: String::from_utf8(output.stderr).unwrap(),
    }
}

fn vectors() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../test-vectors/v1")
}

/// One entry of `armor/index.json`: its `"key": "value"` string fields.
struct Vector {
    list: &'static str,
    fields: Vec<(String, String)>,
}

impl Vector {
    fn get(&self, key: &str) -> &str {
        self.fields
            .iter()
            .find(|(k, _)| k == key)
            .map(|(_, v)| v.as_str())
            .unwrap_or("")
    }

    fn file(&self) -> PathBuf {
        vectors().join(self.get("file"))
    }
}

/// The string fields of every object in the `decode` and `file` lists of
/// the armor index. The index is one object per line, with no escapes in
/// the fields read here, so no JSON parser is needed.
fn armor_vectors() -> Vec<Vector> {
    let index = fs::read_to_string(vectors().join("armor/index.json")).unwrap();
    let mut list = "";
    let mut out = Vec::new();
    for line in index.lines() {
        let line = line.trim();
        for name in ["encode", "decode", "file"] {
            if line.starts_with(&format!("\"{name}\"")) {
                list = name;
            }
        }
        if !line.starts_with('{') || list.is_empty() || list == "encode" {
            continue;
        }
        // `"key": "value"` pairs; values that are not strings are skipped.
        let mut fields = Vec::new();
        let bytes = line.as_bytes();
        let string_at = |i: usize| -> (String, usize) {
            let end = line[i + 1..].find('"').unwrap() + i + 1;
            (line[i + 1..end].to_owned(), end + 1)
        };
        let mut i = 0;
        while i < bytes.len() {
            if bytes[i] != b'"' {
                i += 1;
                continue;
            }
            let (key, next) = string_at(i);
            i = next;
            if line[i..].starts_with(": \"") {
                let (value, next) = string_at(i + 2);
                fields.push((key, value));
                i = next;
            }
        }
        out.push(Vector { list, fields });
    }
    assert!(out.len() > 40, "{} vectors", out.len());
    out
}

fn hex(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
        .collect()
}

/// The value of `"key": "..."` after `from` in a sealed vector's JSON.
fn json_field<'a>(json: &'a str, from: usize, key: &str) -> &'a str {
    let at = json[from..].find(&format!("\"{key}\": \"")).unwrap() + from + key.len() + 5;
    &json[at..at + json[at..].find('"').unwrap()]
}

/// A key file (the CLI's format, see `keyfile.rs`) holding the first
/// recipient key of the sealed vector `name`, with arbitrary owner seeds,
/// mode 0600. Returns its path.
fn key_file_for(dir: &Scratch, name: &str) -> String {
    let json = fs::read_to_string(vectors().join(format!("sealed/{name}.json"))).unwrap();
    let suite: i64 = match json_field(&json, 0, "suite") {
        "xwing" => 0x647a,
        "mlkem1024-p384" => 0x0051,
        other => panic!("suite {other}"),
    };
    let first = json.find("\"recipients\"").unwrap();
    let kid = hex(json_field(&json, first, "kid"));
    let public = hex(json_field(&json, first, "public_key"));
    let private = hex(json_field(&json, first, "private_key"));
    let bytes = cbor::encode(|e| {
        e.map(|m| {
            m.uint(1, 1)?;
            m.entry(2, |e| {
                e.map(|m| {
                    m.bytes(-19, &[1; 32])?;
                    m.bytes(-50, &[2; 32])
                })
            })?;
            m.entry(3, |e| {
                e.array(|e| {
                    e.map(|m| {
                        m.bytes(1, &kid)?;
                        m.entry(2, |e| e.map(|m| m.bytes(suite, &private)))?;
                        m.entry(3, |e| e.map(|m| m.bytes(suite, &public)))
                    })
                })
            })
        })
    })
    .unwrap();
    let path = dir.0.join(format!("{name}.key"));
    fs::write(&path, bytes).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
    }
    path.to_str().unwrap().to_owned()
}

/// Every file under `dir`, with its bytes, sorted by name.
fn files(dir: &Path) -> Vec<(String, Vec<u8>)> {
    let Ok(entries) = fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut out: Vec<_> = entries
        .map(|e| {
            let e = e.unwrap();
            (
                e.file_name().into_string().unwrap(),
                fs::read(e.path()).unwrap(),
            )
        })
        .collect();
    out.sort();
    out
}

/// The sealed vector name of an envelope path such as
/// `sealed/xwing-one-recipient.cbor`, if it is a sealed vector.
fn sealed_name(envelope: &str) -> Option<&str> {
    envelope.strip_prefix("sealed/")?.strip_suffix(".cbor")
}

#[test]
fn open_and_inspect_every_valid_armor_vector() {
    let dir = Scratch::new("valid");
    let mut checked = 0;
    for (n, v) in armor_vectors().iter().enumerate() {
        // Every block the CLI must take: valid, and too large only for
        // the small compact cap of the vector. A local file has no drop
        // limit, so the CLI reads with the largest cap.
        let expect = v.get("expect");
        if expect == "invalid" {
            continue;
        }
        let file = v.file();
        let file = file.to_str().unwrap();
        let envelope = v.get("envelope");
        let envelope = if envelope.is_empty() {
            "sealed/xwing-one-recipient.cbor"
        } else {
            envelope
        };
        let binary = vectors().join(envelope);
        let binary = binary.to_str().unwrap();
        let Some(name) = sealed_name(envelope) else {
            // A valid block whose content is not an envelope.
            let out = run(&dir, &["inspect", file]).failed();
            assert!(
                out.stderr.contains("not a valid envelope"),
                "{}",
                out.stderr
            );
            let key = key_file_for(&dir, "xwing-one-recipient");
            let out_dir = dir.s(&format!("not-{n}"));
            run(&dir, &["open", file, "--out-dir", &out_dir, "--key", &key]).failed();
            assert!(files(Path::new(&out_dir)).is_empty());
            continue;
        };

        // inspect: the binary envelope's output, with the first comment
        // saying it came from an armor block.
        let shown = run(&dir, &["inspect", file]).ok().text();
        let as_env = run(&dir, &["inspect", file, "--as", "envelope"])
            .ok()
            .text();
        let plain = run(&dir, &["inspect", binary]).ok().text();
        assert_eq!(shown, as_env, "{file}");
        let (head, body) = shown.split_once('\n').unwrap();
        let expected_head = if file == binary {
            "/ envelope /"
        } else {
            "/ envelope, from an armor block /"
        };
        assert_eq!(head, expected_head, "{file}");
        assert_eq!(body, plain.split_once('\n').unwrap().1, "{file}");

        // open: the same parts and manifest as the binary envelope.
        let key = key_file_for(&dir, name);
        let a = dir.s(&format!("a-{n}"));
        let b = dir.s(&format!("b-{n}"));
        let opened = run(&dir, &["open", file, "--out-dir", &a, "--key", &key])
            .ok()
            .text();
        let reference = run(&dir, &["open", binary, "--out-dir", &b, "--key", &key])
            .ok()
            .text();
        assert_eq!(opened, reference, "{file}");
        assert_eq!(files(Path::new(&a)), files(Path::new(&b)), "{file}");
        checked += 1;
    }
    assert!(checked >= 20, "{checked}");
}

#[test]
fn open_and_inspect_refuse_every_invalid_armor_vector() {
    let dir = Scratch::new("invalid");
    let key = key_file_for(&dir, "xwing-one-recipient");
    let mut checked = 0;
    for (n, v) in armor_vectors().iter().enumerate() {
        if v.get("expect") != "invalid" {
            continue;
        }
        let file = v.file();
        let file = file.to_str().unwrap();
        let out_dir = dir.s(&format!("out-{n}"));
        let out = run(&dir, &["open", file, "--out-dir", &out_dir, "--key", &key]).failed();
        // A file that starts with a CBOR map head is a descriptor to
        // `open` (spec/carriers/file.md, E3), refused by that name.
        let expected = if matches!(fs::read(file).unwrap().first(), Some(0xa0..=0xbb)) {
            "nightside: the file is a descriptor, not a message (its first byte says so); a descriptor is given to 'nightside seal --to'\n"
        } else {
            "nightside: cannot read the envelope: not a valid Nightside armor block\n"
        };
        assert_eq!(out.stderr, expected, "{} {file}", v.list);
        assert!(!Path::new(&out_dir).exists(), "{file}");
        let out = run(&dir, &["inspect", file, "--as", "envelope"]).failed();
        assert_eq!(
            out.stderr,
            "nightside: not a valid envelope: not a valid Nightside armor block\n"
        );
        let out = run(&dir, &["inspect", file]).failed();
        assert!(
            out.stderr
                .contains("and not an armor block (not a valid Nightside armor block)"),
            "{file}: {}",
            out.stderr
        );
        checked += 1;
    }
    assert!(checked >= 20, "{checked}");
}

#[test]
fn seal_armor_writes_the_canonical_block() {
    let dir = Scratch::new("seal");
    let keys = dir.s("keys");
    run(&dir, &["init", "--dir", &keys]).ok();
    let key = dir.s("keys/key.cbor");
    let descriptor = dir.s("d.cbor");
    run(
        &dir,
        &[
            "descriptor",
            "--key",
            &key,
            "--out",
            &descriptor,
            "--carrier",
            "http=https://drop.example.com/v1",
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
    // Sizes around a line and a padding boundary.
    for (i, size) in [0usize, 1, 2, 47, 48, 49, 5000].into_iter().enumerate() {
        let message = dir.s(&format!("m-{i}.txt"));
        fs::write(&message, vec![b'x'; size]).unwrap();
        let armored = dir.s(&format!("e-{i}.txt"));
        let stdout = run(
            &dir,
            &[
                "seal",
                "--to",
                &descriptor,
                "--message",
                &message,
                "--armor",
                "--out",
                "-",
            ],
        )
        .ok()
        .stdout;
        run(
            &dir,
            &[
                "seal",
                "--to",
                &descriptor,
                "--message",
                &message,
                "--armor",
                "--out",
                &armored,
            ],
        )
        .ok();
        let text = fs::read(&armored).unwrap();
        for block in [&stdout, &text] {
            // A2: BEGIN, lines of exactly 64 base64 characters but the
            // last (1 to 64), END, LF after every line, nothing else.
            let block = std::str::from_utf8(block).unwrap();
            assert!(!block.contains('\r'));
            assert!(block.ends_with("-----END NIGHTSIDE MESSAGE-----\n"));
            let lines: Vec<&str> = block.split_terminator('\n').collect();
            assert_eq!(lines[0], "-----BEGIN NIGHTSIDE MESSAGE-----");
            assert_eq!(lines[lines.len() - 1], "-----END NIGHTSIDE MESSAGE-----");
            let body = &lines[1..lines.len() - 1];
            assert!(!body.is_empty());
            for (j, line) in body.iter().enumerate() {
                if j + 1 < body.len() {
                    assert_eq!(line.len(), 64, "{block}");
                } else {
                    assert!((1..=64).contains(&line.len()));
                }
                assert!(
                    line.bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'+' || b == b'/' || b == b'=')
                );
            }
            // It decodes to an envelope that armors back to exactly this
            // block, so it is the one canonical encoding of A2.
            let envelope = nightside_armor::dearmor(block.as_bytes(), u64::MAX).unwrap();
            nightside_core::Envelope::decode(&envelope).unwrap();
            assert_eq!(nightside_armor::armor(&envelope).unwrap(), block);
        }
        // Opens to the message, as the binary form does.
        let out_dir = dir.s(&format!("out-{i}"));
        run(
            &dir,
            &["open", &armored, "--out-dir", &out_dir, "--key", &key],
        )
        .ok();
        assert_eq!(
            fs::read(dir.0.join(format!("out-{i}/part-1")))
                .unwrap()
                .len(),
            size
        );
    }
    // Without --armor, the binary envelope as before.
    let message = dir.s("m-0.txt");
    let binary = dir.s("e.nightside");
    run(
        &dir,
        &[
            "seal",
            "--to",
            &descriptor,
            "--message",
            &message,
            "--out",
            &binary,
        ],
    )
    .ok();
    assert!(matches!(fs::read(&binary).unwrap()[0], 0x80..=0x9b));
}
