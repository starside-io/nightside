// SPDX-License-Identifier: Apache-2.0 OR MIT
//! End-to-end tests of the `nightside` binary, in scratch directories under
//! the system temp directory that each test removes again.

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU32, Ordering};

use nightside_cli::keyfile::KeyFile;
use nightside_core::{
    Entropy, Kid, Message, MessagePart, PartKind, ProfileId, RecipientPublicKey, SuiteId, seal,
};

const BIN: &str = env!("CARGO_BIN_EXE_nightside");

/// A scratch directory, removed on drop.
struct Scratch(PathBuf);

impl Scratch {
    fn new(name: &str) -> Self {
        static COUNTER: AtomicU32 = AtomicU32::new(0);
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "nightside-cli-test-{}-{name}-{n}",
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

#[derive(Debug)]
struct Out {
    code: i32,
    stdout: Vec<u8>,
    stderr: String,
}

impl Out {
    fn text(&self) -> String {
        String::from_utf8(self.stdout.clone()).unwrap()
    }

    #[track_caller]
    fn ok(self) -> Self {
        assert_eq!(self.code, 0, "stderr: {}", self.stderr);
        self
    }

    /// A failure: exit 1 and exactly one `nightside:` line on stderr.
    #[track_caller]
    fn failed(self) -> Self {
        assert_eq!(
            self.code,
            1,
            "stdout: {}",
            String::from_utf8_lossy(&self.stdout)
        );
        assert!(self.stderr.starts_with("nightside: "), "{}", self.stderr);
        assert_eq!(self.stderr.lines().count(), 1, "{}", self.stderr);
        self
    }
}

/// Runs the binary in `dir` with HOME and XDG_CONFIG_HOME pointing into
/// it, so the user's real key directory is never touched. Every output is
/// appended to `log`.
fn run_in(dir: &Scratch, log: &mut Vec<u8>, args: &[&str], stdin: &[u8]) -> Out {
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
    child.stdin.take().unwrap().write_all(stdin).unwrap();
    let output = child.wait_with_output().unwrap();
    log.extend_from_slice(&output.stdout);
    log.extend_from_slice(&output.stderr);
    Out {
        code: output.status.code().unwrap_or(-1),
        stdout: output.stdout,
        stderr: String::from_utf8(output.stderr).unwrap(),
    }
}

struct Env {
    dir: Scratch,
    log: Vec<u8>,
}

impl Env {
    fn new(name: &str) -> Self {
        Self {
            dir: Scratch::new(name),
            log: Vec::new(),
        }
    }

    fn run(&mut self, args: &[&str]) -> Out {
        run_in(&self.dir, &mut self.log, args, &[])
    }

    fn run_stdin(&mut self, args: &[&str], stdin: &[u8]) -> Out {
        run_in(&self.dir, &mut self.log, args, stdin)
    }

    fn write(&self, rel: &str, bytes: &[u8]) -> String {
        let path = self.dir.path(rel);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(&path, bytes).unwrap();
        self.dir.s(rel)
    }

    fn read(&self, rel: &str) -> Vec<u8> {
        fs::read(self.dir.path(rel)).unwrap()
    }

    /// `init` into `keys_dir`; returns the fingerprint it printed.
    fn init(&mut self, keys_dir: &str) -> String {
        let dir = self.dir.s(keys_dir);
        let out = self.run(&["init", "--dir", &dir]).ok();
        let text = out.text();
        let mut lines = text.lines();
        let fp = lines
            .next()
            .unwrap()
            .strip_prefix("fingerprint ")
            .unwrap()
            .to_owned();
        assert_eq!(fp.len(), 52);
        let key_line = format!(
            "key file {}",
            self.dir.path(keys_dir).join("key.cbor").display()
        );
        assert_eq!(lines.next(), Some(key_line.as_str()));
        assert_eq!(lines.next(), None);
        fp
    }

    /// `descriptor` from `keys_dir/key.cbor` into `out`, with `extra` options.
    fn descriptor(&mut self, keys_dir: &str, out: &str, extra: &[&str]) -> Out {
        let key = self.dir.s(&format!("{keys_dir}/key.cbor"));
        let out = self.dir.s(out);
        let mut args = vec![
            "descriptor",
            "--key",
            &key,
            "--out",
            &out,
            "--carrier",
            "http=https://drop.example.com/v1",
            "--carrier-addr",
            "https://backup.example.com/v1",
            "--carrier",
            "dns=in.drop.example.com",
            "--carrier-max",
            "2048",
            "--limit-compact",
            "262144",
            "--limit-message",
            "2147483648",
            "--accept",
            "tip/v1",
            "--profile",
            "tip",
            "--profile-ttl",
            "7776000",
            "--profile-archive",
        ];
        args.extend_from_slice(extra);
        let args: Vec<String> = args.iter().map(|s| (*s).to_owned()).collect();
        let args: Vec<&str> = args.iter().map(String::as_str).collect();
        self.run(&args)
    }

    fn files_in(&self, rel: &str) -> Vec<String> {
        let Ok(entries) = fs::read_dir(self.dir.path(rel)) else {
            return Vec::new();
        };
        let mut names: Vec<String> = entries
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        names.sort();
        names
    }
}

fn pattern(len: usize, salt: u8) -> Vec<u8> {
    (0..len).map(|i| (i % 251) as u8 ^ salt).collect()
}

#[test]
fn init_descriptor_seal_open_round_trip_for_both_suites() {
    for suite in ["mlkem1024-p384", "xwing"] {
        let mut env = Env::new("round-trip");
        let fp = env.init("keys");
        env.descriptor("keys", "d.cbor", &[]).ok();
        let message = b"Meet at the north gate at nine.\n".to_vec();
        let big = pattern(70_000, 7);
        let m = env.write("in/message.txt", &message);
        let e = env.write("in/empty.bin", b"");
        let b = env.write("in/sub/big.bin", &big);
        let d = env.dir.s("d.cbor");
        let env_path = env.dir.s("msg.nightside");
        env.run(&[
            "seal",
            "--to",
            &d,
            "--out",
            &env_path,
            "--fingerprint",
            &fp,
            "--suite",
            suite,
            "--message",
            &m,
            "--file",
            &e,
            "--file",
            &b,
        ])
        .ok();

        let inspect = env.run(&["inspect", &env_path]).ok().text();
        assert!(inspect.starts_with("/ envelope /\n"), "{inspect}");
        assert!(inspect.contains(&format!("/ {suite} /")), "{inspect}");

        let key = env.dir.s("keys/key.cbor");
        let out_dir = env.dir.s("out");
        let opened = env
            .run(&["open", &env_path, "--out-dir", &out_dir, "--key", &key])
            .ok()
            .text();
        assert!(opened.contains("\"empty.bin\""), "{opened}");
        assert!(opened.contains("\"big.bin\""), "{opened}");
        assert!(!opened.contains("sub"), "directories leaked: {opened}");
        // A tip message carries a receipt by default, so it can be
        // answered: reply-to holds what a reply needs.
        assert_eq!(
            env.files_in("out"),
            ["part-1", "part-2", "part-3", "reply-to"]
        );
        assert_eq!(env.read("out/part-1"), message);
        assert_eq!(env.read("out/part-2"), b"");
        assert_eq!(env.read("out/part-3"), big);

        // A second open refuses to overwrite the part files.
        env.run(&["open", &env_path, "--out-dir", &out_dir, "--key", &key])
            .failed();
        assert_eq!(env.read("out/part-1"), message);
    }
}

#[test]
fn stdin_and_stdout_with_dash() {
    let mut env = Env::new("dash");
    env.init("keys");
    let key = env.dir.s("keys/key.cbor");
    let d = env.descriptor("keys", "d.cbor", &[]).ok();
    assert!(d.stdout.is_empty());
    let descriptor = env.read("d.cbor");
    let sealed = env
        .run_stdin(&["seal", "--to", "-", "--out", "-"], &descriptor)
        .ok();
    assert!(sealed.stderr.contains("not checked"), "{}", sealed.stderr);
    let out_dir = env.dir.s("out");
    let opened = env
        .run_stdin(
            &["open", "-", "--out-dir", &out_dir, "--key", &key],
            &sealed.stdout,
        )
        .ok();
    assert!(
        opened.text().contains("/ parts / 5: []"),
        "{}",
        opened.text()
    );
    assert_eq!(env.files_in("out"), ["reply-to"]);
    // Standard input can be read only once.
    let m = env.write("m.txt", b"x");
    let out = env.run(&[
        "seal",
        "--to",
        "-",
        "--out",
        "-",
        "--message",
        "-",
        "--file",
        &m,
    ]);
    assert_eq!(out.code, 2);
}

#[test]
fn seal_refuses_a_flipped_signature_byte() {
    let mut env = Env::new("flip-sig");
    env.init("keys");
    env.descriptor("keys", "d.cbor", &[]).ok();
    let mut bytes = env.read("d.cbor");
    // The descriptor ends with key 10, `sig`, whose last entry is the
    // ML-DSA-87 signature: the last byte is a signature byte.
    *bytes.last_mut().unwrap() ^= 0x01;
    let bad = env.write("bad.cbor", &bytes);
    let out = env.dir.s("e.nightside");
    let m = env.write("m.txt", b"hello");
    let res = env
        .run(&["seal", "--to", &bad, "--out", &out, "--message", &m])
        .failed();
    assert!(res.stderr.contains("signature"), "{}", res.stderr);
    assert!(!env.dir.path("e.nightside").exists());
    let inspect = env.run(&["inspect", &bad]).ok().text();
    assert!(inspect.contains("/ signatures: do not verify"), "{inspect}");
}

#[test]
fn seal_refuses_a_wrong_fingerprint() {
    let mut env = Env::new("wrong-fp");
    env.init("keys");
    let other = env.init("other");
    env.descriptor("keys", "d.cbor", &[]).ok();
    let d = env.dir.s("d.cbor");
    let out = env.dir.s("e.nightside");
    let m = env.write("m.txt", b"hello");
    env.run(&[
        "seal",
        "--to",
        &d,
        "--out",
        &out,
        "--fingerprint",
        &other,
        "--message",
        &m,
    ])
    .failed();
    assert!(!env.dir.path("e.nightside").exists());
    // A malformed fingerprint is a usage error.
    let res = env.run(&["seal", "--to", &d, "--out", &out, "--fingerprint", "abc"]);
    assert_eq!(res.code, 2);
}

#[test]
fn seal_refuses_what_the_descriptor_does_not_list() {
    let mut env = Env::new("unlisted");
    let fp = env.init("keys");
    env.descriptor(
        "keys",
        "d.cbor",
        &[
            "--accept",
            "contact/v1",
            "--profile",
            "contact",
            "--suite",
            "xwing",
        ],
    )
    .ok();
    let d = env.dir.s("d.cbor");
    let out = env.dir.s("e.nightside");
    let m = env.write("m.txt", b"hello");
    let base = [
        "seal",
        "--to",
        d.as_str(),
        "--out",
        out.as_str(),
        "--message",
        m.as_str(),
        "--fingerprint",
        fp.as_str(),
    ];
    let with = |extra: &[&'static str]| {
        let mut v: Vec<&str> = base.to_vec();
        v.extend_from_slice(extra);
        v.iter().map(|s| (*s).to_owned()).collect::<Vec<String>>()
    };
    for extra in [
        &["--type", "secret/v1", "--profile", "tip"][..],
        &["--type", "tip/v1", "--profile", "secret"],
        &[
            "--type",
            "tip/v1",
            "--profile",
            "tip",
            "--suite",
            "mlkem1024-p384",
        ],
    ] {
        let args = with(extra);
        let args: Vec<&str> = args.iter().map(String::as_str).collect();
        env.run(&args).failed();
        assert!(!env.dir.path("e.nightside").exists());
    }
    // Two types and two profiles on offer: both flags are required.
    let args = with(&[]);
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    assert_eq!(env.run(&args).code, 2);
    // A reserved suite name is refused as such.
    let args = with(&["--type", "tip/v1", "--profile", "tip", "--suite", "hqc"]);
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let res = env.run(&args);
    assert_eq!(res.code, 2);
    assert!(res.stderr.contains("reserved"), "{}", res.stderr);
    // The listed ones work.
    let args = with(&["--type", "contact/v1", "--profile", "contact"]);
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    env.run(&args).ok();
}

#[test]
fn from_is_sealed_only_when_typed_and_shown_on_open() {
    let mut env = Env::new("from");
    env.init("keys");
    env.descriptor("keys", "d.cbor", &[]).ok();
    let d = env.dir.s("d.cbor");
    let m = env.write("m.txt", b"hello");
    let key = env.dir.s("keys/key.cbor");
    for (i, from) in [Some("Ada, ada@example.com"), Some("  \t "), Some(""), None]
        .into_iter()
        .enumerate()
    {
        let out = env.dir.s(&format!("e{i}.nightside"));
        let mut args = vec!["seal", "--to", &d, "--out", &out, "--message", &m];
        if let Some(from) = from {
            args.extend(["--from", from]);
        }
        env.run(&args).ok();
        let out_dir = env.dir.s(&format!("out{i}"));
        let opened = env
            .run(&["open", &out, "--out-dir", &out_dir, "--key", &key])
            .ok()
            .text();
        match from {
            Some(text) if !text.trim().is_empty() => assert!(
                opened.contains(&format!("/ from / 2: \"{text}\"")),
                "{opened}"
            ),
            _ => assert!(!opened.contains("/ from /"), "{opened}"),
        }
    }
}

/// Seals `message` plus one file through `nightside seal`.
fn sealed_envelope(env: &mut Env) -> String {
    env.init("keys");
    env.descriptor("keys", "d.cbor", &[]).ok();
    let d = env.dir.s("d.cbor");
    let out = env.dir.s("e.nightside");
    let m = env.write("m.txt", b"hello");
    let f = env.write("f.bin", &pattern(5_000, 3));
    env.run(&[
        "seal",
        "--to",
        &d,
        "--out",
        &out,
        "--message",
        &m,
        "--file",
        &f,
    ])
    .ok();
    out
}

#[test]
fn open_refuses_a_key_file_from_another_init() {
    let mut env = Env::new("other-key");
    let envelope = sealed_envelope(&mut env);
    env.init("other");
    let other = env.dir.s("other/key.cbor");
    let out_dir = env.dir.s("out");
    let res = env
        .run(&["open", &envelope, "--out-dir", &out_dir, "--key", &other])
        .failed();
    assert!(res.stdout.is_empty());
    assert!(env.files_in("out").is_empty());
}

#[test]
fn open_refuses_a_flipped_chunk_byte_and_writes_nothing() {
    let mut env = Env::new("flip-chunk");
    let envelope = sealed_envelope(&mut env);
    let key = env.dir.s("keys/key.cbor");
    let mut bytes = fs::read(&envelope).unwrap();
    // The envelope ends with the last chunk of the last part (the file):
    // its last byte is part of that chunk's tag. Part 1 (the message)
    // still verifies, so this checks that nothing is written early.
    *bytes.last_mut().unwrap() ^= 0x80;
    let bad = env.write("bad.nightside", &bytes);
    let out_dir = env.dir.s("out");
    let res = env
        .run(&["open", &bad, "--out-dir", &out_dir, "--key", &key])
        .failed();
    assert_eq!(
        res.stderr,
        "nightside: cannot open the envelope: open failed\n"
    );
    assert!(res.stdout.is_empty());
    assert!(env.files_in("out").is_empty());
}

#[test]
fn hostile_part_names_are_never_paths() {
    let mut env = Env::new("names");
    env.init("keys");
    let keys = KeyFile::load(&env.dir.path("keys/key.cbor")).unwrap();
    let device = &keys.devices()[0];
    let public = &device.key(SuiteId::XWing).unwrap().public_key;
    let absolute = env.dir.s("abs-evil");
    let names = ["../../evil".to_owned(), absolute.clone(), "..".to_owned()];
    let plaintexts = [b"one".to_vec(), b"two".to_vec(), b"three".to_vec()];
    let parts: Vec<MessagePart<'_>> = names
        .iter()
        .zip(&plaintexts)
        .map(|(name, pt)| MessagePart {
            kind: PartKind::File,
            name: Some(name.clone()),
            media: None,
            plaintext: pt,
        })
        .collect();
    let message = Message {
        suite: SuiteId::XWing,
        profile: ProfileId::Tip,
        receipt: None,
        gate: None,
        sealed: None,
        msg_type: "tip/v1".into(),
        from: None,
        body: None,
        reply: None,
        parts: &parts,
    };
    let recipients = [RecipientPublicKey {
        kid: Kid::new(device.kid.as_bytes()).unwrap(),
        public_key: public,
    }];
    let sealed = seal(&message, &recipients, Entropy::new([9; 32])).unwrap();
    let envelope = env.write("e.nightside", &sealed.envelope);
    let key = env.dir.s("keys/key.cbor");
    let out_dir = env.dir.s("a/b/out");
    let shown = env
        .run(&["open", &envelope, "--out-dir", &out_dir, "--key", &key])
        .ok()
        .text();
    assert!(shown.contains("\"../../evil\""), "{shown}");
    assert_eq!(env.files_in("a/b/out"), ["part-1", "part-2", "part-3"]);
    for (n, pt) in plaintexts.iter().enumerate() {
        assert_eq!(&env.read(&format!("a/b/out/part-{}", n + 1)), pt);
    }
    assert!(!env.dir.path("evil").exists());
    assert!(!env.dir.path("a/evil").exists());
    assert!(!Path::new(&absolute).exists());
    assert_eq!(env.files_in("a"), ["b"]);
    assert_eq!(env.files_in("a/b"), ["out"]);
}

#[cfg(unix)]
#[test]
fn key_file_is_private_and_never_overwritten() {
    use std::os::unix::fs::PermissionsExt;

    let mut env = Env::new("perms");
    env.init("keys");
    let key_path = env.dir.path("keys/key.cbor");
    let mode = |p: &Path| fs::metadata(p).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode(&key_path), 0o600);
    assert_eq!(mode(&env.dir.path("keys")), 0o700);
    let before = fs::read(&key_path).unwrap();
    let dir = env.dir.s("keys");
    env.run(&["init", "--dir", &dir]).failed();
    assert_eq!(fs::read(&key_path).unwrap(), before);

    fs::set_permissions(&key_path, fs::Permissions::from_mode(0o644)).unwrap();
    let key = env.dir.s("keys/key.cbor");
    let res = env.descriptor("keys", "d.cbor", &[]).failed();
    assert!(res.stderr.contains("chmod 600"), "{}", res.stderr);
    assert!(!env.dir.path("d.cbor").exists());
    env.run(&["fingerprint", &key]).failed();
    env.run(&["inspect", &key]).failed();
    env.run(&["inspect", &key, "--as", "key"]).failed();
    let out_dir = env.dir.s("out");
    env.run(&["open", &key, "--out-dir", &out_dir, "--key", &key])
        .failed();

    fs::set_permissions(&key_path, fs::Permissions::from_mode(0o600)).unwrap();
    env.descriptor("keys", "d.cbor", &[]).ok();
}

#[test]
fn default_key_directory_follows_xdg_config_home() {
    let mut env = Env::new("xdg");
    let out = env.run(&["init"]).ok().text();
    let expected = env.dir.path("xdg").join("nightside").join("key.cbor");
    assert!(out.contains(&expected.display().to_string()), "{out}");
    let fp = env
        .run(&["fingerprint", expected.to_str().unwrap()])
        .ok()
        .text();
    assert!(out.starts_with(&format!("fingerprint {fp}")), "{out} {fp}");
}

#[test]
fn no_command_ever_prints_a_seed() {
    let mut env = Env::new("seeds");
    env.init("keys");
    let key = env.dir.s("keys/key.cbor");
    env.descriptor("keys", "d.cbor", &[]).ok();
    let d = env.dir.s("d.cbor");
    let e = env.dir.s("e.nightside");
    let m = env.write("m.txt", b"hello");
    env.run(&["inspect", &d]).ok();
    env.run(&["inspect", &d, "--full"]).ok();
    env.run(&["seal", "--to", &d, "--out", &e, "--message", &m])
        .ok();
    env.run(&["inspect", &e, "--full"]).ok();
    let out_dir = env.dir.s("out");
    env.run(&["open", &e, "--out-dir", &out_dir, "--key", &key])
        .ok();
    env.run(&["fingerprint", &d]).ok();
    env.run(&["fingerprint", &key]).ok();
    env.run(&["inspect", &key]).ok();
    env.run(&["inspect", &key, "--full"]).ok();
    env.run(&["inspect", &key, "--as", "key", "--full"]).ok();
    env.run(&["inspect", &key, "--as", "manifest"]).failed();

    let keys = KeyFile::load(&env.dir.path("keys/key.cbor")).unwrap();
    let mut seeds: Vec<Vec<u8>> = vec![
        keys.owner().ed25519_bytes().to_vec(),
        keys.owner().ml_dsa_87_bytes().to_vec(),
    ];
    for device in keys.devices() {
        for k in &device.keys {
            seeds.push(k.private_key.as_bytes().to_vec());
        }
    }
    assert_eq!(seeds.len(), 4);
    let log = &env.log;
    let log_lower = String::from_utf8_lossy(log).to_lowercase();
    for seed in &seeds {
        let hex: String = seed.iter().map(|b| format!("{b:02x}")).collect();
        assert!(!log_lower.contains(&hex), "a seed was printed as hex");
        // Any 8-byte window of the seed, raw or as hex.
        for window in seed.windows(8) {
            assert!(
                !log.windows(8).any(|w| w == window),
                "seed bytes were printed"
            );
            let hex: String = window.iter().map(|b| format!("{b:02x}")).collect();
            assert!(
                !log_lower.contains(&hex),
                "part of a seed was printed as hex"
            );
        }
    }
}

#[test]
fn descriptor_refuses_archive_off_tip() {
    let mut env = Env::new("archive-off-tip");
    env.init("keys");
    for profile in ["file", "secret", "contact"] {
        let res = env.descriptor(
            "keys",
            "d.cbor",
            &[
                "--accept",
                "file/v1",
                "--profile",
                profile,
                "--profile-archive",
            ],
        );
        assert_eq!(res.code, 2, "{profile}: {}", res.stderr);
        assert_eq!(
            res.stderr,
            format!(
                "nightside: --profile-archive is allowed only on --profile tip, not {profile} \
                 (see 'nightside descriptor --help')\n"
            )
        );
        assert!(!env.dir.path("d.cbor").exists());
    }
    // The same options without archive on the second profile succeed, with
    // archive on tip.
    env.descriptor("keys", "d.cbor", &["--profile", "file"])
        .ok();
    let help = env.run(&["descriptor", "--help"]).ok().text();
    assert!(help.contains("which must be tip"), "{help}");
}

/// spec/carriers/dns.md N2, decision 4: a dns carrier without an http
/// or onion carrier is refused, and nothing is written; with one, signed.
#[test]
fn descriptor_refuses_dns_without_http_or_onion() {
    let mut env = Env::new("dns-alone");
    env.init("keys");
    let key = env.dir.s("keys/key.cbor");
    let sign = |env: &mut Env, out: &str, carriers: &[&str]| {
        let out = env.dir.s(out);
        let mut args = vec!["descriptor", "--key", &key, "--out", &out];
        for carrier in carriers {
            args.extend(["--carrier", carrier]);
        }
        args.extend([
            "--limit-compact",
            "262144",
            "--limit-message",
            "262144",
            "--accept",
            "tip/v1",
            "--profile",
            "tip",
        ]);
        let args: Vec<String> = args.iter().map(|s| (*s).to_owned()).collect();
        let args: Vec<&str> = args.iter().map(String::as_str).collect();
        env.run(&args)
    };
    let res = sign(&mut env, "alone.cbor", &["dns=in.drop.example.com"]);
    assert_eq!(res.code, 2, "{}", res.stderr);
    assert!(
        res.stderr
            .contains("a dns carrier needs an http or onion carrier too"),
        "{}",
        res.stderr
    );
    assert!(!env.dir.path("alone.cbor").exists());
    for other in [
        "http=https://drop.example.com/v1",
        "onion=http://exampleabcxyz.onion/v1",
    ] {
        sign(&mut env, "d.cbor", &["dns=in.drop.example.com", other]).ok();
        fs::remove_file(env.dir.path("d.cbor")).unwrap();
    }
}

/// spec/carriers/dns.md N2: every address of a dns carrier, the first and
/// those of --carrier-addr, must be a zone; a bad one is a usage error and
/// nothing is written.
#[test]
fn descriptor_refuses_a_bad_dns_zone() {
    let mut env = Env::new("dns-zone");
    env.init("keys");
    let key = env.dir.s("keys/key.cbor");
    let long = format!("{}.example.com", "a".repeat(95));
    let bad: Vec<Vec<String>> = vec![
        vec!["dns=In.Drop.Example.com".into()],
        vec!["dns=in.drop.example.com.".into()],
        vec!["dns=in..example.com".into()],
        vec!["dns=-in.example.com".into()],
        vec!["dns=in_drop.example.com".into()],
        vec![format!("dns={long}")],
        vec![
            "dns=in.drop.example.com".into(),
            "--carrier-addr".into(),
            "Bad.Zone".into(),
        ],
    ];
    for carrier in &bad {
        let out = env.dir.s("d.cbor");
        let mut args: Vec<String> = ["descriptor", "--key", &key, "--out", &out]
            .iter()
            .map(|s| (*s).to_owned())
            .collect();
        args.push("--carrier".into());
        args.extend(carrier.iter().cloned());
        args.extend(
            [
                "--carrier",
                "http=https://drop.example.com/v1",
                "--limit-compact",
                "262144",
                "--limit-message",
                "262144",
                "--accept",
                "tip/v1",
                "--profile",
                "tip",
            ]
            .iter()
            .map(|s| (*s).to_owned()),
        );
        let args: Vec<&str> = args.iter().map(String::as_str).collect();
        let res = env.run(&args);
        assert_eq!(res.code, 2, "{carrier:?}: {}", res.stderr);
        assert!(res.stderr.contains("is not a dns zone"), "{}", res.stderr);
        assert!(!env.dir.path("d.cbor").exists());
    }
}

#[test]
fn usage_errors_exit_2() {
    let mut env = Env::new("usage");
    for args in [
        &[][..],
        &["nope"],
        &["init", "extra"],
        &["init", "--dir"],
        &["descriptor", "--out", "x"],
        &["descriptor", "--out", "x", "--carrier", "ftp=x"],
        &["descriptor", "--out", "x", "--carrier-addr", "x"],
        &["descriptor", "--out", "x", "--limit-compact", "1KiB"],
        &["seal", "--to", "d"],
        &["seal", "--to", "d", "--out", "e", "--suite", "frodokem976"],
        &["open"],
        &["open", "e"],
        &["open", "e", "--out-dir", "o", "--key", "-"],
        &["inspect"],
        &["inspect", "x", "--as", "nope"],
        &["fingerprint", "a", "b"],
        &["fingerprint", "--full", "a"],
    ] {
        let res = env.run(args);
        assert_eq!(res.code, 2, "{args:?}: {}", res.stderr);
        assert!(res.stderr.starts_with("nightside: "), "{}", res.stderr);
        assert_eq!(res.stderr.lines().count(), 1, "{}", res.stderr);
    }
    let help = env.run(&["--help"]).ok().text();
    assert!(help.contains("fingerprint"));
    let version = env.run(&["--version"]).ok().text();
    assert_eq!(
        version,
        format!("nightside {}\n", env!("CARGO_PKG_VERSION"))
    );
}

fn vectors() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../test-vectors/v1")
}

fn cbor_files(dir: &Path) -> Vec<PathBuf> {
    let mut files: Vec<PathBuf> = fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| p.extension().is_some_and(|x| x == "cbor"))
        .collect();
    files.sort();
    assert!(!files.is_empty(), "no vectors in {}", dir.display());
    files
}

/// The object a vector holds, from its name: every vector name starts with
/// its `object` from index.json.
fn object_of(path: &Path) -> &'static str {
    let name = path.file_name().unwrap().to_str().unwrap();
    for object in [
        "descriptor-to-sign",
        "unsigned-descriptor",
        "descriptor",
        "envelope",
        "header",
        "manifest",
    ] {
        if name.starts_with(&format!("{object}-")) {
            return object;
        }
    }
    panic!("unknown object for {name}");
}

/// Removes `/ ... /` comments and whitespace outside text and byte
/// strings.
fn strip(diag: &str) -> String {
    let mut out = String::new();
    let mut chars = diag.chars();
    while let Some(c) = chars.next() {
        match c {
            '/' => {
                for c in chars.by_ref() {
                    if c == '/' {
                        break;
                    }
                }
            }
            '"' => {
                out.push(c);
                while let Some(c) = chars.next() {
                    out.push(c);
                    if c == '\\' {
                        out.extend(chars.next());
                    } else if c == '"' {
                        break;
                    }
                }
            }
            '\'' => {
                out.push(c);
                for c in chars.by_ref() {
                    out.push(c);
                    if c == '\'' {
                        break;
                    }
                }
            }
            c if c.is_whitespace() => {}
            c => out.push(c),
        }
    }
    out
}

#[test]
fn inspect_matches_every_valid_diag_vector() {
    let mut env = Env::new("valid");
    for path in cbor_files(&vectors().join("valid")) {
        let p = path.to_str().unwrap();
        let object = object_of(&path);
        let full = env.run(&["inspect", p, "--full"]).ok().text();
        assert!(full.starts_with(&format!("/ {object} /\n")), "{p}: {full}");
        let diag = fs::read_to_string(path.with_extension("diag")).unwrap();
        assert_eq!(strip(&full), strip(&diag), "{p}");
        let short = env.run(&["inspect", p, "--as", object]).ok().text();
        assert!(short.starts_with(&format!("/ {object} /\n")), "{p}");
    }
}

#[test]
fn inspect_signed_and_sealed_vectors() {
    let mut env = Env::new("signed");
    for path in cbor_files(&vectors().join("signed")) {
        let p = path.to_str().unwrap();
        let out = env.run(&["inspect", p]).ok().text();
        assert!(out.starts_with("/ descriptor /\n"), "{p}");
        assert!(out.contains("\n/ signatures: verify /\n"), "{p}: {out}");
        assert!(out.contains("\n/ fingerprint: "), "{p}");
        let fp = env.run(&["fingerprint", p]).ok().text();
        assert!(
            out.contains(&format!("/ fingerprint: {} /", fp.trim())),
            "{p}"
        );
    }
    for path in cbor_files(&vectors().join("sealed")) {
        let p = path.to_str().unwrap();
        let out = env.run(&["inspect", p]).ok().text();
        assert!(out.starts_with("/ envelope /\n"), "{p}");
    }
}

#[test]
fn inspect_fails_cleanly_on_every_invalid_vector() {
    let mut env = Env::new("invalid");
    for path in cbor_files(&vectors().join("invalid")) {
        let p = path.to_str().unwrap();
        let object = object_of(&path);
        let res = env.run(&["inspect", p, "--as", object]).failed();
        assert!(res.stdout.is_empty(), "{p}");
    }
}
