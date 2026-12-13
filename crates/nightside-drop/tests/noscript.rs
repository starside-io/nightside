// SPDX-License-Identifier: Apache-2.0 OR MIT
//! The no-script paths, `Onion-Location` and the form bundle through the
//! `nightside-drop` binary over real sockets on 127.0.0.1: every vector of
//! `noscript_requests` in test-vectors/v1/http/index.json, the exact
//! header set, what `--log` prints, the start-up refusals of the new
//! options, and `SIGTERM` and `SIGINT` as a clean stop.

mod support;

use std::collections::BTreeMap;
use std::ffi::OsStr;
use std::fs;
use std::io::Write;
use std::net::TcpStream;
use std::path::Path;
use std::time::{Duration, Instant};

use nightside_core::{Carrier, CarrierKind, Descriptor, Entropy, Sha256, UnsignedDescriptor};
use support::{Json, Reply, Scratch, Server, read_v1, request, run_bin, unhex, v1};

const NOW: &str = "1796637642";
const BOUNDARY: &str = "nightsideexample7d3f";
const FORM: &str = "multipart/form-data; boundary=nightsideexample7d3f";

fn index() -> Json {
    Json::parse(&String::from_utf8(read_v1("http/index.json")).unwrap())
}

/// spec/armor.md, A2, of any bytes, as the vectors' README defines it.
fn armor_text(bytes: &[u8], eol: &str) -> Vec<u8> {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut b64 = Vec::new();
    for chunk in bytes.chunks(3) {
        let v = (u32::from(chunk[0]) << 16)
            | (u32::from(*chunk.get(1).unwrap_or(&0)) << 8)
            | u32::from(*chunk.get(2).unwrap_or(&0));
        for i in 0..4 {
            b64.push(if i <= chunk.len() {
                ALPHABET[((v >> (18 - 6 * i)) & 63) as usize]
            } else {
                b'='
            });
        }
    }
    let mut out = format!("-----BEGIN NIGHTSIDE MESSAGE-----{eol}").into_bytes();
    for line in b64.chunks(64) {
        out.extend_from_slice(line);
        out.extend_from_slice(eol.as_bytes());
    }
    out.extend_from_slice(format!("-----END NIGHTSIDE MESSAGE-----{eol}").as_bytes());
    out
}

/// The body of a vector whose `form` is given, from its envelope.
fn form_body(form: &str, envelope: &[u8]) -> Vec<u8> {
    let (head, content) = match form {
        "paste" => (
            "Content-Disposition: form-data; name=\"armor\"",
            armor_text(envelope, "\r\n"),
        ),
        "file-binary" => (
            "Content-Disposition: form-data; name=\"file\"; filename=\"message.nightside\"\r\nContent-Type: application/octet-stream",
            envelope.to_vec(),
        ),
        "file-armor" => (
            "Content-Disposition: form-data; name=\"file\"; filename=\"message.txt\"\r\nContent-Type: text/plain",
            armor_text(envelope, "\n"),
        ),
        other => panic!("no form {other}"),
    };
    let mut out = format!("--{BOUNDARY}\r\n{head}\r\n\r\n").into_bytes();
    out.extend_from_slice(&content);
    out.extend_from_slice(format!("\r\n--{BOUNDARY}--\r\n").as_bytes());
    out
}

/// The header fields of a reply, without the ones of the HTTP shell
/// (`Date`, `Content-Length`, `Connection`).
fn fields(reply: &Reply) -> Vec<(String, String)> {
    reply
        .headers
        .iter()
        .filter(|(n, _)| !matches!(n.as_str(), "Date" | "Content-Length" | "Connection"))
        .cloned()
        .collect()
}

fn page_fields(index: &Json) -> Vec<(String, String)> {
    index
        .get("noscript_headers")
        .arr()
        .iter()
        .map(|h| {
            (
                h.get("name").str().unwrap().to_owned(),
                h.get("value").str().unwrap().to_owned(),
            )
        })
        .collect()
}

#[test]
fn noscript_vectors() {
    let index = index();
    let defs = index.get("noscript_requests").arr();
    let html = page_fields(&index);
    let mut groups: BTreeMap<(String, bool, bool), Vec<&Json>> = BTreeMap::new();
    for def in defs {
        groups
            .entry((
                def.get("descriptor").str().unwrap().to_owned(),
                def.get("room").bool().unwrap(),
                def.get("no_script").bool().unwrap(),
            ))
            .or_default()
            .push(def);
    }
    let mut checked = 0;
    for ((descriptor, room, no_script), defs) in groups {
        let scratch = Scratch::new("noscript");
        let quota = if room { "1000000000" } else { "0" };
        let mut args = vec!["--quota", quota, "--insecure-test-clock", NOW];
        if no_script {
            args.push("--no-script");
        }
        let mut server = Server::start(&v1().join(&descriptor), &scratch.path("store"), &args);
        for def in defs {
            let name = def.get("name").str().unwrap();
            let method = def.get("method").str().unwrap();
            let target = def.get("target").str().unwrap();
            let body = match (def.get("form").str(), def.get("body").str()) {
                (Some(form), Some(envelope)) => form_body(form, &read_v1(envelope)),
                (None, Some(file)) => read_v1(file),
                (_, None) => Vec::new(),
            };
            let mut headers: Vec<(&str, &str)> = Vec::new();
            let host;
            if let Some(via) = def.get("via").str() {
                host = via.split_once("://").unwrap().1.split('/').next().unwrap();
                headers.push(("Host", host));
            }
            if let Some(ct) = def.get("content_type").str() {
                headers.push(("Content-Type", ct));
            }
            let reply = request(server.port, method, target, &headers, &body);
            let status = def.get("status").u64().unwrap() as u16;
            assert_eq!(reply.status, status, "{name}");
            let expected = def.get("expected").str().map_or_else(Vec::new, read_v1);
            assert!(reply.body == expected, "{name}: body differs");
            assert_eq!(reply.header("Allow"), def.get("allow").str(), "{name}");
            assert!(reply.header("Set-Cookie").is_none());
            let is_page =
                def.get("answer").str() == Some("page") || (method == "HEAD" && status == 200);
            if is_page {
                let mut want = html.clone();
                if matches!(status, 429 | 503) {
                    want.push(("Retry-After".into(), "3600".into()));
                }
                assert_eq!(fields(&reply), want, "{name}");
            }
            checked += 1;
        }
        assert!(server.alive());
    }
    assert_eq!(checked, defs.len());
    assert!(checked > 140, "{checked}");
}

/// `--log` names the endpoint and the code of a page, nothing else: not
/// the file name, not the block, not the path.
#[test]
fn log_lines() {
    let scratch = Scratch::new("noscript-log");
    let server = Server::start(
        &v1().join("http/descriptors/drop.cbor"),
        &scratch.path("store"),
        &["--no-script", "--log", "--insecure-test-clock", NOW],
    );
    let xwing = read_v1("sealed/xwing-one-recipient.cbor");
    let mut body = format!(
        "--{BOUNDARY}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"secret-name-of-sender.nightside\"\r\n\r\n"
    )
    .into_bytes();
    body.extend_from_slice(&xwing);
    body.extend_from_slice(format!("\r\n--{BOUNDARY}--\r\n").as_bytes());
    let ok = request(
        server.port,
        "POST",
        "/v1/file",
        &[("Content-Type", FORM)],
        &body,
    );
    assert_eq!(ok.status, 200);
    let bad = request(
        server.port,
        "POST",
        "/v1/paste",
        &[("Content-Type", "text/plain")],
        b"x",
    );
    assert_eq!(bad.status, 415);
    let page = request(server.port, "GET", "/v1/paste", &[], b"");
    assert_eq!(page.status, 200);
    // Two start lines and three request lines, the last maybe still on its
    // way when the last response arrived.
    let output = server.output_lines(2 + 3);
    let lines: Vec<&str> = output.lines().skip(2).collect();
    assert_eq!(
        lines,
        [
            "2026-12-07T10:00:00Z file 200",
            "2026-12-07T10:00:00Z paste 415 media-type",
            "2026-12-07T10:00:00Z paste 200",
        ]
    );
    assert!(!output.contains("secret-name"));
}

/// A `drop` descriptor with other carriers and a form hash, signed by the
/// owner of signed/minimal.
fn descriptor_with(carriers: Vec<Carrier>, form: Option<Sha256>) -> Vec<u8> {
    let d = Descriptor::decode(&read_v1("http/descriptors/drop.cbor")).unwrap();
    let json = Json::parse(&String::from_utf8(read_v1("signed/minimal.json")).unwrap());
    let owner = nightside_core::OwnerPrivateKey::from_bytes(
        &unhex(json.get("owner_ed25519_seed").str().unwrap()),
        &unhex(json.get("owner_ml_dsa_87_seed").str().unwrap()),
    )
    .unwrap();
    UnsignedDescriptor {
        v: d.v,
        owner: d.owner,
        suites: d.suites,
        recipients: d.recipients,
        carriers,
        limits: d.limits,
        accepts: d.accepts,
        profiles: d.profiles,
        form,
    }
    .sign(&owner, Entropy::new([0x44; 32]))
    .unwrap()
    .encode()
    .unwrap()
}

#[test]
fn onion_location_and_form_bundle() {
    let scratch = Scratch::new("noscript-options");
    let script = b"export {}; // nightside-form.js".to_vec();
    let wasm = b"\0asm\x01\0\0\0".to_vec();
    fs::write(scratch.path("form.js"), &script).unwrap();
    fs::write(scratch.path("form.wasm"), &wasm).unwrap();
    let carriers = vec![
        Carrier {
            kind: CarrierKind::Http,
            addrs: vec!["https://drop.example.com/v1".into()],
            max: None,
        },
        Carrier {
            kind: CarrierKind::Onion,
            addrs: vec!["http://exampleabcxyz.onion/v1".into()],
            max: None,
        },
    ];
    let pinned = Sha256(sha256(&script));
    let descriptor = scratch.path("descriptor.cbor");
    fs::write(&descriptor, descriptor_with(carriers, Some(pinned))).unwrap();
    let js = scratch.path("form.js");
    let wasm_path = scratch.path("form.wasm");
    let server = Server::start(
        &descriptor,
        &scratch.path("store"),
        &[
            "--no-script",
            "--onion-location",
            "http://exampleabcxyz.onion/v1",
            "--form-script",
            js.to_str().unwrap(),
            "--form-wasm",
            wasm_path.to_str().unwrap(),
        ],
    );
    let clearnet = request(
        server.port,
        "GET",
        "/v1/paste",
        &[("Host", "drop.example.com")],
        b"",
    );
    assert_eq!(
        clearnet.header("Onion-Location"),
        Some("http://exampleabcxyz.onion/v1/paste")
    );
    let onion = request(
        server.port,
        "GET",
        "/v1/paste",
        &[("Host", "exampleabcxyz.onion")],
        b"",
    );
    assert!(onion.header("Onion-Location").is_none());
    let unknown = request(server.port, "GET", "/v1/paste", &[], b"");
    assert!(unknown.header("Onion-Location").is_none());
    for (path, bytes, media) in [
        (
            "/v1/nightside-form.js",
            &script,
            "text/javascript; charset=utf-8",
        ),
        ("/v1/nightside-form.wasm", &wasm, "application/wasm"),
    ] {
        let reply = request(server.port, "GET", path, &[], b"");
        assert_eq!(reply.status, 200);
        assert_eq!(&reply.body, bytes);
        assert_eq!(reply.header("Content-Type"), Some(media));
        assert_eq!(reply.header("Cache-Control"), Some("public, max-age=300"));
        assert!(reply.header("Onion-Location").is_none());
    }

    // Refusals: a script the descriptor does not pin, no pin at all, an
    // Onion-Location that is not one of the descriptor's onion addresses,
    // and --onion-location without --no-script.
    let store = scratch.path("store2");
    let start = |descriptor: &Path, extra: &[&str]| {
        let mut args: Vec<&OsStr> = vec![
            OsStr::new("--descriptor"),
            descriptor.as_os_str(),
            OsStr::new("--store"),
            store.as_os_str(),
            OsStr::new("--listen"),
            OsStr::new("127.0.0.1:0"),
        ];
        args.extend(extra.iter().map(OsStr::new));
        run_bin(&args)
    };
    fs::write(scratch.path("other.js"), b"other").unwrap();
    let other = scratch.path("other.js");
    let (code, out, err) = start(
        &descriptor,
        &[
            "--form-script",
            other.to_str().unwrap(),
            "--form-wasm",
            wasm_path.to_str().unwrap(),
        ],
    );
    assert_eq!((code, out.as_str()), (1, ""));
    assert!(err.contains("form hash"), "{err}");
    let plain = v1().join("http/descriptors/drop.cbor");
    let (code, _, err) = start(
        &plain,
        &[
            "--form-script",
            js.to_str().unwrap(),
            "--form-wasm",
            wasm_path.to_str().unwrap(),
        ],
    );
    assert_eq!(code, 1);
    assert!(err.contains("no form hash"), "{err}");
    let (code, _, err) = start(
        &plain,
        &[
            "--no-script",
            "--onion-location",
            "https://drop.example.com/v1",
        ],
    );
    assert_eq!(code, 1);
    assert!(err.contains("Onion-Location"), "{err}");
    let (code, _, err) = start(
        &plain,
        &["--onion-location", "http://exampleabcxyz.onion/v1"],
    );
    assert_eq!(code, 2, "{err}");
}

/// SHA-256 through the core (a drop dependency already).
fn sha256(bytes: &[u8]) -> [u8; 32] {
    nightside_core::body_hash(bytes).unwrap().0
}

/// Sends a signal to this test's own child, by its process id.
#[cfg(unix)]
fn signal(server: &Server, name: &str) {
    let status = std::process::Command::new("kill")
        .args([&format!("-{name}"), &server.pid().to_string()])
        .status()
        .unwrap();
    assert!(status.success());
}

/// Returns once the server has accepted every connection opened before
/// this call: its accept loop is one thread taking connections in order,
/// so a later request that is answered means the earlier ones were taken.
#[cfg(unix)]
fn accepted_so_far(server: &Server) {
    let reply = request(server.port, "GET", "/.well-known/nightside", &[], b"");
    assert_eq!(reply.status, 200);
}

#[cfg(unix)]
#[test]
fn sigterm_and_sigint_stop_cleanly() {
    // The drain bound of the server (src/server.rs, DRAIN).
    const DRAIN: Duration = Duration::from_secs(5);
    for name in ["TERM", "INT"] {
        let scratch = Scratch::new("signal");
        let mut server = Server::start(
            &v1().join("http/descriptors/drop.cbor"),
            &scratch.path("store"),
            &["--no-script"],
        );
        // An idle server stops without waiting out the drain bound.
        let started = Instant::now();
        signal(&server, name);
        assert_eq!(server.wait_exit(support::PATIENCE), Some(0), "SIG{name}");
        let took = started.elapsed();
        assert!(took < DRAIN, "SIG{name}: {took:?}");
        let output = server.output_at_exit();
        assert!(output.ends_with("stopping\n"), "{output:?}");
    }
    // A request in flight is given the drain bound (5 seconds), then the
    // server exits 0 anyway. The client keeps sending one byte of its head
    // at a time, so that only the drain bound can end its request before
    // the 60 second request deadline.
    let scratch = Scratch::new("signal-drain");
    let mut server = Server::start(
        &v1().join("http/descriptors/drop.cbor"),
        &scratch.path("store"),
        &[],
    );
    let mut slow = TcpStream::connect(("127.0.0.1", server.port)).unwrap();
    slow.write_all(b"GET /.well-known/nightside HTTP/1.1\r\nX-Slow: ")
        .unwrap();
    let trickle = std::thread::spawn(move || {
        let deadline = Instant::now() + Duration::from_secs(50);
        while Instant::now() < deadline {
            if slow.write_all(b"a").is_err() {
                return;
            }
            std::thread::sleep(Duration::from_millis(250));
        }
    });
    accepted_so_far(&server);
    let started = Instant::now();
    signal(&server, "TERM");
    assert_eq!(server.wait_exit(support::PATIENCE), Some(0));
    let took = started.elapsed();
    // Well under the request deadline, and not before the drain bound.
    assert!(
        took >= Duration::from_secs(4) && took < Duration::from_secs(30),
        "{took:?}"
    );
    trickle.join().unwrap();
    // A request that completes within the bound is answered: its head is
    // finished only once the server has said it is stopping.
    let scratch = Scratch::new("signal-finish");
    let mut server = Server::start(
        &v1().join("http/descriptors/drop.cbor"),
        &scratch.path("store"),
        &[],
    );
    let mut stream = TcpStream::connect(("127.0.0.1", server.port)).unwrap();
    stream
        .write_all(b"GET /.well-known/nightside HTTP/1.1\r\nHost: a\r\n")
        .unwrap();
    accepted_so_far(&server);
    signal(&server, "TERM");
    server.output_when("the stopping line", |o| o.contains("\nstopping\n"));
    stream.write_all(b"\r\n").unwrap();
    let mut bytes = Vec::new();
    std::io::Read::read_to_end(&mut stream, &mut bytes).unwrap();
    let reply = support::parse_reply(&bytes, 0);
    assert_eq!(reply.status, 200);
    assert_eq!(server.wait_exit(support::PATIENCE), Some(0));
}

/// A signal ignored when the drop was executed (a background job of a
/// non-interactive shell has `SIGINT` ignored) still stops it cleanly.
#[cfg(unix)]
#[test]
fn inherited_ignored_signals_still_stop_cleanly() {
    for name in ["INT", "TERM"] {
        let scratch = Scratch::new("signal-ignored");
        let mut server = Server::start_ignoring(
            name,
            &v1().join("http/descriptors/drop.cbor"),
            &scratch.path("store"),
            &[],
        );
        signal(&server, name);
        assert_eq!(server.wait_exit(support::PATIENCE), Some(0), "SIG{name}");
        let output = server.output_at_exit();
        assert!(output.ends_with("stopping\n"), "SIG{name}: {output:?}");
    }
}

/// The modules the form loads on demand (H21, decision 78): served with
/// the bundle, each on its own, as the main module; 404 when not given;
/// refused without the bundle.
#[test]
fn form_modules_on_demand() {
    let scratch = Scratch::new("form-modules");
    let script = b"export {}; // nightside-form.js with modules".to_vec();
    let wasm = b"\0asm\x01\0\0\0main".to_vec();
    let reply_wasm = b"\0asm\x01\0\0\0reply".to_vec();
    let discovery_wasm = b"\0asm\x01\0\0\0discovery".to_vec();
    for (name, bytes) in [
        ("form.js", &script),
        ("form.wasm", &wasm),
        ("reply.wasm", &reply_wasm),
        ("discovery.wasm", &discovery_wasm),
    ] {
        fs::write(scratch.path(name), bytes).unwrap();
    }
    let carriers = vec![Carrier {
        kind: CarrierKind::Http,
        addrs: vec!["https://drop.example.com/v1".into()],
        max: None,
    }];
    let descriptor = scratch.path("descriptor.cbor");
    fs::write(
        &descriptor,
        descriptor_with(carriers, Some(Sha256(sha256(&script)))),
    )
    .unwrap();
    let path = |name: &str| scratch.path(name).to_str().unwrap().to_owned();
    let (js, main, reply, discovery) = (
        path("form.js"),
        path("form.wasm"),
        path("reply.wasm"),
        path("discovery.wasm"),
    );

    // The reply module only: it is served, the discovery path is 404.
    let server = Server::start(
        &descriptor,
        &scratch.path("store"),
        &[
            "--form-script",
            &js,
            "--form-wasm",
            &main,
            "--form-reply-wasm",
            &reply,
        ],
    );
    let got = request(
        server.port,
        "GET",
        "/v1/nightside-form-reply.wasm",
        &[],
        b"",
    );
    assert_eq!((got.status, &got.body), (200, &reply_wasm));
    assert_eq!(got.header("Content-Type"), Some("application/wasm"));
    assert_eq!(got.header("Cache-Control"), Some("public, max-age=300"));
    assert_eq!(got.header("Access-Control-Allow-Origin"), Some("*"));
    let head = request(
        server.port,
        "HEAD",
        "/v1/nightside-form-reply.wasm",
        &[],
        b"",
    );
    assert_eq!((head.status, head.body.len()), (200, 0));
    assert_eq!(head.header("Content-Type"), Some("application/wasm"));
    let options = request(
        server.port,
        "OPTIONS",
        "/v1/nightside-form-reply.wasm",
        &[],
        b"",
    );
    assert_eq!(options.status, 204);
    let post = request(
        server.port,
        "POST",
        "/v1/nightside-form-reply.wasm",
        &[],
        b"",
    );
    assert_eq!(post.status, 405);
    assert_eq!(post.header("Allow"), Some("GET, HEAD, OPTIONS"));
    let missing = request(
        server.port,
        "GET",
        "/v1/nightside-form-discovery.wasm",
        &[],
        b"",
    );
    assert_eq!(missing.status, 404);
    drop(server);

    // Both modules.
    let server = Server::start(
        &descriptor,
        &scratch.path("store-both"),
        &[
            "--form-script",
            &js,
            "--form-wasm",
            &main,
            "--form-reply-wasm",
            &reply,
            "--form-discovery-wasm",
            &discovery,
        ],
    );
    for (target, bytes) in [
        ("/v1/nightside-form.js", &script),
        ("/v1/nightside-form.wasm", &wasm),
        ("/v1/nightside-form-reply.wasm", &reply_wasm),
        ("/v1/nightside-form-discovery.wasm", &discovery_wasm),
    ] {
        let got = request(server.port, "GET", target, &[], b"");
        assert_eq!((got.status, &got.body), (200, bytes), "{target}");
    }
    drop(server);

    // Without the bundle: a usage error.
    let (code, _, err) = run_bin(&[
        OsStr::new("--descriptor"),
        descriptor.as_os_str(),
        OsStr::new("--store"),
        scratch.path("store-none").as_os_str(),
        OsStr::new("--form-discovery-wasm"),
        OsStr::new(&discovery),
    ]);
    assert_eq!(code, 2);
    assert!(err.contains("needs --form-script"), "{err}");
}
