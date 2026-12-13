// SPDX-License-Identifier: Apache-2.0 OR MIT
//! The `nightside-drop` binary over real sockets on 127.0.0.1: every HTTP
//! exchange vector of test-vectors/v1/http, start-up refusals, a full
//! send, list, fetch and ack, what the drop stores and logs (H14), and
//! the transport limits of the HTTP shell.

mod support;

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsStr;
use std::fs;
use std::io::Write;
use std::net::TcpStream;
use std::path::Path;
use std::time::Duration;

use nightside_carriers::http::{
    self, ClientRequest, ErrorCode, decode_error, encode_error, read_fetch, read_inbox,
};
use nightside_core::{Entropy, Envelope, EnvelopeId, OwnerPrivateKey};
use support::{
    Json, Reply, Scratch, Server, check_fixed_headers, hex, raw, read_v1, request, run_bin, unhex,
    v1,
};

/// The `now` of the vectors: 2026-12-07T10:00:42Z.
const NOW: u64 = 1_796_637_642;
const ADDR: &str = "https://drop.example.com/v1";
const HOST: &str = "drop.example.com";

fn index() -> Json {
    Json::parse(&String::from_utf8(read_v1("http/index.json")).unwrap())
}

fn clock(t: u64) -> String {
    t.to_string()
}

/// The owner key of signed/minimal, from its JSON seeds.
fn owner() -> OwnerPrivateKey {
    let json = Json::parse(&String::from_utf8(read_v1("signed/minimal.json")).unwrap());
    OwnerPrivateKey::from_bytes(
        &unhex(json.get("owner_ed25519_seed").str().unwrap()),
        &unhex(json.get("owner_ml_dsa_87_seed").str().unwrap()),
    )
    .unwrap()
}

fn status_and_code(reply: &Reply) -> (u16, Option<ErrorCode>) {
    let code = if reply.body.is_empty() {
        None
    } else {
        decode_error(&reply.body).ok()
    };
    (reply.status, code)
}

/// Sends a carriers-crate client request over the socket, with `Host`
/// set to the request URL's host and any extra fields.
fn send(port: u16, request: &ClientRequest, extra: &[(&str, &str)]) -> Reply {
    let rest = request.url.split_once("://").unwrap().1;
    let (host, path) = rest.split_at(rest.find('/').unwrap());
    let mut headers: Vec<(&str, &str)> = vec![("Host", host)];
    for (n, v) in &request.headers {
        headers.push((n, v));
    }
    headers.extend_from_slice(extra);
    support::request(port, &request.method, path, &headers, &request.body)
}

/// Every `messages` vector: POST /v1/messages over the socket, with the
/// status and the body the vector lists.
#[test]
fn message_vectors() {
    let index = index();
    let defs = index.get("messages").arr();
    assert_eq!(defs.len(), 43);
    // One server per descriptor and room.
    let mut groups: BTreeMap<(String, bool), Vec<&Json>> = BTreeMap::new();
    for def in defs {
        let descriptor = def.get("descriptor").str().unwrap().to_owned();
        let room = def.get("room").bool().unwrap();
        groups.entry((descriptor, room)).or_default().push(def);
    }
    let mut checked = 0;
    for ((descriptor, room), defs) in groups {
        let scratch = Scratch::new("messages");
        let path = v1().join(&descriptor);
        if descriptor.ends_with("drop-offers-secret.cbor") {
            // A 0.1 drop does not start with it (H11); the vectors give
            // the H6 checks alone and are checked in nightside-carriers.
            let (code, _, err) = run_bin(&[
                OsStr::new("--descriptor"),
                path.as_os_str(),
                OsStr::new("--store"),
                scratch.path("store").as_os_str(),
            ]);
            assert_eq!(code, 1, "{err}");
            checked += defs.len();
            continue;
        }
        let quota = if room { "1000000000" } else { "0" };
        let mut server = Server::start(
            &path,
            &scratch.path("store"),
            &["--quota", quota, "--insecure-test-clock", &clock(NOW)],
        );
        for def in defs {
            let name = def.get("name").str().unwrap();
            let body = read_v1(def.get("body").str().unwrap());
            let mut headers: Vec<(&str, &str)> = Vec::new();
            let host;
            if let Some(via) = def.get("via").str() {
                host = via.split_once("://").unwrap().1.split('/').next().unwrap();
                headers.push(("Host", host));
            }
            if let Some(ct) = def.get("content_type").str() {
                headers.push(("Content-Type", ct));
            }
            let reply = request(server.port, "POST", "/v1/messages", &headers, &body);
            check_fixed_headers(&reply);
            match def.get("code").str() {
                None => {
                    assert_eq!((reply.status, reply.body.len()), (204, 0), "{name}");
                    assert!(reply.header("Content-Length").is_none(), "{name}");
                }
                Some(code) => {
                    let code = ErrorCode::ALL
                        .into_iter()
                        .find(|c| c.name() == code)
                        .unwrap();
                    assert_eq!(
                        status_and_code(&reply),
                        (code.status(), Some(code)),
                        "{name}"
                    );
                    assert_eq!(reply.body, encode_error(code), "{name}");
                    if code == ErrorCode::Full {
                        assert!(reply.header("Retry-After").is_some());
                    }
                }
            }
            checked += 1;
        }
        assert!(server.alive());
    }
    assert_eq!(checked, 43);
}

/// Every owner request vector over the socket, with the drop's clock at
/// the vector's `now` and an empty store: the invalid ones first (they
/// never reach the replay cache), then the valid ones, then a replay.
#[test]
fn owner_request_vectors() {
    let index = index();
    let defs = index.get("owner_requests").arr();
    assert_eq!(defs.len(), 27);
    let mut jsons: Vec<(String, Json)> = defs
        .iter()
        .map(|d| {
            let file = d.get("file").str().unwrap();
            let json = Json::parse(&String::from_utf8(read_v1(&format!("http/{file}"))).unwrap());
            (d.get("expect").str().unwrap().to_owned(), json)
        })
        .collect();
    jsons.sort_by_key(|(expect, _)| expect == "valid");
    let now = jsons[0].1.get("now").u64().unwrap();
    assert!(jsons.iter().all(|(_, j)| j.get("now").u64() == Some(now)));
    assert!(
        jsons
            .iter()
            .all(|(_, j)| j.get("descriptor").str() == Some("signed/minimal.cbor"))
    );
    let scratch = Scratch::new("owner");
    let server = Server::start(
        &v1().join("signed/minimal.cbor"),
        &scratch.path("store"),
        &["--insecure-test-clock", &clock(now)],
    );
    let mut valid_inbox = None;
    for (expect, json) in &jsons {
        let name = json.get("name").str().unwrap();
        let method = json.get("method").str().unwrap();
        let target = json.get("target").str().unwrap();
        let body = unhex(json.get("body").str().unwrap());
        let mut headers: Vec<(&str, &str)> = vec![("Host", HOST)];
        for value in json.get("authorization").arr() {
            headers.push(("Authorization", value.str().unwrap()));
        }
        if method == "POST" {
            headers.push(("Content-Type", "application/cbor"));
        }
        let reply = request(server.port, method, target, &headers, &body);
        check_fixed_headers(&reply);
        if expect == "valid" {
            let want = match name {
                "ack" => 204,
                "fetch" => 404,
                _ => 200,
            };
            assert_eq!(reply.status, want, "{name}");
            if name == "inbox" {
                let inbox = read_inbox(reply.status, &reply.body).unwrap();
                assert!(inbox.entries.is_empty());
                valid_inbox = Some(
                    headers
                        .iter()
                        .map(|(n, v)| (*n, v.to_string()))
                        .collect::<Vec<_>>(),
                );
            }
        } else {
            assert_eq!(expect, "RequestAuth");
            assert_eq!(reply.status, 401, "{name}");
            assert_eq!(reply.body, [0xa1, 0x01, 0x09], "{name}");
            assert_eq!(
                reply.header("WWW-Authenticate"),
                Some("Nightside"),
                "{name}"
            );
        }
    }
    // The same valid request again is a replay (H7 check 9).
    let headers = valid_inbox.unwrap();
    let headers: Vec<(&str, &str)> = headers.iter().map(|(n, v)| (*n, v.as_str())).collect();
    let reply = request(server.port, "GET", "/v1/inbox", &headers, &[]);
    assert_eq!(status_and_code(&reply), (401, Some(ErrorCode::Auth)));
}

#[test]
fn refuses_to_start() {
    let scratch = Scratch::new("refuse");
    let store = scratch.path("store");
    let start = |descriptor: &Path| {
        run_bin(&[
            OsStr::new("--descriptor"),
            descriptor.as_os_str(),
            OsStr::new("--store"),
            store.as_os_str(),
            OsStr::new("--listen"),
            OsStr::new("127.0.0.1:0"),
        ])
    };
    let (code, out, err) = start(&v1().join("http/descriptors/drop-offers-secret.cbor"));
    assert_eq!((code, out.as_str()), (1, ""));
    assert_eq!(
        err,
        "nightside-drop: refusing to start: descriptor offers the secret profile, which a 0.1 drop does not take\n"
    );
    // One flipped byte in the ML-DSA-87 signature, near the end.
    let mut tampered = read_v1("signed/minimal.cbor");
    let at = tampered.len() - 10;
    tampered[at] ^= 1;
    let path = scratch.path("tampered.cbor");
    fs::write(&path, &tampered).unwrap();
    let (code, out, err) = start(&path);
    assert_eq!((code, out.as_str()), (1, ""));
    assert!(
        err.starts_with("nightside-drop: refusing to start: descriptor signature check failed"),
        "{err}"
    );
    assert_eq!(err.lines().count(), 1);
    // Not a descriptor at all, and a missing file.
    fs::write(scratch.path("junk"), b"junk").unwrap();
    let (code, _, err) = start(&scratch.path("junk"));
    assert_eq!(code, 1, "{err}");
    assert!(err.contains("does not decode"), "{err}");
    let (code, _, _) = start(&scratch.path("missing"));
    assert_eq!(code, 1);
    // Usage errors exit 2.
    let (code, _, err) = run_bin(&[OsStr::new("--store"), store.as_os_str()]);
    assert_eq!(code, 2, "{err}");
    let (code, out, _) = run_bin(&[OsStr::new("--help")]);
    assert_eq!(code, 0);
    assert!(out.starts_with("nightside-drop: the Nightside drop server"));
    assert!(!out.contains("private key\n  --"));
    // A store others can read.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let open = scratch.path("open-store");
        fs::create_dir_all(&open).unwrap();
        fs::set_permissions(&open, fs::Permissions::from_mode(0o755)).unwrap();
        let (code, _, err) = run_bin(&[
            OsStr::new("--descriptor"),
            v1().join("signed/minimal.cbor").as_os_str(),
            OsStr::new("--store"),
            open.as_os_str(),
        ]);
        assert_eq!(code, 1);
        assert!(err.contains("chmod 700"), "{err}");
    }
}

fn entropy(n: u8) -> Entropy {
    Entropy::new([n; 32])
}

/// Send, list, fetch, ack and list again through the binary, with
/// `--log`; then everything the drop stored and printed is checked
/// against H14.
#[test]
fn flow_store_and_log() {
    let scratch = Scratch::new("flow");
    let store = scratch.path("store");
    let mut server = Server::start(
        &v1().join("signed/minimal.cbor"),
        &store,
        &["--log", "--insecure-test-clock", &clock(NOW)],
    );
    let key = owner();
    let envelope = read_v1("sealed/xwing-one-recipient.cbor");
    let id =
        EnvelopeId::from_header_bytes(Envelope::decode(&envelope).unwrap().header_bytes()).unwrap();
    let markers: [(&str, &str); 4] = [
        ("User-Agent", "marker-agent-5f1c"),
        ("X-Forwarded-For", "203.0.113.77"),
        ("Cookie", "marker-cookie-9a2b"),
        ("Referer", "https://marker-referer.example/x"),
    ];
    let mut replies = Vec::new();

    let reply = send(server.port, &http::send_request(ADDR, &envelope), &markers);
    assert_eq!(reply.status, 204);
    replies.push(reply);
    // The same envelope again: the same answer (decision 10).
    let reply = send(server.port, &http::send_request(ADDR, &envelope), &markers);
    assert_eq!(reply.status, 204);
    replies.push(reply);

    let first = http::inbox_request(&key, ADDR, None, NOW, entropy(1)).unwrap();
    let token = first.headers[0].1.clone();
    let reply = send(server.port, &first, &markers);
    let inbox = read_inbox(reply.status, &reply.body).unwrap();
    assert_eq!(inbox.entries.len(), 1);
    assert_eq!(inbox.entries[0].id, id.0);
    assert_eq!(inbox.entries[0].size, envelope.len() as u64);
    assert_eq!(inbox.entries[0].time, NOW - NOW % 3_600);
    assert_eq!(reply.header("Cache-Control"), Some("no-store"));
    replies.push(reply);

    let reply = send(
        server.port,
        &http::fetch_request(&key, ADDR, &id, NOW, entropy(2)).unwrap(),
        &markers,
    );
    read_fetch(reply.status, &reply.body, &id).unwrap();
    assert_eq!(reply.body, envelope);
    replies.push(reply);

    let reply = send(
        server.port,
        &http::ack_request(&key, ADDR, &[id], NOW, entropy(3)).unwrap(),
        &markers,
    );
    assert_eq!(reply.status, 204);
    replies.push(reply);

    let reply = send(
        server.port,
        &http::inbox_request(&key, ADDR, None, NOW, entropy(4)).unwrap(),
        &markers,
    );
    assert!(
        read_inbox(reply.status, &reply.body)
            .unwrap()
            .entries
            .is_empty()
    );
    replies.push(reply);
    // An unauthenticated fetch of the id: 401, not 404 (H1).
    let reply = request(
        server.port,
        "GET",
        &format!("/v1/messages/{}", id.to_base32()),
        &[("Host", HOST)],
        &[],
    );
    assert_eq!(status_and_code(&reply), (401, Some(ErrorCode::Auth)));
    replies.push(reply);
    assert!(server.alive());

    // The store: no message entry or index entry is left after the ack,
    // only the replay cache, every file named by its key in hex.
    let mut names = BTreeMap::new();
    let mut store_bytes = Vec::new();
    for dir in ["m", "i", "r"] {
        let mut list = BTreeSet::new();
        for entry in fs::read_dir(store.join(dir)).unwrap() {
            let entry = entry.unwrap();
            let name = entry.file_name().into_string().unwrap();
            assert_eq!(name.len(), 64, "{name}");
            assert!(
                name.bytes()
                    .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
            );
            let bytes = fs::read(entry.path()).unwrap();
            // be(expiry, 8): the request time plus 301 (WINDOW + 1).
            assert_eq!(&bytes[..8], (NOW + 301).to_be_bytes());
            store_bytes.extend_from_slice(&bytes);
            store_bytes.extend_from_slice(name.as_bytes());
            #[cfg(unix)]
            {
                use std::os::unix::fs::{MetadataExt, PermissionsExt};
                let meta = entry.metadata().unwrap();
                assert_eq!(meta.permissions().mode() & 0o777, 0o600);
                assert_eq!(meta.mtime() as u64, NOW - NOW % 3_600);
            }
            list.insert(name);
        }
        names.insert(dir, list);
    }
    assert!(names["m"].is_empty() && names["i"].is_empty());
    // inbox, fetch, ack, inbox: four accepted owner requests.
    assert_eq!(names["r"].len(), 4);

    // The output: the two start lines, then one H14 line per request.
    // Two start lines and seven request lines; each request is logged just
    // after its response, so the last line may still be on its way.
    let output = server.output_lines(2 + 7);
    let mut lines = output.lines();
    assert!(lines.next().unwrap().starts_with("fingerprint "));
    assert!(lines.next().unwrap().starts_with("listening 127.0.0.1:"));
    let log: Vec<&str> = lines.collect();
    assert_eq!(
        log,
        [
            "2026-12-07T10:00:00Z messages 204",
            "2026-12-07T10:00:00Z messages 204",
            "2026-12-07T10:00:00Z inbox 200",
            "2026-12-07T10:00:00Z message 200",
            "2026-12-07T10:00:00Z ack 204",
            "2026-12-07T10:00:00Z inbox 200",
            "2026-12-07T10:00:00Z message 401 auth",
        ]
    );

    // Nothing forbidden in the store or the output: client ports, header
    // values, the id, the token.
    let mut forbidden: Vec<Vec<u8>> = vec![
        b"127.0.0.1".to_vec(),
        id.to_base32().into_bytes(),
        hex(&id.0).into_bytes(),
        id.0.to_vec(),
        token.as_bytes()[10..60].to_vec(),
    ];
    for (_, v) in markers {
        forbidden.push(v.as_bytes().to_vec());
    }
    for reply in &replies {
        forbidden.push(format!(":{}", reply.client_port).into_bytes());
        forbidden.push(format!(" {}", reply.client_port).into_bytes());
    }
    let log_bytes = log.join("\n").into_bytes();
    for needle in &forbidden {
        let found = |hay: &[u8]| hay.windows(needle.len()).any(|w| w == needle.as_slice());
        assert!(
            !found(&log_bytes),
            "log holds {:?}",
            String::from_utf8_lossy(needle)
        );
        assert!(
            !found(&store_bytes),
            "store holds {:?}",
            String::from_utf8_lossy(needle)
        );
    }
}

/// The HTTP shell's own limits and framing.
#[test]
fn transport_limits() {
    let scratch = Scratch::new("transport");
    let mut server = Server::start(
        &v1().join("signed/minimal.cbor"),
        &scratch.path("store"),
        &["--insecure-test-clock", &clock(NOW)],
    );
    let port = server.port;
    // A huge Content-Length is refused unread, and the drop lives on.
    let reply = raw(
        port,
        b"POST /v1/messages HTTP/1.1\r\nHost: a\r\nContent-Type: application/cbor\r\nContent-Length: 100000000000000000\r\n\r\nabc",
    );
    assert_eq!(status_and_code(&reply), (413, Some(ErrorCode::TooLarge)));
    assert!(server.alive());
    // A chunked body over the cap.
    let mut chunked = b"POST /v1/messages HTTP/1.1\r\nHost: a\r\nContent-Type: application/cbor\r\nTransfer-Encoding: chunked\r\n\r\n".to_vec();
    for _ in 0..80 {
        chunked.extend_from_slice(b"1000\r\n");
        chunked.extend_from_slice(&[0u8; 4096]);
        chunked.extend_from_slice(b"\r\n");
    }
    chunked.extend_from_slice(b"0\r\n\r\n");
    let reply = raw(port, &chunked);
    assert_eq!(status_and_code(&reply), (413, Some(ErrorCode::TooLarge)));
    // A chunked body within the cap reaches the checks (here: decode).
    let reply = raw(
        port,
        b"POST /v1/messages HTTP/1.1\r\nHost: a\r\nContent-Type: application/cbor\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\n\r\n",
    );
    assert_eq!(status_and_code(&reply), (400, Some(ErrorCode::Malformed)));
    // A whole envelope, chunked, with Expect: 100-continue.
    let envelope = read_v1("sealed/xwing-one-recipient.cbor");
    let mut req = b"POST /v1/messages HTTP/1.1\r\nHost: a\r\nContent-Type: application/cbor\r\nExpect: 100-continue\r\nTransfer-Encoding: chunked\r\n\r\n".to_vec();
    req.extend_from_slice(format!("{:x}\r\n", envelope.len()).as_bytes());
    req.extend_from_slice(&envelope);
    req.extend_from_slice(b"\r\n0\r\n\r\n");
    let mut stream = TcpStream::connect(("127.0.0.1", port)).unwrap();
    stream.write_all(&req).unwrap();
    let mut bytes = Vec::new();
    std::io::Read::read_to_end(&mut stream, &mut bytes).unwrap();
    let text = String::from_utf8_lossy(&bytes);
    assert!(
        text.starts_with("HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 204 "),
        "{text}"
    );
    // Not HTTP.
    let reply = raw(port, b"HELLO\r\n\r\n");
    assert_eq!(status_and_code(&reply), (400, Some(ErrorCode::Malformed)));
    check_fixed_headers(&reply);
    // A head over 16 KiB.
    let big = format!(
        "GET /v1/inbox HTTP/1.1\r\nHost: a\r\nX-Big: {}\r\n\r\n",
        "a".repeat(17_000)
    );
    let reply = raw(port, big.as_bytes());
    assert_eq!((reply.status, reply.body.len()), (431, 0));
    // An Authorization of 7,169 characters still gets the handler's 401.
    let reply = request(
        port,
        "GET",
        "/v1/inbox",
        &[("Authorization", &format!("Nightside {}", "A".repeat(7_159)))],
        &[],
    );
    assert_eq!(status_and_code(&reply), (401, Some(ErrorCode::Auth)));
    // A target over 512 bytes: 414, no body.
    let reply = request(port, "GET", &format!("/v1/{}", "a".repeat(600)), &[], &[]);
    assert_eq!((reply.status, reply.body.len()), (414, 0));
    // Another transfer coding: 501.
    let reply = raw(
        port,
        b"POST /v1/messages HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: gzip\r\n\r\n",
    );
    assert_eq!(reply.status, 501);
    // Preflight and HEAD.
    let reply = request(port, "OPTIONS", "/v1/messages?x=1", &[], &[]);
    assert_eq!(reply.status, 204);
    assert_eq!(
        reply.header("Access-Control-Allow-Headers"),
        Some("Authorization, Content-Type")
    );
    let reply = request(port, "HEAD", "/.well-known/nightside", &[], &[]);
    assert_eq!((reply.status, reply.body.len()), (200, 0));
    let reply = request(port, "GET", "/.well-known/nightside", &[], &[]);
    assert_eq!(reply.body, read_v1("signed/minimal.cbor"));
    assert_eq!(reply.header("Cache-Control"), Some("public, max-age=300"));
    check_fixed_headers(&reply);
    // A slow client holds its own connection only.
    let mut slow = TcpStream::connect(("127.0.0.1", port)).unwrap();
    slow.write_all(b"GET /v1/inbox HTTP/1.1\r\nHo").unwrap();
    let reply = request(port, "GET", "/.well-known/nightside", &[], &[]);
    assert_eq!(reply.status, 200);
    drop(slow);
    // Many connections at once are all answered.
    let threads: Vec<_> = (0..100)
        .map(|_| {
            std::thread::spawn(move || {
                request(port, "GET", "/.well-known/nightside", &[], &[]).status
            })
        })
        .collect();
    for t in threads {
        assert_eq!(t.join().unwrap(), 200);
    }
    // A connection that sends nothing is closed after the read timeout.
    let mut idle = TcpStream::connect(("127.0.0.1", port)).unwrap();
    idle.set_read_timeout(Some(Duration::from_secs(30)))
        .unwrap();
    let mut buf = Vec::new();
    let started = std::time::Instant::now();
    let _ = std::io::Read::read_to_end(&mut idle, &mut buf);
    assert!(buf.is_empty());
    assert!(started.elapsed() < Duration::from_secs(25));
    assert!(server.alive());
}
