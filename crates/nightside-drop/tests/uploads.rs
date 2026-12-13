// SPDX-License-Identifier: Apache-2.0 OR MIT
//! Uploads through the real server binary (spec/carriers/http.md H24 to
//! H29): chunks of 1,048,592 bytes, four in parallel next to a slow
//! connection that holds its own thread only, the early 413 for a larger
//! body, chunked bodies, a restart in the middle of an upload resumed by a
//! fresh open, the sweep at start, and the upload options.

mod support;

use std::io::{Read, Write};
use std::net::TcpStream;
use std::time::Duration;

use nightside_core::{CHUNK, Envelope, EnvelopeId, FULL, Header};
use support::{Scratch, Server, read_v1, request, v1};

const NOW: &str = "1796896842";
const NOW_N: u64 = 1_796_896_842;

/// The header of sealed/xwing-one-recipient with one part of `chunks` full
/// chunks: the drop checks lengths only, so its chunks are runs of a byte.
fn header(chunks: u64) -> (Vec<u8>, String) {
    let envelope = read_v1("sealed/xwing-one-recipient.cbor");
    let mut h: Header = Envelope::decode(&envelope).unwrap().header().clone();
    h.sizes = vec![chunks * CHUNK as u64];
    let bytes = h.encode().unwrap();
    let id = EnvelopeId::from_header_bytes(&bytes).unwrap().to_base32();
    (bytes, id)
}

fn open(port: u16, header: &[u8]) -> support::Reply {
    request(
        port,
        "POST",
        "/v1/uploads",
        &[("Content-Type", "application/cbor")],
        header,
    )
}

fn put(port: u16, id: &str, n: u64, byte: u8) -> support::Reply {
    request(
        port,
        "PUT",
        &format!("/v1/uploads/{id}/1/{n}"),
        &[("Content-Type", "application/octet-stream")],
        &vec![byte; FULL],
    )
}

fn chunk_files(store: &std::path::Path) -> usize {
    let Ok(groups) = std::fs::read_dir(store.join("c")) else {
        return 0;
    };
    groups
        .map(|g| std::fs::read_dir(g.unwrap().path()).unwrap().count())
        .sum()
}

#[test]
fn chunks_in_parallel_next_to_a_slow_connection() {
    let dir = Scratch::new("uploads-parallel");
    let descriptor = v1().join("http/descriptors/drop.cbor");
    let server = Server::start(
        &descriptor,
        &dir.path("store"),
        &["--insecure-test-clock", NOW],
    );
    let (header, id) = header(5);
    assert_eq!(open(server.port, &header).status, 200);

    // A slow client: the head of a PUT and half its body, then nothing.
    let mut slow = TcpStream::connect(("127.0.0.1", server.port)).unwrap();
    let head = format!(
        "PUT /v1/uploads/{id}/1/4 HTTP/1.1\r\nHost: x\r\nContent-Type: application/octet-stream\r\nContent-Length: {FULL}\r\n\r\n"
    );
    slow.write_all(head.as_bytes()).unwrap();
    slow.write_all(&vec![4u8; FULL / 2]).unwrap();

    // Four PUTs at once finish while it waits.
    let port = server.port;
    let threads: Vec<_> = (0..4u64)
        .map(|n| {
            let id = id.clone();
            std::thread::spawn(move || put(port, &id, n, n as u8).status)
        })
        .collect();
    let statuses: Vec<u16> = threads.into_iter().map(|t| t.join().unwrap()).collect();
    assert_eq!(statuses, [204; 4]);
    // While the slow request is still open and unanswered: no byte and no
    // end of stream on its connection yet.
    slow.set_nonblocking(true).unwrap();
    let mut peek = [0u8; 1];
    let waiting = slow.peek(&mut peek);
    assert!(
        matches!(&waiting, Err(e) if e.kind() == std::io::ErrorKind::WouldBlock),
        "{waiting:?}"
    );
    slow.set_nonblocking(false).unwrap();

    // The slow client completes its body and is answered too.
    slow.write_all(&vec![4u8; FULL - FULL / 2]).unwrap();
    let mut reply = Vec::new();
    slow.set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    let _ = slow.read_to_end(&mut reply);
    assert!(reply.starts_with(b"HTTP/1.1 204 "));

    // Every chunk is held: h'f8' for five chunks.
    let state = open(server.port, &header);
    assert_eq!(support::hex(&state.body)[..10], *"a2018141f8");
    // The same chunk again is 204; other bytes are 409 conflict.
    assert_eq!(put(server.port, &id, 0, 0).status, 204);
    assert_eq!(put(server.port, &id, 0, 9).status, 409);
}

#[test]
fn bodies_over_one_chunk_are_refused_unread() {
    let dir = Scratch::new("uploads-cap");
    let descriptor = v1().join("http/descriptors/drop.cbor");
    let server = Server::start(
        &descriptor,
        &dir.path("store"),
        &["--insecure-test-clock", NOW],
    );
    let (header, id) = header(2);
    assert_eq!(open(server.port, &header).status, 200);
    // Content-Length over 1,048,592: 413 before a byte of the body is sent.
    let mut stream = TcpStream::connect(("127.0.0.1", server.port)).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    let head = format!(
        "PUT /v1/uploads/{id}/1/0 HTTP/1.1\r\nHost: x\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\n\r\n",
        FULL + 1
    );
    stream.write_all(head.as_bytes()).unwrap();
    let mut first = [0u8; 12];
    stream.read_exact(&mut first).unwrap();
    assert_eq!(&first, b"HTTP/1.1 413");
    drop(stream);
    // Chunked: a body that goes over the cap is cut and refused; one at
    // the cap is taken.
    let chunked = |len: usize| {
        let mut out = format!(
            "PUT /v1/uploads/{id}/1/1 HTTP/1.1\r\nHost: x\r\nContent-Type: application/octet-stream\r\nTransfer-Encoding: chunked\r\n\r\n"
        )
        .into_bytes();
        for piece in vec![7u8; len].chunks(100_000) {
            out.extend(format!("{:x}\r\n", piece.len()).bytes());
            out.extend_from_slice(piece);
            out.extend(b"\r\n");
        }
        out.extend(b"0\r\n\r\n");
        support::raw(server.port, &out)
    };
    assert_eq!(chunked(FULL + 1).status, 413);
    assert_eq!(chunked(FULL).status, 204);
}

#[test]
fn restart_resume_and_sweep() {
    let dir = Scratch::new("uploads-restart");
    let store = dir.path("store");
    let descriptor = v1().join("http/descriptors/drop.cbor");
    let (header, id) = header(3);
    {
        let server = Server::start(&descriptor, &store, &["--insecure-test-clock", NOW]);
        assert_eq!(open(server.port, &header).status, 200);
        assert_eq!(put(server.port, &id, 2, 2).status, 204);
        // The drop stops in the middle of the upload.
    }
    assert_eq!(chunk_files(&store), 1);
    {
        // A fresh open after the restart shows what is held; the rest is
        // sent and the upload completes.
        let server = Server::start(&descriptor, &store, &["--insecure-test-clock", NOW]);
        let state = open(server.port, &header);
        assert_eq!(support::hex(&state.body)[..10], *"a201814120");
        assert_eq!(put(server.port, &id, 0, 0).status, 204);
        let state = open(server.port, &header);
        assert_eq!(support::hex(&state.body)[..10], *"a2018141a0");
    }
    // Started after the upload expired, the drop sweeps its chunks away.
    let later = (NOW_N - NOW_N % 3_600 + 90_000).to_string();
    let server = Server::start(&descriptor, &store, &["--insecure-test-clock", &later]);
    assert_eq!(chunk_files(&store), 0);
    let state = open(server.port, &header);
    assert_eq!(support::hex(&state.body)[..10], *"a201814100");
}

#[test]
fn upload_options() {
    let dir = Scratch::new("uploads-options");
    let descriptor = v1().join("http/descriptors/drop.cbor");
    let (h1, _) = header(1);
    let (h2, _) = header(2);
    let off = Server::start(
        &descriptor,
        &dir.path("off"),
        &["--insecure-test-clock", NOW, "--no-uploads"],
    );
    assert_eq!(open(off.port, &h1).status, 404);
    let capped = Server::start(
        &descriptor,
        &dir.path("capped"),
        &["--insecure-test-clock", NOW, "--max-open-uploads", "1"],
    );
    assert_eq!(open(capped.port, &h1).status, 200);
    let full = open(capped.port, &h2);
    assert_eq!(full.status, 503);
    assert!(full.header("Retry-After").is_some());
    assert_eq!(open(capped.port, &h1).status, 200);
    let quota = Server::start(
        &descriptor,
        &dir.path("quota"),
        &["--insecure-test-clock", NOW, "--quota", "2000"],
    );
    assert_eq!(open(quota.port, &h1).status, 503);
    let none = Server::start(
        &v1().join("http/descriptors/drop-no-uploads.cbor"),
        &dir.path("none"),
        &["--insecure-test-clock", NOW],
    );
    assert_eq!(open(none.port, &h1).status, 404);
    let (code, _, err) = support::run_bin(&[
        "--descriptor".as_ref(),
        descriptor.as_os_str(),
        "--store".as_ref(),
        dir.path("x").as_os_str(),
        "--no-uploads".as_ref(),
        "--max-open-uploads".as_ref(),
        "3".as_ref(),
    ]);
    assert_eq!(code, 2, "{err}");
}
