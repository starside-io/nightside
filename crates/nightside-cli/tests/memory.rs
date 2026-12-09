// SPDX-License-Identifier: Apache-2.0 OR MIT
//! Memory stays at a few chunks whatever the message size
//! (spec/carriers/http.md H30): `seal`, `send`, `inbox`, `open` and
//! `inspect` of a 48 MiB message, run in this process against the drop
//! server on 127.0.0.1.
//!
//! The live heap is not measured: that needs a counting allocator, which
//! needs `unsafe` (or a new dependency). What is checked instead is the
//! peak of the chunk-sized buffers the command line registers
//! (`nightside_cli::mem`), every buffer that holds a chunk or a request
//! or response body carrying one, by construction. This is one test in
//! its own binary, so no other test shares the counter.

use std::ffi::OsString;
use std::fs;
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use nightside_core::FULL;
use nightside_drop::log::Log;
use nightside_drop::{Options, prepare, run_server};

fn run(args: &[&str]) -> (u8, String, String) {
    let args: Vec<OsString> = args.iter().map(OsString::from).collect();
    let mut stdin: &[u8] = &[];
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let code = nightside_cli::run(
        &args,
        &mut nightside_cli::Io {
            stdin: &mut stdin,
            stdout: &mut stdout,
            stderr: &mut stderr,
        },
    );
    let (out, err) = (
        String::from_utf8(stdout).unwrap(),
        String::from_utf8(stderr).unwrap(),
    );
    assert_eq!(code, 0, "{args:?}: {err}");
    (code, out, err)
}

#[test]
fn a_large_message_never_takes_more_than_a_few_chunks() {
    const SIZE: usize = 48 << 20;
    // Four uploads in flight, each with its chunk and its request body.
    const BOUND: usize = 10 * FULL;
    const { assert!(SIZE > 4 * BOUND) };

    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("nightside-memory-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let s = |rel: &str| dir.join(rel).to_str().unwrap().to_owned();

    run(&["init", "--dir", &s("keys")]);
    let key = s("keys/key.cbor");
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let base = format!("https://127.0.0.1:{port}/v1");
    run(&[
        "descriptor",
        "--key",
        &key,
        "--out",
        &s("d.cbor"),
        "--carrier",
        &format!("http={base}"),
        "--limit-compact",
        "262144",
        "--limit-message",
        &(64u64 << 20).to_string(),
        "--accept",
        "tip/v1",
        "--profile",
        "tip",
    ]);
    let options = Options::default();
    let (drop, folder) =
        prepare(fs::read(s("d.cbor")).unwrap(), &dir.join("store"), &options).unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let server = {
        let stop = Arc::clone(&stop);
        let log = Log::new(Box::new(std::io::sink()));
        std::thread::spawn(move || {
            run_server(drop, folder, &listener, &options, &log, &stop).unwrap();
        })
    };

    let data: Vec<u8> = (0..SIZE)
        .map(|i| (i % 253) as u8 ^ (i >> 16) as u8)
        .collect();
    fs::write(dir.join("big.bin"), &data).unwrap();

    nightside_cli::mem::reset_peak();
    let (_, id, _) = run(&[
        "send",
        "--to",
        &s("d.cbor"),
        "--file",
        &s("big.bin"),
        "--out",
        &s("sent.nightside"),
        "--state-dir",
        &s("state"),
        "--insecure-plain-http-loopback",
    ]);
    let id = id.trim().to_owned();
    let send_peak = nightside_cli::mem::peak();
    assert!(send_peak > 0 && send_peak <= BOUND, "send: {send_peak}");

    nightside_cli::mem::reset_peak();
    run(&[
        "inbox",
        "--at",
        &s("d.cbor"),
        "--key",
        &key,
        "--out-dir",
        &s("in"),
        "--insecure-plain-http-loopback",
    ]);
    let inbox_peak = nightside_cli::mem::peak();
    assert!(inbox_peak > 0 && inbox_peak <= BOUND, "inbox: {inbox_peak}");
    assert!(fs::read(dir.join("in").join(&id).join("part-1")).unwrap() == data);

    nightside_cli::mem::reset_peak();
    run(&[
        "open",
        &s("sent.nightside"),
        "--out-dir",
        &s("opened"),
        "--key",
        &key,
    ]);
    run(&["inspect", &s("sent.nightside")]);
    let open_peak = nightside_cli::mem::peak();
    assert!(open_peak > 0 && open_peak <= BOUND, "open: {open_peak}");
    assert!(fs::read(dir.join("opened/part-1")).unwrap() == data);

    stop.store(true, Ordering::Relaxed);
    let _ = TcpStream::connect(("127.0.0.1", port));
    let _ = server.join();
    let _ = fs::remove_dir_all(&dir);
}
