// SPDX-License-Identifier: Apache-2.0 OR MIT
//! Waiting without guessing, for the end-to-end tests: a bounded wait for
//! a condition, a loopback port that refuses connections and that no
//! other socket can take, and a write to a child's standard input that
//! takes a closed pipe as the child's answer.

#![allow(dead_code)]

use std::io::Write;
use std::net::{TcpListener, TcpStream};
use std::process::ChildStdin;
use std::time::{Duration, Instant};

/// How long a test waits for something that is about to happen before it
/// fails. Generous on purpose: it bounds a hung test, and a loaded CI
/// runner must never reach it.
pub const PATIENCE: Duration = Duration::from_secs(30);

/// Waits until `cond` holds; fails the test, naming `what`, if it does
/// not within [`PATIENCE`].
#[track_caller]
pub fn wait_for(what: &str, cond: impl Fn() -> bool) {
    let deadline = Instant::now() + PATIENCE;
    while !cond() {
        assert!(Instant::now() < deadline, "timed out waiting for {what}");
        std::thread::sleep(Duration::from_millis(10));
    }
}

/// A loopback TCP port with nothing listening on it, held for as long as
/// this value lives.
///
/// The port is the local end of a connected client socket: a connection
/// to it is refused, since nothing listens there, and while that socket
/// is open no listener can bind the port, the system's port 0 included.
/// Binding a listener and closing it instead leaves the port free for
/// any other test to take before the test under way connects to it.
pub struct DeadPort {
    pub port: u16,
    _held: (TcpListener, TcpStream, TcpStream),
}

pub fn dead_port() -> DeadPort {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    let (server, _) = listener.accept().unwrap();
    let port = client.local_addr().unwrap().port();
    DeadPort {
        port,
        _held: (listener, client, server),
    }
}

/// Writes `bytes` to a child's standard input and closes it. A child may
/// exit, or stop reading, before it has read everything: the pipe is then
/// closed, which is not a failure, since every caller still checks the
/// child's exit code and output. Any other error fails the test.
#[track_caller]
pub fn feed(stdin: ChildStdin, bytes: &[u8]) {
    let mut stdin = stdin;
    if let Err(e) = stdin.write_all(bytes) {
        assert_eq!(e.kind(), std::io::ErrorKind::BrokenPipe, "{e}");
    }
}
