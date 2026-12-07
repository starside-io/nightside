// SPDX-License-Identifier: Apache-2.0 OR MIT
//! The drop server: the reference self-hosted drop of the HTTP carrier
//! (spec/carriers/http.md), as a library so it can be tested in process.
//!
//! It is a thin shell. Every protocol rule lives in `nightside-carriers`
//! (`http::HttpDrop`, feature `drop`); this crate adds the I/O the
//! carriers crate leaves to its caller:
//!
//! - [`server`]: an HTTP/1.1 server on the standard library, plain HTTP
//!   only. TLS is a reverse proxy's or an onion service's, in front.
//! - [`store`]: a folder of files meeting H13.
//! - [`log`]: the optional request log, with only what H14 allows.
//! - [`time`]: the clock and the two time formats.
//!
//! The drop holds the owner's signed descriptor and sealed envelopes. It
//! never holds a private key and has no option to load one.
//!
//! Errors go to standard error as one line, `nightside-drop: <message>`.
//! Exit codes: 0 success, 1 failure, 2 usage error.

#![forbid(unsafe_code)]
#![cfg_attr(
    not(test),
    deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)
)]

use std::ffi::{OsStr, OsString};
use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use nightside_carriers::http::HttpDrop;

pub mod log;
pub mod server;
pub mod store;
pub mod time;

use log::Log;
use server::Context;
use store::{DEFAULT_QUOTA, FolderStore, SWEEP_INTERVAL};
use time::Clock;

/// The crate version, printed by `--version`.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// The default listen address: loopback, for a reverse proxy or an onion
/// service in front.
pub const DEFAULT_LISTEN: &str = "127.0.0.1:8787";

/// The largest descriptor file read, in bytes.
const MAX_DESCRIPTOR_LEN: u64 = 1 << 20;

/// Exit code for success.
pub const EXIT_SUCCESS: u8 = 0;
/// Exit code for a failure.
pub const EXIT_FAILURE: u8 = 1;
/// Exit code for a usage error.
pub const EXIT_USAGE: u8 = 2;

/// The help text.
pub const HELP: &str = "\
nightside-drop: the Nightside drop server (HTTP carrier)

Usage: nightside-drop --descriptor FILE --store DIR [--listen ADDR:PORT]
         [--quota BYTES] [--log]

Serve the owner's signed descriptor and take sealed envelopes for the
owner, over plain HTTP. Put a TLS reverse proxy or an onion service in
front: an http carrier address is https. The drop never holds a private
key.

At start the descriptor is decoded and both owner signatures verified; the
drop refuses to start if that fails, if it offers a profile a 0.1 drop does
not take (secret, report, hook, agent), or if an http or onion address is
not well formed. It then prints the owner fingerprint and the address it
listens on.

Options:
  --descriptor FILE  The owner's signed descriptor
  --store DIR        The store directory, created (0700) if missing
  --listen ADDR:PORT Where to listen. Default: 127.0.0.1:8787
  --quota BYTES      Storage quota; over it, new messages get 503 full.
                     Default: 1073741824 (1 GiB)
  --log              Print one line per request: the hour, the endpoint,
                     the status and the error code. Nothing else. Off by
                     default: no request is logged
  -h, --help         Print this help
  -V, --version      Print the version

Test only:
  --insecure-test-clock SECONDS
                     Handle every request as if the time were SECONDS
                     (Unix time). For conformance tests with fixed times;
                     never for a real drop. Prints a warning
";

/// What the server is started with, besides the descriptor and the
/// store directory.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Options {
    /// The storage quota in bytes.
    pub quota: u64,
    /// Whether to log requests (H14 fields only).
    pub log: bool,
    /// The clock.
    pub clock: Clock,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            quota: DEFAULT_QUOTA,
            log: false,
            clock: Clock::System,
        }
    }
}

/// A usage or start-up failure, printed as one line.
#[derive(Debug, PartialEq, Eq)]
pub enum Failure {
    /// The command line is wrong. Exit code 2.
    Usage(String),
    /// The drop cannot start. Exit code 1.
    Start(String),
}

fn usage(message: impl AsRef<str>) -> Failure {
    Failure::Usage(format!(
        "{} (see 'nightside-drop --help')",
        message.as_ref()
    ))
}

/// The parsed command line.
#[derive(Debug, PartialEq, Eq)]
pub struct Args {
    /// `--descriptor`.
    pub descriptor: PathBuf,
    /// `--store`.
    pub store: PathBuf,
    /// `--listen`.
    pub listen: String,
    /// Quota, log and clock.
    pub options: Options,
}

/// What the command line asks for.
#[derive(Debug, PartialEq, Eq)]
pub enum Command {
    /// Print the help.
    Help,
    /// Print the version.
    Version,
    /// Run the server.
    Serve(Args),
}

fn number(name: &str, value: &OsStr) -> Result<u64, Failure> {
    let text = value
        .to_str()
        .ok_or_else(|| usage(format!("--{name} is not valid UTF-8")))?;
    if text.is_empty() || !text.bytes().all(|b| b.is_ascii_digit()) {
        return Err(usage(format!(
            "--{name} must be a whole number, got '{text}'"
        )));
    }
    text.parse()
        .map_err(|_| usage(format!("--{name} is too large: '{text}'")))
}

/// Parses the command line (without the program name). Options are long
/// only, `--name VALUE` or `--name=VALUE`, each at most once.
///
/// # Errors
///
/// [`Failure::Usage`] for an unknown, repeated or malformed option, or a
/// missing required one.
pub fn parse_args(args: &[OsString]) -> Result<Command, Failure> {
    const VALUED: [&str; 5] = [
        "descriptor",
        "store",
        "listen",
        "quota",
        "insecure-test-clock",
    ];
    const FLAGS: [&str; 1] = ["log"];
    let mut values: Vec<(&'static str, Option<OsString>)> = Vec::new();
    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        let Some(text) = arg.to_str() else {
            return Err(usage("unexpected argument (not valid UTF-8)"));
        };
        match text {
            "-h" | "--help" => return Ok(Command::Help),
            "-V" | "--version" => return Ok(Command::Version),
            _ => {}
        }
        let Some(body) = text.strip_prefix("--") else {
            return Err(usage(format!("unexpected argument '{text}'")));
        };
        let (name, inline) = match body.split_once('=') {
            Some((name, value)) => (name, Some(OsString::from(value))),
            None => (body, None),
        };
        let (name, value) = if let Some(&n) = VALUED.iter().find(|n| **n == name) {
            let value = match inline {
                Some(v) => v,
                None => iter
                    .next()
                    .cloned()
                    .ok_or_else(|| usage(format!("--{n} needs a value")))?,
            };
            (n, Some(value))
        } else if let Some(&n) = FLAGS.iter().find(|n| **n == name) {
            if inline.is_some() {
                return Err(usage(format!("--{n} takes no value")));
            }
            (n, None)
        } else {
            return Err(usage(format!("unknown option --{name}")));
        };
        if values.iter().any(|(n, _)| *n == name) {
            return Err(usage(format!("--{name} given more than once")));
        }
        values.push((name, value));
    }
    let value = |name: &str| {
        values
            .iter()
            .find(|(n, _)| *n == name)
            .and_then(|(_, v)| v.as_deref())
    };
    let required =
        |name: &str| value(name).ok_or_else(|| usage(format!("missing required option --{name}")));
    let descriptor = PathBuf::from(required("descriptor")?);
    let store = PathBuf::from(required("store")?);
    let listen = match value("listen") {
        Some(v) => v
            .to_str()
            .ok_or_else(|| usage("--listen is not valid UTF-8"))?
            .to_owned(),
        None => DEFAULT_LISTEN.to_owned(),
    };
    let quota = match value("quota") {
        Some(v) => number("quota", v)?,
        None => DEFAULT_QUOTA,
    };
    let clock = match value("insecure-test-clock") {
        Some(v) => Clock::Fixed(number("insecure-test-clock", v)?),
        None => Clock::System,
    };
    Ok(Command::Serve(Args {
        descriptor,
        store,
        listen,
        options: Options {
            quota,
            log: values.iter().any(|(n, _)| *n == "log"),
            clock,
        },
    }))
}

/// Reads the descriptor file, at most [`MAX_DESCRIPTOR_LEN`] bytes.
fn read_descriptor(path: &Path) -> Result<Vec<u8>, Failure> {
    let shown = path.display();
    let file = std::fs::File::open(path)
        .map_err(|e| Failure::Start(format!("cannot read {shown}: {e}")))?;
    let mut bytes = Vec::new();
    file.take(MAX_DESCRIPTOR_LEN + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| Failure::Start(format!("cannot read {shown}: {e}")))?;
    if bytes.len() as u64 > MAX_DESCRIPTOR_LEN {
        return Err(Failure::Start(format!(
            "{shown} is over {MAX_DESCRIPTOR_LEN} bytes; not a descriptor"
        )));
    }
    Ok(bytes)
}

/// The start-up checks: the descriptor (decode, both signatures, the
/// profiles a 0.1 drop takes, the addresses; `HttpDrop::new`) and the
/// store, opened and swept once.
///
/// # Errors
///
/// [`Failure::Start`] with the reason.
pub fn prepare(
    descriptor: Vec<u8>,
    store_dir: &Path,
    options: &Options,
) -> Result<(HttpDrop, FolderStore), Failure> {
    let drop =
        HttpDrop::new(descriptor).map_err(|e| Failure::Start(format!("refusing to start: {e}")))?;
    let store = FolderStore::open_with_clock(store_dir, options.quota, options.clock)
        .map_err(|e| Failure::Start(e.0))?;
    store
        .sweep(options.clock.now())
        .map_err(|e| Failure::Start(format!("cannot sweep {}: {e}", store_dir.display())))?;
    Ok((drop, store))
}

/// Prints the owner fingerprint and the listen address to `out`, then
/// serves on `listener` until `stop` is set and one more connection
/// arrives. Runs the expiry sweep every [`SWEEP_INTERVAL`] seconds.
///
/// # Errors
///
/// [`Failure::Start`] if the fingerprint or the listen address cannot be
/// read.
pub fn run_server(
    drop: HttpDrop,
    store: FolderStore,
    listener: &TcpListener,
    options: &Options,
    out: &Log,
    stop: &Arc<AtomicBool>,
) -> Result<(), Failure> {
    let fingerprint = drop
        .descriptor()
        .fingerprint()
        .map_err(|e| Failure::Start(format!("cannot compute the fingerprint: {e}")))?;
    let addr = listener
        .local_addr()
        .map_err(|e| Failure::Start(format!("cannot read the listen address: {e}")))?;
    out.line(&format!("fingerprint {}", fingerprint.to_base32()));
    out.line(&format!("listening {addr}"));

    let sweeper = {
        let store = store.clone();
        let stop = Arc::clone(stop);
        let clock = options.clock;
        std::thread::Builder::new()
            .name("nightside-drop-sweep".into())
            .spawn(move || {
                while !stop.load(Ordering::Relaxed) {
                    for _ in 0..SWEEP_INTERVAL {
                        if stop.load(Ordering::Relaxed) {
                            return;
                        }
                        std::thread::sleep(Duration::from_secs(1));
                    }
                    // A failed sweep is retried at the next interval.
                    let _ = store.sweep(clock.now());
                }
            })
            .map_err(|e| Failure::Start(format!("cannot start the sweep thread: {e}")))?
    };
    let log = options.log.then(|| out.clone());
    let context = Arc::new(Context::new(drop, store, options.clock, log));
    server::serve(listener, &context, stop);
    stop.store(true, Ordering::Relaxed);
    let _ = sweeper.join();
    Ok(())
}

/// Runs the command line `args` (without the program name), printing to
/// `stdout` and `stderr`, and returns the exit code. Serves until the
/// process ends.
pub fn run(args: &[OsString], stdout: Box<dyn Write + Send>, stderr: &mut dyn Write) -> u8 {
    let out = Log::new(stdout);
    match start(args, &out, stderr) {
        Ok(()) => EXIT_SUCCESS,
        Err(failure) => {
            let (message, code) = match &failure {
                Failure::Usage(m) => (m, EXIT_USAGE),
                Failure::Start(m) => (m, EXIT_FAILURE),
            };
            let line: String = message
                .chars()
                .map(|c| if c.is_control() { '?' } else { c })
                .collect();
            let _ = writeln!(stderr, "nightside-drop: {line}");
            let _ = stderr.flush();
            code
        }
    }
}

fn start(args: &[OsString], out: &Log, stderr: &mut dyn Write) -> Result<(), Failure> {
    let args = match parse_args(args)? {
        Command::Help => {
            out.line(HELP.trim_end());
            return Ok(());
        }
        Command::Version => {
            out.line(&format!("nightside-drop {VERSION}"));
            return Ok(());
        }
        Command::Serve(args) => args,
    };
    if let Clock::Fixed(t) = args.options.clock {
        let _ = writeln!(
            stderr,
            "nightside-drop: warning: --insecure-test-clock is for tests only; every request is handled as if the time were {t}"
        );
    }
    let descriptor = read_descriptor(&args.descriptor)?;
    let (drop, store) = prepare(descriptor, &args.store, &args.options)?;
    let listener = TcpListener::bind(args.listen.as_str())
        .map_err(|e| Failure::Start(format!("cannot listen on {}: {e}", args.listen)))?;
    let stop = Arc::new(AtomicBool::new(false));
    run_server(drop, store, &listener, &args.options, out, &stop)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn os(args: &[&str]) -> Vec<OsString> {
        args.iter().map(OsString::from).collect()
    }

    #[test]
    fn parses() {
        let Ok(Command::Serve(a)) = parse_args(&os(&[
            "--descriptor",
            "d",
            "--store=s",
            "--log",
            "--quota",
            "10",
        ])) else {
            panic!("did not parse");
        };
        assert_eq!(a.descriptor, PathBuf::from("d"));
        assert_eq!(a.store, PathBuf::from("s"));
        assert_eq!(a.listen, DEFAULT_LISTEN);
        assert_eq!(
            a.options,
            Options {
                quota: 10,
                log: true,
                clock: Clock::System
            }
        );
        assert_eq!(parse_args(&os(&["--help"])), Ok(Command::Help));
        assert_eq!(parse_args(&os(&["-V"])), Ok(Command::Version));
        let Ok(Command::Serve(a)) = parse_args(&os(&[
            "--descriptor",
            "d",
            "--store",
            "s",
            "--insecure-test-clock",
            "1796637642",
        ])) else {
            panic!("did not parse");
        };
        assert_eq!(a.options.clock, Clock::Fixed(1_796_637_642));
        assert_eq!(a.options.quota, DEFAULT_QUOTA);
    }

    #[test]
    fn usage_errors() {
        for args in [
            &[][..],
            &["--store", "s"],
            &["--descriptor", "d"],
            &["--descriptor", "d", "--store", "s", "--quota", "1k"],
            &["--descriptor", "d", "--store", "s", "--log=yes"],
            &["--descriptor", "d", "--descriptor", "e", "--store", "s"],
            &["--descriptor", "d", "--store", "s", "--key", "k"],
            &["--descriptor", "d", "--store", "s", "extra"],
            &["--descriptor"],
        ] {
            assert!(
                matches!(parse_args(&os(args)), Err(Failure::Usage(_))),
                "{args:?}"
            );
        }
    }
}
