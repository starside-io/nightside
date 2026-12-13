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
//! - `signal` (Unix): `SIGTERM` and `SIGINT` as a clean stop.
//! - `dns` (feature `dns`): the DNS carrier's name server
//!   (spec/carriers/dns.md, N4), started by `--dns-listen`.
//!
//! The drop holds the owner's signed descriptor and sealed envelopes. It
//! never holds a private key and has no option to load one.
//!
//! Errors go to standard error as one line, `nightside-drop: <message>`.
//! Exit codes: 0 success, 1 failure, 2 usage error.

// Denied, not forbidden: the `signal` module, and only it, allows it.
#![deny(unsafe_code)]
#![cfg_attr(
    not(test),
    deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)
)]

use std::ffi::{OsStr, OsString};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use nightside_carriers::http::HttpDrop;

#[cfg(feature = "dns")]
pub mod dns;
pub mod log;
pub mod server;
#[cfg(unix)]
mod signal;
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

/// The largest form bundle file read, in bytes.
const MAX_BUNDLE_LEN: u64 = 16 << 20;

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
         [--quota BYTES] [--log] [--no-script [--onion-location ADDR]]
         [--form-script FILE --form-wasm FILE
          [--form-reply-wasm FILE] [--form-discovery-wasm FILE]]
         [--no-uploads | --max-open-uploads COUNT] [--no-receipts]
         [--dns-listen ADDR:PORT [--dns-rate PER_SECOND]
          [--dns-burst COUNT] [--dns-open-per-source COUNT]]

Serve the owner's signed descriptor and take sealed envelopes for the
owner, over plain HTTP. Put a TLS reverse proxy or an onion service in
front: an http carrier address is https. The drop never holds a private
key.

At start the descriptor is decoded and both owner signatures verified; the
drop refuses to start if that fails, if it offers a profile a 0.1 drop does
not take (secret, report, hook, agent), or if an http or onion address is
not well formed. It then prints the owner fingerprint and the address it
listens on. SIGTERM or SIGINT stops it: it stops accepting, lets requests in
flight finish for up to 5 seconds, and exits 0.

Uploads (spec/carriers/http.md H23 to H29): a message larger than the
compact limit is sent in chunks of 1 MiB to {addr}/uploads and committed
with its manifest. Every hour, and at start, the drop removes expired
entries and the chunks of uploads that expired uncommitted or whose
message is gone.

Receipts and replies (spec/carriers/http.md H32 to H34): a message whose
header carries a 32-byte receipt id gets a receipt, which the sender reads
at GET {addr}/receipts/{token} (held, or acknowledged once the owner acks
it) and under which the owner may post one signed reply at POST
{addr}/replies/{receipt-id}. The drop keeps the receipt id, whether the
owner acknowledged, and the reply, until the message's expiry, and nothing
that ties them to the message once it is deleted.

Options:
  --descriptor FILE  The owner's signed descriptor
  --store DIR        The store directory, created (0700) if missing
  --listen ADDR:PORT Where to listen. Default: 127.0.0.1:8787
  --quota BYTES      Storage quota; over it, new messages, uploads and
                     chunks get 503 full. Every byte stored counts,
                     chunks of uploads not committed yet included.
                     Default: 1073741824 (1 GiB)
  --log              Print one line per request: the hour, the endpoint,
                     the status and the error code. Nothing else. Off by
                     default: no request is logged
  --no-script        Offer the no-script paths: the page at GET {addr}/paste
                     and POST {addr}/paste and {addr}/file, which take a
                     sealed message as an armor block or a .nightside file
                     from a plain HTML form. Off by default (404)
  --onion-location ADDR
                     With --no-script: send Onion-Location with ADDR, an
                     onion address of the descriptor, on the no-script pages
                     served through a clearnet https address
  --form-script FILE, --form-wasm FILE
                     Serve the form bundle (nightside-form.js and
                     nightside-form.wasm) at {addr}/nightside-form.js and
                     {addr}/nightside-form.wasm. Both or neither. Refuses to
                     start unless SHA-256 of the script is the descriptor's
                     form hash. Off by default (404)
  --form-reply-wasm FILE, --form-discovery-wasm FILE
                     With --form-script and --form-wasm: also serve the
                     modules the form script loads on demand,
                     nightside-form-reply.wasm (to open a reply) and
                     nightside-form-discovery.wasm (for key and name
                     addresses), at {addr}/ and the same name. Each on its
                     own; one not given is 404. Not checked against the
                     descriptor: the pinned script checks their SHA-256
  --no-uploads       Take no uploads: POST {addr}/uploads and every path
                     under {addr}/uploads/ answer 404. Uploads are
                     otherwise on when the descriptor's limits.message is
                     larger than its limits.compact. Reading messages by
                     head and chunk stays on either way
  --max-open-uploads COUNT
                     Hold at most COUNT uploads at once; a new upload over
                     it gets 503 full. An upload counts until it expires,
                     25 hours after its open hour at most, committed or
                     not. Default: no cap
  --no-receipts      Keep no receipts: file none at commit, and answer
                     GET {addr}/receipts/{token} and POST
                     {addr}/replies/{receipt-id} with 404, as a drop
                     before 0.4 does. Messages are taken either way
  --dns-listen ADDR:PORT
                     Also answer DNS on ADDR:PORT, UDP and TCP, as the
                     authoritative name server of every zone of the
                     descriptor's dns carriers (spec/carriers/dns.md),
                     committing the messages it receives into the same
                     store. Refuses to start if the descriptor lists no
                     dns carrier. ADDR is an IP address, such as
                     0.0.0.0:53. Only in a nightside-drop built with the
                     dns feature. Off by default
  --dns-rate PER_SECOND, --dns-burst COUNT
                     With --dns-listen: answer each source (an IPv4 /24 or
                     an IPv6 /56) at most PER_SECOND times a second over
                     UDP on average, in bursts of at most COUNT. Over it,
                     a query is not processed, and of two in turn the
                     first gets a truncated answer (TC, no record) and the
                     second nothing (spec/carriers/dns.md N12). 0 turns
                     the limit off. Default: 50 and 200
  --dns-open-per-source COUNT
                     With --dns-listen: let each source hold at most COUNT
                     unfinished messages per zone; a first frame over it
                     gets busy. 0 turns the limit off. Default: 8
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
    /// Whether to take uploads when the descriptor allows them
    /// (`--no-uploads` turns this off).
    pub uploads: bool,
    /// `--max-open-uploads`: the most uploads held at once, if capped.
    pub max_open_uploads: Option<u32>,
    /// Whether to offer receipts and replies (`--no-receipts` turns this
    /// off).
    pub receipts: bool,
    /// `--dns-listen`: where the DNS carrier's name server listens, UDP
    /// and TCP, if it is on. Only set with the `dns` feature.
    pub dns_listen: Option<SocketAddr>,
    /// `--dns-rate`: the name server's answers per second per source key
    /// over UDP (spec/carriers/dns.md N12, rule 3); 0 is no limit.
    pub dns_rate: u32,
    /// `--dns-burst`: the burst of that rate; 0 is no limit.
    pub dns_burst: u32,
    /// `--dns-open-per-source`: the open assemblies per source key per
    /// zone (N12, rule 4); 0 is no limit.
    pub dns_open_per_source: u32,
}

/// The default of `--dns-rate` (spec/carriers/dns.md N12, decision 21).
pub const DEFAULT_DNS_RATE: u32 = 50;
/// The default of `--dns-burst` (N12, decision 21).
pub const DEFAULT_DNS_BURST: u32 = 200;
/// The default of `--dns-open-per-source` (N12, decision 21).
pub const DEFAULT_DNS_OPEN_PER_SOURCE: u32 = 8;

impl Default for Options {
    fn default() -> Self {
        Self {
            quota: DEFAULT_QUOTA,
            log: false,
            clock: Clock::System,
            uploads: true,
            max_open_uploads: None,
            receipts: true,
            dns_listen: None,
            dns_rate: DEFAULT_DNS_RATE,
            dns_burst: DEFAULT_DNS_BURST,
            dns_open_per_source: DEFAULT_DNS_OPEN_PER_SOURCE,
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

/// The no-script paths and the form bundle (spec/carriers/http.md H17 to
/// H21), all off by default.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Pages {
    /// `--no-script`.
    pub no_script: bool,
    /// `--onion-location`.
    pub onion_location: Option<String>,
    /// `--form-script` and `--form-wasm`, both or neither.
    pub form_bundle: Option<(PathBuf, PathBuf)>,
    /// `--form-reply-wasm`, only with the bundle.
    pub form_reply_wasm: Option<PathBuf>,
    /// `--form-discovery-wasm`, only with the bundle.
    pub form_discovery_wasm: Option<PathBuf>,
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
    /// The no-script paths and the form bundle.
    pub pages: Pages,
}

/// What the command line asks for.
#[derive(Debug, PartialEq, Eq)]
pub enum Command {
    /// Print the help.
    Help,
    /// Print the version.
    Version,
    /// Run the server.
    Serve(Box<Args>),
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
    const VALUED: [&str; 15] = [
        "form-reply-wasm",
        "form-discovery-wasm",
        "descriptor",
        "store",
        "listen",
        "quota",
        "insecure-test-clock",
        "onion-location",
        "form-script",
        "form-wasm",
        "max-open-uploads",
        "dns-listen",
        "dns-rate",
        "dns-burst",
        "dns-open-per-source",
    ];
    const FLAGS: [&str; 4] = ["log", "no-script", "no-uploads", "no-receipts"];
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
    let uploads = !values.iter().any(|(n, _)| *n == "no-uploads");
    let max_open_uploads = match value("max-open-uploads") {
        Some(_) if !uploads => {
            return Err(usage(
                "--max-open-uploads and --no-uploads exclude each other",
            ));
        }
        Some(v) => Some(
            u32::try_from(number("max-open-uploads", v)?)
                .map_err(|_| usage("--max-open-uploads is at most 4294967295"))?,
        ),
        None => None,
    };
    let dns_listen = value("dns-listen").map(dns_listen).transpose()?;
    let dns_limit = |name: &str, default: u32| match value(name) {
        Some(_) if dns_listen.is_none() => Err(usage(format!("--{name} needs --dns-listen"))),
        Some(v) => u32::try_from(number(name, v)?)
            .map_err(|_| usage(format!("--{name} is at most 4294967295"))),
        None => Ok(default),
    };
    let dns_rate = dns_limit("dns-rate", DEFAULT_DNS_RATE)?;
    let dns_burst = dns_limit("dns-burst", DEFAULT_DNS_BURST)?;
    let dns_open_per_source = dns_limit("dns-open-per-source", DEFAULT_DNS_OPEN_PER_SOURCE)?;
    let no_script = values.iter().any(|(n, _)| *n == "no-script");
    let onion_location = match value("onion-location") {
        Some(v) if no_script => Some(
            v.to_str()
                .ok_or_else(|| usage("--onion-location is not valid UTF-8"))?
                .to_owned(),
        ),
        Some(_) => return Err(usage("--onion-location needs --no-script")),
        None => None,
    };
    let form_bundle = match (value("form-script"), value("form-wasm")) {
        (Some(script), Some(wasm)) => Some((PathBuf::from(script), PathBuf::from(wasm))),
        (None, None) => None,
        _ => return Err(usage("--form-script and --form-wasm go together")),
    };
    let module = |name: &str| match value(name) {
        Some(_) if form_bundle.is_none() => Err(usage(format!(
            "--{name} needs --form-script and --form-wasm"
        ))),
        v => Ok(v.map(PathBuf::from)),
    };
    let form_reply_wasm = module("form-reply-wasm")?;
    let form_discovery_wasm = module("form-discovery-wasm")?;
    Ok(Command::Serve(Box::new(Args {
        descriptor,
        store,
        listen,
        options: Options {
            quota,
            log: values.iter().any(|(n, _)| *n == "log"),
            clock,
            uploads,
            max_open_uploads,
            receipts: !values.iter().any(|(n, _)| *n == "no-receipts"),
            dns_listen,
            dns_rate,
            dns_burst,
            dns_open_per_source,
        },
        pages: Pages {
            no_script,
            onion_location,
            form_bundle,
            form_reply_wasm,
            form_discovery_wasm,
        },
    })))
}

/// The value of `--dns-listen`: an IP address and a port.
#[cfg(feature = "dns")]
fn dns_listen(value: &OsStr) -> Result<SocketAddr, Failure> {
    let text = value
        .to_str()
        .ok_or_else(|| usage("--dns-listen is not valid UTF-8"))?;
    text.parse().map_err(|_| {
        usage(format!(
            "--dns-listen must be an IP address and a port, such as 0.0.0.0:53, got '{text}'"
        ))
    })
}

/// `--dns-listen` in a build without the `dns` feature: refused.
#[cfg(not(feature = "dns"))]
fn dns_listen(_: &OsStr) -> Result<SocketAddr, Failure> {
    Err(usage(
        "--dns-listen needs a nightside-drop built with the dns feature",
    ))
}

/// Reads a file of at most `max` bytes; `what` names it in the error.
fn read_capped(path: &Path, max: u64, what: &str) -> Result<Vec<u8>, Failure> {
    let shown = path.display();
    let file = std::fs::File::open(path)
        .map_err(|e| Failure::Start(format!("cannot read {shown}: {e}")))?;
    let mut bytes = Vec::new();
    file.take(max + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| Failure::Start(format!("cannot read {shown}: {e}")))?;
    if bytes.len() as u64 > max {
        return Err(Failure::Start(format!(
            "{shown} is over {max} bytes; not {what}"
        )));
    }
    Ok(bytes)
}

/// Reads the descriptor file, at most [`MAX_DESCRIPTOR_LEN`] bytes.
fn read_descriptor(path: &Path) -> Result<Vec<u8>, Failure> {
    read_capped(path, MAX_DESCRIPTOR_LEN, "a descriptor")
}

/// Turns on what `pages` asks for: the no-script paths, `Onion-Location`
/// and the form bundle, whose script must be the one the descriptor pins.
///
/// # Errors
///
/// [`Failure::Start`] if a bundle file cannot be read, or the handler
/// refuses an option.
pub fn configure(drop: &mut HttpDrop, pages: &Pages) -> Result<(), Failure> {
    drop.set_no_script(pages.no_script);
    drop.set_onion_location(pages.onion_location.as_deref())
        .map_err(|e| Failure::Start(format!("refusing to start: --onion-location: {e}")))?;
    if let Some((script, wasm)) = &pages.form_bundle {
        let script = read_capped(script, MAX_BUNDLE_LEN, "a form script")?;
        let wasm = read_capped(wasm, MAX_BUNDLE_LEN, "a form module")?;
        drop.set_form_bundle(script, wasm)
            .map_err(|e| Failure::Start(format!("refusing to start: --form-script: {e}")))?;
        let module = |path: &Option<PathBuf>| {
            path.as_deref()
                .map(|p| read_capped(p, MAX_BUNDLE_LEN, "a form module"))
                .transpose()
        };
        drop.set_form_modules(
            module(&pages.form_reply_wasm)?,
            module(&pages.form_discovery_wasm)?,
        )
        .map_err(|e| Failure::Start(format!("refusing to start: {e}")))?;
    }
    Ok(())
}

/// The start-up checks: the descriptor (decode, both signatures, the
/// profiles a 0.1 drop takes, the addresses; `HttpDrop::new`) with the
/// upload options, and the store, opened and swept once: expired entries,
/// then dead chunks (H29).
///
/// # Errors
///
/// [`Failure::Start`] with the reason.
pub fn prepare(
    descriptor: Vec<u8>,
    store_dir: &Path,
    options: &Options,
) -> Result<(HttpDrop, FolderStore), Failure> {
    let mut drop =
        HttpDrop::new(descriptor).map_err(|e| Failure::Start(format!("refusing to start: {e}")))?;
    drop.set_uploads(options.uploads);
    drop.set_max_open_uploads(options.max_open_uploads);
    drop.set_receipts(options.receipts);
    let store = FolderStore::open_with_clock(store_dir, options.quota, options.clock)
        .map_err(|e| Failure::Start(e.0))?;
    sweep(&store, options.clock.now())
        .map_err(|e| Failure::Start(format!("cannot sweep {}: {e}", store_dir.display())))?;
    Ok((drop, store))
}

/// One sweep: the chunks no upload or message holds any more (H29), then
/// the store's expired entries and the upload directories left empty.
/// Returns how many entries it removed.
///
/// # Errors
///
/// A store directory cannot be read.
pub fn sweep(store: &FolderStore, now: u64) -> std::io::Result<u64> {
    let dead = nightside_carriers::http::sweep_sync(&mut store.clone(), now).removed;
    let expired = store.sweep(now)?;
    Ok(expired as u64 + dead)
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
                    let _ = sweep(&store, clock.now());
                }
            })
            .map_err(|e| Failure::Start(format!("cannot start the sweep thread: {e}")))?
    };
    let log = options.log.then(|| out.clone());
    let context = Arc::new(Context::new(drop, store, options.clock, log));
    // The DNS carrier's name server (spec/carriers/dns.md, N4), on the
    // same context: the same descriptor, handler and store.
    #[cfg(feature = "dns")]
    let dns = match options.dns_listen {
        Some(addr) => match dns::spawn(addr, &context, dns_limits(options), out, stop) {
            Ok(threads) => threads,
            Err(failure) => {
                stop.store(true, Ordering::Relaxed);
                let _ = sweeper.join();
                return Err(failure);
            }
        },
        None => Vec::new(),
    };
    server::serve(listener, &context, stop);
    stop.store(true, Ordering::Relaxed);
    let _ = sweeper.join();
    #[cfg(feature = "dns")]
    for thread in dns {
        let _ = thread.join();
    }
    Ok(())
}

/// The limits of the DNS name server (spec/carriers/dns.md N12) from
/// `--dns-rate`, `--dns-burst` and `--dns-open-per-source`.
#[cfg(feature = "dns")]
fn dns_limits(options: &Options) -> nightside_carriers::dns::Limits {
    nightside_carriers::dns::Limits {
        rate: options.dns_rate,
        burst: options.dns_burst,
        open: usize::try_from(options.dns_open_per_source).unwrap_or(usize::MAX),
    }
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
        Command::Serve(args) => *args,
    };
    if let Clock::Fixed(t) = args.options.clock {
        let _ = writeln!(
            stderr,
            "nightside-drop: warning: --insecure-test-clock is for tests only; every request is handled as if the time were {t}"
        );
    }
    let descriptor = read_descriptor(&args.descriptor)?;
    let (mut drop, store) = prepare(descriptor, &args.store, &args.options)?;
    configure(&mut drop, &args.pages)?;
    // Before any thread starts, so that every thread inherits the mask.
    #[cfg(unix)]
    let signals = signal::Signals::block();
    let listener = TcpListener::bind(args.listen.as_str())
        .map_err(|e| Failure::Start(format!("cannot listen on {}: {e}", args.listen)))?;
    let stop = Arc::new(AtomicBool::new(false));
    #[cfg(unix)]
    if let Some(signals) = signals {
        let stop = Arc::clone(&stop);
        let wake = listener
            .local_addr()
            .map_err(|e| Failure::Start(format!("cannot read the listen address: {e}")))?;
        let out = out.clone();
        std::thread::Builder::new()
            .name("nightside-drop-signal".into())
            .spawn(move || {
                signals.wait();
                out.line("stopping");
                stop.store(true, Ordering::Relaxed);
                if !wake_accept(wake) {
                    // The accept loop cannot be woken: end now.
                    std::process::exit(i32::from(EXIT_SUCCESS));
                }
            })
            .map_err(|e| Failure::Start(format!("cannot start the signal thread: {e}")))?;
    }
    run_server(drop, store, &listener, &args.options, out, &stop)
}

/// Connects once to the listener at `addr`, so that its accept loop sees
/// the stop flag. An unspecified address (`0.0.0.0`, `::`) is reached
/// through loopback.
fn wake_accept(mut addr: SocketAddr) -> bool {
    if addr.ip().is_unspecified() {
        addr.set_ip(match addr {
            SocketAddr::V4(_) => std::net::Ipv4Addr::LOCALHOST.into(),
            SocketAddr::V6(_) => std::net::Ipv6Addr::LOCALHOST.into(),
        });
    }
    TcpStream::connect_timeout(&addr, Duration::from_secs(2)).is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn os(args: &[&str]) -> Vec<OsString> {
        args.iter().map(OsString::from).collect()
    }

    #[test]
    fn dns_listen_needs_the_dns_feature() {
        let parsed = parse_args(&os(&[
            "--descriptor",
            "d",
            "--store",
            "s",
            "--dns-listen",
            "127.0.0.1:5353",
        ]));
        #[cfg(feature = "dns")]
        {
            let Ok(Command::Serve(a)) = parsed else {
                panic!("did not parse");
            };
            assert_eq!(
                a.options.dns_listen,
                Some(SocketAddr::from(([127, 0, 0, 1], 5353)))
            );
            let bad = parse_args(&os(&[
                "--descriptor",
                "d",
                "--store",
                "s",
                "--dns-listen",
                "localhost:53",
            ]));
            assert!(matches!(bad, Err(Failure::Usage(_))));
            // The limits of N12: numbers, 0 included, and only with
            // --dns-listen.
            let Ok(Command::Serve(a)) = parse_args(&os(&[
                "--descriptor",
                "d",
                "--store",
                "s",
                "--dns-listen",
                "127.0.0.1:5353",
                "--dns-rate",
                "0",
                "--dns-burst=10",
                "--dns-open-per-source",
                "3",
            ])) else {
                panic!("did not parse");
            };
            assert_eq!(
                (
                    a.options.dns_rate,
                    a.options.dns_burst,
                    a.options.dns_open_per_source
                ),
                (0, 10, 3)
            );
            for bad in [
                ["--dns-rate", "-1"],
                ["--dns-burst", "4294967296"],
                ["--dns-open-per-source", "many"],
            ] {
                let mut args = vec!["--descriptor", "d", "--store", "s"];
                args.extend(["--dns-listen", "127.0.0.1:5353"]);
                args.extend(bad);
                assert!(matches!(parse_args(&os(&args)), Err(Failure::Usage(_))));
            }
        }
        let alone = parse_args(&os(&[
            "--descriptor",
            "d",
            "--store",
            "s",
            "--dns-open-per-source",
            "3",
        ]));
        let Err(Failure::Usage(text)) = alone else {
            panic!("{alone:?}");
        };
        assert!(text.contains("needs --dns-listen"), "{text}");
        #[cfg(not(feature = "dns"))]
        assert!(matches!(parsed, Err(Failure::Usage(_))));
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
                clock: Clock::System,
                uploads: true,
                max_open_uploads: None,
                receipts: true,
                dns_listen: None,
                dns_rate: 50,
                dns_burst: 200,
                dns_open_per_source: 8,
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
        assert_eq!(a.pages, Pages::default());
        let Ok(Command::Serve(a)) = parse_args(&os(&[
            "--descriptor",
            "d",
            "--store",
            "s",
            "--max-open-uploads",
            "100",
        ])) else {
            panic!("did not parse");
        };
        assert_eq!(
            (a.options.uploads, a.options.max_open_uploads),
            (true, Some(100))
        );
        let Ok(Command::Serve(a)) =
            parse_args(&os(&["--descriptor", "d", "--store", "s", "--no-uploads"]))
        else {
            panic!("did not parse");
        };
        assert_eq!(
            (a.options.uploads, a.options.max_open_uploads),
            (false, None)
        );
        assert!(a.options.receipts);
        let Ok(Command::Serve(a)) =
            parse_args(&os(&["--descriptor", "d", "--store", "s", "--no-receipts"]))
        else {
            panic!("did not parse");
        };
        assert!(!a.options.receipts);
        assert!(a.options.uploads);
        let Ok(Command::Serve(a)) = parse_args(&os(&[
            "--descriptor",
            "d",
            "--store",
            "s",
            "--no-script",
            "--onion-location",
            "http://x.onion/v1",
            "--form-script=f.js",
            "--form-wasm",
            "f.wasm",
        ])) else {
            panic!("did not parse");
        };
        assert_eq!(
            a.pages,
            Pages {
                no_script: true,
                onion_location: Some("http://x.onion/v1".into()),
                form_bundle: Some((PathBuf::from("f.js"), PathBuf::from("f.wasm"))),
                form_reply_wasm: None,
                form_discovery_wasm: None,
            }
        );
        let Ok(Command::Serve(a)) = parse_args(&os(&[
            "--descriptor",
            "d",
            "--store",
            "s",
            "--form-script=f.js",
            "--form-wasm=f.wasm",
            "--form-discovery-wasm",
            "d.wasm",
        ])) else {
            panic!("did not parse");
        };
        assert_eq!(
            (a.pages.form_reply_wasm, a.pages.form_discovery_wasm),
            (None, Some(PathBuf::from("d.wasm")))
        );
    }

    #[test]
    fn usage_errors() {
        for args in [
            &[][..],
            &["--store", "s"],
            &["--descriptor", "d"],
            &["--descriptor", "d", "--store", "s", "--quota", "1k"],
            &[
                "--descriptor",
                "d",
                "--store",
                "s",
                "--form-reply-wasm",
                "r.wasm",
            ],
            &[
                "--descriptor",
                "d",
                "--store",
                "s",
                "--form-script",
                "f.js",
                "--form-discovery-wasm",
                "d.wasm",
            ],
            &["--descriptor", "d", "--store", "s", "--log=yes"],
            &["--descriptor", "d", "--descriptor", "e", "--store", "s"],
            &["--descriptor", "d", "--store", "s", "--key", "k"],
            &["--descriptor", "d", "--store", "s", "extra"],
            &["--descriptor"],
            &["--descriptor", "d", "--store", "s", "--no-script=yes"],
            &["--descriptor", "d", "--store", "s", "--no-receipts=yes"],
            &[
                "--descriptor",
                "d",
                "--store",
                "s",
                "--no-receipts",
                "--no-receipts",
            ],
            &["--descriptor", "d", "--store", "s", "--onion-location", "x"],
            &["--descriptor", "d", "--store", "s", "--form-script", "f"],
            &["--descriptor", "d", "--store", "s", "--form-wasm", "f"],
            &["--descriptor", "d", "--store", "s", "--no-uploads=yes"],
            &[
                "--descriptor",
                "d",
                "--store",
                "s",
                "--max-open-uploads",
                "-1",
            ],
            &[
                "--descriptor",
                "d",
                "--store",
                "s",
                "--max-open-uploads",
                "4294967296",
            ],
            &[
                "--descriptor",
                "d",
                "--store",
                "s",
                "--no-uploads",
                "--max-open-uploads",
                "1",
            ],
            &[
                "--descriptor",
                "d",
                "--store",
                "s",
                "--no-script",
                "--no-script",
            ],
        ] {
            assert!(
                matches!(parse_args(&os(args)), Err(Failure::Usage(_))),
                "{args:?}"
            );
        }
    }
}
