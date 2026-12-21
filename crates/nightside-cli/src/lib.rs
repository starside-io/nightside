// SPDX-License-Identifier: Apache-2.0 OR MIT
//! The `nightside` command line, as a library so it can be unit tested.
//!
//! The binary is a thin shell over `nightside-core`, which does every
//! cryptographic step and all CBOR encoding and decoding, and over
//! `nightside-carriers`, which builds every HTTP carrier request and checks
//! every response. This crate adds file and terminal I/O, OS entropy
//! (through `getrandom`), argument parsing, the key file ([`keyfile`]), the
//! diagnostic notation printer ([`diag`]) and, for the commands that reach
//! a drop (`send`, `inbox`, `receipt`, `reply`), an HTTP client that moves
//! bytes (ureq with rustls, `https` only, or through a Tor the user runs
//! over a hand-written SOCKS5 client), `nightside-discovery` for key and
//! name addresses (the DNS record looked up with DNS over HTTPS over that
//! same client), and `nightside-armor` for the armor text form of an
//! envelope.
//!
//! Commands: `init`, `descriptor`, `seal`, `open`, `send`, `inbox`,
//! `receipt`, `reply`, `inspect`, `fingerprint` and `qr`. See [`HELP`] and
//! the crate README.
//!
//! The 0.5 carriers each have a module of their own: `carrier_file`
//! (spec/carriers/file.md, hooks in `seal`, `open` and descriptor files),
//! `cmd_qr` (spec/carriers/qr.md, the `qr` command), `carrier_dns`
//! (spec/carriers/dns.md, `send --via dns`) and `carrier_folder`
//! (spec/carriers/folder.md, `send --folder` and `inbox --folder`).
//!
//! Errors go to standard error as one line, `nightside: <message>`. Exit
//! codes: 0 success, 1 failure, 2 usage error.

#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::ffi::OsString;
use std::io::{Read, Write};

pub mod args;
mod carrier_dns;
mod carrier_file;
mod carrier_folder;
mod cmd_descriptor;
mod cmd_fingerprint;
mod cmd_inbox;
mod cmd_init;
mod cmd_inspect;
mod cmd_open;
mod cmd_qr;
mod cmd_receipt;
mod cmd_reply;
mod cmd_seal;
mod cmd_send;
pub mod diag;
mod doh;
mod doh_h2;
mod entropy;
mod envfile;
pub mod error;
mod files;
pub mod keyfile;
#[doc(hidden)]
pub mod mem;
mod net;
mod progress;
mod remote;
mod replyfile;
mod socks;
mod state;
mod upload;

pub use error::{CliError, EXIT_FAILURE, EXIT_SUCCESS, EXIT_USAGE};

/// The crate version, printed by `--version`.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// The top-level help text.
pub const HELP: &str = "\
nightside: seal, send, receive and open Nightside messages

Usage: nightside <command> [options]

Commands:
  init         Create a key file with owner keys and one device key
  descriptor   Build and sign a descriptor from the key file
  seal         Seal a message and files to a descriptor
  open         Open an envelope with the key file and write its parts
  send         Seal a message and send it to a drop, or write it to a folder
  inbox        List, fetch, open and acknowledge messages at a drop or a folder
  receipt      Ask a drop about a message sent with a receipt; read the reply
  reply        Answer a fetched message, as the owner
  inspect      Print a descriptor, envelope, header, manifest or key file
  fingerprint  Print the owner fingerprint of a descriptor or key file
  qr           Show a sealed message or descriptor as QR codes; read them

Options:
  -h, --help     Print this help
  -V, --version  Print the version

Run 'nightside <command> --help' for the options of one command.
";

/// Standard input, output and error for one run.
pub struct Io<'a> {
    /// Standard input, read where a file argument is `-`.
    pub stdin: &'a mut dyn Read,
    /// Standard output.
    pub stdout: &'a mut dyn Write,
    /// Standard error.
    pub stderr: &'a mut dyn Write,
}

/// Runs the command line `args` (without the program name) and returns the
/// exit code.
pub fn run(args: &[OsString], io: &mut Io<'_>) -> u8 {
    match dispatch(args, io) {
        Ok(()) => match io.stdout.flush() {
            Ok(()) => EXIT_SUCCESS,
            Err(e) => report(io, &CliError::failure(format!("cannot write output: {e}"))),
        },
        Err(err) => {
            // Output already written stays; flush it before the error.
            let _ = io.stdout.flush();
            report(io, &err)
        }
    }
}

fn report(io: &mut Io<'_>, err: &CliError) -> u8 {
    let _ = writeln!(io.stderr, "nightside: {}", one_line(err.message()));
    let _ = io.stderr.flush();
    err.exit_code()
}

/// Replaces control characters, so an error is always one line even when
/// it quotes a path or other user input.
fn one_line(message: &str) -> String {
    message
        .chars()
        .map(|c| if c.is_control() { '?' } else { c })
        .collect()
}

fn dispatch(args: &[OsString], io: &mut Io<'_>) -> Result<(), CliError> {
    let Some((command, rest)) = args.split_first() else {
        return Err(CliError::usage("no command given (see 'nightside --help')"));
    };
    let Some(command) = command.to_str() else {
        return Err(CliError::usage("command is not valid UTF-8"));
    };
    match command {
        "-h" | "--help" | "help" => write_out(io, HELP.as_bytes()),
        "-V" | "--version" => write_out(io, format!("nightside {VERSION}\n").as_bytes()),
        "init" => cmd_init::run(rest, io),
        "descriptor" => cmd_descriptor::run(rest, io),
        "seal" => cmd_seal::run(rest, io),
        "open" => cmd_open::run(rest, io),
        "send" => cmd_send::run(rest, io),
        "inbox" => cmd_inbox::run(rest, io),
        "receipt" => cmd_receipt::run(rest, io),
        "reply" => cmd_reply::run(rest, io),
        "inspect" => cmd_inspect::run(rest, io),
        "fingerprint" => cmd_fingerprint::run(rest, io),
        "qr" => cmd_qr::run(rest, io),
        other => Err(CliError::usage(format!(
            "unknown command '{other}' (see 'nightside --help')"
        ))),
    }
}

/// Writes `bytes` to standard output.
pub(crate) fn write_out(io: &mut Io<'_>, bytes: &[u8]) -> Result<(), CliError> {
    io.stdout
        .write_all(bytes)
        .map_err(|e| CliError::failure(format!("cannot write output: {e}")))
}

/// Writes one line to standard error.
pub(crate) fn note(io: &mut Io<'_>, line: &str) -> Result<(), CliError> {
    writeln!(io.stderr, "nightside: {}", one_line(line))
        .map_err(|e| CliError::failure(format!("cannot write to standard error: {e}")))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run_args(args: &[&str]) -> (u8, String, String) {
        let args: Vec<OsString> = args.iter().map(OsString::from).collect();
        let mut stdin: &[u8] = &[];
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let code = run(
            &args,
            &mut Io {
                stdin: &mut stdin,
                stdout: &mut stdout,
                stderr: &mut stderr,
            },
        );
        (
            code,
            String::from_utf8_lossy(&stdout).into_owned(),
            String::from_utf8_lossy(&stderr).into_owned(),
        )
    }

    #[test]
    fn help_and_version() {
        let (code, out, err) = run_args(&["--help"]);
        assert_eq!((code, err.as_str()), (0, ""));
        for cmd in [
            "init",
            "descriptor",
            "seal",
            "open",
            "send",
            "inbox",
            "receipt",
            "reply",
            "inspect",
            "fingerprint",
            "qr",
        ] {
            assert!(
                out.contains(&format!("  {cmd} ")),
                "{cmd} missing from help"
            );
        }
        let (code, out, _) = run_args(&["--version"]);
        assert_eq!(code, 0);
        assert_eq!(out, format!("nightside {VERSION}\n"));
    }

    #[test]
    fn usage_errors_exit_2() {
        for args in [
            &[][..],
            &["frobnicate"],
            &["seal"],
            &["seal", "--bogus"],
            &["open"],
            &["inspect"],
            &["inspect", "a", "b"],
            &["inspect", "x", "--as", "nothing"],
            &["fingerprint"],
            &["descriptor"],
            &["init", "--dir"],
            &["send"],
            &["send", "--to"],
            &["send", "--to", "http://127.0.0.1:1/v1"],
            &["send", "--to", "https://drop.example.com/v1/"],
            &["send", "--to", "d.cbor", "--out", "-"],
            &[
                "send",
                "--to",
                "https://drop.example.com/v1",
                "--insecure-plain-http-loopback",
            ],
            &["send", "--to", "d.cbor", "extra"],
            &[
                "send",
                "--to",
                "d.cbor",
                "--tor-proxy",
                "socks5://127.0.0.1:9050",
            ],
            &[
                "send",
                "--to",
                "d.cbor",
                "--tor-proxy",
                "socks5h://10.0.0.1:9050",
            ],
            &[
                "send",
                "--to",
                "d.cbor",
                "--tor-proxy",
                "socks5h://127.0.0.1",
            ],
            &["send", "--to", "d.cbor", "--via", "i2p"],
            &["send", "--to", "d.cbor", "--dns-server", "127.0.0.1:53"],
            &["send", "--to", "d.cbor", "--via", "onion"],
            &[
                "send",
                "--to",
                "http://exampleabcxyz.onion/v1",
                "--via",
                "http",
            ],
            &[
                "send",
                "--to",
                "https://127.0.0.1:1/v1",
                "--tor-proxy",
                "socks5h://127.0.0.1:9050",
                "--insecure-plain-http-loopback",
            ],
            &["inbox", "--at", "d.cbor", "--list", "--via", "onion"],
            &["send", "--to", "tips@example.com"],
            &["send", "--to", "ns1:x@drop.example.com"],
            &[
                "send",
                "--to",
                "tips@example.com",
                "--doh",
                "http://127.0.0.1:1/dns-query",
            ],
            &["send", "--to", "d.cbor", "--receipt"],
            &["receipt"],
            &["receipt", "--at", "-"],
            &["reply"],
            &["reply", "--at", "d.cbor", "--to-message", "m"],
            &["descriptor", "--print-dns", "d.cbor", "--key", "k"],
            &["inbox"],
            &["inbox", "--at", "d.cbor"],
            &["inbox", "--at", "d.cbor", "--list", "--out-dir", "x"],
            &["inbox", "--at", "d.cbor", "--list", "--no-ack"],
            &[
                "inbox",
                "--at",
                "d.cbor",
                "--out-dir",
                "x",
                "--no-ack",
                "--ack-failed",
            ],
            &[
                "inbox",
                "--at",
                "https://drop.example.com",
                "--list",
                "--insecure-plain-http-loopback",
            ],
        ] {
            let (code, _, err) = run_args(args);
            assert_eq!(code, EXIT_USAGE, "{args:?}: {err}");
            assert!(err.starts_with("nightside: "), "{err}");
            assert_eq!(err.lines().count(), 1, "{err}");
        }
    }

    #[test]
    fn command_help_exits_0() {
        for cmd in [
            "init",
            "descriptor",
            "seal",
            "open",
            "send",
            "inbox",
            "receipt",
            "reply",
            "inspect",
            "fingerprint",
            "qr",
        ] {
            let (code, out, err) = run_args(&[cmd, "--help"]);
            assert_eq!((code, err.as_str()), (0, ""), "{cmd}");
            assert!(out.starts_with(&format!("Usage: nightside {cmd}")), "{out}");
        }
    }

    #[test]
    fn one_line_replaces_controls() {
        assert_eq!(one_line("a\nb\tc"), "a?b?c");
    }
}
