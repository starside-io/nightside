// SPDX-License-Identifier: Apache-2.0 OR MIT
//! The `nightside` command line, as a library so it can be unit tested.
//!
//! The binary works on local files only: no network and no carriers. It is
//! a thin shell over `nightside-core`, which does every cryptographic step
//! and all CBOR encoding and decoding. This crate adds file and terminal
//! I/O, OS entropy (through `getrandom`), argument parsing, the key file
//! ([`keyfile`]) and the diagnostic notation printer ([`diag`]).
//!
//! Commands: `init`, `descriptor`, `seal`, `open`, `inspect` and
//! `fingerprint`. See [`HELP`] and the crate README.
//!
//! Errors go to standard error as one line, `nightside: <message>`. Exit
//! codes: 0 success, 1 failure, 2 usage error.

#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::ffi::OsString;
use std::io::{Read, Write};

pub mod args;
mod cmd_descriptor;
mod cmd_fingerprint;
mod cmd_init;
mod cmd_inspect;
mod cmd_open;
mod cmd_seal;
pub mod diag;
mod entropy;
pub mod error;
mod files;
pub mod keyfile;

pub use error::{CliError, EXIT_FAILURE, EXIT_SUCCESS, EXIT_USAGE};

/// The crate version, printed by `--version`.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// The top-level help text.
pub const HELP: &str = "\
nightside: seal and open Nightside messages in local files

Usage: nightside <command> [options]

Commands:
  init         Create a key file with owner keys and one device key
  descriptor   Build and sign a descriptor from the key file
  seal         Seal a message and files to a descriptor
  open         Open an envelope with the key file and write its parts
  inspect      Print a descriptor, envelope, header, manifest or key file
  fingerprint  Print the owner fingerprint of a descriptor or key file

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
        "inspect" => cmd_inspect::run(rest, io),
        "fingerprint" => cmd_fingerprint::run(rest, io),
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
            "inspect",
            "fingerprint",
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
            "inspect",
            "fingerprint",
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
