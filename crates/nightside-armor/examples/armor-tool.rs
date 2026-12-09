// SPDX-License-Identifier: Apache-2.0 OR MIT
//! A command line wrapper around this crate, for the conformance suite's
//! Rust adapter (conformance/adapters/rust.mjs) until the `nightside` CLI
//! reads and writes armor itself. Not a user tool.
//!
//! ```text
//! armor-tool armor ENVELOPE            the block, on stdout
//! armor-tool dearmor TEXT CAP          the envelope bytes, on stdout
//! armor-tool file FILE CAP             the envelope of a .nightside file
//! ```
//!
//! Exit 0 on success. Exit 1 when the input is refused, with one line on
//! stderr that starts with the failure class (`invalid`, `too-large`, or
//! `not-an-envelope` for `armor`). Exit 2 on a usage error.

use std::io::Write;
use std::process::ExitCode;

use nightside_armor::{ArmorError, armor, dearmor, read_nightside_file};

fn usage() -> ExitCode {
    eprintln!("usage: armor-tool armor ENVELOPE | dearmor TEXT CAP | file FILE CAP");
    ExitCode::from(2)
}

fn refused(e: ArmorError) -> ExitCode {
    let class = match e {
        ArmorError::Invalid => "invalid",
        ArmorError::TooLarge => "too-large",
    };
    eprintln!("{class}: {e}");
    ExitCode::from(1)
}

fn emit(bytes: &[u8]) -> ExitCode {
    let mut out = std::io::stdout().lock();
    if out.write_all(bytes).and_then(|()| out.flush()).is_err() {
        eprintln!("cannot write to stdout");
        return ExitCode::from(2);
    }
    ExitCode::SUCCESS
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let read = |path: &str| std::fs::read(path).map_err(|e| eprintln!("cannot read {path}: {e}"));
    let cap = |text: &str| {
        text.parse::<u64>()
            .map_err(|_| eprintln!("not a cap: {text}"))
    };
    match args.iter().map(String::as_str).collect::<Vec<_>>()[..] {
        ["armor", path] => {
            let Ok(bytes) = read(path) else {
                return ExitCode::from(2);
            };
            match armor(&bytes) {
                Ok(text) => emit(text.as_bytes()),
                Err(e) => {
                    eprintln!("not-an-envelope: {e}");
                    ExitCode::from(1)
                }
            }
        }
        [op @ ("dearmor" | "file"), path, c] => {
            let (Ok(bytes), Ok(c)) = (read(path), cap(c)) else {
                return ExitCode::from(2);
            };
            let result = if op == "dearmor" {
                dearmor(&bytes, c).map(std::borrow::Cow::Owned)
            } else {
                read_nightside_file(&bytes, c)
            };
            match result {
                Ok(envelope) => emit(&envelope),
                Err(e) => refused(e),
            }
        }
        _ => usage(),
    }
}
