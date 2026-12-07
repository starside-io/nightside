// SPDX-License-Identifier: Apache-2.0 OR MIT
//! The nightside binary: parses the command line, runs one command, and
//! exits with its code. Everything else lives in the `nightside_cli`
//! library.

#![forbid(unsafe_code)]

use std::io;
use std::process::ExitCode;

fn main() -> ExitCode {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    let mut stdin = io::stdin().lock();
    let mut stdout = io::stdout().lock();
    let mut stderr = io::stderr().lock();
    let code = nightside_cli::run(
        &args,
        &mut nightside_cli::Io {
            stdin: &mut stdin,
            stdout: &mut stdout,
            stderr: &mut stderr,
        },
    );
    ExitCode::from(code)
}
