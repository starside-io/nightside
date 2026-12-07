// SPDX-License-Identifier: Apache-2.0 OR MIT
//! The nightside-drop binary: parses the command line, starts the drop
//! and serves until the process ends. Everything else lives in the
//! `nightside_drop` library.

#![forbid(unsafe_code)]

use std::io;
use std::process::ExitCode;

fn main() -> ExitCode {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    let mut stderr = io::stderr().lock();
    let code = nightside_drop::run(&args, Box::new(io::stdout()), &mut stderr);
    ExitCode::from(code)
}
