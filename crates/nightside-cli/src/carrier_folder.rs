// SPDX-License-Identifier: Apache-2.0 OR MIT
//! The folder carrier in the CLI (spec/carriers/folder.md): `send
//! --folder DIR`, which writes `DIR/{id}.nightside` (F2, F3, F5, F6), and
//! `inbox --folder DIR`, which reads, stores and removes (F4). Not built
//! yet.

use crate::Io;
use crate::args::Parsed;
use crate::error::CliError;

/// `send --folder DIR`. `parsed` is the whole command line of `send`,
/// with `--folder` given; every other option is checked here.
pub(crate) fn send(parsed: &Parsed, io: &mut Io<'_>) -> Result<(), CliError> {
    let _ = (parsed, io);
    Err(CliError::failure(
        "--folder: the folder carrier is not built yet; nothing was sent",
    ))
}

/// `inbox --folder DIR`. `parsed` is the whole command line of `inbox`,
/// with `--folder` given; every other option is checked here.
pub(crate) fn inbox(parsed: &Parsed, io: &mut Io<'_>) -> Result<(), CliError> {
    let _ = (parsed, io);
    Err(CliError::failure(
        "--folder: the folder carrier is not built yet; nothing was read",
    ))
}
