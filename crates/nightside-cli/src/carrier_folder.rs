// SPDX-License-Identifier: Apache-2.0 OR MIT
//! The folder carrier in the CLI (spec/carriers/folder.md): `send
//! --folder DIR`, which writes `DIR/{id}.nightside` (F2, F3, F5, F6, F8),
//! and `inbox --folder DIR`, which reads, stores and removes (F4).
//!
//! The rules (names, classes, reader decisions, the stale rule, the F5
//! and F6 checks) are `nightside_carriers::folder`, with no I/O; this
//! module lists, reads, writes, links, renames and removes. Without
//! `unsafe` and without libc, the rename that never replaces (F3 step 4)
//! is a hard link, which fails when the target exists, followed by the
//! removal of the temporary name; where the file system has no hard
//! links, it is the existence check of F3 step 2 and a plain rename,
//! which F3 step 4 allows.

mod inbox;
mod send;
#[cfg(test)]
mod tests;

use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::Io;
use crate::args::{Parsed, usage};
use crate::error::CliError;

/// `send --folder DIR`. `parsed` is the whole command line of `send`,
/// with `--folder` given; every other option is checked here.
pub(crate) fn send(parsed: &Parsed, io: &mut Io<'_>) -> Result<(), CliError> {
    send::run(parsed, io)
}

/// `inbox --folder DIR`. `parsed` is the whole command line of `inbox`,
/// with `--folder` given; every other option is checked here.
pub(crate) fn inbox(parsed: &Parsed, io: &mut Io<'_>) -> Result<(), CliError> {
    inbox::run(parsed, io)
}

/// Refuses every option of `cmd` that `--folder` does not take.
fn only(cmd: &str, parsed: &Parsed, allowed: &[&str]) -> Result<(), CliError> {
    for (name, _) in &parsed.opts {
        if !allowed.contains(name) {
            return Err(usage(cmd, format!("--folder does not take --{name}")));
        }
    }
    Ok(())
}

/// The folder `--folder` names: an existing directory.
fn folder_dir(cmd: &str, parsed: &Parsed) -> Result<PathBuf, CliError> {
    let dir = PathBuf::from(parsed.required("folder", cmd)?);
    match std::fs::metadata(&dir) {
        Ok(meta) if meta.is_dir() => Ok(dir),
        Ok(_) => Err(CliError::failure(format!(
            "--folder {} is not a directory",
            dir.display()
        ))),
        Err(e) => Err(CliError::failure(format!(
            "cannot read the folder {}: {e}",
            dir.display()
        ))),
    }
}

/// Whether a name exists in a directory, a link or anything else
/// included, without following a link.
fn exists(path: &Path) -> bool {
    std::fs::symlink_metadata(path).is_ok()
}

/// Seconds of Unix time, of now or of a file time; 0 before 1970.
fn unix(time: SystemTime) -> u64 {
    time.duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

/// The current time in Unix seconds.
fn now() -> u64 {
    unix(SystemTime::now())
}
