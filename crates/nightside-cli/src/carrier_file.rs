// SPDX-License-Identifier: Apache-2.0 OR MIT
//! The file carrier in the CLI (spec/carriers/file.md): the kind of a
//! file by its first byte (E3), and `seal --out DIR`, which writes
//! `DIR/{id}.nightside` under a temporary name and renames it (E2, E4).
//! Not built yet: the checks accept every file, as before, and a
//! directory given to `seal --out` is refused.

use std::ffi::OsStr;
use std::path::{Path, PathBuf};

use crate::Io;
use crate::cmd_seal::Prepared;
use crate::error::CliError;

/// E3 for a reader that expects a message (`open`): refuses a file of
/// another kind with an error that names what it found. `file` is the
/// whole file as read.
pub(crate) fn expect_message(file: &[u8]) -> Result<(), CliError> {
    let _ = file;
    Ok(())
}

/// E3 for a reader that expects a descriptor (`seal --to`, and a
/// descriptor file given to `send --to`, `inbox --at`, `receipt --at` or
/// `reply --at`): refuses a file of another kind with an error that
/// names what it found. `file` is the whole file as read.
pub(crate) fn expect_descriptor(file: &[u8]) -> Result<(), CliError> {
    let _ = file;
    Ok(())
}

/// The directory `seal --out` names, if it names one: the envelope then
/// goes to [`seal_into_dir`]. `None` for a file path or `-`.
pub(crate) fn out_dir(out: &OsStr) -> Result<Option<PathBuf>, CliError> {
    if Path::new(out).is_dir() {
        return Err(CliError::failure(format!(
            "--out {} is a directory, and writing into a directory is not built yet",
            Path::new(out).display()
        )));
    }
    Ok(None)
}

/// Seals `prepared` into `dir` as `{id}.nightside` (binary, or the armor
/// block when `armor` is set), under a temporary name first, and returns
/// the path written. The compact and message caps are already checked.
pub(crate) fn seal_into_dir(
    dir: &Path,
    prepared: Prepared,
    armor: bool,
    io: &mut Io<'_>,
) -> Result<PathBuf, CliError> {
    let _ = (prepared, armor, io);
    Err(CliError::failure(format!(
        "cannot write into {}: not built yet",
        dir.display()
    )))
}
