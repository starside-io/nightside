// SPDX-License-Identifier: Apache-2.0 OR MIT
//! File and standard stream I/O shared by the commands.
//!
//! New files are always created with `create_new`, so no command ever
//! overwrites an existing file.

use std::ffi::OsStr;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use zeroize::Zeroizing;

use crate::Io;
use crate::error::CliError;

/// Whether a file argument names standard input or output.
pub(crate) fn is_dash(path: &OsStr) -> bool {
    path == OsStr::new("-")
}

/// Reads a whole file, or standard input for `-`. The buffer is wiped on
/// drop, since it may hold plaintext or key material.
pub(crate) fn read_input(path: &OsStr, io: &mut Io<'_>) -> Result<Zeroizing<Vec<u8>>, CliError> {
    let mut buf = Zeroizing::new(Vec::new());
    if is_dash(path) {
        io.stdin
            .read_to_end(&mut buf)
            .map_err(|e| CliError::failure(format!("cannot read standard input: {e}")))?;
        return Ok(buf);
    }
    let shown = Path::new(path).display();
    let mut file =
        File::open(path).map_err(|e| CliError::failure(format!("cannot read {shown}: {e}")))?;
    // Reserve the whole length up front, so the buffer is not reallocated
    // (which would leave unwiped copies behind) for a regular file.
    if let Ok(meta) = file.metadata() {
        buf.reserve(usize::try_from(meta.len()).unwrap_or(0).saturating_add(1));
    }
    file.read_to_end(&mut buf)
        .map_err(|e| CliError::failure(format!("cannot read {shown}: {e}")))?;
    Ok(buf)
}

/// How a new file is created.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Mode {
    /// Readable by others as the umask allows: descriptors and envelopes.
    Public,
    /// Owner read and write only (0600 on unix): key files and opened
    /// parts.
    Private,
}

/// Creates `path` (never overwriting) and writes `bytes` to it. On a write
/// error the partial file is removed.
pub(crate) fn create_file(path: &Path, bytes: &[u8], mode: Mode) -> Result<(), CliError> {
    let mut file = create_new(path, mode)?;
    let result = file.write_all(bytes).and_then(|()| file.sync_all());
    if let Err(e) = result {
        drop(file);
        let _ = fs::remove_file(path);
        return Err(CliError::failure(format!(
            "cannot write {}: {e}",
            path.display()
        )));
    }
    Ok(())
}

/// Opens a new file for writing with `create_new`.
pub(crate) fn create_new(path: &Path, mode: Mode) -> Result<File, CliError> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        if mode == Mode::Private {
            options.mode(0o600);
        }
    }
    #[cfg(not(unix))]
    let _ = mode;
    options.open(path).map_err(|e| {
        if e.kind() == std::io::ErrorKind::AlreadyExists {
            CliError::failure(format!(
                "{} already exists; it is never overwritten",
                path.display()
            ))
        } else {
            CliError::failure(format!("cannot create {}: {e}", path.display()))
        }
    })
}

/// Writes `bytes` to a new file, or to standard output for `-`.
pub(crate) fn write_output(
    path: &OsStr,
    bytes: &[u8],
    mode: Mode,
    io: &mut Io<'_>,
) -> Result<(), CliError> {
    if is_dash(path) {
        crate::write_out(io, bytes)
    } else {
        create_file(Path::new(path), bytes, mode)
    }
}

/// Creates `dir` and its missing parents, 0700 on unix. An existing
/// directory is left as it is.
pub(crate) fn create_private_dir(dir: &Path) -> Result<(), CliError> {
    let mut builder = fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder
        .create(dir)
        .map_err(|e| CliError::failure(format!("cannot create {}: {e}", dir.display())))
}

/// The key file path: `--key`, else the key file in the default key
/// directory. Key files are never read from standard input.
pub(crate) fn key_path(key: Option<&OsStr>) -> Result<PathBuf, CliError> {
    match key {
        Some(path) if is_dash(path) => Err(CliError::usage(
            "a key file cannot be read from standard input",
        )),
        Some(path) => Ok(PathBuf::from(path)),
        None => Ok(default_dir()?.join(crate::keyfile::KEY_FILE_NAME)),
    }
}

/// The default key directory: `$XDG_CONFIG_HOME/nightside` when that is
/// set to an absolute path, else `$HOME/.config/nightside`.
pub(crate) fn default_dir() -> Result<PathBuf, CliError> {
    if let Some(xdg) = std::env::var_os("XDG_CONFIG_HOME") {
        let xdg = PathBuf::from(xdg);
        if xdg.is_absolute() {
            return Ok(xdg.join("nightside"));
        }
    }
    match std::env::var_os("HOME") {
        Some(home) if !home.is_empty() => Ok(PathBuf::from(home).join(".config").join("nightside")),
        _ => Err(CliError::failure(
            "cannot find the config directory: set HOME or XDG_CONFIG_HOME, or pass --dir or --key",
        )),
    }
}
