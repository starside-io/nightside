// SPDX-License-Identifier: Apache-2.0 OR MIT
//! The file carrier in the CLI (spec/carriers/file.md): the kind of a
//! file by its first byte (E3), and `seal --out DIR`, which writes
//! `DIR/{id}.nightside` under a temporary name and renames it (E2, E4).
//!
//! The rules themselves are `nightside_carriers::file`, which does no I/O;
//! this module reads nothing and writes the one file.

use std::ffi::OsStr;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use nightside_carriers::file::{
    Expected, FileError, FileKind, expect, hour_start, message_file_name,
};

use crate::cmd_seal::Prepared;
use crate::error::CliError;
use crate::files::{Mode, create_file, is_dash};
use crate::{Io, note};

/// E3 for a reader that expects a message (`open`): refuses a file of
/// another kind with an error that names what it found. `file` is the
/// whole file as read.
pub(crate) fn expect_message(file: &[u8]) -> Result<(), CliError> {
    expect(file, Expected::Message)
        .map(|_| ())
        .map_err(|e| wrong_kind(file, &e))
}

/// E3 for a reader that expects a descriptor (`seal --to`, and a
/// descriptor file given to `send --to`, `inbox --at`, `receipt --at` or
/// `reply --at`): refuses a file of another kind with an error that
/// names what it found. `file` is the whole file as read.
pub(crate) fn expect_descriptor(file: &[u8]) -> Result<(), CliError> {
    expect(file, Expected::Descriptor)
        .map(|_| ())
        .map_err(|e| wrong_kind(file, &e))
}

/// The error for a file of the wrong kind, with what to do with it.
fn wrong_kind(file: &[u8], e: &FileError) -> CliError {
    if file.is_empty() {
        // Only a reader that expects a descriptor refuses an empty file
        // here: for a message it is armor text, and invalid (E3).
        return CliError::failure("the file is empty, not a descriptor");
    }
    let hint = match e {
        FileError::WrongKind {
            expected: Expected::Message,
            found: FileKind::Descriptor,
        } => "; a descriptor is given to 'nightside seal --to'",
        FileError::WrongKind {
            expected: Expected::Descriptor,
            found: FileKind::Envelope | FileKind::Armor,
        } => "; a message file is opened with 'nightside open'",
        _ => "",
    };
    CliError::failure(format!("{e}{hint}"))
}

/// The directory `seal --out` names, if it names one: the envelope then
/// goes to [`seal_into_dir`]. `None` for a file path or `-`.
pub(crate) fn out_dir(out: &OsStr) -> Result<Option<PathBuf>, CliError> {
    if is_dash(out) {
        return Ok(None);
    }
    let path = Path::new(out);
    Ok(path.is_dir().then(|| path.to_path_buf()))
}

/// Seals `prepared` into `dir` as `{id}.nightside` (binary, or the armor
/// block when `armor` is set), under a temporary name first, and returns
/// the path written. The compact and message caps are already checked.
///
/// The temporary file is hidden and does not end in `.nightside`, so a
/// reader, a sync tool or a person never takes it for a message. It is
/// written, flushed and synced, given the modification time of the start
/// of the current hour (E4), and only then renamed. No existing file is
/// overwritten. On any failure the temporary file is removed.
pub(crate) fn seal_into_dir(
    dir: &Path,
    prepared: Prepared,
    armor: bool,
    io: &mut Io<'_>,
) -> Result<PathBuf, CliError> {
    let name = message_file_name(prepared.envelope_id().as_bytes());
    let path = dir.join(&name);
    refuse_existing(&path)?;
    let temp = temp_path(dir, &name);

    let written = if armor {
        let envelope = prepared.into_memory(io)?;
        let block = nightside_armor::armor(&envelope)
            .map_err(|e| CliError::failure(format!("cannot armor the envelope: {e}")))?;
        create_file(&temp, block.as_bytes(), Mode::Public)
    } else {
        prepared.into_file(&temp, Mode::Public, io).map(drop)
    };
    written?;

    // E4 says SHOULD: a file system that refuses the time does not stop
    // the seal.
    set_hour_mtime(&temp, io)?;
    let result = refuse_existing(&path).and_then(|()| {
        fs::rename(&temp, &path).map_err(|e| {
            CliError::failure(format!(
                "cannot rename {} to {}: {e}",
                temp.display(),
                path.display()
            ))
        })
    });
    if let Err(e) = result {
        let _ = fs::remove_file(&temp);
        return Err(e);
    }
    sync_dir(dir);
    note(io, &format!("wrote {}", path.display()))?;
    Ok(path)
}

/// Refuses a path that already exists: no file is ever overwritten.
fn refuse_existing(path: &Path) -> Result<(), CliError> {
    if fs::symlink_metadata(path).is_ok() {
        return Err(CliError::failure(format!(
            "{} already exists; it is never overwritten",
            path.display()
        )));
    }
    Ok(())
}

/// A temporary name in `dir` for the file `name`: hidden, with this
/// process's id, and a number when that name is taken (a file a crashed
/// seal left behind).
fn temp_path(dir: &Path, name: &str) -> PathBuf {
    let pid = std::process::id();
    let mut n = 0u32;
    loop {
        let candidate = if n == 0 {
            dir.join(format!(".{name}.{pid}.tmp"))
        } else {
            dir.join(format!(".{name}.{pid}-{n}.tmp"))
        };
        if fs::symlink_metadata(&candidate).is_err() || n == u32::MAX {
            return candidate;
        }
        n += 1;
    }
}

/// Sets the modification time of `path` to the start of the current hour
/// (E4), with std's `File::set_modified`. Best effort: when the file system
/// refuses, a note says the time was left as it is, and the file is still
/// written. Only a failure to write that note is an error.
fn set_hour_mtime(path: &Path, io: &mut Io<'_>) -> Result<(), CliError> {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let time = UNIX_EPOCH + Duration::from_secs(hour_start(now));
    let set = fs::OpenOptions::new()
        .write(true)
        .open(path)
        .and_then(|file| file.set_modified(time).and_then(|()| file.sync_all()));
    match set {
        Ok(()) => Ok(()),
        Err(e) => note(
            io,
            &format!(
                "could not set the modification time of {} to the start of the hour ({e}); it keeps the time the file system gave it",
                path.display()
            ),
        ),
    }
}

/// Syncs the directory after the rename, where the platform allows it, so
/// the new name survives a crash. Best effort.
fn sync_dir(dir: &Path) {
    #[cfg(unix)]
    if let Ok(d) = fs::File::open(dir) {
        let _ = d.sync_all();
    }
    #[cfg(not(unix))]
    let _ = dir;
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn kinds_are_refused_by_name() {
        let descriptor = [0xa9u8, 0x01];
        let envelope = [0x83u8, 0x01];
        assert!(expect_message(&envelope).is_ok());
        assert!(expect_message(b"-----BEGIN").is_ok());
        assert!(expect_message(&[]).is_ok());
        let e = expect_message(&descriptor).unwrap_err();
        assert!(
            e.message().contains("a descriptor, not a message"),
            "{}",
            e.message()
        );
        assert!(e.message().contains("seal --to"), "{}", e.message());

        assert!(expect_descriptor(&descriptor).is_ok());
        let e = expect_descriptor(&envelope).unwrap_err();
        assert!(e.message().contains("a binary envelope"), "{}", e.message());
        assert!(e.message().contains("nightside open"), "{}", e.message());
        let e = expect_descriptor(b"hello").unwrap_err();
        assert!(e.message().contains("armor block"), "{}", e.message());
        let e = expect_descriptor(&[]).unwrap_err();
        assert_eq!(e.message(), "the file is empty, not a descriptor");
    }

    #[test]
    fn a_refused_modification_time_is_a_note_not_a_failure() {
        // A path that cannot be opened stands for a file system that
        // refuses the time: the call still succeeds, with a note.
        let missing = std::env::temp_dir().join(format!(
            "nightside-no-such-file-{}-mtime",
            std::process::id()
        ));
        let mut stdin: &[u8] = &[];
        let (mut stdout, mut stderr) = (Vec::new(), Vec::new());
        let mut io = Io {
            stdin: &mut stdin,
            stdout: &mut stdout,
            stderr: &mut stderr,
        };
        assert!(set_hour_mtime(&missing, &mut io).is_ok());
        let err = String::from_utf8(stderr).unwrap();
        assert!(
            err.starts_with("nightside: could not set the modification time of "),
            "{err}"
        );
        assert!(stdout.is_empty());

        // A file the file system lets us change gets the start of the hour.
        let file = std::env::temp_dir().join(format!("nightside-mtime-{}.tmp", std::process::id()));
        fs::write(&file, b"x").unwrap();
        let mut stderr = Vec::new();
        let mut io = Io {
            stdin: &mut stdin,
            stdout: &mut stdout,
            stderr: &mut stderr,
        };
        assert!(set_hour_mtime(&file, &mut io).is_ok());
        let secs = fs::metadata(&file)
            .unwrap()
            .modified()
            .unwrap()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let _ = fs::remove_file(&file);
        assert!(stderr.is_empty());
        assert_eq!(secs % 3_600, 0);
    }

    #[test]
    fn out_dir_names_a_directory_only() {
        assert_eq!(out_dir(OsStr::new("-")).unwrap(), None);
        let dir = std::env::temp_dir();
        assert_eq!(out_dir(dir.as_os_str()).unwrap(), Some(dir.clone()));
        let file = dir.join(format!("nightside-no-such-file-{}", std::process::id()));
        assert_eq!(out_dir(file.as_os_str()).unwrap(), None);
    }
}
