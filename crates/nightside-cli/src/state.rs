// SPDX-License-Identifier: Apache-2.0 OR MIT
//! The state directory of `send`: the pending uploads of large messages
//! (spec/carriers/http.md H27, "Resume", and H30).
//!
//! A pending upload is two files, both owner-only (0600) in a directory
//! created owner-only (0700):
//!
//! - `<id>.nightside`: the sealed message, its compact envelope exactly as
//!   `seal` writes it. Ciphertext and the public header only: no key, no
//!   plaintext. It is what a resume uploads from, so a resume never seals
//!   again.
//! - `<id>.drop`: lines of text, a version line, one line `addr ADDR` for
//!   each drop address the upload is still pending at (spec/carriers/
//!   http.md H38: each address gets its own upload, which resumes on its
//!   own), and the owner fingerprint of the descriptor it was sealed for.
//!   Both are public facts of the owner's signed descriptor, whose
//!   recipients' kids are already in the sealed header; the only fact
//!   they add is which of the descriptor's addresses have not committed
//!   the message yet. An address that commits is taken off the list, so
//!   a resume never sends to it again. With one address the file is the
//!   three lines 0.5 wrote, and a file 0.5 wrote reads as one address.
//!
//! `<id>` is the envelope id in its 52-character text form, which is also
//! in the sealed file (the SHA-256 of its header). While a message is
//! being sealed it is `<id>.sealing`, locked by the process that writes
//! it; it becomes `<id>.nightside` only once it is complete and synced. An
//! upload in progress holds a lock on `<id>.nightside`. A `.sealing` file
//! that nobody locks was left by an interrupted seal, cannot be resumed
//! (its content key is gone, as it must be), and is removed.
//!
//! Both files are removed once no address is left pending.

use std::ffi::OsStr;
use std::fs::{self, File, TryLockError};
use std::path::{Path, PathBuf};

use nightside_core::EnvelopeId;

use crate::error::CliError;
use crate::files::{Mode, create_file, create_private_dir};

/// The first line of a `.drop` file.
const INFO_VERSION: &str = "nightside pending upload 1";

/// The state directory: `--state-dir`, else `$XDG_STATE_HOME/nightside/
/// uploads` when that is set to an absolute path, else
/// `$HOME/.local/state/nightside/uploads`. Nothing is created here.
pub(crate) fn state_dir(arg: Option<&OsStr>) -> Result<PathBuf, CliError> {
    if let Some(dir) = arg {
        return Ok(PathBuf::from(dir));
    }
    if let Some(xdg) = std::env::var_os("XDG_STATE_HOME") {
        let xdg = PathBuf::from(xdg);
        if xdg.is_absolute() {
            return Ok(xdg.join("nightside").join("uploads"));
        }
    }
    match std::env::var_os("HOME") {
        Some(home) if !home.is_empty() => Ok(PathBuf::from(home)
            .join(".local")
            .join("state")
            .join("nightside")
            .join("uploads")),
        _ => Err(CliError::failure(
            "cannot find the state directory: set HOME or XDG_STATE_HOME, or pass --state-dir",
        )),
    }
}

/// The state directory, created owner-only if missing.
pub(crate) fn ensure(dir: &Path) -> Result<(), CliError> {
    create_private_dir(dir)
}

/// The sealed file of `id`.
pub(crate) fn sealed_path(dir: &Path, id: &EnvelopeId) -> PathBuf {
    dir.join(format!("{}.nightside", id.to_base32()))
}

/// The file of `id` while it is being sealed.
pub(crate) fn sealing_path(dir: &Path, id: &EnvelopeId) -> PathBuf {
    dir.join(format!("{}.sealing", id.to_base32()))
}

/// The address file of `id`.
pub(crate) fn info_path(dir: &Path, id: &EnvelopeId) -> PathBuf {
    dir.join(format!("{}.drop", id.to_base32()))
}

/// A pending upload: a complete sealed message and the addresses it has
/// still to reach.
#[derive(Debug)]
pub(crate) struct Pending {
    pub(crate) id: EnvelopeId,
    pub(crate) addrs: Vec<String>,
    pub(crate) fingerprint: String,
    pub(crate) size: u64,
}

/// The text of an address file.
fn info_text(addrs: &[String], fingerprint: &str) -> String {
    let mut text = format!("{INFO_VERSION}\n");
    for addr in addrs {
        text.push_str(&format!("addr {addr}\n"));
    }
    text.push_str(&format!("fingerprint {fingerprint}\n"));
    text
}

/// Writes the address file of `id`, replacing the one there at once
/// (written beside it, then renamed), so a crash leaves the old list or
/// the new one, never neither.
pub(crate) fn write_info(
    dir: &Path,
    id: &EnvelopeId,
    addrs: &[String],
    fingerprint: &str,
) -> Result<(), CliError> {
    let path = info_path(dir, id);
    let next = dir.join(format!("{}.drop-next", id.to_base32()));
    let _ = fs::remove_file(&next);
    create_file(
        &next,
        info_text(addrs, fingerprint).as_bytes(),
        Mode::Private,
    )?;
    fs::rename(&next, &path).map_err(|e| {
        let _ = fs::remove_file(&next);
        CliError::failure(format!("cannot write {}: {e}", path.display()))
    })
}

/// Reads an address file: one or more addresses and the fingerprint.
fn parse_info(text: &str) -> Option<(Vec<String>, String)> {
    let mut lines = text.lines();
    if lines.next() != Some(INFO_VERSION) {
        return None;
    }
    let mut addrs = Vec::new();
    for line in lines.by_ref() {
        if let Some(addr) = line.strip_prefix("addr ") {
            addrs.push(addr.to_owned());
            continue;
        }
        let fingerprint = line.strip_prefix("fingerprint ")?;
        return (!addrs.is_empty() && lines.next().is_none())
            .then(|| (addrs, fingerprint.to_owned()));
    }
    None
}

/// Reads the pending upload `id`, if its sealed file and address file are
/// both there.
pub(crate) fn read(dir: &Path, id: &EnvelopeId) -> Result<Option<Pending>, CliError> {
    let sealed = sealed_path(dir, id);
    let size = match fs::metadata(&sealed) {
        Ok(meta) => meta.len(),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => {
            return Err(CliError::failure(format!(
                "cannot read {}: {e}",
                sealed.display()
            )));
        }
    };
    let info = info_path(dir, id);
    let text = fs::read_to_string(&info)
        .map_err(|e| CliError::failure(format!("cannot read {}: {e}", info.display())))?;
    let (addrs, fingerprint) = parse_info(&text)
        .ok_or_else(|| CliError::failure(format!("{} is not an address file", info.display())))?;
    Ok(Some(Pending {
        id: *id,
        addrs,
        fingerprint,
        size,
    }))
}

/// Whether nobody holds a lock on `path`: a `.sealing` file that is not
/// locked was left by an interrupted seal.
fn unlocked(path: &Path) -> bool {
    match File::open(path) {
        Ok(file) => match file.try_lock() {
            Ok(()) => true,
            Err(TryLockError::WouldBlock) => false,
            Err(TryLockError::Error(_)) => false,
        },
        Err(_) => false,
    }
}

/// Every pending upload in `dir`, in id order, after removing what an
/// interrupted seal left (an unlocked `.sealing` file and an address file
/// without a sealed file). Returns the pending uploads and one line for
/// each thing removed. A missing directory holds nothing.
pub(crate) fn scan(dir: &Path) -> Result<(Vec<Pending>, Vec<String>), CliError> {
    let entries = match fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok((Vec::new(), Vec::new())),
        Err(e) => {
            return Err(CliError::failure(format!(
                "cannot read {}: {e}",
                dir.display()
            )));
        }
    };
    let mut names: Vec<String> = entries
        .filter_map(Result::ok)
        .filter_map(|e| e.file_name().to_str().map(str::to_owned))
        .collect();
    names.sort();
    let mut pending = Vec::new();
    let mut removed = Vec::new();
    for name in &names {
        let Some((stem, ext)) = name.split_once('.') else {
            continue;
        };
        let Ok(id) = EnvelopeId::from_base32(stem) else {
            continue;
        };
        match ext {
            "sealing" if unlocked(&dir.join(name)) => {
                let _ = fs::remove_file(dir.join(name));
                let _ = fs::remove_file(info_path(dir, &id));
                removed.push(format!(
                    "removed {name}: a seal that was interrupted; it was never sent and cannot be resumed"
                ));
            }
            "drop" if !sealed_path(dir, &id).exists() && !sealing_path(dir, &id).exists() => {
                let _ = fs::remove_file(dir.join(name));
            }
            "nightside" => {
                if let Some(p) = read(dir, &id)? {
                    pending.push(p);
                }
            }
            _ => {}
        }
    }
    Ok((pending, removed))
}

/// Removes the pending upload `id`: its sealed file and its address file.
pub(crate) fn remove(dir: &Path, id: &EnvelopeId) -> Result<(), CliError> {
    let next = dir.join(format!("{}.drop-next", id.to_base32()));
    for path in [sealed_path(dir, id), info_path(dir, id), next] {
        match fs::remove_file(&path) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => {
                return Err(CliError::failure(format!(
                    "cannot remove {}: {e}",
                    path.display()
                )));
            }
        }
    }
    Ok(())
}

/// Locks the sealed file of `id` for this process, so two runs never
/// upload the same message at once. The lock holds while the file lives.
pub(crate) fn lock(dir: &Path, id: &EnvelopeId) -> Result<File, CliError> {
    let path = sealed_path(dir, id);
    let file = File::open(&path)
        .map_err(|e| CliError::failure(format!("cannot read {}: {e}", path.display())))?;
    match file.try_lock() {
        Ok(()) => Ok(file),
        Err(TryLockError::WouldBlock) => Err(CliError::failure(format!(
            "another nightside is uploading {} right now",
            id.to_base32()
        ))),
        Err(TryLockError::Error(e)) => Err(CliError::failure(format!(
            "cannot lock {}: {e}",
            path.display()
        ))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn address_files() {
        let one = vec!["https://a.example/v1".to_owned()];
        let two = vec![one[0].clone(), "http://exampleabcxyz.onion/v1".to_owned()];
        // One address: the three lines 0.5 wrote, read either way.
        let text = info_text(&one, "fp");
        assert_eq!(
            text,
            "nightside pending upload 1\naddr https://a.example/v1\nfingerprint fp\n"
        );
        assert_eq!(parse_info(&text), Some((one, "fp".to_owned())));
        let text = info_text(&two, "fp");
        assert_eq!(parse_info(&text), Some((two, "fp".to_owned())));
        for bad in [
            "",
            "nightside pending upload 1\nfingerprint fp\n",
            "nightside pending upload 1\naddr a\n",
            "nightside pending upload 1\naddr a\nfingerprint fp\naddr b\n",
            "nightside pending upload 2\naddr a\nfingerprint fp\n",
        ] {
            assert_eq!(parse_info(bad), None, "{bad:?}");
        }
    }
}
