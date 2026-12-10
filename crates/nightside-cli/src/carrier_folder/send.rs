// SPDX-License-Identifier: Apache-2.0 OR MIT
//! `send --folder DIR`: seal to a verified descriptor and write the
//! envelope into the folder as `{id}.nightside` (F3), after the checks of
//! F5, with no receipt (F8).

use std::ffi::OsStr;
use std::fs::{self, File};
use std::path::{Path, PathBuf};
use std::time::{Duration, UNIX_EPOCH};

use nightside_carriers::folder::{
    DESCRIPTOR_NAME, check_descriptor, check_header, message_name, random_chars, start_of_hour,
    temp_name,
};
use nightside_carriers::http::{ErrorCode, part0_layout_ok};
use nightside_core::{Descriptor, EnvelopeId};

use super::{exists, folder_dir, now, only};
use crate::args::Parsed;
use crate::carrier_file;
use crate::cmd_seal::{SealPlan, receipt_by_default};
use crate::entropy::public_bytes;
use crate::envfile::EnvelopeFile;
use crate::error::CliError;
use crate::files::{Mode, read_input};
use crate::{Io, note, write_out};

const CMD: &str = "send";

/// The options `send --folder` takes.
const ALLOWED: &[&str] = &[
    "folder",
    "to",
    "fingerprint",
    "type",
    "profile",
    "suite",
    "from",
    "message",
    "file",
    "no-receipt",
];

pub(super) fn run(parsed: &Parsed, io: &mut Io<'_>) -> Result<(), CliError> {
    only(CMD, parsed, ALLOWED)?;
    let folder = folder_dir(CMD, parsed)?;
    let to = parsed.value("to");
    // F8: a folder message carries no receipt, as if --no-receipt were
    // given: a receipt is filed and checked by a drop, and a folder has
    // none.
    let without_receipt = Parsed {
        help: false,
        positionals: Vec::new(),
        opts: parsed
            .opts
            .iter()
            .filter(|(n, _)| *n != "no-receipt")
            .cloned()
            .chain(std::iter::once(("no-receipt", None)))
            .collect(),
    };
    let inputs: Vec<&OsStr> = to.into_iter().collect();
    let plan = SealPlan::from_args(CMD, &without_receipt, &inputs)?;

    let descriptor = descriptor(&folder, to, &plan, io)?;
    let mut prepared = plan.prepare(CMD, &descriptor, io)?;
    let _ = prepared.take_phrase();
    let limit = descriptor.limits.message;
    if prepared.envelope_len > limit {
        return Err(CliError::failure(format!(
            "the envelope would be {} bytes, over the descriptor's message limit of {limit} bytes; nothing sealed or written",
            prepared.envelope_len
        )));
    }
    // F5, before anything is written: the header against the descriptor.
    check_header(&descriptor, prepared.header()).map_err(refused)?;
    if receipt_by_default(prepared.header().profile) {
        note(
            io,
            "no receipt: a message written to a folder carries none (spec/carriers/folder.md F8)",
        )?;
    }
    let id = prepared.envelope_id();
    let (written, path) = write_message(&folder, &id, |tmp| {
        let file = prepared.into_file(tmp, Mode::Public, io)?;
        verify_written(tmp, &descriptor, &id)?;
        set_hour(&file, io)
    })?;
    match written {
        Written::New => note(io, &format!("wrote {}", path.display()))?,
        Written::AlreadyThere => note(
            io,
            &format!(
                "{} is already in the folder: the message is there, nothing written",
                path.display()
            ),
        )?,
    }
    write_out(io, format!("{}\n", id.to_base32()).as_bytes())
}

/// F5 refusal, with nothing written.
fn refused(code: ErrorCode) -> CliError {
    CliError::failure(format!(
        "the envelope fails the drop check '{}' against the descriptor (spec/carriers/folder.md F5); nothing written",
        code.name()
    ))
}

/// F6: the descriptor of `--to`, or else `DIR/nightside-descriptor.cbor`,
/// decoded strictly, both signatures verified, and its fingerprint checked
/// against `--fingerprint` when given, or shown as unpinned.
fn descriptor(
    folder: &Path,
    to: Option<&OsStr>,
    plan: &SealPlan<'_>,
    io: &mut Io<'_>,
) -> Result<Descriptor, CliError> {
    let (bytes, shown) = match to {
        Some(path) => (read_input(path, io)?, Path::new(path).display().to_string()),
        None => {
            let path = folder.join(DESCRIPTOR_NAME);
            match fs::read(&path) {
                Ok(bytes) => (zeroize::Zeroizing::new(bytes), path.display().to_string()),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    return Err(CliError::failure(format!(
                        "no --to DESCRIPTOR given and the folder has no {DESCRIPTOR_NAME}; nothing sealed"
                    )));
                }
                Err(e) => {
                    return Err(CliError::failure(format!(
                        "cannot read {}: {e}",
                        path.display()
                    )));
                }
            }
        }
    };
    carrier_file::expect_descriptor(&bytes)?;
    let descriptor = check_descriptor(&bytes, plan.expected())
        .map_err(|e| CliError::failure(format!("{shown}: {e}; nothing sealed")))?;
    let fingerprint = descriptor
        .fingerprint()
        .map_err(|e| CliError::failure(format!("descriptor rejected: {e}")))?
        .to_base32();
    let source = if to.is_none() {
        format!(
            "read from the folder's {DESCRIPTOR_NAME}, which anyone who can write to the folder can replace"
        )
    } else {
        format!("read from {shown}")
    };
    if plan.expected().is_some() {
        note(
            io,
            &format!("descriptor fingerprint {fingerprint} (matches --fingerprint; {source})"),
        )?;
    } else {
        note(
            io,
            &format!(
                "descriptor fingerprint {fingerprint} (unpinned: not checked against a fingerprint from outside the folder; pass --fingerprint to pin it; {source})"
            ),
        )?;
    }
    Ok(descriptor)
}

/// F5 on the bytes written: the whole layout (H6 steps 4 and 9, read
/// from the file without holding a part), the header checks (steps 5 to
/// 8), the message limit, and the envelope id the name is made of.
fn verify_written(tmp: &Path, descriptor: &Descriptor, id: &EnvelopeId) -> Result<(), CliError> {
    let envelope = EnvelopeFile::open(tmp)
        .map_err(|e| CliError::failure(format!("the sealed envelope: {}", e.message())))?;
    check_header(descriptor, envelope.header()).map_err(refused)?;
    if !part0_layout_ok(envelope.part0()) {
        return Err(refused(ErrorCode::Layout));
    }
    if envelope.len() > descriptor.limits.message {
        return Err(refused(ErrorCode::TooLarge));
    }
    let written = EnvelopeId::from_header_bytes(envelope.header_bytes())
        .map_err(|e| CliError::failure(format!("cannot compute the envelope id: {e}")))?;
    if written != *id {
        return Err(CliError::failure(
            "the sealed envelope's id is not the one its name was made from; nothing written",
        ));
    }
    Ok(())
}

/// F3 step 5: the modification time set to the start of the current hour,
/// the precision a drop keeps. A file system that refuses it is noted,
/// not an error.
fn set_hour(file: &File, io: &mut Io<'_>) -> Result<(), CliError> {
    let hour = UNIX_EPOCH + Duration::from_secs(start_of_hour(now()));
    match file.set_modified(hour).and_then(|()| file.sync_all()) {
        Ok(()) => Ok(()),
        Err(e) => note(
            io,
            &format!(
                "cannot set the file's modification time to the start of the hour ({e}); it keeps the time of writing"
            ),
        ),
    }
}

/// What [`write_message`] did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Written {
    /// `{id}.nightside` is new.
    New,
    /// `{id}.nightside` was already there, before or during the write:
    /// nothing was written (F3 steps 2 and 4).
    AlreadyThere,
}

/// F3 steps 1 to 4 for the envelope `id`: stops if `{id}.nightside`
/// exists; else has `fill` write, flush and check the envelope at
/// `.{id}.{r}.tmp` with a fresh `{r}`, and gives it its name with a
/// rename that never replaces. The temporary file is removed on every
/// path but success; nothing else in the folder is touched. Returns what
/// happened and the message path.
pub(super) fn write_message(
    folder: &Path,
    id: &EnvelopeId,
    fill: impl FnOnce(&Path) -> Result<(), CliError>,
) -> Result<(Written, PathBuf), CliError> {
    let target = folder.join(message_name(id.as_bytes()));
    if exists(&target) {
        return Ok((Written::AlreadyThere, target));
    }
    let r = random_chars(&public_bytes::<5>()?);
    let name = temp_name(id.as_bytes(), &r)
        .ok_or_else(|| CliError::failure("cannot make a temporary name"))?;
    let tmp = folder.join(name);
    if let Err(e) = fill(&tmp) {
        let _ = fs::remove_file(&tmp);
        return Err(e);
    }
    let written = place(&tmp, &target);
    if written.is_err() || matches!(written, Ok(Written::AlreadyThere)) {
        let _ = fs::remove_file(&tmp);
    }
    Ok((written?, target))
}

/// F3 step 4: a hard link, which fails when the target exists, then the
/// temporary name removed. Where hard links are not supported (FAT, some
/// network and FUSE file systems), the existence check of step 2 again
/// and a plain rename: the race between the two is accepted.
fn place(tmp: &Path, target: &Path) -> Result<Written, CliError> {
    match fs::hard_link(tmp, target) {
        Ok(()) => {
            fs::remove_file(tmp).map_err(|e| {
                CliError::failure(format!(
                    "wrote {}, but cannot remove {}: {e}",
                    target.display(),
                    tmp.display()
                ))
            })?;
            Ok(Written::New)
        }
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => Ok(Written::AlreadyThere),
        Err(_) if exists(target) => Ok(Written::AlreadyThere),
        Err(_) => fs::rename(tmp, target)
            .map(|()| Written::New)
            .map_err(|e| CliError::failure(format!("cannot write {}: {e}", target.display()))),
    }
}
