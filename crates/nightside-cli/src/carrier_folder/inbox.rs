// SPDX-License-Identifier: Apache-2.0 OR MIT
//! `inbox --folder DIR`: F4 steps 1 to 6. Lists the top level of the
//! folder, reads and checks each message file, stores and opens it in the
//! output directory as `inbox` does for a drop, and removes it, its only
//! acknowledgement; removes temporary files a sender never finished.

use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};

use nightside_carriers::folder::{
    Class, Decision, EntryKind, MESSAGE_SUFFIX, STALE_AFTER, classify, decide, first_byte_ok,
    id_text, is_stale, read_decision,
};
use nightside_core::{EnvelopeId, open_head};

use super::{folder_dir, now, only, unix};
use crate::cmd_inbox::{already_stored, message_comment, settle, taken_line};
use crate::cmd_open::{PartFail, open_message, open_part, place, write_parts};
use crate::envfile::EnvelopeFile;
use crate::error::CliError;
use crate::files::{Mode, create_file, create_new, create_private_dir, key_path};
use crate::keyfile::KeyFile;
use crate::{Io, diag, note, replyfile, write_out};

const CMD: &str = "inbox";

/// The options `inbox --folder` takes.
const ALLOWED: &[&str] = &["folder", "key", "out-dir", "no-ack"];

/// A message file up to this size is read whole and decided on in
/// memory; a larger one is read chunk by chunk (spec/carriers/http.md
/// H30), only its header and part 0 held.
const IN_MEMORY_MAX: u64 = 16 << 20;

/// One name at the top level of the folder.
struct Found {
    name: String,
    kind: EntryKind,
    /// Unix seconds, for the stale rule and for display only.
    modified: u64,
}

/// What a run did, for its last line and its exit code.
#[derive(Default)]
struct Tally {
    opened: usize,
    held: usize,
    left: usize,
    reported: usize,
    failed: usize,
    removed_temps: usize,
    ignored: Vec<String>,
}

/// The run's fixed inputs.
struct Run<'a> {
    folder: &'a Path,
    out_dir: &'a Path,
    keys: &'a KeyFile,
    remove: bool,
    now: u64,
}

pub(super) fn run(parsed: &crate::args::Parsed, io: &mut Io<'_>) -> Result<(), CliError> {
    only(CMD, parsed, ALLOWED)?;
    let folder = folder_dir(CMD, parsed)?;
    let out_dir = PathBuf::from(parsed.required("out-dir", CMD)?);
    let keys = KeyFile::load(&key_path(parsed.value("key"))?)?;
    if resolve(&out_dir)?.starts_with(resolve(&folder)?) {
        return Err(CliError::failure(
            "--out-dir is inside the folder; the owner's messages are stored outside it",
        ));
    }
    create_private_dir(&out_dir)?;
    let run = Run {
        folder: &folder,
        out_dir: &out_dir,
        keys: &keys,
        remove: !parsed.flag("no-ack"),
        now: now(),
    };
    let found = list(&folder)?;
    let mut tally = Tally::default();
    for entry in &found {
        match classify(&entry.name, entry.kind) {
            Class::Message { id } => message(&run, entry, id, &mut tally, io)?,
            Class::Temporary { .. } => temporary(&run, entry, &mut tally, io)?,
            Class::Descriptor => {}
            Class::Ignored => tally.ignored.push(entry.name.clone()),
        }
    }
    if !tally.ignored.is_empty() {
        note(
            io,
            &format!(
                "ignored {} other name(s) in the folder: {}",
                tally.ignored.len(),
                tally.ignored.join(", ")
            ),
        )?;
    }
    note(
        io,
        &format!(
            "folder {}: {} opened, {} already held, {} left to try again, {} reported, {} failed to open, {} unfinished temporary file(s) removed{}",
            folder.display(),
            tally.opened,
            tally.held,
            tally.left,
            tally.reported,
            tally.failed,
            tally.removed_temps,
            if run.remove {
                ""
            } else {
                "; --no-ack: nothing removed"
            }
        ),
    )?;
    let problems = tally.reported + tally.failed;
    if problems > 0 {
        return Err(CliError::failure(format!(
            "{problems} file(s) in the folder need your attention (see above)"
        )));
    }
    Ok(())
}

/// The absolute path of `path`, links resolved, for the part of it that
/// exists; the rest, which `--out-dir` may create, appended as given.
fn resolve(path: &Path) -> Result<PathBuf, CliError> {
    let mut rest = Vec::new();
    let mut at = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()
            .map_err(|e| CliError::failure(format!("cannot read the current directory: {e}")))?
            .join(path)
    };
    loop {
        if let Ok(real) = fs::canonicalize(&at) {
            return Ok(rest.into_iter().rev().fold(real, |p: PathBuf, c| p.join(c)));
        }
        match (at.file_name().map(ToOwned::to_owned), at.parent()) {
            (Some(name), Some(parent)) => {
                rest.push(name);
                at = parent.to_path_buf();
            }
            _ => return Ok(at),
        }
    }
}

/// F4 step 1: the top level of the folder, without following links, in
/// name order. A name that is not UTF-8 cannot be a message name.
fn list(folder: &Path) -> Result<Vec<Found>, CliError> {
    let read = |e: std::io::Error| {
        CliError::failure(format!("cannot list the folder {}: {e}", folder.display()))
    };
    let mut found = Vec::new();
    for entry in fs::read_dir(folder).map_err(read)? {
        let entry = entry.map_err(read)?;
        let name = entry.file_name().to_string_lossy().into_owned();
        let meta = fs::symlink_metadata(entry.path());
        let kind = match &meta {
            Ok(m) if m.file_type().is_file() && entry.file_name().to_str().is_some() => {
                EntryKind::File
            }
            Ok(m) if m.file_type().is_dir() => EntryKind::Directory,
            _ => EntryKind::Other,
        };
        let modified = meta.ok().and_then(|m| m.modified().ok()).map_or(0, unix);
        found.push(Found {
            name,
            kind,
            modified,
        });
    }
    found.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(found)
}

/// The owner's record of the envelope ids it holds, as `inbox` keeps it
/// for a drop: `DIR/{id}` holds the opened message. A message that failed
/// to open is kept as `DIR/{id}.nightside`.
fn held(out_dir: &Path, id: &str) -> Result<bool, CliError> {
    if out_dir.join(format!("{id}{MESSAGE_SUFFIX}")).exists() {
        return Ok(true);
    }
    already_stored(&out_dir.join(id))
}

/// How long ago a time was, for a report.
fn age(modified: u64, now: u64) -> String {
    let hours = now.saturating_sub(modified) / 3_600;
    format!("modified about {hours} hour(s) ago")
}

/// F4 steps 2 to 6 for one message file.
fn message(
    run: &Run<'_>,
    entry: &Found,
    id: &str,
    tally: &mut Tally,
    io: &mut Io<'_>,
) -> Result<(), CliError> {
    let path = run.folder.join(&entry.name);
    if held(run.out_dir, id)? {
        note(
            io,
            &format!(
                "message {id} is already in {}; not opened again",
                run.out_dir.display()
            ),
        )?;
        tally.held += 1;
        // A working directory an interrupted run left for this id is not
        // needed any more (P10, rule 4).
        let _ = fs::remove_dir_all(work_dir(run, id));
        return remove(run, &path, tally, io);
    }
    let size = fs::symlink_metadata(&path).map_or(0, |m| m.len());
    let stored = if size <= IN_MEMORY_MAX {
        let bytes = match fs::read(&path) {
            Ok(bytes) => bytes,
            Err(e) => {
                note(io, &format!("cannot read {}: {e}; left", path.display()))?;
                tally.left += 1;
                return Ok(());
            }
        };
        match read_decision(id, &bytes, false) {
            Decision::Open => open_small(run, id, &bytes, tally, io)?,
            other => return not_opened(run, entry, id, other, tally, io),
        }
    } else {
        let envelope = first_byte(&path)
            .then(|| EnvelopeFile::open(&path).ok())
            .flatten();
        let found = envelope
            .as_ref()
            .and_then(|e| EnvelopeId::from_header_bytes(e.header_bytes()).ok());
        match (
            decide(id, false, found.as_ref().map(EnvelopeId::as_bytes)),
            envelope,
        ) {
            (Decision::Open, Some(envelope)) => open_large(run, id, &path, envelope, tally, io)?,
            (other, _) => return not_opened(run, entry, id, other, tally, io),
        }
    };
    if stored {
        remove(run, &path, tally, io)?;
    }
    Ok(())
}

/// Whether a file starts with a CBOR array head (F2).
fn first_byte(path: &Path) -> bool {
    let mut one = [0u8; 1];
    File::open(path)
        .and_then(|mut f| std::io::Read::read_exact(&mut f, &mut one))
        .is_ok()
        && first_byte_ok(&one)
}

/// F4 steps 3 and 4: a file left in the folder.
fn not_opened(
    run: &Run<'_>,
    entry: &Found,
    id: &str,
    decision: Decision,
    tally: &mut Tally,
    io: &mut Io<'_>,
) -> Result<(), CliError> {
    match decision {
        Decision::Report { found } => {
            note(
                io,
                &format!(
                    "{}: its bytes are the envelope {}, not {id}; someone wrote it under a name that is not its own: not opened, left in the folder",
                    entry.name,
                    id_text(&found)
                ),
            )?;
            tally.reported += 1;
        }
        _ if is_stale(entry.modified, run.now) => {
            note(
                io,
                &format!(
                    "{} still does not decode as an envelope more than {STALE_AFTER} seconds on ({}); left in the folder, and you may remove it",
                    entry.name,
                    age(entry.modified, run.now)
                ),
            )?;
            tally.reported += 1;
        }
        _ => {
            note(
                io,
                &format!(
                    "{} does not decode as an envelope yet (it may still be arriving); left for the next run",
                    entry.name
                ),
            )?;
            tally.left += 1;
        }
    }
    Ok(())
}

/// F4 step 5 for a failed message: the envelope is stored as
/// `DIR/{id}.nightside`, so it is held and never opened twice, and can be
/// opened again with `nightside open`.
fn store_failed(
    run: &Run<'_>,
    id: &str,
    why: &str,
    copy: impl FnOnce(&Path) -> Result<(), CliError>,
    tally: &mut Tally,
    io: &mut Io<'_>,
) -> Result<bool, CliError> {
    let kept = run.out_dir.join(format!("{id}{MESSAGE_SUFFIX}"));
    copy(&kept)?;
    note(
        io,
        &format!(
            "message {id} did not open: {why}; its envelope is stored as {}",
            kept.display()
        ),
    )?;
    tally.failed += 1;
    Ok(true)
}

/// Opens a message read whole, and writes it as `inbox` does. Returns
/// whether it is stored.
fn open_small(
    run: &Run<'_>,
    id: &str,
    bytes: &[u8],
    tally: &mut Tally,
    io: &mut Io<'_>,
) -> Result<bool, CliError> {
    let opened = match open_message(bytes, run.keys) {
        Ok(opened) => opened,
        Err(e) => {
            return store_failed(
                run,
                id,
                &e.to_string(),
                |kept| create_file(kept, bytes, Mode::Private),
                tally,
                io,
            );
        }
    };
    // spec/plugins.md, P10, rule 2: written whole into the working
    // directory, then given its name by one rename, as for a large one.
    let work = work_dir(run, id);
    let _ = fs::remove_dir_all(&work);
    let written = write_parts(&work, &opened.parts)
        .and_then(|()| replyfile::write(&work, opened.reply.as_ref()));
    if let Err(e) = written {
        let _ = fs::remove_dir_all(&work);
        return Err(e);
    }
    if !settle(&work, &run.out_dir.join(id))? {
        return taken(run, id, tally, io);
    }
    let mut out = diag::comment(&message_comment(id, opened.reply.is_some()));
    out.push('\n');
    out.push_str(&opened.manifest);
    write_out(io, out.as_bytes())?;
    tally.opened += 1;
    Ok(true)
}

/// The working directory of message `id` in the output directory, where
/// it is written before it gets the name `DIR/{id}` (spec/plugins.md,
/// P10, rules 1 and 2). It holds nothing worth keeping between runs: the
/// message file stays in the folder until the message is stored.
fn work_dir(run: &Run<'_>, id: &str) -> PathBuf {
    run.out_dir.join(format!(".{id}.opening"))
}

/// Another writer gave `DIR/{id}` a whole message first (spec/plugins.md,
/// P10, rule 3): counted as held, as if it had been there, and the
/// message file is removed. Not an error of the run.
fn taken(run: &Run<'_>, id: &str, tally: &mut Tally, io: &mut Io<'_>) -> Result<bool, CliError> {
    note(io, &taken_line(id, &run.out_dir.join(id)))?;
    tally.held += 1;
    Ok(true)
}

/// Copies a message file to `to`, chunk by chunk, never overwriting.
fn copy_file(from: &Path, to: &Path) -> Result<(), CliError> {
    let mut src = File::open(from)
        .map_err(|e| CliError::failure(format!("cannot read {}: {e}", from.display())))?;
    let mut dst = create_new(to, Mode::Private)?;
    let result = std::io::copy(&mut src, &mut dst)
        .and_then(|_| dst.flush())
        .and_then(|()| dst.sync_all());
    if let Err(e) = result {
        drop(dst);
        let _ = fs::remove_file(to);
        return Err(CliError::failure(format!(
            "cannot write {}: {e}",
            to.display()
        )));
    }
    Ok(())
}

/// Opens a large message chunk by chunk, as `open` does a file: each part
/// verified into a temporary file in a work directory, which gets the
/// name `DIR/{id}` only once every part is accepted. Returns whether the
/// message is stored; a read or write problem leaves it in the folder for
/// the next run.
fn open_large(
    run: &Run<'_>,
    id: &str,
    path: &Path,
    mut envelope: EnvelopeFile,
    tally: &mut Tally,
    io: &mut Io<'_>,
) -> Result<bool, CliError> {
    let opened = {
        let head = envelope.head()?;
        open_head(&head, &run.keys.recipient_keys())
    };
    let opened = match opened {
        Ok(opened) => opened,
        Err(e) => {
            return store_failed(
                run,
                id,
                &e.to_string(),
                |kept| copy_file(path, kept),
                tally,
                io,
            );
        }
    };
    let work = work_dir(run, id);
    let _ = fs::remove_dir_all(&work);
    create_private_dir(&work)?;
    let parts = opened.header().sizes.len() as u64;
    for n in 1..=parts {
        let tmp = work.join(format!("part-{n}.tmp"));
        let result = open_part(&opened, n, &tmp, &mut |index, buf| {
            envelope.read_chunk(n, index, buf)
        });
        match result {
            Ok(()) => place(&tmp, &work.join(format!("part-{n}")))?,
            Err(PartFail::Rejected(e)) => {
                let _ = fs::remove_dir_all(&work);
                return store_failed(
                    run,
                    id,
                    &format!("part {n}: {e}"),
                    |kept| copy_file(path, kept),
                    tally,
                    io,
                );
            }
            Err(PartFail::Io(e)) => {
                let _ = fs::remove_dir_all(&work);
                note(
                    io,
                    &format!("message {id}: {}; left for the next run", e.message()),
                )?;
                tally.left += 1;
                return Ok(false);
            }
        }
    }
    let reply = replyfile::target(opened.header(), opened.manifest());
    replyfile::write(&work, reply.as_ref())?;
    if !settle(&work, &run.out_dir.join(id))? {
        return taken(run, id, tally, io);
    }
    let mut out = diag::comment(&message_comment(id, reply.is_some()));
    out.push('\n');
    out.push_str(&diag::render(&diag::manifest(opened.manifest()), false));
    write_out(io, out.as_bytes())?;
    tally.opened += 1;
    Ok(true)
}

/// F4 step 6: removes a message file once its envelope is stored
/// locally, unless `--no-ack`.
fn remove(run: &Run<'_>, path: &Path, tally: &mut Tally, io: &mut Io<'_>) -> Result<(), CliError> {
    if !run.remove {
        return Ok(());
    }
    if let Err(e) = fs::remove_file(path)
        && e.kind() != std::io::ErrorKind::NotFound
    {
        note(io, &format!("cannot remove {}: {e}", path.display()))?;
        tally.reported += 1;
    }
    Ok(())
}

/// F4 step 6: a temporary file more than 86,400 seconds old is removed: a
/// sender that never finished it.
fn temporary(
    run: &Run<'_>,
    entry: &Found,
    tally: &mut Tally,
    io: &mut Io<'_>,
) -> Result<(), CliError> {
    if !run.remove || !is_stale(entry.modified, run.now) {
        return Ok(());
    }
    let path = run.folder.join(&entry.name);
    match fs::remove_file(&path) {
        Ok(()) => {
            note(
                io,
                &format!(
                    "removed {}, a message a sender never finished ({})",
                    entry.name,
                    age(entry.modified, run.now)
                ),
            )?;
            tally.removed_temps += 1;
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => {
            note(io, &format!("cannot remove {}: {e}", path.display()))?;
            tally.reported += 1;
        }
    }
    Ok(())
}
