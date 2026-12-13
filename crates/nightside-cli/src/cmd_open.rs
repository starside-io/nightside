// SPDX-License-Identifier: Apache-2.0 OR MIT
//! `nightside open`: opens an envelope with the key file and writes its
//! parts.
//!
//! A binary envelope file is read chunk by chunk and never whole
//! (spec/carriers/http.md H30): the header and part 0 first, then each part
//! through a [`PartOpener`], whose provisional plaintext goes to a
//! temporary file in the output directory. Only once every part is
//! accepted do the temporary files get their names (spec/sealing.md S15),
//! so a message that fails anywhere leaves no part file behind. Standard
//! input and armor text are read whole, as before. Part files are named
//! `part-<n>` by part number; the sender's `name` is shown in the printed
//! manifest and is never used as a path.

use std::borrow::Cow;
use std::ffi::{OsStr, OsString};
use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use nightside_core::{FULL, OpenedHead, PartNo, ReplyTarget, open, open_head};
use zeroize::Zeroizing;

use crate::args::{self, Opt};
use crate::envfile::EnvelopeFile;
use crate::error::CliError;
use crate::files::{Mode, create_new, create_private_dir, is_dash, key_path, read_input};
use crate::keyfile::KeyFile;
use crate::replyfile;
use crate::{Io, diag, mem, write_out};

const CMD: &str = "open";

pub(crate) const HELP: &str = "\
Usage: nightside open ENVELOPE --out-dir DIR [--key KEYFILE]

Open ENVELOPE ('-' for standard input), a binary envelope or an armor text
block as 'seal --armor' writes (told apart by the first byte; text around
the block is ignored), with every device key in the key file, verify every
part, print the manifest in the 'inspect' format, and
write part n to DIR/part-n (mode 0600). The sender's file names are shown
in the manifest only and are never used as paths. Nothing is written unless
the whole message verifies, and no existing file is overwritten.

A message that can be answered (it carries a receipt) also gets
DIR/reply-to: its receipt id, profile, suite and reply public key, public
facts of its header and manifest and no key, which 'nightside reply
--to-message DIR' reads.

A binary ENVELOPE file of any size is read in chunks of 1 MiB, never
whole: each part is written to a temporary file in DIR as it verifies,
and the files are given their names only once every part is accepted (a
part of kind secret is held in memory until it is accepted). DIR needs
room for the whole message.

Options:
  --out-dir DIR   Directory for the part files, created (0700) if missing
  --key KEYFILE   Key file (default: the key file 'init' writes)
";

const OPTS: &[Opt] = &[Opt::value("out-dir"), Opt::value("key")];

pub(crate) fn run(args: &[OsString], io: &mut Io<'_>) -> Result<(), CliError> {
    let parsed = args::parse(CMD, args, OPTS)?;
    if parsed.help {
        return write_out(io, HELP.as_bytes());
    }
    let envelope_path = args::one_positional(CMD, &parsed, "ENVELOPE")?;
    let out_dir = PathBuf::from(parsed.required("out-dir", CMD)?);
    let keys = KeyFile::load(&key_path(parsed.value("key"))?)?;
    if is_binary_file(envelope_path) {
        return open_file(Path::new(envelope_path), &out_dir, &keys, io);
    }
    let file = read_input(envelope_path, io)?;
    crate::carrier_file::expect_message(&file)?;
    let envelope = read_envelope_file(&file)?;

    let opened = open_message(&envelope, &keys)
        .map_err(|e| CliError::failure(format!("cannot open the envelope: {e}")))?;
    write_parts(&out_dir, &opened.parts)?;
    replyfile::write(&out_dir, opened.reply.as_ref())?;
    let mut text = diag::comment(comment(opened.reply.is_some()));
    text.push('\n');
    text.push_str(&opened.manifest);
    write_out(io, text.as_bytes())
}

/// The comment before the printed manifest.
fn comment(reply: bool) -> &'static str {
    if reply {
        "manifest; part n is written to part-n in the output directory, and what a reply needs to reply-to ('nightside reply --to-message DIR')"
    } else {
        "manifest; part n is written to part-n in the output directory"
    }
}

/// The envelope of a `.nightside` file: its bytes when binary, or the
/// envelope of its armor block (spec/armor.md, A5). No drop limit applies
/// to a local file, so the compact cap is the largest there is.
pub(crate) fn read_envelope_file(file: &[u8]) -> Result<Cow<'_, [u8]>, CliError> {
    nightside_armor::read_nightside_file(file, u64::MAX)
        .map_err(|e| CliError::failure(format!("cannot read the envelope: {e}")))
}

/// A message opened and verified in memory, shared with `inbox`.
pub(crate) struct OpenedMessage {
    /// The manifest in the `inspect` format, ending with a newline.
    pub(crate) manifest: String,
    /// Every part's plaintext, part 1 first, wiped on drop.
    pub(crate) parts: Vec<Zeroizing<Vec<u8>>>,
    /// What a reply needs, when the message can be answered (H35).
    pub(crate) reply: Option<ReplyTarget>,
}

/// Opens `envelope` with every device key of `keys` and every part,
/// verified, in memory. Nothing is written.
pub(crate) fn open_message(
    envelope: &[u8],
    keys: &KeyFile,
) -> Result<OpenedMessage, nightside_core::Error> {
    let recipient_keys = keys.recipient_keys();
    let opened = open(envelope, &recipient_keys)?;
    let parts = opened
        .open_all_parts()?
        .into_iter()
        .map(Zeroizing::new)
        .collect();
    Ok(OpenedMessage {
        manifest: diag::render(&diag::manifest(opened.manifest()), false),
        parts,
        reply: replyfile::target(opened.header(), opened.manifest()),
    })
}

/// Creates every part file first, then writes them. If any step fails,
/// the files created here are removed again.
pub(crate) fn write_parts(dir: &Path, parts: &[Zeroizing<Vec<u8>>]) -> Result<(), CliError> {
    create_private_dir(dir)?;
    let mut created: Vec<(PathBuf, fs::File)> = Vec::new();
    let result = (|| {
        for n in 1..=parts.len() {
            let path = dir.join(format!("part-{n}"));
            let file = create_new(&path, Mode::Private)?;
            created.push((path, file));
        }
        for (n, ((path, file), part)) in created.iter_mut().zip(parts).enumerate() {
            if n > 0 {
                pause_between_parts();
            }
            file.write_all(part)
                .and_then(|()| file.sync_all())
                .map_err(|e| CliError::failure(format!("cannot write {}: {e}", path.display())))?;
        }
        Ok(())
    })();
    if result.is_err() {
        for (path, file) in created {
            drop(file);
            let _ = fs::remove_file(path);
        }
    }
    result
}

/// Test only, and only in a debug build: when the environment variable
/// `NIGHTSIDE_TEST_PAUSE_BETWEEN_PARTS` names a path, [`write_parts`]
/// creates that file after its first part is written and waits, for at
/// most a minute, until the file is gone, so that a test can kill the
/// process between two part writes (spec/plugins.md, P10, "How it is
/// shown"). A release build reads no such variable.
#[cfg(debug_assertions)]
fn pause_between_parts() {
    use std::time::{Duration, Instant};
    let Some(marker) = std::env::var_os("NIGHTSIDE_TEST_PAUSE_BETWEEN_PARTS") else {
        return;
    };
    let marker = PathBuf::from(marker);
    if fs::write(&marker, b"").is_err() {
        return;
    }
    let start = Instant::now();
    while marker.exists() && start.elapsed() < Duration::from_secs(60) {
        std::thread::sleep(Duration::from_millis(10));
    }
}

#[cfg(not(debug_assertions))]
fn pause_between_parts() {}

/// Whether `path` is a regular file that starts with a CBOR array head:
/// a binary envelope, read in chunks (spec/armor.md, A5: anything else is
/// armor text).
fn is_binary_file(path: &OsStr) -> bool {
    if is_dash(path) {
        return false;
    }
    let Ok(mut file) = fs::File::open(path) else {
        return false;
    };
    if !file.metadata().is_ok_and(|m| m.is_file()) {
        return false;
    }
    let mut first = [0u8; 1];
    file.read_exact(&mut first).is_ok() && (0x80..=0x9b).contains(&first[0])
}

/// Opens a binary envelope file chunk by chunk and writes its parts.
fn open_file(path: &Path, out_dir: &Path, keys: &KeyFile, io: &mut Io<'_>) -> Result<(), CliError> {
    let fail =
        |e: CliError| CliError::failure(format!("cannot open the envelope: {}", e.message()));
    let mut envelope = EnvelopeFile::open(path).map_err(fail)?;
    let opened = {
        let head = envelope.head().map_err(fail)?;
        open_head(&head, &keys.recipient_keys())
            .map_err(|e| CliError::failure(format!("cannot open the envelope: {e}")))?
    };
    let parts = opened.header().sizes.len() as u64;
    let finals: Vec<PathBuf> = (1..=parts)
        .map(|n| out_dir.join(format!("part-{n}")))
        .collect();
    for path in &finals {
        if path.exists() {
            return Err(CliError::failure(format!(
                "{} already exists; it is never overwritten",
                path.display()
            )));
        }
    }
    create_private_dir(out_dir)?;
    let temps: Vec<PathBuf> = (1..=parts)
        .map(|n| out_dir.join(format!(".part-{n}.nightside-tmp")))
        .collect();
    let result = (|| {
        for (n, tmp) in (1..=parts).zip(&temps) {
            open_part(&opened, n, tmp, &mut |index, buf| {
                envelope.read_chunk(n, index, buf)
            })
            .map_err(|e| match e {
                PartFail::Io(e) => e,
                PartFail::Rejected(e) => {
                    CliError::failure(format!("cannot open the envelope: {e}"))
                }
            })?;
        }
        place_all(&temps, &finals)
    })();
    for tmp in &temps {
        let _ = fs::remove_file(tmp);
    }
    result?;
    let reply = replyfile::target(opened.header(), opened.manifest());
    replyfile::write(out_dir, reply.as_ref())?;
    let mut text = diag::comment(comment(reply.is_some()));
    text.push('\n');
    text.push_str(&diag::render(&diag::manifest(opened.manifest()), false));
    write_out(io, text.as_bytes())
}

/// Gives the sealed bytes of one chunk index of a part into a buffer.
pub(crate) type FetchChunk<'a> = dyn FnMut(u64, &mut Vec<u8>) -> Result<(), CliError> + 'a;

/// Why a part was not written.
pub(crate) enum PartFail {
    /// Reading or writing failed; the part may be tried again.
    Io(CliError),
    /// The part did not verify: the message is rejected (S8).
    Rejected(nightside_core::Error),
}

/// Opens part `part` of `opened` chunk by chunk, `fetch` giving the sealed
/// bytes of each chunk index in order, and writes its plaintext to the new
/// file `tmp` (0600, a leftover of an earlier run replaced). The bytes in
/// `tmp` are provisional until this returns `Ok` (S15); on an error the
/// caller deletes `tmp`. A part of kind `secret` is written only once
/// accepted. Memory: one sealed chunk here and one plaintext chunk in the
/// opener.
pub(crate) fn open_part(
    opened: &OpenedHead,
    part: u64,
    tmp: &Path,
    fetch: &mut FetchChunk<'_>,
) -> Result<(), PartFail> {
    let number = PartNo::new(part).ok_or(PartFail::Rejected(nightside_core::Error::OutOfRange))?;
    let mut opener = opened.part(number).map_err(PartFail::Rejected)?;
    let _ = fs::remove_file(tmp);
    let mut out = create_new(tmp, Mode::Private).map_err(PartFail::Io)?;
    let write_err = |e: std::io::Error| {
        PartFail::Io(CliError::failure(format!(
            "cannot write {}: {e}",
            tmp.display()
        )))
    };
    let mut buf = Vec::with_capacity(FULL);
    let _held = mem::hold(2 * FULL);
    for index in 0..opener.chunk_count() {
        fetch(index, &mut buf).map_err(PartFail::Io)?;
        let plain = opener.open_chunk(&buf).map_err(PartFail::Rejected)?;
        out.write_all(plain.provisional_bytes())
            .map_err(write_err)?;
    }
    let accepted = opener.finish().map_err(PartFail::Rejected)?;
    if let Some(whole) = accepted.into_plaintext().map(Zeroizing::new) {
        out.write_all(&whole).map_err(write_err)?;
    }
    out.sync_all().map_err(write_err)
}

/// Gives the accepted temporary file `tmp` its name `to`, never
/// replacing a file: a hard link that fails if `to` exists, then the
/// temporary name removed. Where the file system has no hard links (FAT
/// on a removable disk), a rename after checking that `to` is absent.
pub(crate) fn place(tmp: &Path, to: &Path) -> Result<(), CliError> {
    match fs::hard_link(tmp, to) {
        Ok(()) => {
            let _ = fs::remove_file(tmp);
            Ok(())
        }
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists || to.exists() => {
            Err(CliError::failure(format!(
                "{} already exists; it is never overwritten",
                to.display()
            )))
        }
        Err(_) => fs::rename(tmp, to)
            .map_err(|e| CliError::failure(format!("cannot write {}: {e}", to.display()))),
    }
}

/// Places every accepted part; if one cannot be placed, the ones placed
/// here are removed again.
fn place_all(temps: &[PathBuf], finals: &[PathBuf]) -> Result<(), CliError> {
    for (i, (tmp, to)) in temps.iter().zip(finals).enumerate() {
        if let Err(e) = place(tmp, to) {
            for placed in &finals[..i] {
                let _ = fs::remove_file(placed);
            }
            return Err(e);
        }
    }
    Ok(())
}
