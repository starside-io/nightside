// SPDX-License-Identifier: Apache-2.0 OR MIT
//! `nightside open`: opens an envelope with the key file and writes its
//! parts.
//!
//! Every part is opened and verified in memory before any file is written,
//! so a message that fails anywhere leaves no part file behind. Part files
//! are named `part-<n>` by part number; the sender's `name` is shown in the
//! printed manifest and is never used as a path.

use std::borrow::Cow;
use std::ffi::OsString;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use nightside_core::open;
use zeroize::Zeroizing;

use crate::args::{self, Opt};
use crate::error::CliError;
use crate::files::{Mode, create_new, create_private_dir, key_path, read_input};
use crate::keyfile::KeyFile;
use crate::{Io, diag, write_out};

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
    let file = read_input(envelope_path, io)?;
    let envelope = read_envelope_file(&file)?;

    let opened = open_message(&envelope, &keys)
        .map_err(|e| CliError::failure(format!("cannot open the envelope: {e}")))?;
    write_parts(&out_dir, &opened.parts)?;
    let mut text = diag::comment("manifest; part n is written to part-n in the output directory");
    text.push('\n');
    text.push_str(&opened.manifest);
    write_out(io, text.as_bytes())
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
        for ((path, file), part) in created.iter_mut().zip(parts) {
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
