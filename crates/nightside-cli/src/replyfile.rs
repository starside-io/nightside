// SPDX-License-Identifier: Apache-2.0 OR MIT
//! The `reply-to` file `open` and `inbox` write next to the parts of a
//! message that can be answered, and `reply` reads.
//!
//! The file's form, its writer and its reader are
//! `nightside_core::reply_file`, which the owner WebAssembly build behind
//! `@starside-io/nightside` uses too. This module reads and writes the
//! file.

use std::fs;
use std::path::Path;

use nightside_core::reply_file::{parse_reply_file, reply_file_text};
use nightside_core::{Header, Manifest, ReplyTarget};

use crate::error::CliError;
use crate::files::{Mode, create_file};

/// The file's name in a message directory.
pub(crate) use nightside_core::reply_file::REPLY_FILE;

/// The reply target of a message, when it can be answered: a 32-byte
/// receipt id, a reply key of the message's suite, a profile that takes
/// replies.
pub(crate) fn target(header: &Header, manifest: &Manifest) -> Option<ReplyTarget> {
    ReplyTarget::of(header, manifest)
}

/// Writes `DIR/reply-to` (0600, never overwriting) for `target`, if any.
pub(crate) fn write(dir: &Path, target: Option<&ReplyTarget>) -> Result<(), CliError> {
    match target {
        Some(target) => create_file(
            &dir.join(REPLY_FILE),
            reply_file_text(target).as_bytes(),
            Mode::Private,
        ),
        None => Ok(()),
    }
}

/// Reads `DIR/reply-to`.
pub(crate) fn read(dir: &Path) -> Result<ReplyTarget, CliError> {
    let path = dir.join(REPLY_FILE);
    let shown = path.display();
    let bytes = match fs::read(&path) {
        Ok(bytes) => bytes,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Err(CliError::failure(format!(
                "{} has no {REPLY_FILE} file, so the message cannot be answered: it carries no receipt (its sender sent it without one, or its profile takes no replies), or it was not saved by 'nightside inbox' or 'nightside open' of version 0.4 or later",
                dir.display()
            )));
        }
        Err(e) => return Err(CliError::failure(format!("cannot read {shown}: {e}"))),
    };
    parse_reply_file(&bytes).ok_or_else(|| {
        CliError::failure(format!(
            "{shown} is not a reply-to file as 'nightside inbox' writes it"
        ))
    })
}
