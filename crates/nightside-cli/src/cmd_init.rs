// SPDX-License-Identifier: Apache-2.0 OR MIT
//! `nightside init`: creates the key file.

use std::ffi::OsString;
use std::path::PathBuf;

use crate::args::{self, Opt};
use crate::error::CliError;
use crate::files::{create_private_dir, default_dir};
use crate::keyfile::{KEY_FILE_NAME, KeyFile};
use crate::{Io, write_out};

const CMD: &str = "init";

pub(crate) const HELP: &str = "\
Usage: nightside init [--dir DIR]

Generate owner signing keys (Ed25519 and ML-DSA-87) and one device key with a
key pair for each launch suite (mlkem1024-p384 and xwing) under a random
8-byte kid, and write them to a new key file DIR/key.cbor with mode 0600.
An existing key file is never overwritten. Prints the owner fingerprint and
the key file path. Prints no secret.

Options:
  --dir DIR   Key directory (default: $XDG_CONFIG_HOME/nightside, or
              ~/.config/nightside). Created with mode 0700 if missing.
";

const OPTS: &[Opt] = &[Opt::value("dir")];

pub(crate) fn run(args: &[OsString], io: &mut Io<'_>) -> Result<(), CliError> {
    let parsed = args::parse(CMD, args, OPTS)?;
    if parsed.help {
        return write_out(io, HELP.as_bytes());
    }
    args::no_positionals(CMD, &parsed)?;
    let dir = match parsed.value("dir") {
        Some(dir) => PathBuf::from(dir),
        None => default_dir()?,
    };
    let path = dir.join(KEY_FILE_NAME);
    if path.exists() {
        return Err(CliError::failure(format!(
            "{} already exists; it is never overwritten",
            path.display()
        )));
    }
    create_private_dir(&dir)?;
    let keys = KeyFile::generate()?;
    keys.create(&path)?;
    let fingerprint = keys.fingerprint()?.to_base32();
    write_out(
        io,
        format!("fingerprint {fingerprint}\nkey file {}\n", path.display()).as_bytes(),
    )
}
