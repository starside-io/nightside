// SPDX-License-Identifier: Apache-2.0 OR MIT
//! `nightside fingerprint`: prints the owner fingerprint of a descriptor or
//! key file.

use std::ffi::OsString;
use std::path::Path;

use nightside_core::Descriptor;

use crate::args::{self, Opt};
use crate::error::CliError;
use crate::files::{is_dash, read_input};
use crate::keyfile::{KeyFile, read_key_bytes};
use crate::{Io, write_out};

const CMD: &str = "fingerprint";

pub(crate) const HELP: &str = "\
Usage: nightside fingerprint FILE

Print the owner fingerprint (52 characters of base32) of FILE, a descriptor
('-' for standard input) or a key file, and nothing else. The descriptor's
signatures are not checked; 'inspect' reports them.
";

pub(crate) fn run(args: &[OsString], io: &mut Io<'_>) -> Result<(), CliError> {
    let parsed = args::parse(CMD, args, &[] as &[Opt])?;
    if parsed.help {
        return write_out(io, HELP.as_bytes());
    }
    let path = args::one_positional(CMD, &parsed, "FILE")?;
    let bytes = read_input(path, io)?;
    let fingerprint = match Descriptor::decode(&bytes) {
        Ok(d) => d
            .fingerprint()
            .map_err(|e| CliError::failure(format!("descriptor has no fingerprint: {e}")))?,
        Err(_) if is_dash(path) => {
            return Err(CliError::failure("standard input is not a descriptor"));
        }
        Err(_) => {
            // Not a descriptor: read it again as a key file, with the
            // permission check.
            let key_bytes = read_key_bytes(Path::new(path))?;
            KeyFile::decode(&key_bytes)
                .map_err(|_| {
                    CliError::failure(format!(
                        "{} is not a descriptor or key file",
                        Path::new(path).display()
                    ))
                })?
                .fingerprint()?
        }
    };
    write_out(io, format!("{}\n", fingerprint.to_base32()).as_bytes())
}
