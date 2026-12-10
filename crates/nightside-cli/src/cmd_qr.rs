// SPDX-License-Identifier: Apache-2.0 OR MIT
//! `nightside qr`: shows a sealed message or a signed descriptor as QR
//! codes, and reads scanned frames back (spec/carriers/qr.md). Not built
//! yet.

use std::ffi::OsString;

use crate::args::{self, Opt};
use crate::error::CliError;
use crate::{Io, write_out};

const CMD: &str = "qr";

pub(crate) const HELP: &str = "\
Usage: nightside qr FILE [--svg DIR] [--frame-bytes N] [--level L|M|Q|H]
       nightside qr --read --out FILE

Show FILE, a sealed message or a signed descriptor ('-' for standard
input), as QR codes, one frame per code (spec/carriers/qr.md, Q2 and Q3),
on the terminal, or as SVG files with --svg.

With --read, read frames as lines of text from standard input (from a
scanner that types, or pasted), in any order, and write the message or
descriptor they carry to FILE once every frame of its set is read (Q4).

Not built yet.

Options:
  --svg DIR          Write each code to DIR as an SVG file instead
  --frame-bytes N    Payload bytes per code, 16 to 2667. Default: 1000
  --level L|M|Q|H    Error correction level. Default: M
  --read             Read frames from standard input
  --out FILE         With --read: where to write what the frames carry.
                     FILE is never overwritten
";

const OPTS: &[Opt] = &[
    Opt::value("svg"),
    Opt::value("frame-bytes"),
    Opt::value("level"),
    Opt::flag("read"),
    Opt::value("out"),
];

pub(crate) fn run(args: &[OsString], io: &mut Io<'_>) -> Result<(), CliError> {
    let parsed = args::parse(CMD, args, OPTS)?;
    if parsed.help {
        return write_out(io, HELP.as_bytes());
    }
    Err(CliError::failure("qr: the QR carrier is not built yet"))
}
