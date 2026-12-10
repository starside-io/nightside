// SPDX-License-Identifier: Apache-2.0 OR MIT
//! `nightside qr`: shows a sealed message or a signed descriptor as QR
//! codes, and reads scanned frames back (spec/carriers/qr.md).
//!
//! The frames, the set builder and the QR encoder are nightside-carriers'
//! `qr` feature; this module adds the files, the terminal and standard
//! input. SHA-256 for the tag is nightside-core's (libcrux).
//!
//! Reading keeps every frame in memory only (Q4): nothing is written until
//! a set is complete, its tag checks and its payload decodes as what its
//! frames say (Q5 step 1).

use std::ffi::OsStr;
use std::ffi::OsString;
use std::io::{BufRead, BufReader, Write};
use std::path::Path;

use nightside_carriers::qr::{
    self, DEFAULT_FRAME_BYTES, Kind, Level, MAX_FRAME_BYTES, MIN_FRAME_BYTES, Progress, Reader,
    Scan,
};

use crate::args::{self, Opt};
use crate::error::CliError;
use crate::files::{self, Mode};
use crate::{Io, note, write_out};

const CMD: &str = "qr";

pub(crate) const HELP: &str = "\
Usage: nightside qr FILE [--svg DIR | --text] [--frame-bytes N] [--level L|M|Q|H]
       nightside qr --read --out FILE

Show FILE, a sealed message (binary or armor) or a signed descriptor ('-'
for standard input), as QR codes, one frame per code (spec/carriers/qr.md,
Q2 and Q3), on the terminal. The codes are drawn for a dark terminal
background; scan them in any order.

With --read, read frames as lines of text from standard input (from a
scanner that types, or pasted), in any order, and write the message or
descriptor they carry to FILE once every frame of its set is read and
checked (Q4, Q5). Until then nothing is written; progress and the missing
codes go to standard error. A line that holds an address is named as one.

Options:
  --svg DIR          Write each code to DIR as an SVG file instead, named
                     TAG-I-of-N.svg. DIR is created if missing; no file is
                     overwritten
  --text             Print the frame texts instead, one per line
  --frame-bytes N    Payload bytes per code, 16 to 2667, and at most what
                     one code holds at the level: 2667 at L, 2101 at M,
                     1495 at Q, 1140 at H. Default: 1000
  --level L|M|Q|H    Error correction level. Default: M; Q for print that
                     may be folded or worn
  --read             Read frames from standard input
  --out FILE         With --read: where to write what the frames carry
                     ('-' for standard output). FILE is never overwritten
";

const OPTS: &[Opt] = &[
    Opt::value("svg"),
    Opt::flag("text"),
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
    if parsed.flag("read") {
        for name in ["svg", "text", "frame-bytes", "level"] {
            if parsed.opts.iter().any(|(n, _)| *n == name) {
                return Err(args::usage(
                    CMD,
                    format!("--{name} cannot be used with --read"),
                ));
            }
        }
        args::no_positionals(CMD, &parsed)?;
        let out = parsed.required("out", CMD)?;
        return read(out, io);
    }
    if parsed.value("out").is_some() {
        return Err(args::usage(CMD, "--out is for --read"));
    }
    let file = args::one_positional(CMD, &parsed, "FILE")?;
    let level = match parsed.value("level") {
        None => Level::M,
        Some(value) => Level::from_letter(args::text(CMD, "level", value)?)
            .ok_or_else(|| args::usage(CMD, "--level must be L, M, Q or H"))?,
    };
    let frame_bytes = match parsed.value("frame-bytes") {
        None => DEFAULT_FRAME_BYTES,
        Some(value) => {
            let n = args::number(CMD, "frame-bytes", value)?;
            usize::try_from(n)
                .ok()
                .filter(|n| (MIN_FRAME_BYTES..=MAX_FRAME_BYTES).contains(n))
                .ok_or_else(|| {
                    args::usage(
                        CMD,
                        format!("--frame-bytes must be {MIN_FRAME_BYTES} to {MAX_FRAME_BYTES}"),
                    )
                })?
        }
    };
    // Q3 step 1: one frame must fit one code at the chosen level.
    let most = qr::max_frame_bytes(level);
    if frame_bytes > most {
        return Err(args::usage(
            CMD,
            format!(
                "--frame-bytes {frame_bytes} does not fit one code at level {}: at most {most}",
                level.letter()
            ),
        ));
    }
    let output = match (parsed.value("svg"), parsed.flag("text")) {
        (Some(_), true) => {
            return Err(args::usage(CMD, "--svg and --text cannot be used together"));
        }
        (Some(dir), false) => Output::Svg(dir),
        (None, true) => Output::Text,
        (None, false) => Output::Terminal,
    };
    show(file, frame_bytes, level, &output, io)
}

/// Where `show` puts the codes.
enum Output<'a> {
    Terminal,
    Text,
    Svg(&'a OsStr),
}

/// SHA-256 for the tag of Q3, through nightside-core (libcrux).
/// `body_hash` refuses only an input the library cannot take in one call
/// (over `u32::MAX` bytes), which a QR payload (at most 32,768 bytes)
/// never is; were it to fail, the zero digest matches no tag, so a set
/// would be dropped, never accepted.
fn sha256(data: &[u8]) -> [u8; 32] {
    nightside_core::body_hash(data).map_or([0; 32], |h| h.0)
}

/// What `kind` is called in messages.
const fn what(kind: Kind) -> &'static str {
    match kind {
        Kind::Message => "message",
        Kind::Descriptor => "descriptor",
    }
}

/// The payload of FILE and its kind: a compact envelope (a `.nightside`
/// file, binary or armor), or a signed descriptor.
fn payload(file: &[u8], shown: &str) -> Result<(Kind, Vec<u8>), CliError> {
    if let Ok(envelope) = crate::cmd_open::read_envelope_file(file)
        && qr::decodes_as(Kind::Message, &envelope)
    {
        return Ok((Kind::Message, envelope.into_owned()));
    }
    if qr::decodes_as(Kind::Descriptor, file) {
        return Ok((Kind::Descriptor, file.to_vec()));
    }
    Err(CliError::failure(format!(
        "{shown} is neither a sealed message nor a signed descriptor"
    )))
}

/// Whether an envelope's header carries a receipt id (Q8): no drop can be
/// asked about it over QR, and its reply key costs codes.
fn carries_receipt(envelope: &[u8]) -> bool {
    nightside_core::Envelope::decode(envelope).is_ok_and(|e| e.header().receipt.is_some())
}

fn show(
    file: &OsStr,
    frame_bytes: usize,
    level: Level,
    output: &Output<'_>,
    io: &mut Io<'_>,
) -> Result<(), CliError> {
    let bytes = files::read_input(file, io)?;
    let shown = if files::is_dash(file) {
        "standard input".to_string()
    } else {
        Path::new(file).display().to_string()
    };
    let (kind, payload) = payload(&bytes, &shown)?;
    if kind == Kind::Message && carries_receipt(&payload) {
        note(
            io,
            "this message carries a receipt, which cannot be checked over QR codes (Q8); sealing it with --no-receipt gives fewer codes",
        )?;
    }
    let frames = qr::frames(kind, &payload, frame_bytes, sha256)
        .map_err(|e| CliError::failure(format!("cannot show {shown}: {e}")))?;
    if let Output::Text = output {
        let mut text = frames.join("\n");
        text.push('\n');
        return write_out(io, text.as_bytes());
    }
    let mut symbols = Vec::with_capacity(frames.len());
    for frame in &frames {
        let symbol = qr::encode(frame, level)
            .map_err(|e| CliError::failure(format!("cannot draw a code: {e}")))?;
        symbols.push(symbol);
    }
    let count = symbols.len();
    match output {
        Output::Svg(dir) => {
            let dir = Path::new(dir);
            files::create_private_dir(dir)?;
            let tag = qr::tag(&payload, sha256).to_ascii_lowercase();
            let mut written = String::new();
            for (i, symbol) in symbols.iter().enumerate() {
                let path = dir.join(format!("{tag}-{}-of-{count}.svg", i + 1));
                files::create_file(&path, qr::to_svg(symbol).as_bytes(), Mode::Public)?;
                written.push_str(&format!("{}\n", path.display()));
            }
            write_out(io, written.as_bytes())
        }
        Output::Terminal | Output::Text => {
            let mut text = String::new();
            for (i, symbol) in symbols.iter().enumerate() {
                text.push_str(&format!(
                    "{} code {} of {count} (version {}, level {})\n",
                    what(kind),
                    i + 1,
                    symbol.version(),
                    level.letter()
                ));
                text.push_str(&qr::to_terminal(symbol));
                text.push('\n');
            }
            write_out(io, text.as_bytes())
        }
    }
}

/// One progress line: `message XJK3KIVJDAPYJLBQ: 3 of 9 codes read,
/// missing 4, 7`.
fn progress_line(p: &Progress) -> String {
    let missing: Vec<String> = p.missing.iter().map(u8::to_string).collect();
    let mut line = format!(
        "{} {}: {} of {} codes read",
        what(p.kind),
        p.tag,
        p.have,
        p.count
    );
    if !missing.is_empty() {
        line.push_str(", missing ");
        line.push_str(&missing.join(", "));
    }
    line
}

fn read(out: &OsStr, io: &mut Io<'_>) -> Result<(), CliError> {
    if !files::is_dash(out) && Path::new(out).exists() {
        return Err(CliError::failure(format!(
            "{} already exists; it is never overwritten",
            Path::new(out).display()
        )));
    }
    let mut reader = Reader::new(sha256);
    let done = {
        // Standard input is read line by line, so a scanner that types can
        // stop as soon as a set is complete.
        let mut input = BufReader::new(&mut *io.stdin);
        let mut done = None;
        loop {
            let mut line = Vec::new();
            let n = input
                .read_until(b'\n', &mut line)
                .map_err(|e| CliError::failure(format!("cannot read standard input: {e}")))?;
            if n == 0 {
                break;
            }
            done = scan_line(&mut reader, &line, &mut *io.stderr)?;
            if done.is_some() {
                break;
            }
        }
        done
    };
    if let Some(payload) = done {
        return finish(out, &payload, io);
    }
    let open = reader.progress();
    if open.is_empty() {
        return Err(CliError::failure(
            "the input ended before every code of a set was read",
        ));
    }
    let sets: Vec<String> = open.iter().map(progress_line).collect();
    Err(CliError::failure(format!(
        "the input ended before every code of a set was read: {}",
        sets.join("; ")
    )))
}

/// One line on standard error, as [`note`] writes it.
fn say(stderr: &mut dyn Write, line: &str) -> Result<(), CliError> {
    let line: String = line
        .chars()
        .map(|c| if c.is_control() { '?' } else { c })
        .collect();
    writeln!(stderr, "nightside: {line}")
        .map_err(|e| CliError::failure(format!("cannot write to standard error: {e}")))
}

/// Scans one line and reports on it. Returns the payload of a set that is
/// complete, checked, and decodes as what its frames say.
fn scan_line(
    reader: &mut Reader,
    line: &[u8],
    stderr: &mut dyn Write,
) -> Result<Option<qr::Payload>, CliError> {
    let text = String::from_utf8_lossy(line);
    let trimmed = text.trim_matches([' ', '\t', '\r', '\n']);
    if trimmed.is_empty() {
        return Ok(None);
    }
    match reader.scan(&text) {
        Scan::NotAFrame => {
            if nightside_discovery::parse_address(trimmed).is_ok() {
                say(
                    stderr,
                    &format!(
                        "this code holds an address, not a frame: {trimmed} (give it to 'nightside send --to')"
                    ),
                )?;
            } else {
                say(stderr, "not a Nightside code; skipped")?;
            }
        }
        Scan::Damaged(e) => say(stderr, &format!("a damaged code ({e}); scan it again"))?,
        Scan::Added(p) => say(stderr, &progress_line(&p))?,
        Scan::Repeat(p) => say(stderr, &format!("already read; {}", progress_line(&p)))?,
        Scan::Conflict(p) => say(
            stderr,
            &format!(
                "a code that differs from one already read, kept aside; {}",
                progress_line(&p)
            ),
        )?,
        Scan::SetDamaged { kind, tag } => say(
            stderr,
            &format!(
                "the codes of {} {tag} do not rebuild it: dropped every code of it; scan them again",
                what(kind)
            ),
        )?,
        Scan::TooLarge { kind, tag } => say(
            stderr,
            &format!(
                "{} {tag} is over 32768 bytes, too large for QR codes: dropped",
                what(kind)
            ),
        )?,
        Scan::Complete(payload) => {
            if qr::decodes_as(payload.kind, &payload.bytes) {
                return Ok(Some(payload));
            }
            say(
                stderr,
                &format!(
                    "refused {} {}: its codes say it is a {}, and it is not one",
                    what(payload.kind),
                    payload.tag,
                    what(payload.kind)
                ),
            )?;
        }
    }
    Ok(None)
}

fn finish(out: &OsStr, payload: &qr::Payload, io: &mut Io<'_>) -> Result<(), CliError> {
    files::write_output(out, &payload.bytes, Mode::Public, io)?;
    let to = if files::is_dash(out) {
        "standard output".to_string()
    } else {
        Path::new(out).display().to_string()
    };
    note(
        io,
        &format!(
            "read the {} {}: {} bytes written to {to}",
            what(payload.kind),
            payload.tag,
            payload.bytes.len()
        ),
    )
}
