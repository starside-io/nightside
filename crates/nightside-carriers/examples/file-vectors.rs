// SPDX-License-Identifier: Apache-2.0 OR MIT
//! Writes test-vectors/v1/file/ (spec/carriers/file.md, "Test vectors")
//! from tests/support/file.rs, and serves as the conformance suite's Rust
//! glue for the file carrier (conformance/carriers/file.mjs).
//!
//! Usage: cargo run -p nightside-carriers --example file-vectors --features file,drop
//!
//! With no argument it writes the vectors. Everything is built from files
//! already under test-vectors/v1/, so running it twice writes identical
//! files. Files in file/ that are not part of the vector set are removed.
//!
//! With a command, it reads files through `nightside_carriers::file` and
//! prints the result on standard output. A refusal exits with code 1 and
//! standard error starting with the failure's name and a colon.
//!
//! - `read FILE CAP`: E3 with no expected kind. Prints
//!   `envelope FORM HEX` (the envelope's bytes) or `descriptor HEX`.
//! - `expect FILE message|descriptor CAP`: E3 for a reader that expects
//!   one kind. Prints the kind found; a refusal's standard error starts
//!   with `wrong-kind KIND:`, KIND the kind found.
//! - `name ENVELOPE`: E2, the default name of the message in the file.
//! - `messages FILE...`: E7 steps 1 to 4 for each file in turn, with no
//!   cap. Prints one line per file: `opened ID` or the failure's name.
//! - `descriptor FILE [PINNED]`: E6. Prints `valid FINGERPRINT pinned` or
//!   `valid FINGERPRINT unpinned`.

use std::collections::BTreeSet;
use std::fs;
use std::path::Path;
use std::process::ExitCode;

use nightside_carriers::file::{
    Expected, FileError, FileKind, HeldIds, check_descriptor_file, expect, read_message,
};
use nightside_core::Fingerprint;

#[path = "../tests/support/file.rs"]
mod support;

fn existing(dir: &Path, prefix: &str, out: &mut BTreeSet<String>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries {
        let entry = entry.expect("read file/ entry");
        let name = entry.file_name().into_string().expect("UTF-8 file name");
        if entry.file_type().expect("file type").is_dir() {
            existing(&entry.path(), &format!("{prefix}{name}/"), out);
        } else {
            out.insert(format!("{prefix}{name}"));
        }
    }
}

fn write_vectors() {
    let dir = support::v1_dir().join("file");
    let files = support::all_files();
    let wanted: BTreeSet<String> = files.iter().map(|(name, _)| name.clone()).collect();
    let mut on_disk = BTreeSet::new();
    existing(&dir, "", &mut on_disk);
    for stale in on_disk.difference(&wanted) {
        fs::remove_file(dir.join(stale)).expect("remove stale file");
        println!("removed {stale}");
    }
    let mut total = 0;
    for (name, bytes) in &files {
        let path = dir.join(name);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).expect("create directory");
        }
        fs::write(path, bytes).expect("write vector");
        total += bytes.len();
    }
    println!("wrote {} files, {} bytes", files.len(), total);
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn read(path: &str) -> Result<Vec<u8>, String> {
    fs::read(path).map_err(|e| format!("cannot read {path}: {e}"))
}

fn cap(text: &str) -> Result<u64, String> {
    text.parse().map_err(|_| format!("not a cap: {text}"))
}

/// A refusal: the failure's name, then the message.
fn refused(e: &FileError) -> String {
    format!("{}: {e}", e.name())
}

fn command(args: &[String]) -> Result<String, Result<String, String>> {
    let usage = || Err("usage: see the top of examples/file-vectors.rs".to_owned());
    let words: Vec<&str> = args.iter().map(String::as_str).collect();
    match words.as_slice() {
        ["read", file, c] => {
            let bytes = read(file).map_err(Err)?;
            let c = cap(c).map_err(Err)?;
            if FileKind::of(&bytes) == FileKind::Descriptor {
                return Ok(format!("descriptor {}", hex(&bytes)));
            }
            let m = read_message(&bytes, c).map_err(|e| Ok(refused(&e)))?;
            Ok(format!(
                "envelope {} {}",
                m.form().name(),
                hex(m.envelope_bytes())
            ))
        }
        ["expect", file, kind, c] => {
            let bytes = read(file).map_err(Err)?;
            let _ = cap(c).map_err(Err)?;
            let expected = match *kind {
                "message" => Expected::Message,
                "descriptor" => Expected::Descriptor,
                _ => return usage().map_err(Err),
            };
            match expect(&bytes, expected) {
                Ok(found) => Ok(found.name().to_owned()),
                Err(e @ FileError::WrongKind { found, .. }) => {
                    Err(Ok(format!("{} {}: {e}", e.name(), found.name())))
                }
                Err(e) => Err(Ok(refused(&e))),
            }
        }
        ["name", file] => {
            let bytes = read(file).map_err(Err)?;
            let m = read_message(&bytes, u64::MAX).map_err(|e| Ok(refused(&e)))?;
            m.file_name().map_err(|e| Err(e.to_string()))
        }
        ["messages", files @ ..] if !files.is_empty() => {
            let mut held = HeldIds::new();
            let mut lines = Vec::new();
            for file in files {
                let bytes = read(file).map_err(Err)?;
                let line = match read_message(&bytes, u64::MAX) {
                    Err(e) => e.name().to_owned(),
                    Ok(m) => {
                        let id = m.id().map_err(|e| Err(e.to_string()))?;
                        match held.take(id.as_bytes()) {
                            Ok(()) => format!("opened {}", id.to_base32()),
                            Err(e) => e.name().to_owned(),
                        }
                    }
                };
                lines.push(line);
            }
            Ok(lines.join("\n"))
        }
        ["descriptor", file, rest @ ..] if rest.len() <= 1 => {
            let bytes = read(file).map_err(Err)?;
            let pinned = match rest.first() {
                Some(text) => Some(
                    Fingerprint::from_base32(text)
                        .map_err(|_| Err(format!("not a fingerprint: {text}")))?,
                ),
                None => None,
            };
            let checked =
                check_descriptor_file(&bytes, pinned.as_ref()).map_err(|e| Ok(refused(&e)))?;
            Ok(format!(
                "valid {} {}",
                checked.fingerprint.to_base32(),
                if checked.pinned { "pinned" } else { "unpinned" }
            ))
        }
        _ => usage().map_err(Err),
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() {
        write_vectors();
        return ExitCode::SUCCESS;
    }
    match command(&args) {
        Ok(out) => {
            println!("{out}");
            ExitCode::SUCCESS
        }
        // A refusal of the file carrier's rules.
        Err(Ok(refusal)) => {
            eprintln!("{refusal}");
            ExitCode::from(1)
        }
        // A harness error: bad arguments or an unreadable file.
        Err(Err(error)) => {
            eprintln!("error: {error}");
            ExitCode::from(2)
        }
    }
}
