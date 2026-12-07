// SPDX-License-Identifier: Apache-2.0 OR MIT
//! `nightside seal`: seals a message and files to a descriptor.

use std::ffi::{OsStr, OsString};
use std::path::Path;

use nightside_core::{
    Descriptor, Fingerprint, Message, MessagePart, PartKind, PartNo, ProfileId, RecipientPublicKey,
    SuiteId, seal,
};
use zeroize::Zeroizing;

use crate::args::{self, Opt, usage};
use crate::entropy::entropy;
use crate::error::CliError;
use crate::files::{Mode, is_dash, read_input, write_output};
use crate::{Io, note, write_out};

const CMD: &str = "seal";

pub(crate) const HELP: &str = "\
Usage: nightside seal --to DESCRIPTOR --out FILE [--fingerprint FP]
         [--type TYPE] [--profile NAME] [--suite NAME]
         [--message FILE] [--file PATH]...

Verify the descriptor's owner signatures, then seal the message and files to
every recipient in it that has a key for the chosen suite, and write the
envelope to FILE ('-' for standard output). FILE is never overwritten.

The message becomes part 1, of kind text, and the manifest body. Each
--file becomes the next part, of kind file, named after the file's last path
component. No media type is set.

Options:
  --to DESCRIPTOR    The owner's signed descriptor ('-' for standard input)
  --out FILE         Where to write the envelope
  --fingerprint FP   The owner fingerprint you expect (52 characters). If
                     given and the descriptor's differs, nothing is sealed.
                     If not given, the fingerprint is printed unchecked
  --type TYPE        Message type, one the descriptor accepts. Required
                     unless the descriptor accepts exactly one
  --profile NAME     Profile, one the descriptor offers. Required unless the
                     descriptor offers exactly one
  --suite NAME       Suite, one the descriptor lists. Default: its first
  --message FILE     The message text ('-' for standard input)
  --file PATH        A file to attach ('-' for standard input, unnamed).
                     Repeat for more
";

const OPTS: &[Opt] = &[
    Opt::value("to"),
    Opt::value("out"),
    Opt::value("fingerprint"),
    Opt::value("type"),
    Opt::value("profile"),
    Opt::value("suite"),
    Opt::value("message"),
    Opt::many("file"),
];

pub(crate) fn run(args: &[OsString], io: &mut Io<'_>) -> Result<(), CliError> {
    let parsed = args::parse(CMD, args, OPTS)?;
    if parsed.help {
        return write_out(io, HELP.as_bytes());
    }
    args::no_positionals(CMD, &parsed)?;
    let to = parsed.required("to", CMD)?;
    let out = parsed.required("out", CMD)?;
    let files = parsed.values("file");
    let mut inputs = vec![to];
    inputs.extend(parsed.value("message"));
    inputs.extend(files.iter().copied());
    args::stdin_once(CMD, &inputs)?;
    let expected = match parsed.value("fingerprint") {
        Some(v) => Some(
            Fingerprint::from_base32(args::text(CMD, "fingerprint", v)?).map_err(|_| {
                usage(
                    CMD,
                    "--fingerprint must be 52 characters of lowercase base32",
                )
            })?,
        ),
        None => None,
    };
    // Every option value is checked before any file is read.
    let type_arg = parsed
        .value("type")
        .map(|v| args::text(CMD, "type", v))
        .transpose()?;
    let profile_arg = parsed
        .value("profile")
        .map(|v| args::profile(CMD, "profile", v))
        .transpose()?;
    let suite_arg = parsed
        .value("suite")
        .map(|v| args::suite(CMD, "suite", v))
        .transpose()?;
    let names = files
        .iter()
        .map(|path| file_name(path))
        .collect::<Result<Vec<_>, _>>()?;

    // The descriptor: decoded and verified before anything else is read.
    let descriptor_bytes = read_input(to, io)?;
    let descriptor = Descriptor::decode(&descriptor_bytes)
        .map_err(|e| CliError::failure(format!("not a valid descriptor: {e}")))?;
    descriptor
        .verify()
        .map_err(|e| CliError::failure(format!("descriptor rejected: {e}")))?;
    let fingerprint = descriptor
        .fingerprint()
        .map_err(|e| CliError::failure(format!("descriptor rejected: {e}")))?;
    match expected {
        Some(expected) if expected != fingerprint => {
            return Err(CliError::failure(format!(
                "descriptor fingerprint {} does not match --fingerprint; nothing sealed",
                fingerprint.to_base32()
            )));
        }
        Some(_) => {}
        None => note(
            io,
            &format!(
                "descriptor fingerprint {} (not checked; pass --fingerprint to check it)",
                fingerprint.to_base32()
            ),
        )?,
    }

    let msg_type = choose_type(type_arg, &descriptor)?;
    let profile = choose_profile(profile_arg, &descriptor)?;
    let suite = choose_suite(suite_arg, &descriptor)?;
    let recipients: Vec<RecipientPublicKey<'_>> = descriptor
        .recipients
        .iter()
        .filter_map(|r| {
            r.keys.get(suite).map(|key| RecipientPublicKey {
                kid: r.kid.clone(),
                public_key: key,
            })
        })
        .collect();
    if recipients.is_empty() {
        return Err(CliError::failure(format!(
            "no recipient in the descriptor has a key for suite {}",
            suite.name()
        )));
    }

    // The parts: the message first, then each file.
    let mut contents: Vec<(PartKind, Option<String>, Zeroizing<Vec<u8>>)> = Vec::new();
    if let Some(path) = parsed.value("message") {
        contents.push((PartKind::Text, None, read_input(path, io)?));
    }
    for (path, name) in files.into_iter().zip(names) {
        contents.push((PartKind::File, name, read_input(path, io)?));
    }
    let parts: Vec<MessagePart<'_>> = contents
        .iter()
        .map(|(kind, name, plaintext)| MessagePart {
            kind: *kind,
            name: name.clone(),
            media: None,
            plaintext,
        })
        .collect();
    let message = Message {
        suite,
        profile,
        receipt: None,
        gate: None,
        sealed: None,
        msg_type,
        from: None,
        body: parsed.value("message").and_then(|_| PartNo::new(1)),
        reply: None,
        parts: &parts,
    };
    let sealed = seal(&message, &recipients, entropy()?)
        .map_err(|e| CliError::failure(format!("cannot seal: {e}")))?;
    write_output(out, &sealed.envelope, Mode::Public, io)
}

fn choose_type(arg: Option<&str>, d: &Descriptor) -> Result<String, CliError> {
    match arg {
        Some(t) => {
            if d.accepts.iter().any(|a| a == t) {
                Ok(t.to_owned())
            } else {
                Err(CliError::failure(format!(
                    "the descriptor does not accept type '{t}' (it accepts: {})",
                    d.accepts.join(", ")
                )))
            }
        }
        None => match d.accepts.as_slice() {
            [only] => Ok(only.clone()),
            _ => Err(usage(
                CMD,
                format!(
                    "the descriptor accepts several types ({}); pass --type",
                    d.accepts.join(", ")
                ),
            )),
        },
    }
}

fn choose_profile(arg: Option<ProfileId>, d: &Descriptor) -> Result<ProfileId, CliError> {
    let offered: Vec<ProfileId> = d.profiles.keys().collect();
    let names = || {
        offered
            .iter()
            .map(|p| p.name())
            .collect::<Vec<_>>()
            .join(", ")
    };
    match arg {
        Some(p) => {
            if offered.contains(&p) {
                Ok(p)
            } else {
                Err(CliError::failure(format!(
                    "the descriptor does not offer profile {} (it offers: {})",
                    p.name(),
                    names()
                )))
            }
        }
        None => match offered.as_slice() {
            [only] => Ok(*only),
            _ => Err(usage(
                CMD,
                format!(
                    "the descriptor offers several profiles ({}); pass --profile",
                    names()
                ),
            )),
        },
    }
}

fn choose_suite(arg: Option<SuiteId>, d: &Descriptor) -> Result<SuiteId, CliError> {
    match arg {
        Some(s) => {
            if d.suites.contains(&s) {
                Ok(s)
            } else {
                Err(CliError::failure(format!(
                    "the descriptor does not list suite {} (it lists: {})",
                    s.name(),
                    d.suites
                        .iter()
                        .map(|s| s.name())
                        .collect::<Vec<_>>()
                        .join(", ")
                )))
            }
        }
        // The list is in the owner's order of preference (spec/schema.md,
        // Descriptor, key 3), and decoding guarantees it is not empty.
        None => d
            .suites
            .first()
            .copied()
            .ok_or_else(|| CliError::failure("the descriptor lists no suite")),
    }
}

/// The manifest `name` of a file part: the last component of its path, so
/// the sender's directories are not revealed. Standard input has none.
fn file_name(path: &OsStr) -> Result<Option<String>, CliError> {
    if is_dash(path) {
        return Ok(None);
    }
    let shown = Path::new(path).display().to_string();
    let name = Path::new(path)
        .file_name()
        .ok_or_else(|| usage(CMD, format!("--file {shown} has no file name")))?;
    let name = name
        .to_str()
        .ok_or_else(|| usage(CMD, format!("--file {shown}: file name is not valid UTF-8")))?;
    Ok(Some(name.to_owned()))
}
