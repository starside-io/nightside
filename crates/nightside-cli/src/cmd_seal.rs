// SPDX-License-Identifier: Apache-2.0 OR MIT
//! `nightside seal`: seals a message and files to a descriptor.

use std::ffi::{OsStr, OsString};
use std::path::Path;

use nightside_core::{
    Descriptor, Fingerprint, Message, MessagePart, PartKind, PartNo, ProfileId, RecipientPublicKey,
    Sealed, SuiteId, seal,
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
         [--type TYPE] [--profile NAME] [--suite NAME] [--from TEXT]
         [--message FILE] [--file PATH]... [--armor]

Verify the descriptor's owner signatures, then seal the message and files to
every recipient in it that has a key for the chosen suite, and write the
envelope to FILE ('-' for standard output). FILE is never overwritten.

With --armor, FILE gets the envelope as an armor text block instead of the
binary envelope: a -----BEGIN NIGHTSIDE MESSAGE----- line, base64 in lines
of 64 characters, and an -----END NIGHTSIDE MESSAGE----- line, to paste into
a drop's page, an email or a chat. Both forms are the same envelope; 'open',
'inspect' and a drop take either.

The message becomes part 1, of kind text, and the manifest body. Each
--file becomes the next part, of kind file, named after the file's last path
component. No media type is set. --from sets the manifest's sender details.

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
  --from TEXT        Your contact details, free text, sealed in the
                     manifest for the owner only. Empty or only spaces:
                     none are sent
  --message FILE     The message text ('-' for standard input)
  --file PATH        A file to attach ('-' for standard input, unnamed).
                     Repeat for more
  --armor            Write the envelope as armor text, not binary
";

const OPTS: &[Opt] = &[
    Opt::value("to"),
    Opt::value("out"),
    Opt::value("fingerprint"),
    Opt::value("type"),
    Opt::value("profile"),
    Opt::value("suite"),
    Opt::value("from"),
    Opt::value("message"),
    Opt::many("file"),
    Opt::flag("armor"),
];

pub(crate) fn run(args: &[OsString], io: &mut Io<'_>) -> Result<(), CliError> {
    let parsed = args::parse(CMD, args, OPTS)?;
    if parsed.help {
        return write_out(io, HELP.as_bytes());
    }
    args::no_positionals(CMD, &parsed)?;
    let to = parsed.required("to", CMD)?;
    let out = parsed.required("out", CMD)?;
    let plan = SealPlan::from_args(CMD, &parsed, &[to])?;

    // The descriptor: decoded and verified before anything else is read.
    let descriptor_bytes = read_input(to, io)?;
    let descriptor = Descriptor::decode(&descriptor_bytes)
        .map_err(|e| CliError::failure(format!("not a valid descriptor: {e}")))?;
    descriptor
        .verify()
        .map_err(|e| CliError::failure(format!("descriptor rejected: {e}")))?;
    plan.check_fingerprint(&descriptor, io)?;
    let sealed = plan.seal(CMD, &descriptor, io)?;
    let bytes = output_bytes(sealed.envelope, parsed.flag("armor"))?;
    write_output(out, &bytes, Mode::Public, io)
}

/// What `seal` writes: the binary envelope, or its canonical armor block
/// (spec/armor.md, A2).
fn output_bytes(envelope: Vec<u8>, armor: bool) -> Result<Vec<u8>, CliError> {
    if !armor {
        return Ok(envelope);
    }
    nightside_armor::armor(&envelope)
        .map(String::into_bytes)
        .map_err(|e| CliError::failure(format!("cannot armor the envelope: {e}")))
}

/// The sealing options of `seal`, shared with `send`: every value
/// checked before any file is read.
pub(crate) struct SealPlan<'a> {
    expected: Option<Fingerprint>,
    type_arg: Option<&'a str>,
    profile_arg: Option<ProfileId>,
    suite_arg: Option<SuiteId>,
    from: Option<&'a str>,
    message: Option<&'a OsStr>,
    files: Vec<(&'a OsStr, Option<String>)>,
}

impl<'a> SealPlan<'a> {
    /// Reads `--fingerprint`, `--type`, `--profile`, `--suite`, `--from`,
    /// `--message` and `--file` from `parsed`. `inputs` are the other
    /// arguments of `cmd` that may read standard input.
    pub(crate) fn from_args(
        cmd: &str,
        parsed: &'a args::Parsed,
        inputs: &[&'a OsStr],
    ) -> Result<Self, CliError> {
        let files = parsed.values("file");
        let mut all = inputs.to_vec();
        all.extend(parsed.value("message"));
        all.extend(files.iter().copied());
        args::stdin_once(cmd, &all)?;
        let expected = match parsed.value("fingerprint") {
            Some(v) => Some(
                Fingerprint::from_base32(args::text(cmd, "fingerprint", v)?).map_err(|_| {
                    usage(
                        cmd,
                        "--fingerprint must be 52 characters of lowercase base32",
                    )
                })?,
            ),
            None => None,
        };
        let type_arg = parsed
            .value("type")
            .map(|v| args::text(cmd, "type", v))
            .transpose()?;
        let profile_arg = parsed
            .value("profile")
            .map(|v| args::profile(cmd, "profile", v))
            .transpose()?;
        let suite_arg = parsed
            .value("suite")
            .map(|v| args::suite(cmd, "suite", v))
            .transpose()?;
        // Sender details only if typed: empty or blank means none.
        let from = parsed
            .value("from")
            .map(|v| args::text(cmd, "from", v))
            .transpose()?
            .filter(|t| !t.trim().is_empty());
        let files = files
            .into_iter()
            .map(|path| Ok((path, file_name(cmd, path)?)))
            .collect::<Result<Vec<_>, CliError>>()?;
        Ok(Self {
            expected,
            type_arg,
            profile_arg,
            suite_arg,
            from,
            message: parsed.value("message"),
            files,
        })
    }

    /// Checks a verified descriptor's fingerprint against
    /// `--fingerprint`, or prints it with a note that it was not checked.
    pub(crate) fn check_fingerprint(
        &self,
        descriptor: &Descriptor,
        io: &mut Io<'_>,
    ) -> Result<(), CliError> {
        let fingerprint = descriptor
            .fingerprint()
            .map_err(|e| CliError::failure(format!("descriptor rejected: {e}")))?;
        match &self.expected {
            Some(expected) if *expected != fingerprint => Err(CliError::failure(format!(
                "descriptor fingerprint {} does not match --fingerprint; nothing sealed",
                fingerprint.to_base32()
            ))),
            Some(_) => Ok(()),
            None => note(
                io,
                &format!(
                    "descriptor fingerprint {} (not checked; pass --fingerprint to check it)",
                    fingerprint.to_base32()
                ),
            ),
        }
    }

    /// Reads the message and files and seals them to every recipient of
    /// the verified `descriptor` that has a key for the chosen suite.
    pub(crate) fn seal(
        &self,
        cmd: &str,
        descriptor: &Descriptor,
        io: &mut Io<'_>,
    ) -> Result<Sealed, CliError> {
        let msg_type = choose_type(cmd, self.type_arg, descriptor)?;
        let profile = choose_profile(cmd, self.profile_arg, descriptor)?;
        let suite = choose_suite(self.suite_arg, descriptor)?;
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
        if let Some(path) = self.message {
            contents.push((PartKind::Text, None, read_input(path, io)?));
        }
        for (path, name) in &self.files {
            contents.push((PartKind::File, name.clone(), read_input(path, io)?));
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
            from: self.from.map(str::to_owned),
            body: self.message.and_then(|_| PartNo::new(1)),
            reply: None,
            parts: &parts,
        };
        seal(&message, &recipients, entropy()?)
            .map_err(|e| CliError::failure(format!("cannot seal: {e}")))
    }
}

fn choose_type(cmd: &str, arg: Option<&str>, d: &Descriptor) -> Result<String, CliError> {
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
                cmd,
                format!(
                    "the descriptor accepts several types ({}); pass --type",
                    d.accepts.join(", ")
                ),
            )),
        },
    }
}

fn choose_profile(
    cmd: &str,
    arg: Option<ProfileId>,
    d: &Descriptor,
) -> Result<ProfileId, CliError> {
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
                cmd,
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
fn file_name(cmd: &str, path: &OsStr) -> Result<Option<String>, CliError> {
    if is_dash(path) {
        return Ok(None);
    }
    let shown = Path::new(path).display().to_string();
    let name = Path::new(path)
        .file_name()
        .ok_or_else(|| usage(cmd, format!("--file {shown} has no file name")))?;
    let name = name
        .to_str()
        .ok_or_else(|| usage(cmd, format!("--file {shown}: file name is not valid UTF-8")))?;
    Ok(Some(name.to_owned()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn vectors() -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../test-vectors/v1")
    }

    /// The `"name": "value"` pairs of each object in the `encode` list of
    /// the armor index, read without a JSON parser.
    fn encode_vectors() -> Result<Vec<(String, String)>, String> {
        let index = std::fs::read_to_string(vectors().join("armor/index.json"))
            .map_err(|e| e.to_string())?;
        let start = index.find("\"encode\"").ok_or("no encode list")?;
        let end = index[start..].find(']').ok_or("no end")? + start;
        let field = |obj: &str, key: &str| -> Option<String> {
            let at = obj.find(&format!("\"{key}\": \""))? + key.len() + 5;
            Some(obj[at..].split('"').next()?.to_owned())
        };
        Ok(index[start..end]
            .split('{')
            .skip(1)
            .filter_map(|obj| Some((field(obj, "envelope")?, field(obj, "file")?)))
            .collect())
    }

    #[test]
    fn armor_output_matches_every_encode_vector() -> Result<(), String> {
        let list = encode_vectors()?;
        assert_eq!(list.len(), 7);
        for (envelope, file) in list {
            let bytes = std::fs::read(vectors().join(&envelope)).map_err(|e| e.to_string())?;
            let expected = std::fs::read(vectors().join(&file)).map_err(|e| e.to_string())?;
            assert_eq!(
                output_bytes(bytes.clone(), true).map_err(|e| e.to_string())?,
                expected,
                "{file}"
            );
            assert_eq!(output_bytes(bytes.clone(), false), Ok(bytes));
        }
        assert!(output_bytes(b"not an envelope".to_vec(), true).is_err());
        Ok(())
    }
}
