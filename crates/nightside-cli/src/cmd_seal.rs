// SPDX-License-Identifier: Apache-2.0 OR MIT
//! `nightside seal`: seals a message and files to a descriptor.

use std::ffi::{OsStr, OsString};
use std::fs;
use std::io::{Cursor, Write};
use std::path::Path;

use nightside_carriers::http::message_cap;
use nightside_core::{
    Descriptor, EnvelopeId, Fingerprint, PartKind, PartNo, PartSpec, ProfileId, ReceiptPhrase,
    ReceiptSecret, RecipientPublicKey, Sealer, StreamMessage, SuiteId,
};

use crate::args::{self, Opt, usage};
use crate::carrier_file;
use crate::cmd_receipt::show_phrase;
use crate::entropy::entropy;
use crate::envfile::{self, Input};
use crate::error::CliError;
use crate::files::{Mode, create_new, is_dash, read_input};
use crate::progress::Progress;
use crate::{Io, note, write_out};

const CMD: &str = "seal";

pub(crate) const HELP: &str = "\
Usage: nightside seal --to DESCRIPTOR --out FILE|DIR [--fingerprint FP]
         [--type TYPE] [--profile NAME] [--suite NAME] [--from TEXT]
         [--message FILE] [--file PATH]... [--armor] [--no-receipt]

Verify the descriptor's owner signatures, then seal the message and files to
every recipient in it that has a key for the chosen suite, and write the
envelope to FILE ('-' for standard output). FILE is never overwritten.
Given a directory DIR, write DIR/ID.nightside, ID the envelope id (52
characters), under a temporary name renamed once it is complete
(spec/carriers/file.md, E2 and E4).

With --armor, FILE (or DIR/ID.nightside) gets the envelope as an armor
text block instead of the binary envelope: a
-----BEGIN NIGHTSIDE MESSAGE----- line, base64 in lines of 64 characters,
and an -----END NIGHTSIDE MESSAGE----- line, to paste into a drop's page,
an email or a chat. Both forms are the same envelope; 'open',
'inspect' and a drop take either.

Each file is read twice at most in slices of one chunk (1 MiB) and never
held whole, so a message of any size the descriptor allows (its
limits.message) can be sealed; a larger one is refused before anything is
sealed. A file that changes size while it is sealed stops the seal, and
FILE is removed. Standard input ('-') is read whole into memory. The
envelope of a message larger than the descriptor's limits.compact is
written only to a file: with --armor or to standard output it is refused
before sealing (an armor block holds a compact envelope, spec/armor.md, and
standard output cannot be written out of order).

The message becomes part 1, of kind text, and the manifest body. Each
--file becomes the next part, of kind file, named after the file's last path
component. No media type is set. --from sets the manifest's sender details.

Receipts. A message of the tip or contact profile carries a receipt unless
--no-receipt is given: ten random words, printed once on standard error
when FILE is written (never on standard output, which may carry the
envelope). With them and the address of the drop the file goes to,
'nightside receipt' later tells whether the owner has the message and
reads the owner's reply. The receipt works only once the file reaches a
drop that offers receipts. The words are never written to any file:
write them down. Other profiles never carry a receipt.

Options:
  --to DESCRIPTOR    The owner's signed descriptor ('-' for standard input)
  --out FILE|DIR     Where to write the envelope: a new file, '-', or a
                     directory to write ID.nightside into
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
  --no-receipt       Seal a tip or contact message without a receipt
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
    Opt::flag("no-receipt"),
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
    carrier_file::expect_descriptor(&descriptor_bytes)?;
    let descriptor = Descriptor::decode(&descriptor_bytes)
        .map_err(|e| CliError::failure(format!("not a valid descriptor: {e}")))?;
    descriptor
        .verify()
        .map_err(|e| CliError::failure(format!("descriptor rejected: {e}")))?;
    plan.check_fingerprint(&descriptor, None, io)?;
    let armor = parsed.flag("armor");
    let mut prepared = plan.prepare(CMD, &descriptor, io)?;
    let phrase = prepared.take_phrase();
    let message_max = message_cap(&descriptor, None);
    if prepared.envelope_len > message_max {
        return Err(CliError::failure(format!(
            "the envelope would be {} bytes, over the descriptor's message limit of {message_max} bytes; nothing sealed",
            prepared.envelope_len
        )));
    }
    let compact = descriptor.limits.compact;
    if (armor || is_dash(out)) && prepared.envelope_len > compact {
        let what = if armor {
            "an armor block holds at most a compact envelope"
        } else {
            "a large envelope is written only to a file, not to standard output"
        };
        return Err(CliError::failure(format!(
            "the envelope would be {} bytes, over the descriptor's compact limit of {compact} bytes, and {what}; seal to a file with --out FILE and without --armor; nothing sealed",
            prepared.envelope_len
        )));
    }
    if let Some(dir) = carrier_file::out_dir(out)? {
        carrier_file::seal_into_dir(&dir, prepared, armor, io)?;
    } else if armor || is_dash(out) {
        let envelope = prepared.into_memory(io)?;
        let bytes = output_bytes(envelope, armor)?;
        crate::files::write_output(out, &bytes, Mode::Public, io)?;
    } else {
        prepared.into_file(Path::new(out), Mode::Public, io)?;
    }
    // H35: `seal` shows the phrase when it writes the file, since the
    // receipt id is already in the header.
    if let Some(phrase) = &phrase {
        show_phrase(io, phrase, None, first_address(&descriptor), false)?;
    }
    Ok(())
}

/// The descriptor's first well-formed http carrier address, else its
/// first onion address: a hint of the address to ask a receipt with.
fn first_address(descriptor: &Descriptor) -> Option<&str> {
    use nightside_carriers::http::check_addr;
    use nightside_core::CarrierKind;
    let first = |kind: CarrierKind| {
        descriptor
            .carriers
            .iter()
            .filter(|c| c.kind == kind)
            .flat_map(|c| c.addrs.iter())
            .find(|a| check_addr(kind, a).is_ok())
            .map(String::as_str)
    };
    first(CarrierKind::Http).or_else(|| first(CarrierKind::Onion))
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
    /// `--no-receipt`.
    no_receipt: bool,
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
            no_receipt: parsed.flag("no-receipt"),
        })
    }

    /// `--fingerprint`, if given.
    pub(crate) fn expected(&self) -> Option<&Fingerprint> {
        self.expected.as_ref()
    }

    /// Checks a verified descriptor's fingerprint against
    /// `--fingerprint`, or prints it with a note that it was checked
    /// against `pinned_by` (a key address or a DNS record), or that it was
    /// not checked.
    pub(crate) fn check_fingerprint(
        &self,
        descriptor: &Descriptor,
        pinned_by: Option<&str>,
        io: &mut Io<'_>,
    ) -> Result<(), CliError> {
        let fingerprint = descriptor
            .fingerprint()
            .map_err(|e| CliError::failure(format!("descriptor rejected: {e}")))?;
        match (&self.expected, pinned_by) {
            (Some(expected), _) if *expected != fingerprint => Err(CliError::failure(format!(
                "descriptor fingerprint {} does not match --fingerprint; nothing sealed",
                fingerprint.to_base32()
            ))),
            (Some(_), _) => Ok(()),
            (None, Some(by)) => note(
                io,
                &format!(
                    "descriptor fingerprint {} (checked against {by})",
                    fingerprint.to_base32()
                ),
            ),
            (None, None) => note(
                io,
                &format!(
                    "descriptor fingerprint {} (not checked; pass --fingerprint to check it)",
                    fingerprint.to_base32()
                ),
            ),
        }
    }

    /// Opens the message and files, takes their sizes, and builds the
    /// sealer for every recipient of the verified `descriptor` that has a
    /// key for the chosen suite: the header and the envelope id exist, no
    /// part is sealed yet.
    pub(crate) fn prepare(
        &self,
        cmd: &str,
        descriptor: &Descriptor,
        io: &mut Io<'_>,
    ) -> Result<Prepared, CliError> {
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
        let mut inputs = Vec::new();
        let mut specs = Vec::new();
        if let Some(path) = self.message {
            let input = Input::open(path, io)?;
            specs.push(PartSpec {
                kind: PartKind::Text,
                name: None,
                media: None,
                size: input.size,
            });
            inputs.push(input);
        }
        for (path, name) in &self.files {
            let input = Input::open(path, io)?;
            specs.push(PartSpec {
                kind: PartKind::File,
                name: name.clone(),
                media: None,
                size: input.size,
            });
            inputs.push(input);
        }
        let body = self.message.and_then(|_| PartNo::new(1));
        // A receipt by default for the profiles of decision 77 (H35): a
        // fresh phrase, its reply key derived at once (S18), and never
        // for a profile without replies.
        let receipt = if self.no_receipt || !receipt_by_default(profile) {
            None
        } else {
            let phrase = ReceiptPhrase::draw(suite, entropy()?)
                .map_err(|e| CliError::failure(format!("cannot draw a receipt phrase: {e}")))?;
            let secret = ReceiptSecret::derive(&phrase)
                .map_err(|e| CliError::failure(format!("cannot derive the receipt: {e}")))?;
            let reply = secret
                .reply_public_key(suite)
                .map_err(|e| CliError::failure(format!("cannot derive the reply key: {e}")))?;
            Some((phrase, secret, reply))
        };
        let part0 = envfile::part0_lens(
            &msg_type,
            self.from,
            body,
            receipt.as_ref().map(|(_, _, reply)| reply),
            &specs,
        )?;
        let message = StreamMessage {
            suite,
            profile,
            receipt: None,
            gate: None,
            sealed: None,
            msg_type,
            from: self.from.map(str::to_owned),
            body,
            reply: None,
            parts: &specs,
        };
        let sealer = match &receipt {
            Some((_, secret, _)) => {
                Sealer::new_with_receipt(&message, &recipients, secret, entropy()?)
            }
            None => Sealer::new(&message, &recipients, entropy()?),
        }
        .map_err(|e| CliError::failure(format!("cannot seal: {e}")))?;
        let envelope_len = envfile::envelope_len(sealer.header(), &part0)?;
        let total = specs.iter().map(|s| s.size).sum();
        Ok(Prepared {
            sealer,
            inputs,
            part0,
            envelope_len,
            total,
            phrase: receipt.map(|(phrase, _, _)| phrase),
        })
    }
}

/// A message ready to seal: its sealer (header and envelope id done) and
/// its open inputs. Sealing it consumes it, so its content key seals one
/// plaintext only.
pub(crate) struct Prepared {
    sealer: Sealer,
    inputs: Vec<Input>,
    part0: Vec<usize>,
    /// The length of the compact envelope it seals to.
    pub(crate) envelope_len: u64,
    /// The plaintext bytes of all parts.
    total: u64,
    /// The receipt phrase, when the message carries a receipt. Shown to
    /// the sender once and never written anywhere (H35).
    phrase: Option<ReceiptPhrase>,
}

impl Prepared {
    /// Takes the receipt phrase out, to show it once the message is
    /// committed or written.
    pub(crate) fn take_phrase(&mut self) -> Option<ReceiptPhrase> {
        self.phrase.take()
    }

    /// The envelope id.
    pub(crate) fn envelope_id(&self) -> EnvelopeId {
        *self.sealer.envelope_id()
    }

    /// The header.
    pub(crate) fn header(&self) -> &nightside_core::Header {
        self.sealer.header()
    }

    /// The header bytes.
    pub(crate) fn header_bytes(&self) -> &[u8] {
        self.sealer.header_bytes()
    }

    /// Seals into memory; for envelopes within a compact cap only.
    pub(crate) fn into_memory(mut self, io: &mut Io<'_>) -> Result<Vec<u8>, CliError> {
        let mut out = Cursor::new(Vec::with_capacity(
            usize::try_from(self.envelope_len).unwrap_or(0),
        ));
        let mut progress = Progress::new("sealing", self.total, false);
        envfile::write_sealed(
            self.sealer,
            &mut self.inputs,
            &self.part0,
            &mut out,
            &mut progress,
            io,
        )?;
        Ok(out.into_inner())
    }

    /// Seals into the new file `path` (never overwritten), chunk by chunk,
    /// and syncs it. On any failure the file is removed. Returns the file,
    /// still open, for a caller that locks it.
    pub(crate) fn into_file(
        mut self,
        path: &Path,
        mode: Mode,
        io: &mut Io<'_>,
    ) -> Result<fs::File, CliError> {
        let file = create_new(path, mode)?;
        let mut progress = Progress::new("sealing", self.total, self.total > SHOW_PROGRESS);
        let mut writer = std::io::BufWriter::with_capacity(64 * 1024, file);
        let result = envfile::write_sealed(
            self.sealer,
            &mut self.inputs,
            &self.part0,
            &mut writer,
            &mut progress,
            io,
        )
        .and_then(|()| {
            writer
                .flush()
                .map_err(|e| CliError::failure(format!("cannot write {}: {e}", path.display())))
        });
        let file = writer.into_inner().map_err(|e| {
            CliError::failure(format!("cannot write {}: {}", path.display(), e.error()))
        });
        let result = result.and(file).and_then(|file| {
            file.sync_all()
                .map_err(|e| CliError::failure(format!("cannot write {}: {e}", path.display())))?;
            Ok(file)
        });
        if result.is_err() {
            let _ = fs::remove_file(path);
        }
        result
    }
}

/// Whether a profile gets a receipt unless `--no-receipt` is given
/// (spec/carriers/http.md decision 77): `tip` and `contact`. Every other
/// profile gets none: `secret`, `file`, `report` and `hook` take no
/// replies (S18), and `agent` is not among the defaults.
pub(crate) fn receipt_by_default(profile: ProfileId) -> bool {
    matches!(profile, ProfileId::Tip | ProfileId::Contact)
}

/// Progress is shown for messages of more than this many bytes.
pub(crate) const SHOW_PROGRESS: u64 = 8 << 20;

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
pub(crate) fn file_name(cmd: &str, path: &OsStr) -> Result<Option<String>, CliError> {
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
