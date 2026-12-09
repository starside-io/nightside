// SPDX-License-Identifier: Apache-2.0 OR MIT
//! `nightside inspect`: prints an object in CBOR diagnostic notation with
//! field names, or the public facts of a key file.

use std::ffi::{OsStr, OsString};
use std::path::Path;

use nightside_core::{
    DESCRIPTOR_CONTEXT, Descriptor, Envelope, Header, Manifest, UnsignedDescriptor, cbor,
};

use crate::args::{self, Opt, usage};
use crate::diag::{self, comment};
use crate::error::CliError;
use crate::files::{is_dash, read_input};
use crate::keyfile::{KeyFile, check_permissions};
use crate::{Io, write_out};

const CMD: &str = "inspect";

pub(crate) const HELP: &str = "\
Usage: nightside inspect FILE [--as KIND] [--full]

Print FILE ('-' for standard input) in CBOR diagnostic notation, with each
field name and registry name as a comment. Without --as, tries descriptor,
unsigned-descriptor, descriptor-to-sign, envelope, header, manifest, then key
file, and prints which matched. An envelope may also be an armor text block
as 'seal --armor' writes: a file that does not start with a CBOR array head
and holds a valid block is shown as the envelope inside it. For a descriptor, also prints the owner
fingerprint and whether the signatures verify. For a key file, prints public
information only: the fingerprint, kids and suites. Never prints a seed.

Options:
  --as KIND   One of descriptor, unsigned-descriptor, descriptor-to-sign,
              envelope, header, manifest, key
  --full      Print byte strings longer than 32 bytes in full
";

const OPTS: &[Opt] = &[Opt::value("as"), Opt::flag("full")];

/// The objects `inspect` knows, in the order it tries them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kind {
    Descriptor,
    UnsignedDescriptor,
    DescriptorToSign,
    Envelope,
    Header,
    Manifest,
    Key,
}

const KINDS: [Kind; 7] = [
    Kind::Descriptor,
    Kind::UnsignedDescriptor,
    Kind::DescriptorToSign,
    Kind::Envelope,
    Kind::Header,
    Kind::Manifest,
    Kind::Key,
];

impl Kind {
    const fn name(self) -> &'static str {
        match self {
            Self::Descriptor => "descriptor",
            Self::UnsignedDescriptor => "unsigned-descriptor",
            Self::DescriptorToSign => "descriptor-to-sign",
            Self::Envelope => "envelope",
            Self::Header => "header",
            Self::Manifest => "manifest",
            Self::Key => "key",
        }
    }
}

pub(crate) fn run(args: &[OsString], io: &mut Io<'_>) -> Result<(), CliError> {
    let parsed = args::parse(CMD, args, OPTS)?;
    if parsed.help {
        return write_out(io, HELP.as_bytes());
    }
    let path = args::one_positional(CMD, &parsed, "FILE")?;
    let full = parsed.flag("full");
    let kind = match parsed.value("as") {
        Some(v) => {
            let name = args::text(CMD, "as", v)?;
            Some(
                KINDS
                    .into_iter()
                    .find(|k| k.name() == name)
                    .ok_or_else(|| {
                        let names: Vec<_> = KINDS.iter().map(|k| k.name()).collect();
                        usage(
                            CMD,
                            format!("--as must be one of {}, got '{name}'", names.join(", ")),
                        )
                    })?,
            )
        }
        None => None,
    };

    let bytes = read_input(path, io)?;
    // An armor block (spec/armor.md, A5): anything that does not start
    // with a CBOR array head is read as armor text first.
    let armored = match bytes.first() {
        Some(0x80..=0x9b) => None,
        _ => Some(nightside_armor::read_nightside_file(&bytes, u64::MAX)),
    };
    let text = match (kind, armored) {
        (Some(Kind::Envelope) | None, Some(Ok(envelope))) => render_armored(&envelope, path, full)?,
        (Some(Kind::Envelope), Some(Err(e))) => {
            return Err(CliError::failure(format!("not a valid envelope: {e}")));
        }
        (Some(kind), _) => render(kind, &bytes, path, full).map_err(|e| match e {
            Rendered::NotThis(m) => CliError::failure(format!("not a valid {}: {m}", kind.name())),
            Rendered::Refused(m) => CliError::failure(m),
        })?,
        (None, armored) => KINDS
            .into_iter()
            .find_map(|kind| match render(kind, &bytes, path, full) {
                Err(Rendered::NotThis(_)) => None,
                other => Some(other),
            })
            .unwrap_or_else(|| {
                let armor = match armored {
                    Some(Err(e)) => format!(", and not an armor block ({e})"),
                    _ => String::new(),
                };
                Err(Rendered::NotThis(format!(
                    "not a descriptor, unsigned descriptor, descriptor-to-sign, envelope, \
                     header, manifest or key file{armor}"
                )))
            })
            .map_err(|e| CliError::failure(e.message().to_owned()))?,
    };
    write_out(io, text.as_bytes())
}

/// The envelope of an armor block, as `render` shows a binary one, with
/// the first comment saying where it came from.
fn render_armored(envelope: &[u8], path: &OsStr, full: bool) -> Result<String, CliError> {
    let text = render(Kind::Envelope, envelope, path, full).map_err(|e| {
        CliError::failure(format!(
            "a valid armor block, but its content is not a valid envelope: {}",
            e.message()
        ))
    })?;
    let body = text.split_once('\n').map_or("", |(_, rest)| rest);
    Ok(format!(
        "{}\n{body}",
        comment("envelope, from an armor block")
    ))
}

/// Why rendering as one kind failed.
enum Rendered {
    /// The bytes are not this kind.
    NotThis(String),
    /// The bytes are this kind but cannot be shown (a key file that is not
    /// private, or one read from standard input).
    Refused(String),
}

impl Rendered {
    fn message(&self) -> &str {
        match self {
            Self::NotThis(m) | Self::Refused(m) => m,
        }
    }
}

fn not_this(e: nightside_core::Error) -> Rendered {
    Rendered::NotThis(e.to_string())
}

fn render(kind: Kind, bytes: &[u8], path: &OsStr, full: bool) -> Result<String, Rendered> {
    let mut out = comment(kind.name());
    out.push('\n');
    match kind {
        Kind::Descriptor => {
            let d = Descriptor::decode(bytes).map_err(not_this)?;
            out.push_str(&diag::render(&diag::descriptor(&d), full));
            out.push_str(&comment(&match d.fingerprint() {
                Ok(fp) => format!("fingerprint: {}", fp.to_base32()),
                Err(e) => format!("fingerprint: none ({e})"),
            }));
            out.push('\n');
            out.push_str(&comment(&match d.verify() {
                Ok(()) => "signatures: verify".to_owned(),
                Err(e) => format!("signatures: do not verify ({e})"),
            }));
            out.push('\n');
        }
        Kind::UnsignedDescriptor => {
            let d = UnsignedDescriptor::decode(bytes).map_err(not_this)?;
            out.push_str(&diag::render(&diag::unsigned_descriptor(&d), full));
        }
        Kind::DescriptorToSign => {
            let d = decode_to_sign(bytes).map_err(not_this)?;
            out.push_str(&diag::render(&diag::descriptor_to_sign(&d), full));
        }
        Kind::Envelope => {
            let e = Envelope::decode(bytes).map_err(not_this)?;
            out.push_str(&diag::render(&diag::envelope(&e), full));
        }
        Kind::Header => {
            let h = Header::decode(bytes).map_err(not_this)?;
            out.push_str(&diag::render(&diag::header(&h), full));
        }
        Kind::Manifest => {
            let m = Manifest::decode(bytes).map_err(not_this)?;
            out.push_str(&diag::render(&diag::manifest(&m), full));
        }
        Kind::Key => {
            let keys = KeyFile::decode(bytes).map_err(Rendered::NotThis)?;
            check_key_source(path)?;
            out.push_str(&key_summary(&keys)?);
        }
    }
    Ok(out)
}

/// A key file is shown only from a path that passes the permission check.
fn check_key_source(path: &OsStr) -> Result<(), Rendered> {
    if is_dash(path) {
        return Err(Rendered::Refused(
            "a key file cannot be read from standard input".into(),
        ));
    }
    let path = Path::new(path);
    let meta = std::fs::metadata(path)
        .map_err(|e| Rendered::Refused(format!("cannot read {}: {e}", path.display())))?;
    check_permissions(path, &meta).map_err(|e| Rendered::Refused(e.message().to_owned()))
}

/// The public facts of a key file: never a seed.
fn key_summary(keys: &KeyFile) -> Result<String, Rendered> {
    let fingerprint = keys
        .fingerprint()
        .map_err(|e| Rendered::Refused(e.message().to_owned()))?;
    let mut out = format!(
        "key file version {}\nfingerprint {}\n",
        crate::keyfile::KEY_FILE_VERSION,
        fingerprint.to_base32()
    );
    for device in keys.devices() {
        let kid: String = device
            .kid
            .as_bytes()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        let suites: Vec<_> = device.keys.iter().map(|k| k.suite.name()).collect();
        out.push_str(&format!(
            "device kid h'{kid}' suites {}\n",
            suites.join(", ")
        ));
    }
    Ok(out)
}

/// Decodes `descriptor-to-sign`, `["nightside descriptor",
/// unsigned-descriptor]`. The core has no decoder for it, so this decodes
/// the unsigned descriptor after the context, then requires the input to
/// be exactly the signed bytes the core encodes for it.
fn decode_to_sign(bytes: &[u8]) -> Result<UnsignedDescriptor, nightside_core::Error> {
    let context = cbor::encode(|e| {
        e.text(DESCRIPTOR_CONTEXT);
        Ok(())
    })?;
    let start = context.len() + 1;
    if bytes.get(1..start) != Some(context.as_slice()) {
        return Err(nightside_core::Error::UnexpectedType);
    }
    let body = bytes.get(start..).ok_or(nightside_core::Error::Truncated)?;
    let unsigned = UnsignedDescriptor::decode(body)?;
    if unsigned.signing_bytes()? != bytes {
        return Err(nightside_core::Error::UnexpectedType);
    }
    Ok(unsigned)
}
