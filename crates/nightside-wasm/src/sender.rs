// SPDX-License-Identifier: Apache-2.0 OR MIT
//! The sender build: read a descriptor, and seal to it.
//!
//! The selection rules are those of `nightside seal` in nightside-cli
//! (`cmd_seal.rs`), written again here so the JavaScript wrapper holds no
//! protocol logic: the fingerprint check, then the type, the profile and
//! the suite, then every recipient with a key for that suite.

use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;

use nightside_core::{
    Descriptor, Entropy, Error as CoreError, Fingerprint, Message, MessagePart, PartKind, PartNo,
    ProfileId, RESERVED_SUITE_NAMES, RecipientPublicKey, SuiteId, seal as core_seal,
};

use crate::error::{Code, Error};
use crate::layout::{ABSENT, Reader, Writer};

/// Decodes a descriptor and verifies both owner signatures.
pub fn verified(bytes: &[u8]) -> Result<Descriptor, Error> {
    let descriptor = Descriptor::decode(bytes).map_err(Error::core(Code::DescriptorInvalid))?;
    descriptor
        .verify()
        .map_err(Error::core(Code::DescriptorInvalid))?;
    Ok(descriptor)
}

/// The `describe` export: the fingerprint, suites, accepted types,
/// profiles, carrier addresses and limits of a verified descriptor, in the
/// layout of the crate documentation.
pub fn describe(bytes: &[u8]) -> Result<Vec<u8>, Error> {
    let descriptor = verified(bytes)?;
    let mut w = Writer::with_capacity(256);
    write_description(&descriptor, &mut w)?;
    Ok(w.finish())
}

/// Writes the `describe` layout of a verified descriptor: the fingerprint,
/// suites, accepted types, profiles, then the well-formed addresses of
/// its `http` and `onion` carriers (spec/carriers/http.md H2), each with
/// its carrier's kind and `max`, then the descriptor's `limits`.
pub fn write_description(descriptor: &Descriptor, w: &mut Writer) -> Result<(), Error> {
    let fingerprint = descriptor
        .fingerprint()
        .map_err(Error::core(Code::DescriptorInvalid))?
        .to_base32();
    w.raw(fingerprint.as_bytes());
    w.len(descriptor.suites.len())?;
    for suite in &descriptor.suites {
        w.text(suite.name())?;
    }
    w.len(descriptor.accepts.len())?;
    for accepted in &descriptor.accepts {
        w.text(accepted)?;
    }
    w.len(descriptor.profiles.len())?;
    for profile in descriptor.profiles.keys() {
        w.text(profile.name())?;
    }
    let addresses: Vec<_> = crate::carrier::addresses(descriptor).collect();
    w.len(addresses.len())?;
    for (addr, carrier) in addresses {
        w.text(addr)?;
        w.text(carrier.kind.name())?;
        // `max` as an `opt` holding 8 bytes, little-endian.
        match carrier.max {
            Some(max) => w.bytes(&max.to_le_bytes())?,
            None => w.u32(ABSENT),
        }
    }
    w.u64(descriptor.limits.compact);
    w.u64(descriptor.limits.message);
    Ok(())
}

/// A seal request, read from its layout. Every slice borrows the request
/// buffer, so no plaintext is copied before sealing.
#[derive(Debug)]
pub struct Request<'a> {
    /// The fingerprint the caller expects, as text.
    pub fingerprint: Option<&'a str>,
    /// The message type.
    pub msg_type: Option<&'a str>,
    /// The profile name.
    pub profile: Option<&'a str>,
    /// The suite name.
    pub suite: Option<&'a str>,
    /// The sender details, the manifest `from`, exactly as given.
    pub from: Option<&'a str>,
    /// The message text, which becomes part 1 and the manifest body.
    pub message: Option<&'a [u8]>,
    /// The files, each with its optional name.
    pub files: Vec<(Option<&'a str>, &'a [u8])>,
}

impl<'a> Request<'a> {
    /// Reads a request from its layout.
    pub fn read(input: &'a [u8]) -> Result<Self, Error> {
        let mut r = Reader::new(input);
        let fingerprint = r.opt_text()?;
        let msg_type = r.opt_text()?;
        let profile = r.opt_text()?;
        let suite = r.opt_text()?;
        let from = r.opt_text()?;
        let message = r.opt()?;
        let count = r.u32()?;
        let mut files = Vec::new();
        for _ in 0..count {
            let name = r.opt_text()?;
            let bytes = r.bytes()?;
            files.push((name, bytes));
        }
        r.finish()?;
        Ok(Self {
            fingerprint,
            msg_type,
            profile,
            suite,
            from,
            message,
            files,
        })
    }
}

/// The `seal` export: verifies the descriptor, applies the selection
/// rules and seals. Returns the 32-byte envelope id, then the envelope.
pub fn seal(descriptor: &[u8], request: &[u8], entropy: Entropy) -> Result<Vec<u8>, Error> {
    let request = Request::read(request)?;
    // Every option is checked before the descriptor is read.
    let expected = request.fingerprint.map(parse_fingerprint).transpose()?;
    let profile_arg = request.profile.map(parse_profile).transpose()?;
    let suite_arg = request.suite.map(parse_suite).transpose()?;

    let descriptor = verified(descriptor)?;
    check_fingerprint(expected.as_ref(), &descriptor)?;
    let msg_type = choose_type(request.msg_type, &descriptor)?;
    let profile = choose_profile(profile_arg, &descriptor)?;
    let suite = choose_suite(suite_arg, &descriptor)?;
    let recipients = recipients(suite, &descriptor)?;

    let mut parts = Vec::with_capacity(request.files.len() + 1);
    if let Some(text) = request.message {
        parts.push(MessagePart {
            kind: PartKind::Text,
            name: None,
            media: None,
            plaintext: text,
        });
    }
    for (name, bytes) in &request.files {
        parts.push(MessagePart {
            kind: PartKind::File,
            name: name.map(ToString::to_string),
            media: None,
            plaintext: bytes,
        });
    }
    let message = Message {
        suite,
        profile,
        receipt: None,
        gate: None,
        sealed: None,
        msg_type,
        from: request.from.map(ToString::to_string),
        body: request.message.and_then(|_| PartNo::new(1)),
        reply: None,
        parts: &parts,
    };
    let sealed = core_seal(&message, &recipients, entropy).map_err(|e| match e {
        CoreError::InvalidUtf8 => Error::Core(Code::TextInvalid, e),
        _ => Error::Core(Code::Internal, e),
    })?;
    let id = sealed.envelope_id.as_bytes();
    let mut out = Vec::with_capacity(id.len() + sealed.envelope.len());
    out.extend_from_slice(id);
    out.extend_from_slice(&sealed.envelope);
    Ok(out)
}

/// The expected fingerprint, from its 52-character text.
pub fn parse_fingerprint(text: &str) -> Result<Fingerprint, Error> {
    Fingerprint::from_base32(text).map_err(|_| {
        Error::Rule(
            Code::FingerprintInvalid,
            "fingerprint must be 52 characters of lowercase base32".into(),
        )
    })
}

/// A profile by name.
pub fn parse_profile(name: &str) -> Result<ProfileId, Error> {
    ProfileId::ALL
        .iter()
        .copied()
        .find(|p| p.name() == name)
        .ok_or_else(|| Error::Rule(Code::ProfileRefused, format!("unknown profile '{name}'")))
}

/// A suite by name. The reserved suites have names but no code.
pub fn parse_suite(name: &str) -> Result<SuiteId, Error> {
    if RESERVED_SUITE_NAMES.contains(&name) {
        return Err(Error::Rule(
            Code::SuiteRefused,
            format!("suite {name} is reserved and not supported"),
        ));
    }
    SuiteId::ALL
        .iter()
        .copied()
        .find(|s| s.name() == name)
        .ok_or_else(|| Error::Rule(Code::SuiteRefused, format!("unknown suite '{name}'")))
}

/// Rejects the descriptor if the caller expects another fingerprint.
pub fn check_fingerprint(expected: Option<&Fingerprint>, d: &Descriptor) -> Result<(), Error> {
    let Some(expected) = expected else {
        return Ok(());
    };
    let actual = d
        .fingerprint()
        .map_err(Error::core(Code::DescriptorInvalid))?;
    if *expected == actual {
        Ok(())
    } else {
        Err(Error::Rule(
            Code::FingerprintMismatch,
            format!(
                "descriptor fingerprint {} does not match the expected fingerprint; nothing sealed",
                actual.to_base32()
            ),
        ))
    }
}

/// The message type: the one given, if the descriptor accepts it, else the
/// descriptor's only one.
pub fn choose_type(arg: Option<&str>, d: &Descriptor) -> Result<String, Error> {
    match arg {
        Some(t) if d.accepts.iter().any(|a| a == t) => Ok(t.into()),
        Some(t) => Err(Error::Rule(
            Code::TypeRefused,
            format!(
                "the descriptor does not accept type '{t}' (it accepts: {})",
                d.accepts.join(", ")
            ),
        )),
        None => match d.accepts.as_slice() {
            [only] => Ok(only.clone()),
            _ => Err(Error::Rule(
                Code::TypeRefused,
                format!(
                    "the descriptor accepts several types ({}); set the type option",
                    d.accepts.join(", ")
                ),
            )),
        },
    }
}

/// The profile: the one given, if the descriptor offers it, else the
/// descriptor's only one.
pub fn choose_profile(arg: Option<ProfileId>, d: &Descriptor) -> Result<ProfileId, Error> {
    let offered: Vec<ProfileId> = d.profiles.keys().collect();
    let names = || {
        offered
            .iter()
            .map(|p| p.name())
            .collect::<Vec<_>>()
            .join(", ")
    };
    match arg {
        Some(p) if offered.contains(&p) => Ok(p),
        Some(p) => Err(Error::Rule(
            Code::ProfileRefused,
            format!(
                "the descriptor does not offer profile {} (it offers: {})",
                p.name(),
                names()
            ),
        )),
        None => match offered.as_slice() {
            [only] => Ok(*only),
            _ => Err(Error::Rule(
                Code::ProfileRefused,
                format!(
                    "the descriptor offers several profiles ({}); set the profile option",
                    names()
                ),
            )),
        },
    }
}

/// The suite: the one given, if the descriptor lists it, else the
/// descriptor's first (the owner's order of preference, spec/schema.md,
/// Descriptor, key 3; decoding guarantees the list is not empty).
pub fn choose_suite(arg: Option<SuiteId>, d: &Descriptor) -> Result<SuiteId, Error> {
    match arg {
        Some(s) if d.suites.contains(&s) => Ok(s),
        Some(s) => Err(Error::Rule(
            Code::SuiteRefused,
            format!(
                "the descriptor does not list suite {} (it lists: {})",
                s.name(),
                d.suites
                    .iter()
                    .map(|s| s.name())
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
        )),
        None => {
            d.suites.first().copied().ok_or_else(|| {
                Error::Rule(Code::SuiteRefused, "the descriptor lists no suite".into())
            })
        }
    }
}

/// Every recipient with a key for `suite`, in descriptor order. None is an
/// error.
pub fn recipients(suite: SuiteId, d: &Descriptor) -> Result<Vec<RecipientPublicKey<'_>>, Error> {
    let recipients: Vec<RecipientPublicKey<'_>> = d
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
        return Err(Error::Rule(
            Code::RecipientMissing,
            format!(
                "no recipient in the descriptor has a key for suite {}",
                suite.name()
            ),
        ));
    }
    Ok(recipients)
}
