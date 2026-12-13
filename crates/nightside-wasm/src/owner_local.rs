// SPDX-License-Identifier: Apache-2.0 OR MIT
//! What an owner's program needs besides the drop calls (spec/plugins.md,
//! P8 to P10): the CLI's key file and `reply-to` file as bytes, through
//! the one decoder of each in nightside-core, and a verified descriptor in
//! full. No I/O: the caller reads and writes the files.

use alloc::string::String;
use alloc::vec::Vec;

use nightside_carriers::http::ttl;
use nightside_core::key_file::KeyFile;
use nightside_core::reply_file::{parse_reply_file, reply_file_text};
use zeroize::Zeroizing;

use crate::error::{Code, Error};
use crate::layout::{ABSENT, Reader, Writer};
use crate::owner_reply::read_target;
use crate::sender::verified;

/// `kind` of [`owner_local`]: [`read_key_file`].
pub const LOCAL_KEY_FILE: u32 = 0;
/// `kind` of [`owner_local`]: [`read_reply_to`].
pub const LOCAL_READ_REPLY_TO: u32 = 1;
/// `kind` of [`owner_local`]: [`reply_to_text`].
pub const LOCAL_REPLY_TO_TEXT: u32 = 2;
/// `kind` of [`owner_local`]: [`describe_drop`].
pub const LOCAL_DESCRIBE: u32 = 3;

/// The `owner_local` export: runs the call `kind` names on `input`. The
/// caller wipes `input`.
pub fn owner_local(kind: u32, input: &[u8]) -> Result<Zeroizing<Vec<u8>>, Error> {
    match kind {
        LOCAL_KEY_FILE => read_key_file(input),
        LOCAL_READ_REPLY_TO => read_reply_to(input).map(Zeroizing::new),
        LOCAL_REPLY_TO_TEXT => reply_to_text(input).map(|t| Zeroizing::new(t.into_bytes())),
        LOCAL_DESCRIBE => describe_drop(input).map(Zeroizing::new),
        _ => Err(Error::Layout),
    }
}

/// Decodes a key file of `nightside init`
/// (`nightside_core::key_file`) and returns `fingerprint (52 ASCII bytes),
/// Ed25519 seed (32 bytes), ML-DSA-87 seed (32 bytes), u32 n, n x (bytes
/// kid, text suite name, bytes private key)`, one entry per device key in
/// file order. The result holds secrets; the caller wipes `bytes`.
pub fn read_key_file(bytes: &[u8]) -> Result<Zeroizing<Vec<u8>>, Error> {
    let file = KeyFile::decode(bytes).map_err(|e| {
        Error::Rule(
            Code::KeyInvalid,
            alloc::format!("not a key file of nightside init: {e}"),
        )
    })?;
    let fingerprint = file
        .fingerprint()
        .map_err(Error::core(Code::KeyInvalid))?
        .to_base32();
    let keys = file.recipient_keys();
    let mut w = Writer::with_capacity(128 + keys.len() * 96);
    w.raw(fingerprint.as_bytes());
    w.raw(file.owner().ed25519_bytes());
    w.raw(file.owner().ml_dsa_87_bytes());
    w.len(keys.len())?;
    for key in &keys {
        w.bytes(key.kid.as_bytes())?;
        w.text(key.private_key.suite().name())?;
        w.bytes(key.private_key.as_bytes())?;
    }
    Ok(Zeroizing::new(w.finish()))
}

/// Parses a `reply-to` file
/// (`nightside_core::reply_file`) into the reply target layout `open`
/// writes (`u32 1` and the target).
pub fn read_reply_to(bytes: &[u8]) -> Result<Vec<u8>, Error> {
    let target = parse_reply_file(bytes).ok_or_else(|| {
        Error::Rule(
            Code::RequestInvalid,
            "not a reply-to file as nightside inbox writes it".into(),
        )
    })?;
    let mut w = Writer::with_capacity(160 + target.reply_key.key.len());
    w.u32(1);
    w.raw(target.receipt_id.as_bytes());
    w.raw(target.receipt_id.to_base32().as_bytes());
    w.text(target.profile.name())?;
    w.text(target.reply_key.suite.name())?;
    w.bytes(&target.reply_key.key)?;
    Ok(w.finish())
}

/// The `reply-to` file of a reply target given
/// as `seal_reply` takes it (`receipt id (32 bytes), text profile, text
/// suite, bytes reply key`).
pub fn reply_to_text(target: &[u8]) -> Result<String, Error> {
    let mut r = Reader::new(target);
    let target = read_target(&mut r)?;
    r.finish()?;
    if !nightside_core::allows_replies(target.profile) {
        return Err(Error::Rule(
            Code::RequestInvalid,
            "the reply target's profile takes no replies".into(),
        ));
    }
    Ok(reply_file_text(&target))
}

/// A verified descriptor in full, public data
/// only.
///
/// ```text
/// out = fingerprint (52 ASCII bytes)
///       list   suite names, in the owner's order
///       u32 n, n x (text kind, list addresses, opt max)
///              every carrier, in descriptor order; `max` as 8 bytes,
///              little-endian
///       u32 n, n x (text name, opt ttl, u32 archive)
///              every profile, in wire id order; `ttl` (8 bytes,
///              little-endian) the profile's own or the profile table's,
///              absent for a profile a drop does not take (H11)
///       u32 n, n x (text kid, list suite names)
///              every recipient, the kid in lowercase hex
///       u64 limits.compact
///       u64 limits.message
/// ```
pub fn describe_drop(bytes: &[u8]) -> Result<Vec<u8>, Error> {
    let d = verified(bytes)?;
    let fingerprint = d
        .fingerprint()
        .map_err(Error::core(Code::DescriptorInvalid))?
        .to_base32();
    let mut w = Writer::with_capacity(512);
    w.raw(fingerprint.as_bytes());
    w.len(d.suites.len())?;
    for suite in &d.suites {
        w.text(suite.name())?;
    }
    w.len(d.carriers.len())?;
    for carrier in &d.carriers {
        w.text(carrier.kind.name())?;
        w.len(carrier.addrs.len())?;
        for addr in &carrier.addrs {
            w.text(addr)?;
        }
        opt_u64(&mut w, carrier.max)?;
    }
    w.len(d.profiles.len())?;
    for (profile, rules) in d.profiles.iter() {
        w.text(profile.name())?;
        opt_u64(&mut w, ttl(&d.profiles, profile))?;
        w.u32(u32::from(rules.archive));
    }
    w.len(d.recipients.len())?;
    for recipient in &d.recipients {
        let mut kid = String::with_capacity(recipient.kid.as_bytes().len() * 2);
        for b in recipient.kid.as_bytes() {
            kid.push(char::from(HEX[usize::from(b >> 4)]));
            kid.push(char::from(HEX[usize::from(b & 15)]));
        }
        w.text(&kid)?;
        w.len(recipient.keys.len())?;
        for suite in recipient.keys.keys() {
            w.text(suite.name())?;
        }
    }
    w.u64(d.limits.compact);
    w.u64(d.limits.message);
    Ok(w.finish())
}

/// The lowercase hex digits.
const HEX: &[u8; 16] = b"0123456789abcdef";

/// An `opt` holding a `u64` as 8 bytes, little-endian.
fn opt_u64(w: &mut Writer, value: Option<u64>) -> Result<(), Error> {
    match value {
        Some(v) => w.bytes(&v.to_le_bytes()),
        None => {
            w.u32(ABSENT);
            Ok(())
        }
    }
}
