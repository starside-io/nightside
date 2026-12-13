// SPDX-License-Identifier: Apache-2.0 OR MIT
//! The owner build: open an envelope with the owner's private keys.
//!
//! Every part is opened and verified before anything is returned (S15:
//! whole parts are buffered and released only once accepted), so a
//! message that fails anywhere returns one error and no plaintext.

use alloc::vec::Vec;

use nightside_core::{
    Header, Kid, Manifest, PrivateKey, RecipientKey, ReplyTarget, open as core_open,
};
use zeroize::Zeroizing;

use crate::error::{Code, Error};
use crate::layout::{Reader, Writer};
use crate::opened::write_opened;
use crate::sender::parse_suite;

/// Reads the keys layout: a `u32` count, then for each key `bytes` kid,
/// `text` suite name, `bytes` private key.
pub fn read_keys(input: &[u8]) -> Result<Vec<(Kid, PrivateKey)>, Error> {
    let mut r = Reader::new(input);
    let count = r.u32()?;
    let mut keys = Vec::new();
    for _ in 0..count {
        let kid = Kid::new(r.bytes()?).map_err(Error::core(Code::KeyInvalid))?;
        let suite = parse_suite(r.text()?).map_err(|e| match e {
            Error::Rule(_, text) => Error::Rule(Code::KeyInvalid, text),
            other => other,
        })?;
        let private_key =
            PrivateKey::from_bytes(suite, r.bytes()?).map_err(Error::core(Code::KeyInvalid))?;
        keys.push((kid, private_key));
    }
    r.finish()?;
    Ok(keys)
}

/// Writes the reply target of an opened message (H35, "Owner"): `u32 0`
/// when it cannot be answered, else `u32 1, receipt id (32 bytes), receipt
/// id text (52 bytes), text profile, text suite, bytes reply key`
/// ([`ReplyTarget::of`]).
pub fn write_target(header: &Header, manifest: &Manifest, w: &mut Writer) -> Result<(), Error> {
    match ReplyTarget::of(header, manifest) {
        None => w.u32(0),
        Some(t) => {
            w.u32(1);
            w.raw(t.receipt_id.as_bytes());
            w.raw(t.receipt_id.to_base32().as_bytes());
            w.text(t.profile.name())?;
            w.text(t.reply_key.suite.name())?;
            w.bytes(&t.reply_key.key)?;
        }
    }
    Ok(())
}

/// Writes the reply target ([`write_target`]), then `text profile`, the
/// header's profile by name: the facts `open` and `open_head` end with
/// (spec/plugins.md, P2).
pub fn write_facts(header: &Header, manifest: &Manifest, w: &mut Writer) -> Result<(), Error> {
    write_target(header, manifest, w)?;
    w.text(header.profile.name())
}

/// The `open` export: opens the manifest and every part, then returns them
/// in the layout of the crate documentation, then the reply target and
/// the profile ([`write_facts`]).
pub fn open(envelope: &[u8], keys: &[u8]) -> Result<Zeroizing<Vec<u8>>, Error> {
    let keys = read_keys(keys)?;
    let recipient_keys: Vec<RecipientKey<'_>> = keys
        .iter()
        .map(|(kid, private_key)| RecipientKey {
            kid: kid.clone(),
            private_key,
        })
        .collect();
    let opened = core_open(envelope, &recipient_keys).map_err(Error::core(Code::OpenFailed))?;
    let mut w = write_opened(&opened, 128)?;
    write_facts(opened.header(), opened.manifest(), &mut w)?;
    Ok(Zeroizing::new(w.finish()))
}
