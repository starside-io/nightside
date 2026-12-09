// SPDX-License-Identifier: Apache-2.0 OR MIT
//! The owner build: open an envelope with the owner's private keys.
//!
//! Every part is opened and verified before anything is returned (S15:
//! whole parts are buffered and released only once accepted), so a
//! message that fails anywhere returns one error and no plaintext.

use alloc::vec::Vec;

use nightside_core::{Kid, PrivateKey, RecipientKey, open as core_open};
use zeroize::Zeroizing;

use crate::error::{Code, Error};
use crate::layout::{Reader, Writer};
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

/// The `open` export: opens the manifest and every part, then returns them
/// in the layout of the crate documentation.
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
    let parts: Vec<Zeroizing<Vec<u8>>> = opened
        .open_all_parts()
        .map_err(Error::core(Code::OpenFailed))?
        .into_iter()
        .map(Zeroizing::new)
        .collect();

    let manifest = opened.manifest();
    // Sized up front so the buffer holding plaintext is never reallocated.
    let text_len = |t: Option<&alloc::string::String>| t.map_or(0, alloc::string::String::len);
    let capacity = 32
        + 4
        + manifest.msg_type.len()
        + 4
        + text_len(manifest.from.as_ref())
        + 8
        + manifest
            .parts
            .iter()
            .zip(&parts)
            .map(|(entry, data)| {
                16 + entry.kind.name().len()
                    + text_len(entry.name.as_ref())
                    + text_len(entry.media.as_ref())
                    + data.len()
            })
            .sum::<usize>();
    let mut w = Writer::with_capacity(capacity);
    w.raw(opened.envelope_id().as_bytes());
    w.text(&manifest.msg_type)?;
    w.opt_text(manifest.from.as_ref())?;
    let body = match manifest.body {
        Some(n) => u32::try_from(n.get()).map_err(|_| Error::Layout)?,
        None => 0,
    };
    w.u32(body);
    w.len(parts.len())?;
    for (entry, data) in manifest.parts.iter().zip(&parts) {
        w.text(entry.kind.name())?;
        w.opt_text(entry.name.as_ref())?;
        w.opt_text(entry.media.as_ref())?;
        w.bytes(data)?;
    }
    Ok(Zeroizing::new(w.finish()))
}
