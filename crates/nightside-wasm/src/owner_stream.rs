// SPDX-License-Identifier: Apache-2.0 OR MIT
//! Opening a message from its head, then part by part and chunk by chunk
//! (spec/sealing.md S8, S15; spec/carriers/http.md H28, H30), under
//! handles ([`crate::handles`]).
//!
//! [`open_head`] runs S8 steps 1 to 5 on an `envelope-head` and keeps the
//! [`nightside_core::OpenedHead`] under a handle; [`open_part`] starts a
//! [`nightside_core::PartOpener`] for one part under its own handle;
//! [`open_chunk`] opens the next chunk and returns its provisional
//! plaintext (empty for a part of kind `secret`); [`finish_part`] accepts
//! or rejects the part, frees its handle, and returns the whole plaintext
//! of a `secret` part. No key leaves the module.

use alloc::boxed::Box;
use alloc::vec::Vec;

use nightside_core::{
    EnvelopeHead, PartNo, PartOpener, RecipientKey, chunk_count, open_head as core_open_head,
};
use zeroize::Zeroizing;

use crate::error::{Code, Error};
use crate::handles::{self, Entry};
use crate::layout::Writer;
use crate::owner::read_keys;

/// The `open_head` export. Returns `u32 handle, envelope id (32 bytes), id
/// text (52 bytes), text type, opt text from, u32 body (0 for none), u32
/// n, n x (text kind, opt text name, opt text media, u64 size, u64
/// chunks)`, then the reply target and the profile
/// (`crate::owner::write_facts`).
pub fn open_head(head: &[u8], keys: &[u8]) -> Result<Vec<u8>, Error> {
    let keys = read_keys(keys)?;
    let recipient_keys: Vec<RecipientKey<'_>> = keys
        .iter()
        .map(|(kid, private_key)| RecipientKey {
            kid: kid.clone(),
            private_key,
        })
        .collect();
    let decoded = EnvelopeHead::decode(head).map_err(Error::core(Code::OpenFailed))?;
    let opened =
        core_open_head(&decoded, &recipient_keys).map_err(Error::core(Code::OpenFailed))?;
    let manifest = opened.manifest();
    let mut w = Writer::with_capacity(256);
    let id = *opened.envelope_id();
    w.raw(id.as_bytes());
    w.raw(id.to_base32().as_bytes());
    w.text(&manifest.msg_type)?;
    w.opt_text(manifest.from.as_ref())?;
    let body = match manifest.body {
        Some(n) => u32::try_from(n.get()).map_err(|_| Error::Layout)?,
        None => 0,
    };
    w.u32(body);
    w.len(manifest.parts.len())?;
    for (entry, &padded) in manifest.parts.iter().zip(&opened.header().sizes) {
        w.text(entry.kind.name())?;
        w.opt_text(entry.name.as_ref())?;
        w.opt_text(entry.media.as_ref())?;
        w.u64(entry.size);
        w.u64(chunk_count(padded));
    }
    crate::owner::write_facts(opened.header(), manifest, &mut w)?;
    let rest = w.finish();
    let handle = handles::insert(Entry::Head(Box::new(opened)))?;
    let mut out = Vec::with_capacity(rest.len() + 4);
    out.extend_from_slice(&handle.to_le_bytes());
    out.extend_from_slice(&rest);
    Ok(out)
}

/// The `open_part` export: a part opener for part `part` (1 to N) of the
/// head behind `head`, under a new handle. The head stays open.
pub fn open_part(head: u32, part: u64) -> Result<u32, Error> {
    let number = PartNo::new(part)
        .ok_or_else(|| Error::Rule(Code::RequestInvalid, "parts are numbered from 1".into()))?;
    let opener = handles::with(head, |entry| match entry {
        Entry::Head(h) => h.part(number).map_err(|e| {
            Error::Rule(
                Code::RequestInvalid,
                alloc::format!("the message has no part {part}: {e}"),
            )
        }),
        _ => Err(handles::invalid(head)),
    })?;
    handles::insert(Entry::Part(Box::new(opener)))
}

fn with_part<R>(
    handle: u32,
    f: impl FnOnce(&mut PartOpener) -> Result<R, Error>,
) -> Result<R, Error> {
    handles::with(handle, |entry| match entry {
        Entry::Part(p) => f(p),
        _ => Err(handles::invalid(handle)),
    })
}

/// The `open_chunk` export: opens the next chunk of the part behind
/// `handle` from exactly the bytes received for it, and returns its
/// plaintext with any padding removed, **provisional** until
/// [`finish_part`] accepts the part (S15). Empty for a part of kind
/// `secret`. After an error the part is rejected.
pub fn open_chunk(handle: u32, sealed: &[u8]) -> Result<Zeroizing<Vec<u8>>, Error> {
    with_part(handle, |p| {
        p.open_chunk(sealed)
            .map(|provisional| Zeroizing::new(provisional.provisional_bytes().to_vec()))
            .map_err(Error::core(Code::OpenFailed))
    })
}

/// The `finish_part` export: accepts or rejects the part (S8 step 6) and
/// frees its handle either way. Returns the whole plaintext of a part of
/// kind `secret`, released only now (S15), and nothing for any other kind.
pub fn finish_part(handle: u32) -> Result<Zeroizing<Vec<u8>>, Error> {
    let opener = match handles::take(handle)? {
        Entry::Part(p) => p,
        other => {
            handles::restore(handle, other);
            return Err(handles::invalid(handle));
        }
    };
    let accepted = (*opener).finish().map_err(Error::core(Code::OpenFailed))?;
    Ok(Zeroizing::new(
        accepted.into_plaintext().unwrap_or_default(),
    ))
}
