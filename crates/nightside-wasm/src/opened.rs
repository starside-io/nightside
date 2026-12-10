// SPDX-License-Identifier: Apache-2.0 OR MIT
//! The layout of an opened message, shared by `open` (owner build) and
//! `open_reply` (receipt build): every part is opened and verified before
//! anything is written (S15).

use alloc::string::String;
use alloc::vec::Vec;

use nightside_core::Opened;
use zeroize::Zeroizing;

use crate::error::{Code, Error};
use crate::layout::Writer;

/// Opens every part of `opened`, then writes `envelope id (32 bytes), text
/// type, opt text from, u32 body (0 for none), u32 n, n x (text kind, opt
/// text name, opt text media, bytes data)`. The buffer is sized up front,
/// so the plaintext in it is never reallocated.
pub fn write_opened(opened: &Opened<'_>, extra: usize) -> Result<Writer, Error> {
    let parts: Vec<Zeroizing<Vec<u8>>> = opened
        .open_all_parts()
        .map_err(Error::core(Code::OpenFailed))?
        .into_iter()
        .map(Zeroizing::new)
        .collect();
    let manifest = opened.manifest();
    let text_len = |t: Option<&String>| t.map_or(0, String::len);
    let capacity = extra
        + 32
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
    Ok(w)
}
