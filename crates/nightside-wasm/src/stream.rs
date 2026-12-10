// SPDX-License-Identifier: Apache-2.0 OR MIT
//! Sealing by streaming (spec/sealing.md S7, "Streaming";
//! spec/carriers/http.md H30) under a handle, and the envelope pieces an
//! upload sends (H24 to H26).
//!
//! [`stream_seal`] runs the selection rules of [`crate::sender::seal`],
//! builds a [`Sealer`] from the part sizes alone and keeps it under a
//! handle ([`crate::handles`]). The wrapper then asks for the next chunk
//! ([`stream_next`]), feeds exactly its share of plaintext
//! ([`stream_chunk`]) and, after the last, takes part 0 ([`stream_finish`]).
//! One chunk crosses the boundary per call. No key leaves the module.

use alloc::boxed::Box;
use alloc::string::ToString;
use alloc::vec::Vec;

use nightside_carriers::http::{decode_part_chunks, encode_part_chunks};
use nightside_core::{
    Entropy, Envelope, EnvelopeId, Error as CoreError, Header, Manifest, PartEntry, PartKind,
    PartNo, PartSpec, Sealer, Sha256, StreamMessage, chunk_count, compact_envelope_len,
    sealed_chunk_len,
};

use crate::error::{Code, Error};
use crate::handles::{self, Entry};
use crate::layout::{Reader, Writer};
use crate::sender::{
    check_fingerprint, choose_profile, choose_suite, choose_type, parse_fingerprint, parse_profile,
    parse_suite, recipients, verified,
};

/// A streaming seal request, read from its layout (crate documentation):
/// the options of `seal`, with each part's size in place of its bytes.
struct Request<'a> {
    fingerprint: Option<&'a str>,
    msg_type: Option<&'a str>,
    profile: Option<&'a str>,
    suite: Option<&'a str>,
    from: Option<&'a str>,
    message: Option<u64>,
    files: Vec<(Option<&'a str>, u64)>,
    phrase: Option<&'a [u8]>,
}

impl<'a> Request<'a> {
    fn read(input: &'a [u8]) -> Result<Self, Error> {
        let mut r = Reader::new(input);
        let fingerprint = r.opt_text()?;
        let msg_type = r.opt_text()?;
        let profile = r.opt_text()?;
        let suite = r.opt_text()?;
        let from = r.opt_text()?;
        let has_message = r.u32()?;
        let message_size = r.u64()?;
        let message = match has_message {
            0 => None,
            1 => Some(message_size),
            _ => return Err(Error::Layout),
        };
        let count = r.u32()?;
        let mut files = Vec::new();
        for _ in 0..count {
            let name = r.opt_text()?;
            files.push((name, r.u64()?));
        }
        let phrase = r.opt()?;
        r.finish()?;
        Ok(Self {
            fingerprint,
            msg_type,
            profile,
            suite,
            from,
            message,
            files,
            phrase,
        })
    }
}

/// A core error of the sealer, under its code.
fn sealing(e: CoreError) -> Error {
    let code = match e {
        CoreError::InvalidUtf8 => Code::TextInvalid,
        CoreError::PartSize => Code::PartSize,
        _ => Code::Internal,
    };
    Error::Core(code, e)
}

/// The sealed lengths of the chunks of part 0 for a manifest of
/// `manifest_len` bytes: it is not padded (S6), so its plaintext length is
/// its padded size (S5).
fn part0_lens(manifest_len: u64) -> Result<Vec<usize>, Error> {
    (0..chunk_count(manifest_len))
        .map(|i| sealed_chunk_len(manifest_len, i).map_err(sealing))
        .collect()
}

/// The `stream_seal` export: verifies the descriptor, applies the
/// selection rules, and starts a [`Sealer`] for the part sizes. The
/// compact envelope length is exact before any part is read: the
/// manifest's length does not depend on the part hashes, which are 32
/// bytes each whatever their value.
///
/// Returns `u32 handle, envelope id (32 bytes), id text (52 bytes),
/// bytes header, u64 compact envelope length, u64 chunks` (the chunks of
/// parts 1 to N, one `stream_chunk` call each).
pub fn stream_seal(descriptor: &[u8], request: &[u8], entropy: Entropy) -> Result<Vec<u8>, Error> {
    let request = Request::read(request)?;
    // Every option is checked before the descriptor is read, as `seal`.
    let receipt = request.phrase.map(crate::receipt::secret).transpose()?;
    let expected = request.fingerprint.map(parse_fingerprint).transpose()?;
    let profile_arg = request.profile.map(parse_profile).transpose()?;
    let suite_arg = request.suite.map(parse_suite).transpose()?;

    let d = verified(descriptor)?;
    check_fingerprint(expected.as_ref(), &d)?;
    let msg_type = choose_type(request.msg_type, &d)?;
    let profile = choose_profile(profile_arg, &d)?;
    let suite = choose_suite(suite_arg, &d)?;
    let recipients = recipients(suite, &d)?;

    let mut specs = Vec::with_capacity(request.files.len() + 1);
    if let Some(size) = request.message {
        specs.push(PartSpec {
            kind: PartKind::Text,
            name: None,
            media: None,
            size,
        });
    }
    for (name, size) in &request.files {
        specs.push(PartSpec {
            kind: PartKind::File,
            name: name.map(ToString::to_string),
            media: None,
            size: *size,
        });
    }
    let from = request.from.map(ToString::to_string);
    let body = request.message.and_then(|_| PartNo::new(1));
    // The reply key a receipt sets in the manifest (S18), for its length.
    let reply = receipt
        .as_ref()
        .map(|s| s.reply_public_key(suite))
        .transpose()
        .map_err(sealing)?;
    // The manifest as it will be, with placeholder hashes of the same
    // length, gives part 0's exact length.
    let placeholder = Manifest {
        msg_type: msg_type.clone(),
        from: from.clone(),
        body,
        reply,
        parts: specs
            .iter()
            .map(|s| PartEntry {
                kind: s.kind,
                name: s.name.clone(),
                media: None,
                size: s.size,
                sha256: Sha256([0; 32]),
            })
            .collect(),
    };
    let manifest_len =
        u64::try_from(placeholder.encode().map_err(sealing)?.len()).map_err(|_| Error::Layout)?;
    let message = StreamMessage {
        suite,
        profile,
        receipt: None,
        gate: None,
        sealed: None,
        msg_type,
        from,
        body,
        reply: None,
        parts: &specs,
    };
    let started = match &receipt {
        Some(secret) => Sealer::new_with_receipt(&message, &recipients, secret, entropy),
        None => Sealer::new(&message, &recipients, entropy),
    };
    let sealer = started.map_err(|e| match e {
        // A part size too large for Padme.
        CoreError::OutOfRange => Error::Core(Code::PartSize, e),
        _ => crate::receipt::receipt_error(e),
    })?;
    let length =
        compact_envelope_len(sealer.header(), &part0_lens(manifest_len)?).map_err(sealing)?;
    let chunks = sealer
        .header()
        .sizes
        .iter()
        .try_fold(0u64, |sum, &padded| sum.checked_add(chunk_count(padded)))
        .ok_or(Error::Core(Code::PartSize, CoreError::OutOfRange))?;

    let id = *sealer.envelope_id();
    let header = sealer.header_bytes().to_vec();
    let mut w = Writer::with_capacity(header.len() + 120);
    let handle = handles::insert(Entry::Sealer(Box::new(sealer)))?;
    w.u32(handle);
    w.raw(id.as_bytes());
    w.raw(id.to_base32().as_bytes());
    w.bytes(&header)?;
    w.u64(length);
    w.u64(chunks);
    Ok(w.finish())
}

fn with_sealer<R>(
    handle: u32,
    f: impl FnOnce(&mut Sealer) -> Result<R, Error>,
) -> Result<R, Error> {
    handles::with(handle, |entry| match entry {
        Entry::Sealer(s) => f(s),
        #[cfg(feature = "owner")]
        _ => Err(handles::invalid(handle)),
    })
}

/// The `stream_next` export: `u32 0` once every chunk of parts 1 to N is
/// sealed (take part 0 with [`stream_finish`]), else `u32 1, u64 part,
/// u64 index, u32 data_len, u32 last (0 or 1)`: exactly `data_len`
/// plaintext bytes are fed next.
pub fn stream_next(handle: u32) -> Result<Vec<u8>, Error> {
    with_sealer(handle, |s| {
        let mut w = Writer::with_capacity(28);
        match s.next_chunk() {
            None => w.u32(0),
            Some(slot) => {
                w.u32(1);
                w.u64(slot.part.get());
                w.u64(slot.index);
                w.len(slot.data_len)?;
                w.u32(u32::from(slot.last));
            }
        }
        Ok(w.finish())
    })
}

/// The `stream_chunk` export: seals the next chunk from exactly its share
/// of plaintext and returns the bare sealed chunk (the body of `PUT
/// {addr}/uploads/{id}/{part}/{n}`). After an error the sealer is spent.
pub fn stream_chunk(handle: u32, data: &[u8]) -> Result<Vec<u8>, Error> {
    with_sealer(handle, |s| {
        s.seal_chunk(data).map(|c| c.chunk).map_err(sealing)
    })
}

/// The `stream_finish` export: seals part 0, the manifest, and frees the
/// handle. Returns part 0 as `part-chunks` (the body of `POST
/// {addr}/uploads/{id}/commit`, H26).
#[allow(clippy::infallible_destructuring_match)]
pub fn stream_finish(handle: u32) -> Result<Vec<u8>, Error> {
    let sealer = match handles::take(handle)? {
        Entry::Sealer(s) => s,
        #[cfg(feature = "owner")]
        other => {
            handles::restore(handle, other);
            return Err(handles::invalid(handle));
        }
    };
    let part0 = (*sealer).finish().map_err(sealing)?;
    encode_part_chunks(&part0).map_err(Error::core(Code::Internal))
}

/// The `compact_envelope` export: the compact envelope of a message from
/// its pieces, `[header, part 0, part 1, ..., part N]` in deterministic
/// CBOR (spec/schema.md, "Compact envelope"). `parts` is `u32 n, n x (u32
/// k, k x bytes chunk)` for parts 1 to N.
pub fn compact_envelope(header: &[u8], part0: &[u8], parts: &[u8]) -> Result<Vec<u8>, Error> {
    let invalid = Error::core(Code::EnvelopeInvalid);
    let header = Header::decode(header).map_err(invalid)?;
    let part0 = decode_part_chunks(part0).map_err(Error::core(Code::EnvelopeInvalid))?;
    let mut r = Reader::new(parts);
    let count = r.u32()?;
    let mut all = Vec::with_capacity(usize::try_from(count).map_err(|_| Error::Layout)? + 1);
    all.push(part0);
    for _ in 0..count {
        let k = r.u32()?;
        let mut chunks = Vec::new();
        for _ in 0..k {
            chunks.push(r.bytes()?);
        }
        all.push(chunks);
    }
    r.finish()?;
    Envelope::new(header, all)
        .and_then(|e| e.encode())
        .map_err(Error::core(Code::EnvelopeInvalid))
}

/// The offset of `piece` inside `whole`, which it borrows from.
fn offset(whole: &[u8], piece: &[u8]) -> Result<u32, Error> {
    let at = (piece.as_ptr() as usize).wrapping_sub(whole.as_ptr() as usize);
    u32::try_from(at).map_err(|_| Error::Layout)
}

/// The `envelope_pieces` export: where the pieces of an upload are in a
/// compact envelope, so the wrapper sends them as views of its own bytes.
/// Returns `envelope id (32 bytes), id text (52 bytes), u32 header offset,
/// u32 header length, bytes part 0 (as part-chunks), u32 n, n x (u32 k, k
/// x (u32 offset, u32 length))` for parts 1 to N.
pub fn envelope_pieces(envelope: &[u8]) -> Result<Vec<u8>, Error> {
    let decoded = Envelope::decode(envelope).map_err(Error::core(Code::EnvelopeInvalid))?;
    let header = decoded.header_bytes();
    let id = EnvelopeId::from_header_bytes(header).map_err(Error::core(Code::EnvelopeInvalid))?;
    let Some((part0, parts)) = decoded.parts().split_first() else {
        return Err(Error::Rule(
            Code::EnvelopeInvalid,
            "the envelope has no part 0".into(),
        ));
    };
    let mut w = Writer::with_capacity(160 + parts.iter().map(|p| 4 + 8 * p.len()).sum::<usize>());
    w.raw(id.as_bytes());
    w.raw(id.to_base32().as_bytes());
    w.u32(offset(envelope, header)?);
    w.len(header.len())?;
    w.bytes(&encode_part_chunks(part0).map_err(Error::core(Code::EnvelopeInvalid))?)?;
    w.len(parts.len())?;
    for part in parts {
        w.len(part.len())?;
        for chunk in part {
            w.u32(offset(envelope, chunk)?);
            w.len(chunk.len())?;
        }
    }
    Ok(w.finish())
}
