// SPDX-License-Identifier: Apache-2.0 OR MIT
//! Sealing a message part by part and chunk by chunk, without holding any
//! part in memory (spec/sealing.md S7, "Streaming"; spec/carriers/http.md
//! H30).
//!
//! The header needs each part's size, not its hash (S5, S6), so
//! [`Sealer::new`] runs S7 steps 2 to 6 at once: the content key, the
//! wraps, the header, the envelope id and the part keys. The header can be
//! sent before any part is read (`POST {addr}/uploads`, H24). The caller
//! then feeds the plaintext of parts 1 to N in order, one chunk's share at
//! a time ([`Sealer::seal_chunk`]); the sealer pads, seals, hashes and, for
//! `text` parts, checks UTF-8 as it goes. [`Sealer::finish`] builds the
//! manifest with the hashes and seals it as part 0 (S7 step 7, last).
//!
//! The bytes are exactly those [`crate::seal`] gives for the same message,
//! recipients and entropy: the same generator draws, the same header, the
//! same part keys and the same chunks.

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;
use core::mem;

use zeroize::{Zeroize, Zeroizing};

use crate::chunk::{CHUNK, chunk_count, chunk_plaintext_len, seal_chunk, sealed_chunk_len};
use crate::envelope_id::{EnvelopeId, Sha256Stream};
use crate::error::Error;
use crate::header::{Gate, Header};
use crate::ids::{PartKind, ProfileId, SealingMode, SuiteId, WIRE_VERSION};
use crate::manifest::{Manifest, PartEntry, PartNo};
use crate::padme::padme;
use crate::part_key::{PartKey, Prk};
use crate::sealing::{
    RecipientPublicKey, SealedHeader, check_recipients_and_body, seal_header, seal_part,
};
use crate::secret::Entropy;
use crate::types::{HpkePublic, Sha256};
use crate::utf8::Utf8Stream;

/// One part of a message to seal by streaming: its manifest description
/// and its exact plaintext size, known before any byte of it is read.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PartSpec {
    /// Manifest `kind`.
    pub kind: PartKind,
    /// Manifest `name`, optional.
    pub name: Option<String>,
    /// Manifest `media`, optional.
    pub media: Option<String>,
    /// Manifest `size`: the exact number of plaintext bytes the part will
    /// be fed. The header holds `Padme(size)` (S6).
    pub size: u64,
}

/// Everything the sender chooses about a message sealed by streaming: the
/// fields of [`crate::Message`], with each part's size in place of its
/// plaintext.
#[derive(Clone, Debug)]
pub struct StreamMessage<'a> {
    /// Header `suite`: the suite of every recipient key.
    pub suite: SuiteId,
    /// Header `profile`.
    pub profile: ProfileId,
    /// Header `receipt`, optional, passed through unchanged.
    pub receipt: Option<Vec<u8>>,
    /// Header `gate`, optional, passed through unchanged.
    pub gate: Option<Gate>,
    /// Header `sealed`, optional, passed through unchanged.
    pub sealed: Option<SealingMode>,
    /// Manifest `type`.
    pub msg_type: String,
    /// Manifest `from`, optional.
    pub from: Option<String>,
    /// Manifest `body`, optional: a part number from 1 to the number of
    /// parts.
    pub body: Option<PartNo>,
    /// Manifest `reply`, optional.
    pub reply: Option<HpkePublic>,
    /// Parts 1 to N, in order. May be empty.
    pub parts: &'a [PartSpec],
}

/// The next chunk a [`Sealer`] expects: where it goes and how many
/// plaintext bytes to feed for it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ChunkSlot {
    /// The part, 1 to N.
    pub part: PartNo,
    /// The chunk index within the part, from 0.
    pub index: u64,
    /// Exactly how many plaintext bytes [`Sealer::seal_chunk`] takes for
    /// this chunk: [`CHUNK`] for every chunk but the one where the part's
    /// plaintext ends, the rest of the part there, and 0 for a chunk that
    /// holds only padding (S6) or for a zero-length part.
    pub data_len: usize,
    /// The length of the sealed chunk (S5): its plaintext with padding,
    /// plus the 16-byte tag.
    pub sealed_len: usize,
    /// Whether this is the part's final chunk (the S5 final flag).
    pub last: bool,
}

/// One sealed chunk of part 1 to N: the body of
/// `PUT {addr}/uploads/{id}/{part}/{index}` (spec/carriers/http.md H25).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SealedChunk {
    /// The part, 1 to N.
    pub part: PartNo,
    /// The chunk index within the part, from 0.
    pub index: u64,
    /// The bare chunk: ciphertext and tag (spec/schema.md, "Part and
    /// chunks").
    pub chunk: Vec<u8>,
}

/// The part being sealed.
struct Current {
    /// Part number, 1 to N.
    number: u64,
    /// The next chunk index.
    index: u64,
    /// Chunks in the part (S5).
    count: u64,
    /// Manifest `size`.
    size: u64,
    /// Header size, `Padme(size)`.
    padded: u64,
    /// Plaintext bytes fed so far.
    fed: u64,
    key: PartKey,
    hash: Sha256Stream,
    /// For a `text` part only (S16).
    utf8: Option<Utf8Stream>,
}

/// A message being sealed by streaming (spec/sealing.md S7, "Streaming").
///
/// Built by [`Sealer::new`], which completes the header and the envelope
/// id before any part is read. Then, in order, for every part 1 to N and
/// every chunk of it, [`Sealer::next_chunk`] says how many plaintext bytes
/// to read and [`Sealer::seal_chunk`] seals them. Last, [`Sealer::finish`]
/// seals part 0, the manifest.
///
/// Memory is one chunk at most ([`Sealer::peak_buffered`]), whatever the
/// part sizes: a chunk that holds padding is built in one reused buffer,
/// every other chunk is sealed straight from the caller's slice.
///
/// After any error the sealer is spent: every later call returns the same
/// error and nothing sealed so far may be sent as a message (spec/sealing.md
/// S1: a changed part is a new message). The content key is never kept:
/// only the PRK and the current part key, wiped on drop with the reused
/// buffer and the text of the manifest.
pub struct Sealer {
    header: Header,
    header_bytes: Vec<u8>,
    envelope_id: EnvelopeId,
    prk: Prk,
    msg_type: String,
    from: Option<String>,
    body: Option<PartNo>,
    reply: Option<HpkePublic>,
    specs: Vec<PartSpec>,
    hashes: Vec<Sha256>,
    current: Option<Current>,
    failed: Option<Error>,
    buffer: Zeroizing<Vec<u8>>,
    peak: usize,
}

impl Sealer {
    /// Checks the message and runs spec/sealing.md S7 steps 2 to 6: the
    /// content key, one wrap per recipient, the header with
    /// `sizes[n-1] = Padme(size of part n)`, the envelope id and the part
    /// keys.
    ///
    /// `entropy` is used exactly as [`crate::seal`] uses it (S10): the same
    /// message, recipients and entropy give the same header, envelope id,
    /// chunks and part 0.
    ///
    /// # Errors
    ///
    /// - [`Error::Empty`] if `recipients` is empty.
    /// - [`Error::DuplicateKid`] if two recipients share a kid (S13).
    /// - [`Error::InvalidLength`] if a public key is not
    ///   [`crate::wrap::public_key_len`] bytes for the suite.
    /// - [`Error::OutOfRange`] if `body` names no part, or a part size is
    ///   too large for Padme.
    /// - [`Error::CryptoLibrary`] if a recipient key is rejected by the KEM.
    /// - Any encoding error of the header.
    pub fn new(
        message: &StreamMessage<'_>,
        recipients: &[RecipientPublicKey<'_>],
        entropy: Entropy,
    ) -> Result<Self, Error> {
        check_recipients_and_body(message.suite, recipients, message.body, message.parts.len())?;
        let mut sizes = Vec::with_capacity(message.parts.len());
        for part in message.parts {
            sizes.push(padme(part.size)?);
        }
        let SealedHeader {
            header,
            header_bytes,
            envelope_id,
            prk,
        } = seal_header(
            Header {
                v: WIRE_VERSION,
                suite: message.suite,
                receipt: message.receipt.clone(),
                profile: message.profile,
                wraps: Vec::new(),
                sizes,
                gate: message.gate.clone(),
                sealed: message.sealed,
            },
            recipients,
            entropy,
        )?;
        let mut sealer = Self {
            header,
            header_bytes,
            envelope_id,
            prk,
            msg_type: message.msg_type.clone(),
            from: message.from.clone(),
            body: message.body,
            reply: message.reply.clone(),
            specs: message.parts.to_vec(),
            hashes: Vec::with_capacity(message.parts.len()),
            current: None,
            failed: None,
            buffer: Zeroizing::new(Vec::new()),
            peak: 0,
        };
        sealer.current = sealer.start(1)?;
        Ok(sealer)
    }

    /// The header.
    pub fn header(&self) -> &Header {
        &self.header
    }

    /// The deterministic CBOR of the header: the body of
    /// `POST {addr}/uploads` (H24) and the bytes the envelope id is the
    /// SHA-256 of.
    pub fn header_bytes(&self) -> &[u8] {
        &self.header_bytes
    }

    /// The envelope id (S3).
    pub fn envelope_id(&self) -> &EnvelopeId {
        &self.envelope_id
    }

    /// The chunk [`Sealer::seal_chunk`] seals next, or `None` once every
    /// chunk of every part is sealed (call [`Sealer::finish`]) or after an
    /// error.
    pub fn next_chunk(&self) -> Option<ChunkSlot> {
        if self.failed.is_some() {
            return None;
        }
        let c = self.current.as_ref()?;
        let left = c.size - c.fed;
        Some(ChunkSlot {
            part: PartNo::new(c.number)?,
            index: c.index,
            // At most CHUNK, so it fits a usize.
            data_len: usize::try_from(left.min(CHUNK as u64)).ok()?,
            sealed_len: sealed_chunk_len(c.padded, c.index).ok()?,
            last: c.index + 1 == c.count,
        })
    }

    /// Seals the next chunk ([`Sealer::next_chunk`]) from exactly its
    /// `data_len` bytes of plaintext, in order: the parts 1 to N one after
    /// the other, each from its first byte to its last. The sealer pads
    /// the chunk where the part ends, and seals padding-only chunks from an
    /// empty slice (S6), with the final flag on the part's last chunk (S5).
    ///
    /// # Errors
    ///
    /// - [`Error::PartSize`] if `data` is not exactly `data_len` bytes, or
    ///   if every chunk is already sealed.
    /// - [`Error::InvalidUtf8`] if the part is of kind `text` and the bytes
    ///   so far are not valid UTF-8, or the part ends inside a sequence
    ///   (S16). No chunk holding them is returned.
    /// - [`Error::CryptoLibrary`] if the AEAD refuses, which it does not.
    /// - After an error, that same error.
    pub fn seal_chunk(&mut self, data: &[u8]) -> Result<SealedChunk, Error> {
        if let Some(e) = self.failed {
            return Err(e);
        }
        let result = self.seal_next(data);
        if let Err(e) = result {
            self.fail(e);
        }
        result
    }

    fn fail(&mut self, e: Error) {
        self.failed = Some(e);
        self.current = None;
        self.buffer.zeroize();
    }

    fn seal_next(&mut self, data: &[u8]) -> Result<SealedChunk, Error> {
        let slot = self.next_chunk().ok_or(Error::PartSize)?;
        if data.len() != slot.data_len {
            return Err(Error::PartSize);
        }
        let Some(c) = self.current.as_mut() else {
            return Err(Error::PartSize);
        };
        let fed = u64::try_from(data.len()).map_err(|_| Error::OutOfRange)?;
        c.fed += fed;
        // A part of kind `text` is valid UTF-8 (S16): checked before the
        // chunk holding the bytes is sealed.
        if let Some(utf8) = c.utf8.as_mut() {
            let ok = utf8.feed(data) && (c.fed < c.size || utf8.is_complete());
            if !ok {
                return Err(Error::InvalidUtf8);
            }
        }
        c.hash.update(data)?;
        let len = chunk_plaintext_len(c.padded, c.index)?;
        let chunk = if len == data.len() {
            seal_chunk(&c.key, c.index, slot.last, data)?
        } else {
            // The chunk where the part ends, or one after it: its bytes,
            // then zeros up to the chunk's length (S6).
            self.buffer.clear();
            self.buffer.extend_from_slice(data);
            self.buffer.resize(len, 0);
            self.peak = self.peak.max(self.buffer.len());
            debug_assert!(self.peak <= CHUNK, "the sealer holds one chunk at most");
            let sealed = seal_chunk(&c.key, c.index, slot.last, &self.buffer);
            self.buffer.zeroize();
            sealed?
        };
        c.index += 1;
        if slot.last
            && let Some(done) = self.current.take()
        {
            self.hashes.push(Sha256(done.hash.finish()));
            self.current = self.start(done.number + 1)?;
        }
        Ok(SealedChunk {
            part: slot.part,
            index: slot.index,
            chunk,
        })
    }

    /// The state for part `number`, or `None` past the last part.
    fn start(&self, number: u64) -> Result<Option<Current>, Error> {
        let at = usize::try_from(number - 1).map_err(|_| Error::OutOfRange)?;
        let (Some(spec), Some(&padded)) = (self.specs.get(at), self.header.sizes.get(at)) else {
            return Ok(None);
        };
        Ok(Some(Current {
            number,
            index: 0,
            count: chunk_count(padded),
            size: spec.size,
            padded,
            fed: 0,
            key: self.prk.part_key(number)?,
            hash: Sha256Stream::new(),
            utf8: (spec.kind == PartKind::Text).then(Utf8Stream::default),
        }))
    }

    /// The largest number of plaintext bytes this sealer has held at once
    /// in its own buffer: at most [`CHUNK`], whatever the part sizes.
    pub fn peak_buffered(&self) -> usize {
        self.peak
    }

    /// Builds the manifest, every part with its size and the SHA-256 of
    /// the plaintext fed (S6), and seals it as part 0 (S7 step 7, S12).
    /// Returns the chunks of part 0: the body of
    /// `POST {addr}/uploads/{id}/commit` (H26), and the second element of
    /// the compact envelope.
    ///
    /// # Errors
    ///
    /// - [`Error::PartSize`] if a chunk of a part is still to be sealed.
    /// - Any encoding error of the manifest.
    /// - After an error of [`Sealer::seal_chunk`], that same error.
    pub fn finish(mut self) -> Result<Vec<Vec<u8>>, Error> {
        if let Some(e) = self.failed {
            return Err(e);
        }
        if self.current.is_some() || self.hashes.len() != self.specs.len() {
            return Err(Error::PartSize);
        }
        let parts = self
            .specs
            .iter_mut()
            .zip(&self.hashes)
            .map(|(spec, sha256)| PartEntry {
                kind: spec.kind,
                name: mem::take(&mut spec.name),
                media: mem::take(&mut spec.media),
                size: spec.size,
                sha256: *sha256,
            })
            .collect();
        let mut manifest = Manifest {
            msg_type: mem::take(&mut self.msg_type),
            from: mem::take(&mut self.from),
            body: self.body,
            reply: self.reply.take(),
            parts,
        };
        let bytes = manifest.encode().map(Zeroizing::new);
        manifest.msg_type.zeroize();
        manifest.from.zeroize();
        for entry in &mut manifest.parts {
            entry.name.zeroize();
            entry.media.zeroize();
        }
        seal_part(&self.prk.part_key(0)?, &bytes?, None)
    }
}

impl Drop for Sealer {
    fn drop(&mut self) {
        self.msg_type.zeroize();
        self.from.zeroize();
        for spec in &mut self.specs {
            spec.name.zeroize();
            spec.media.zeroize();
        }
        for hash in &mut self.hashes {
            hash.0.zeroize();
        }
    }
}

impl fmt::Debug for Sealer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Sealer")
            .field("envelope_id", &self.envelope_id)
            .field("next_chunk", &self.next_chunk())
            .field("failed", &self.failed)
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use alloc::vec;

    use super::*;
    use crate::chunk::{FULL, TAG};
    use crate::hpke_pq_vectors::a5;
    use crate::types::Kid;
    use crate::types::test_util::hex;

    fn spec(kind: PartKind, size: u64) -> PartSpec {
        PartSpec {
            kind,
            name: None,
            media: None,
            size,
        }
    }

    fn sealer(parts: &[PartSpec]) -> Sealer {
        let pk = hex(a5::PK_RM);
        let recipients = [RecipientPublicKey {
            kid: Kid::new(b"k1").unwrap(),
            public_key: &pk,
        }];
        let message = StreamMessage {
            suite: SuiteId::XWing,
            profile: ProfileId::File,
            receipt: None,
            gate: None,
            sealed: None,
            msg_type: "file/v1".into(),
            from: None,
            body: None,
            reply: None,
            parts,
        };
        Sealer::new(&message, &recipients, Entropy::new([5; 32])).unwrap()
    }

    #[test]
    fn slots_follow_the_padded_layout() {
        // 1,048,577 bytes pad to 1,081,344: a full chunk, then 1 byte and
        // 32,767 zeros.
        let parts = [
            spec(PartKind::File, 0),
            spec(PartKind::File, CHUNK as u64 + 1),
        ];
        let mut s = sealer(&parts);
        let first = s.next_chunk().unwrap();
        assert_eq!(
            (
                first.part.get(),
                first.index,
                first.data_len,
                first.sealed_len,
                first.last
            ),
            (1, 0, 0, TAG, true)
        );
        assert_eq!(s.seal_chunk(&[]).unwrap().chunk.len(), TAG);
        let slot = s.next_chunk().unwrap();
        assert_eq!(
            (
                slot.part.get(),
                slot.index,
                slot.data_len,
                slot.sealed_len,
                slot.last
            ),
            (2, 0, CHUNK, FULL, false)
        );
        let data = vec![3u8; CHUNK];
        assert_eq!(s.seal_chunk(&data).unwrap().chunk.len(), FULL);
        let slot = s.next_chunk().unwrap();
        assert_eq!(
            (slot.index, slot.data_len, slot.sealed_len, slot.last),
            (1, 1, 32_768 + TAG, true)
        );
        assert_eq!(s.seal_chunk(&[3]).unwrap().chunk.len(), 32_768 + TAG);
        assert_eq!(s.peak_buffered(), 32_768);
        assert!(s.next_chunk().is_none());
        assert_eq!(s.seal_chunk(&[]).unwrap_err(), Error::PartSize);
    }

    /// 65 full chunks of data pad to 66 chunks (Padme rounds 65 MiB to a
    /// multiple of 2 MiB): the last chunk is padding only.
    #[test]
    fn padding_only_chunk() {
        let size = 65 * CHUNK as u64;
        assert_eq!(padme(size), Ok(66 * CHUNK as u64));
        let parts = [spec(PartKind::File, size)];
        let s = sealer(&parts);
        let slot = s.next_chunk().unwrap();
        assert_eq!((slot.data_len, slot.last), (CHUNK, false));
        assert_eq!(chunk_count(s.header().sizes[0]), 66);
    }

    #[test]
    fn refuses_wrong_sizes_and_stays_spent() {
        let parts = [spec(PartKind::File, 10)];
        let mut s = sealer(&parts);
        assert_eq!(s.seal_chunk(&[0; 11]).unwrap_err(), Error::PartSize);
        assert_eq!(s.seal_chunk(&[0; 10]).unwrap_err(), Error::PartSize);
        assert!(s.next_chunk().is_none());
        assert_eq!(s.finish().unwrap_err(), Error::PartSize);

        let mut s = sealer(&parts);
        assert_eq!(s.seal_chunk(&[0; 9]).unwrap_err(), Error::PartSize);
        let s = sealer(&parts);
        assert_eq!(s.finish().unwrap_err(), Error::PartSize);
    }

    #[test]
    fn text_is_checked_as_it_streams() {
        let parts = [spec(PartKind::Text, 2)];
        let mut s = sealer(&parts);
        assert_eq!(s.seal_chunk(b"\xc3\x28").unwrap_err(), Error::InvalidUtf8);
        assert_eq!(s.finish().unwrap_err(), Error::InvalidUtf8);
        // Cut short at the end of the part.
        let parts = [spec(PartKind::Text, 1)];
        let mut s = sealer(&parts);
        assert_eq!(s.seal_chunk(b"\xc3").unwrap_err(), Error::InvalidUtf8);
        // Any bytes for other kinds.
        let parts = [spec(PartKind::Json, 1)];
        let mut s = sealer(&parts);
        s.seal_chunk(b"\xc3").unwrap();
        assert_eq!(s.finish().unwrap().len(), 1);
    }

    #[test]
    fn debug_hides_keys() {
        let s = sealer(&[]);
        let text = alloc::format!("{s:?}");
        assert!(text.starts_with("Sealer { envelope_id"));
        assert!(!text.contains("prk"));
    }
}
