// SPDX-License-Identifier: Apache-2.0 OR MIT
//! Opening a message from its head and then chunk by chunk, without
//! holding a part in memory (spec/sealing.md S8, S15; spec/carriers/http.md
//! H28, H30).
//!
//! 1. [`open_head`] takes the envelope head (the header bytes and part 0,
//!    H28) and runs S8 steps 1 to 5: the content key, the envelope id, the
//!    part keys, and the manifest checked against the header. It is the
//!    same code [`crate::open`] runs on a compact envelope.
//! 2. [`OpenedHead::part`] gives a [`PartOpener`] for one part 1 to N,
//!    which takes the sealed chunks of that part in index order and runs S8
//!    step 6 on them as they come.
//!
//! What may be released before a part is accepted (S15) is enforced by
//! the types: see [`PartOpener`].

use alloc::vec::Vec;
use core::fmt;
use core::mem;

use zeroize::{Zeroize, Zeroizing};

use crate::chunk::{CHUNK, chunk_count, open_chunk, sealed_chunk_len};
use crate::envelope_head::EnvelopeHead;
use crate::envelope_id::{EnvelopeId, Sha256Stream};
use crate::error::Error;
use crate::header::Header;
use crate::ids::PartKind;
use crate::manifest::{Manifest, PartNo};
use crate::opening::{RecipientKey, open_head_steps};
use crate::part_key::{PartKey, Prk};
use crate::types::Sha256;
use crate::utf8::Utf8Stream;

/// A message whose header, content key and manifest have been verified
/// from its envelope head (S8 steps 1 to 5). Owns everything it needs:
/// the header and its bytes, the envelope id, the manifest and the PRK,
/// which is wiped on drop.
pub struct OpenedHead {
    header: Header,
    header_bytes: Vec<u8>,
    envelope_id: EnvelopeId,
    manifest: Manifest,
    prk: Prk,
}

/// Stage 1 of opening a message read in pieces (spec/sealing.md S8 steps
/// 1 to 5, spec/carriers/http.md H28): from the envelope head, exactly as
/// [`crate::open`] does from a compact envelope.
///
/// The envelope id is computed from the exact header bytes of the head;
/// a client that fetched the head by id compares it with the id it asked
/// for (H28, "Lazy download").
///
/// # Errors
///
/// The errors of [`crate::open`] for steps 1 to 5, in the same order:
/// [`Error::SuiteNotHeld`], [`Error::DuplicateKid`],
/// [`Error::NoMatchingWrap`], [`Error::OpenFailed`],
/// [`Error::ChunkLength`] for part 0, any strict decoding error of the
/// manifest ([`Error::TrailingBytes`] for a byte after it, S12),
/// [`Error::PartCount`] and [`Error::PaddedSize`].
pub fn open_head(head: &EnvelopeHead<'_>, keys: &[RecipientKey<'_>]) -> Result<OpenedHead, Error> {
    let (envelope_id, manifest, prk) =
        open_head_steps(head.header(), head.header_bytes(), head.part0(), keys)?;
    Ok(OpenedHead {
        header: head.header().clone(),
        header_bytes: head.header_bytes().to_vec(),
        envelope_id,
        manifest,
        prk,
    })
}

impl OpenedHead {
    /// The envelope id (S3), computed from the header bytes received.
    pub fn envelope_id(&self) -> &EnvelopeId {
        &self.envelope_id
    }

    /// The header.
    pub fn header(&self) -> &Header {
        &self.header
    }

    /// The exact header bytes the envelope id was computed from.
    pub fn header_bytes(&self) -> &[u8] {
        &self.header_bytes
    }

    /// The verified manifest (S15: released only whole, once part 0 has
    /// verified and decoded).
    pub fn manifest(&self) -> &Manifest {
        &self.manifest
    }

    /// Stage 2: an opener for part `part` (1 to N), which takes its
    /// chunks in order. Parts may be opened in any order, each with its
    /// own opener, and as often as wanted.
    ///
    /// # Errors
    ///
    /// [`Error::OutOfRange`] if `part` is above N.
    pub fn part(&self, part: PartNo) -> Result<PartOpener, Error> {
        let number = part.get();
        let at = usize::try_from(number - 1).map_err(|_| Error::OutOfRange)?;
        let (Some(&padded), Some(entry)) = (self.header.sizes.get(at), self.manifest.parts.get(at))
        else {
            return Err(Error::OutOfRange);
        };
        Ok(PartOpener {
            part,
            kind: entry.kind,
            size: entry.size,
            padded,
            count: chunk_count(padded),
            next: 0,
            sha256: entry.sha256,
            key: self.prk.part_key(number)?,
            hash: Sha256Stream::new(),
            utf8: (entry.kind == PartKind::Text).then(Utf8Stream::default),
            padding_ok: true,
            current: Zeroizing::new(Vec::new()),
            whole: (entry.kind == PartKind::Secret).then(|| Zeroizing::new(Vec::new())),
            failed: None,
            peak: 0,
        })
    }
}

impl Drop for OpenedHead {
    fn drop(&mut self) {
        self.manifest.msg_type.zeroize();
        self.manifest.from.zeroize();
        for entry in &mut self.manifest.parts {
            entry.name.zeroize();
            entry.media.zeroize();
        }
    }
}

impl fmt::Debug for OpenedHead {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OpenedHead")
            .field("envelope_id", &self.envelope_id)
            .field("header", &self.header)
            .field("manifest", &self.manifest)
            .finish_non_exhaustive()
    }
}

/// The plaintext of one verified chunk, padding removed: **provisional**.
///
/// The chunk's tag has verified, so these are the bytes the sender sealed
/// at this position (S15, first rule). The part as a whole has not: its
/// later chunks, its length, its padding and its SHA-256 are checked only
/// by [`PartOpener::finish`]. Until `finish` returns `Ok`, the bytes must
/// not be acted on: shown as final, executed, or given their real name.
/// If `finish` fails, discard everything handed out for the part (S15,
/// third rule). The intended use: write each chunk to a temporary file and
/// rename it only once `finish` succeeds, deleting it otherwise
/// (spec/carriers/http.md H30).
///
/// Borrowed from the opener, so it must be copied out before the next
/// chunk is opened: the opener holds one chunk at a time.
#[must_use = "provisional plaintext is only usable once PartOpener::finish succeeds"]
#[derive(Debug)]
pub struct Provisional<'a>(&'a [u8]);

impl<'a> Provisional<'a> {
    /// The provisional bytes. Empty for a chunk that holds only padding,
    /// and for every chunk of a part of kind `secret`, which is released
    /// only whole by [`PartOpener::finish`] (S15).
    pub fn provisional_bytes(&self) -> &'a [u8] {
        self.0
    }
}

/// A part that passed every check of S8 step 6: it is accepted (S15).
/// Everything handed out for it as [`Provisional`] is now final.
#[must_use]
pub struct AcceptedPart {
    part: PartNo,
    size: u64,
    sha256: Sha256,
    whole: Option<Zeroizing<Vec<u8>>>,
}

impl AcceptedPart {
    /// The part number.
    pub fn part(&self) -> PartNo {
        self.part
    }

    /// The plaintext size, the manifest's `size`.
    pub fn size(&self) -> u64 {
        self.size
    }

    /// The SHA-256 of the plaintext, equal to the manifest's `sha256`.
    pub fn sha256(&self) -> &Sha256 {
        &self.sha256
    }

    /// The whole plaintext, for a part of kind `secret`, which is buffered
    /// and released only now (S15). `None` for every other kind, whose
    /// bytes were handed out chunk by chunk.
    pub fn into_plaintext(mut self) -> Option<Vec<u8>> {
        self.whole.as_mut().map(|w| mem::take(&mut **w))
    }
}

impl fmt::Debug for AcceptedPart {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AcceptedPart")
            .field("part", &self.part)
            .field("size", &self.size)
            .field("sha256", &self.sha256)
            .finish_non_exhaustive()
    }
}

/// Opens one part 1 to N from its sealed chunks, in index order
/// (spec/sealing.md S8 step 6, S15; spec/carriers/http.md H30).
///
/// For each chunk, [`PartOpener::open_chunk`] checks its length against
/// the header before decrypting (S5), opens it at its index with the final
/// flag on chunk `k-1`, and hands back its plaintext with the padding
/// removed as a [`Provisional`], keeping a running SHA-256.
/// [`PartOpener::finish`] then accepts or rejects the whole part: every
/// chunk delivered, padding all zeros, SHA-256 equal to the manifest's, and
/// valid UTF-8 for a part of kind `text` (S16).
///
/// **What is released, and when (S15).**
///
/// - A chunk's plaintext is handed out only after its tag has verified.
/// - It is provisional until `finish` returns `Ok`. The type says so:
///   [`Provisional`] must be read through `provisional_bytes`, and
///   `finish` returns an [`AcceptedPart`] that has to be used.
/// - A part of kind `secret` is never handed out chunk by chunk: its
///   provisional bytes are empty, and `finish` releases it whole
///   ([`AcceptedPart::into_plaintext`]).
///
/// Memory is one chunk of plaintext ([`PartOpener::peak_buffered`]),
/// except for a `secret` part, held whole as S15 requires. After any error
/// the opener is spent: every later call returns the same error, and the
/// part is rejected.
///
/// The checks are those of [`crate::Opened::open_part`], in its order:
/// with [`PartOpener::declare_chunk_count`] called first, the same chunks
/// give the same result and the same error. Without it, a chunk count that
/// does not match is seen only when an extra chunk is delivered or at
/// `finish`, after any other defect of the chunks before it.
pub struct PartOpener {
    part: PartNo,
    kind: PartKind,
    size: u64,
    padded: u64,
    count: u64,
    next: u64,
    sha256: Sha256,
    key: PartKey,
    hash: Sha256Stream,
    utf8: Option<Utf8Stream>,
    padding_ok: bool,
    current: Zeroizing<Vec<u8>>,
    whole: Option<Zeroizing<Vec<u8>>>,
    failed: Option<Error>,
    peak: usize,
}

impl PartOpener {
    /// The part number.
    pub fn part(&self) -> PartNo {
        self.part
    }

    /// The part's kind, from the manifest.
    pub fn kind(&self) -> PartKind {
        self.kind
    }

    /// The number of chunks of the part (S5).
    pub fn chunk_count(&self) -> u64 {
        self.count
    }

    /// The index of the chunk [`PartOpener::open_chunk`] takes next.
    pub fn next_index(&self) -> u64 {
        self.next
    }

    /// The sealed length the next chunk must have (S5), or `None` once
    /// every chunk has been opened.
    pub fn next_sealed_len(&self) -> Option<usize> {
        sealed_chunk_len(self.padded, self.next).ok()
    }

    /// Declares how many chunks the caller holds for this part, when it
    /// knows before opening any: a compact envelope gives it in the
    /// `part-chunks` array head. A count other than the part's (S5)
    /// rejects the part at once, as [`crate::Opened::open_part`] does
    /// before opening any chunk, so both report the same error for the
    /// same chunks. Optional: a client reading chunks by index
    /// (spec/carriers/http.md H28) asks for exactly
    /// [`PartOpener::chunk_count`] of them.
    ///
    /// # Errors
    ///
    /// [`Error::ChunkCount`] if `delivered` is not the part's chunk count;
    /// after an error, that same error.
    pub fn declare_chunk_count(&mut self, delivered: u64) -> Result<(), Error> {
        if let Some(e) = self.failed {
            return Err(e);
        }
        if delivered != self.count {
            self.fail(Error::ChunkCount);
            return Err(Error::ChunkCount);
        }
        Ok(())
    }

    /// The largest number of plaintext bytes this opener has held at once:
    /// one chunk ([`CHUNK`]) at most, or the whole part for a part of kind
    /// `secret` (S15).
    pub fn peak_buffered(&self) -> usize {
        self.peak
    }

    /// Opens the next chunk, `sealed` being exactly the bytes received for
    /// index [`PartOpener::next_index`]. Returns its plaintext with any
    /// padding removed, provisional until [`PartOpener::finish`] accepts
    /// the part (S15).
    ///
    /// # Errors
    ///
    /// - [`Error::ChunkCount`] if every chunk of the part was already
    ///   opened (a chunk after the final one).
    /// - [`Error::ChunkLength`] if `sealed` is not the length the header
    ///   gives for this chunk (checked before decrypting).
    /// - [`Error::OpenFailed`] if the tag does not verify at this index
    ///   with this final flag under this part's key.
    /// - After an error, that same error.
    pub fn open_chunk(&mut self, sealed: &[u8]) -> Result<Provisional<'_>, Error> {
        if let Some(e) = self.failed {
            return Err(e);
        }
        if let Err(e) = self.open_next(sealed) {
            self.fail(e);
            return Err(e);
        }
        Ok(Provisional(&self.current[..]))
    }

    fn fail(&mut self, e: Error) {
        self.failed = Some(e);
        self.current.zeroize();
        if let Some(whole) = self.whole.as_mut() {
            whole.zeroize();
        }
    }

    fn open_next(&mut self, sealed: &[u8]) -> Result<(), Error> {
        self.current.zeroize();
        let index = self.next;
        if index >= self.count {
            return Err(Error::ChunkCount);
        }
        if sealed.len() != sealed_chunk_len(self.padded, index)? {
            return Err(Error::ChunkLength);
        }
        let mut plaintext = Zeroizing::new(open_chunk(
            &self.key,
            index,
            index + 1 == self.count,
            sealed,
        )?);
        self.next += 1;
        // One chunk at a time; only a `secret` part is held whole (S15).
        debug_assert!(
            plaintext.len() <= CHUNK,
            "the opener holds one chunk at most"
        );
        self.peak = self.peak.max(plaintext.len());
        // The bytes of this chunk below `size` are data, the rest padding
        // (S6). Chunk `index` starts at `index * CHUNK` of the padded part.
        let start = index.saturating_mul(CHUNK as u64);
        let data = self.size.saturating_sub(start).min(plaintext.len() as u64);
        let data = usize::try_from(data).map_err(|_| Error::OutOfRange)?;
        if plaintext
            .get(data..)
            .is_some_and(|p| p.iter().any(|&b| b != 0))
        {
            self.padding_ok = false;
        }
        plaintext.truncate(data);
        self.hash.update(&plaintext)?;
        if let Some(utf8) = self.utf8.as_mut() {
            utf8.feed(&plaintext);
        }
        if let Some(whole) = self.whole.as_mut() {
            whole.extend_from_slice(&plaintext);
            self.peak = self.peak.max(whole.len());
            plaintext.zeroize();
        }
        self.current = plaintext;
        Ok(())
    }

    /// Accepts or rejects the part (S8 step 6, S15): every chunk opened,
    /// every padding byte zero, the SHA-256 of the plaintext equal to the
    /// manifest's, and for a part of kind `text`, valid UTF-8 (S16).
    ///
    /// # Errors
    ///
    /// - [`Error::ChunkCount`] if a chunk is missing.
    /// - [`Error::Padding`] if a padding byte is not zero.
    /// - [`Error::PartHash`] if the SHA-256 differs from the manifest's.
    /// - [`Error::InvalidUtf8`] if the part is of kind `text` and is not
    ///   valid UTF-8.
    /// - After an error of [`PartOpener::open_chunk`], that same error.
    ///
    /// On any error, discard every [`Provisional`] of this part.
    pub fn finish(mut self) -> Result<AcceptedPart, Error> {
        if let Some(e) = self.failed {
            return Err(e);
        }
        let result = self.check();
        if let Err(e) = result {
            self.fail(e);
            return Err(e);
        }
        Ok(AcceptedPart {
            part: self.part,
            size: self.size,
            sha256: self.sha256,
            whole: self.whole.take(),
        })
    }

    fn check(&mut self) -> Result<(), Error> {
        if self.next != self.count {
            return Err(Error::ChunkCount);
        }
        if !self.padding_ok {
            return Err(Error::Padding);
        }
        let hash = mem::replace(&mut self.hash, Sha256Stream::new()).finish();
        if hash != self.sha256.0 {
            return Err(Error::PartHash);
        }
        // A part of kind `text` is valid UTF-8 (S16).
        if self.utf8.as_ref().is_some_and(|u| !u.is_complete()) {
            return Err(Error::InvalidUtf8);
        }
        Ok(())
    }
}

impl fmt::Debug for PartOpener {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PartOpener")
            .field("part", &self.part)
            .field("kind", &self.kind)
            .field("chunk_count", &self.count)
            .field("next_index", &self.next)
            .field("failed", &self.failed)
            .finish_non_exhaustive()
    }
}
