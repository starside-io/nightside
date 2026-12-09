// SPDX-License-Identifier: Apache-2.0 OR MIT
//! Opening a compact envelope (spec/sealing.md S8), in two stages so parts
//! can be verified one at a time (S8, last paragraph):
//!
//! 1. [`open`] decodes the envelope, finds and unwraps the content key,
//!    computes the envelope id, derives the part keys, opens part 0 and
//!    checks the manifest against the header (S8 steps 1 to 5).
//! 2. [`Opened::open_part`] opens one part 1 to N on request and returns
//!    its plaintext only if every check of S8 step 6 passes.
//!
//! Every part is buffered whole and released only once accepted, the
//! behavior S15 requires for parts of kind `secret` and allows for all.
//! Streaming release of chunks before a part is accepted is not offered
//! here. Buffers that held plaintext of a part that fails are wiped before
//! the error is returned.

use alloc::vec::Vec;
use core::mem;

use zeroize::{Zeroize, Zeroizing};

use crate::chunk::{TAG, chunk_count, open_chunk, sealed_chunk_len};
use crate::envelope::{Chunk, Envelope};
use crate::envelope_id::{EnvelopeId, sha256};
use crate::error::Error;
use crate::header::Header;
use crate::ids::PartKind;
use crate::manifest::{Manifest, PartNo};
use crate::padme::padme;
use crate::part_key::{PartKey, Prk};
use crate::recipient_key::PrivateKey;
use crate::secret::ContentKey;
use crate::types::Kid;
use crate::wrap::unwrap_content_key;

/// One of the owner's private keys with its kid, as in the owner's
/// descriptor. An owner passes every key it holds; [`open`] uses those for
/// the header's suite.
#[derive(Debug)]
pub struct RecipientKey<'a> {
    /// The kid the descriptor lists for this key.
    pub kid: Kid,
    /// The private key. Its suite is [`PrivateKey::suite`].
    pub private_key: &'a PrivateKey,
}

/// A message whose header, content key and manifest have been verified
/// (stage 1). Its parts are opened one by one with [`Opened::open_part`].
#[derive(Debug)]
pub struct Opened<'a> {
    envelope: Envelope<'a>,
    envelope_id: EnvelopeId,
    manifest: Manifest,
    prk: Prk,
}

/// Stage 1 of opening (spec/sealing.md S8 steps 1 to 5).
///
/// `keys` are the owner's keys. The wraps whose kid matches a key for the
/// header's suite are tried in header order; the first that opens and
/// gives 32 bytes gives the content key (S13).
///
/// # Errors
///
/// - Any decoding error of the envelope, including
///   [`Error::DuplicateKid`] for two wraps with the same kid (S13).
/// - [`Error::DuplicateKid`] if `keys` holds two keys with the same kid
///   for the header's suite.
/// - [`Error::PartCount`] if the envelope does not hold one `part-chunks`
///   per part 0 to N, or the manifest's `parts` and the header's `sizes`
///   differ in length.
/// - [`Error::SuiteNotHeld`] if no key is for the header's suite.
/// - [`Error::NoMatchingWrap`] if no wrap has the kid of such a key.
/// - [`Error::OpenFailed`] if no matching wrap opens with exactly 32
///   bytes, or a chunk of part 0 does not verify (wrong key, wrong
///   position, wrong final flag, any modified byte, any modified header
///   byte).
/// - [`Error::ChunkLength`] if a non-final chunk of part 0 is not full,
///   or part 0 has more than one chunk and its final chunk is empty (S5).
/// - Any strict decoding error of the manifest, among them
///   [`Error::TrailingBytes`] for a byte after it (S12).
/// - [`Error::PaddedSize`] if a header size is not Padme of its manifest
///   size.
pub fn open<'a>(envelope: &'a [u8], keys: &[RecipientKey<'_>]) -> Result<Opened<'a>, Error> {
    let envelope = Envelope::decode(envelope)?;
    let header = envelope.header();
    if envelope.parts().len() != header.sizes.len().saturating_add(1) {
        return Err(Error::PartCount);
    }
    let part0 = envelope.parts().first().ok_or(Error::PartCount)?;
    let (envelope_id, manifest, prk) =
        open_head_steps(header, envelope.header_bytes(), part0, keys)?;
    Ok(Opened {
        envelope,
        envelope_id,
        manifest,
        prk,
    })
}

/// S8 steps 1 to 5 on a decoded header, its exact bytes and the chunks of
/// part 0, shared by [`open`] and [`crate::open_head`]: the content key,
/// the envelope id, the PRK, and the manifest checked against the header.
pub(crate) fn open_head_steps(
    header: &Header,
    header_bytes: &[u8],
    part0: &[Chunk<'_>],
    keys: &[RecipientKey<'_>],
) -> Result<(EnvelopeId, Manifest, Prk), Error> {
    // Step 1: the owner's keys for the header's suite, and the wraps that
    // match one of them, in header order.
    let held: Vec<&RecipientKey<'_>> = keys
        .iter()
        .filter(|k| k.private_key.suite() == header.suite)
        .collect();
    if held.is_empty() {
        return Err(Error::SuiteNotHeld);
    }
    crate::types::check_unique_kids(held.iter().map(|k| &k.kid))?;
    let matching: Vec<_> = header
        .wraps
        .iter()
        .filter_map(|w| held.iter().find(|k| k.kid == w.kid).map(|k| (w, k)))
        .collect();
    if matching.is_empty() {
        return Err(Error::NoMatchingWrap);
    }

    // Step 2: the first matching wrap that opens gives the content key.
    let cek: ContentKey = matching
        .iter()
        .find_map(|(w, k)| unwrap_content_key(header.suite, k.private_key, &w.enc, &w.key).ok())
        .ok_or(Error::OpenFailed)?;

    // Steps 3 and 4: the envelope id from the exact header bytes, and the
    // part keys.
    let envelope_id = EnvelopeId::from_header_bytes(header_bytes)?;
    let prk = Prk::derive(&cek, &envelope_id)?;
    drop(cek);

    // Step 5: part 0, then the manifest against the header.
    let plaintext = open_part0(&prk.part_key(0)?, part0)?;
    let manifest = Manifest::decode(&plaintext)?;
    drop(plaintext);
    if let Err(e) = check_manifest(header, &manifest) {
        wipe_manifest(manifest);
        return Err(e);
    }
    Ok((envelope_id, manifest, prk))
}

/// Opens part 0: `k` is the number of chunks delivered; chunks 0 to `k-2`
/// open with flag 0, chunk `k-1` with flag 1 (S5).
///
/// A final chunk is empty only when the part is one empty chunk (S5): a
/// part 0 of more than one chunk whose final chunk is exactly `TAG` bytes
/// is rejected before any tag is checked, so a manifest of a multiple of
/// `CHUNK` bytes has one encoding only.
fn open_part0(key: &PartKey, chunks: &[Chunk<'_>]) -> Result<Zeroizing<Vec<u8>>, Error> {
    let count = chunks.len();
    if count > 1 && chunks.last().is_some_and(|c| c.len() == TAG) {
        return Err(Error::ChunkLength);
    }
    let mut plaintext = Zeroizing::new(Vec::new());
    for (index, chunk) in chunks.iter().enumerate() {
        let i = u64::try_from(index).map_err(|_| Error::OutOfRange)?;
        let mut opened = open_chunk(key, i, index + 1 == count, chunk)?;
        plaintext.extend_from_slice(&opened);
        opened.zeroize();
    }
    Ok(plaintext)
}

/// Wipes the text a rejected manifest holds before it is dropped.
fn wipe_manifest(mut manifest: Manifest) {
    manifest.msg_type.zeroize();
    manifest.from.zeroize();
    for entry in &mut manifest.parts {
        entry.name.zeroize();
        entry.media.zeroize();
        entry.sha256.0.zeroize();
    }
}

/// The manifest against the header (S8 step 5): one entry per header
/// size, and each size Padme of its entry's size.
fn check_manifest(header: &Header, manifest: &Manifest) -> Result<(), Error> {
    if manifest.parts.len() != header.sizes.len() {
        return Err(Error::PartCount);
    }
    for (entry, padded) in manifest.parts.iter().zip(&header.sizes) {
        if padme(entry.size) != Ok(*padded) {
            return Err(Error::PaddedSize);
        }
    }
    Ok(())
}

impl<'a> Opened<'a> {
    /// The envelope id (S3), computed from the header bytes received.
    pub fn envelope_id(&self) -> &EnvelopeId {
        &self.envelope_id
    }

    /// The header.
    pub fn header(&self) -> &Header {
        self.envelope.header()
    }

    /// The verified manifest.
    pub fn manifest(&self) -> &Manifest {
        &self.manifest
    }

    /// The decoded envelope.
    pub fn envelope(&self) -> &Envelope<'a> {
        &self.envelope
    }

    /// Stage 2: opens part `part` (1 to N) and returns its unpadded
    /// plaintext, only after every check of spec/sealing.md S8 step 6
    /// passes: the chunk count and every chunk length match the padded
    /// size, every chunk verifies at its index with the right final flag,
    /// the padding is all zeros, the SHA-256 matches the manifest, and a
    /// part of kind `text` is valid UTF-8 (S16).
    ///
    /// The whole part is buffered and released only once accepted (S15).
    /// If any check fails, the buffer is wiped and no plaintext is
    /// returned.
    ///
    /// # Errors
    ///
    /// - [`Error::OutOfRange`] if `part` is above N.
    /// - [`Error::ChunkCount`] if the part has another number of chunks
    ///   than its padded size gives.
    /// - [`Error::ChunkLength`] if a chunk's length is not the one its
    ///   padded size gives.
    /// - [`Error::OpenFailed`] if a chunk does not verify.
    /// - [`Error::Padding`] if a padding byte is not zero.
    /// - [`Error::PartHash`] if the SHA-256 differs from the manifest's.
    /// - [`Error::InvalidUtf8`] if the part is of kind `text` and its
    ///   unpadded plaintext is not valid UTF-8.
    pub fn open_part(&self, part: PartNo) -> Result<Vec<u8>, Error> {
        let number = part.get();
        let index = usize::try_from(number).map_err(|_| Error::OutOfRange)?;
        let header = self.envelope.header();
        let (Some(padded), Some(entry), Some(chunks)) = (
            header.sizes.get(index - 1),
            self.manifest.parts.get(index - 1),
            self.envelope.parts().get(index),
        ) else {
            return Err(Error::OutOfRange);
        };
        let padded = *padded;
        let count = chunk_count(padded);
        if u64::try_from(chunks.len()) != Ok(count) {
            return Err(Error::ChunkCount);
        }
        let key = self.prk.part_key(number)?;
        let mut plaintext = Zeroizing::new(Vec::new());
        for (i, chunk) in chunks.iter().enumerate() {
            let i = u64::try_from(i).map_err(|_| Error::OutOfRange)?;
            if chunk.len() != sealed_chunk_len(padded, i)? {
                return Err(Error::ChunkLength);
            }
            let mut opened = open_chunk(&key, i, i + 1 == count, chunk)?;
            plaintext.extend_from_slice(&opened);
            opened.zeroize();
        }
        // Padme(size) = padded was checked in stage 1, so size <= padded,
        // which is the length of `plaintext` now.
        let size = usize::try_from(entry.size).map_err(|_| Error::OutOfRange)?;
        let (data, padding) = plaintext.split_at_checked(size).ok_or(Error::PaddedSize)?;
        if padding.iter().any(|&b| b != 0) {
            return Err(Error::Padding);
        }
        if sha256(data)? != entry.sha256.0 {
            return Err(Error::PartHash);
        }
        // A part of kind `text` is valid UTF-8 (S16).
        if entry.kind == PartKind::Text && core::str::from_utf8(data).is_err() {
            return Err(Error::InvalidUtf8);
        }
        plaintext.truncate(size);
        Ok(mem::take(&mut *plaintext))
    }

    /// Opens every part 1 to N in order with [`Opened::open_part`]. If one
    /// fails, the parts already opened are wiped and the error is returned.
    pub fn open_all_parts(&self) -> Result<Vec<Vec<u8>>, Error> {
        let mut parts: Vec<Vec<u8>> = Vec::with_capacity(self.manifest.parts.len());
        for number in 1..=self.manifest.parts.len() {
            let result = u64::try_from(number)
                .ok()
                .and_then(PartNo::new)
                .ok_or(Error::OutOfRange)
                .and_then(|n| self.open_part(n));
            match result {
                Ok(part) => parts.push(part),
                Err(e) => {
                    parts.iter_mut().for_each(Zeroize::zeroize);
                    return Err(e);
                }
            }
        }
        Ok(parts)
    }
}

#[cfg(test)]
mod tests {
    use alloc::vec;
    use alloc::vec::Vec;

    use super::*;
    use crate::envelope::PartChunks;
    use crate::header::Wrap;
    use crate::hpke_pq_vectors::a5;
    use crate::ids::{ProfileId, SuiteId};
    use crate::types::test_util::hex;
    use crate::wrap::{WRAPPED_KEY_LEN, enc_len};

    /// An envelope with placeholder wraps (no cryptography needed) and one
    /// one-chunk part per entry of `parts` after part 0.
    fn envelope(kids: &[&[u8]], sizes: Vec<u64>, parts: usize) -> Vec<u8> {
        let header = Header {
            v: 1,
            suite: SuiteId::XWing,
            receipt: None,
            profile: ProfileId::Tip,
            wraps: kids
                .iter()
                .map(|k| Wrap {
                    kid: Kid::new(k).unwrap(),
                    enc: vec![0; enc_len(SuiteId::XWing)],
                    key: vec![0; WRAPPED_KEY_LEN],
                })
                .collect(),
            sizes,
            gate: None,
            sealed: None,
        };
        let chunk = [0u8; 16];
        let all: Vec<PartChunks<'_>> = (0..parts).map(|_| vec![&chunk[..]]).collect();
        Envelope::new(header, all).unwrap().encode().unwrap()
    }

    fn key(suite: SuiteId) -> PrivateKey {
        PrivateKey::from_bytes(suite, &hex(a5::SK_RM)).unwrap()
    }

    fn owner<'a>(kid: &[u8], private_key: &'a PrivateKey) -> RecipientKey<'a> {
        RecipientKey {
            kid: Kid::new(kid).unwrap(),
            private_key,
        }
    }

    /// S5: a part 0 of more than one chunk may not end in an empty final
    /// chunk. Built with the low-level primitives: plaintext of exactly
    /// CHUNK bytes, sealed as a full non-final chunk plus an empty final
    /// chunk, is rejected before any tag check; the same bytes sealed as
    /// one final chunk get past the check and open.
    #[test]
    fn part0_empty_final_chunk_after_full() {
        use crate::chunk::{CHUNK, FULL, chunk_nonce};
        use crate::secret::ContentKey;

        let prk = Prk::derive(
            &ContentKey::from_bytes_for_test([3; 32]),
            &EnvelopeId([4; 32]),
        )
        .unwrap();
        let key = prk.part_key(0).unwrap();
        let seal = |index: u64, last: bool, pt: &[u8]| {
            let mut out = vec![0u8; pt.len() + TAG];
            libcrux_chacha20poly1305::encrypt(
                key.as_bytes(),
                pt,
                &mut out,
                &[],
                &chunk_nonce(index, last),
            )
            .unwrap();
            out
        };
        let plaintext = vec![0x5au8; CHUNK];
        let full = seal(0, false, &plaintext);
        let empty = seal(1, true, &[]);
        assert_eq!((full.len(), empty.len()), (FULL, TAG));
        assert_eq!(
            open_part0(&key, &[&full, &empty]).unwrap_err(),
            Error::ChunkLength
        );
        // Rejected before the tags: garbage of the same lengths gives the
        // same error.
        let junk_full = vec![0u8; FULL];
        let junk_empty = [0u8; TAG];
        assert_eq!(
            open_part0(&key, &[&junk_full, &junk_empty]).unwrap_err(),
            Error::ChunkLength
        );
        // One final chunk of the same plaintext passes.
        let single = seal(0, true, &plaintext);
        assert_eq!(&*open_part0(&key, &[&single]).unwrap(), &plaintext[..]);
        // A lone empty final chunk (P = 0) is still allowed.
        let lone = seal(0, true, &[]);
        assert!(open_part0(&key, &[&lone]).unwrap().is_empty());
    }

    #[test]
    fn stage_1_structural_rejects() {
        let xwing = key(SuiteId::XWing);
        let other = key(SuiteId::MlKem1024P384);
        let bytes = envelope(&[b"k1", b"k2"], vec![], 1);
        // Suite not held.
        assert_eq!(
            open(&bytes, &[owner(b"k1", &other)]).unwrap_err(),
            Error::SuiteNotHeld
        );
        assert_eq!(open(&bytes, &[]).unwrap_err(), Error::SuiteNotHeld);
        // No wrap for the owner's kid.
        assert_eq!(
            open(&bytes, &[owner(b"k3", &xwing)]).unwrap_err(),
            Error::NoMatchingWrap
        );
        // Matching wraps that do not open.
        assert_eq!(
            open(&bytes, &[owner(b"k2", &xwing), owner(b"k1", &other)]).unwrap_err(),
            Error::OpenFailed
        );
        // Two owner keys with one kid for the suite.
        assert_eq!(
            open(&bytes, &[owner(b"k1", &xwing), owner(b"k1", &xwing)]).unwrap_err(),
            Error::DuplicateKid
        );
        // One part-chunks per part 0 to N.
        let missing = envelope(&[b"k1"], vec![0], 1);
        assert_eq!(
            open(&missing, &[owner(b"k1", &xwing)]).unwrap_err(),
            Error::PartCount
        );
        let extra = envelope(&[b"k1"], vec![], 2);
        assert_eq!(
            open(&extra, &[owner(b"k1", &xwing)]).unwrap_err(),
            Error::PartCount
        );
        // Not an envelope: the decoder's error.
        assert_eq!(
            open(&[0x80], &[owner(b"k1", &xwing)]).unwrap_err(),
            Error::ItemCount
        );
    }
}
