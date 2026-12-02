// SPDX-License-Identifier: Apache-2.0 OR MIT
//! Chunks: the STREAM construction of spec/sealing.md S5.
//!
//! The layout arithmetic (chunk count, chunk lengths, nonces) needs no
//! feature. Sealing one chunk needs `seal`, opening one chunk needs `open`.
//! Both work on exactly one chunk and never buffer a whole part.

use crate::error::Error;

#[cfg(any(feature = "seal", feature = "open"))]
use alloc::vec;
#[cfg(any(feature = "seal", feature = "open"))]
use alloc::vec::Vec;

#[cfg(any(feature = "seal", feature = "open"))]
use crate::part_key::PartKey;

/// `CHUNK`: plaintext bytes in every chunk of a part but the last
/// (spec/sealing.md S5; schema decision 16).
pub const CHUNK: usize = 1_048_576;

/// `TAG`: the ChaCha20-Poly1305 tag length (spec/sealing.md, Notation).
pub const TAG: usize = 16;

/// `FULL`: `CHUNK + TAG`, the length of every sealed chunk but the last
/// (spec/sealing.md S5).
pub const FULL: usize = CHUNK + TAG;

/// The length of a chunk nonce: `be(i, 11)` and one flag byte (S5).
pub const NONCE_LEN: usize = 12;

const CHUNK_U64: u64 = CHUNK as u64;
const TAG_U64: u64 = TAG as u64;

/// The number of chunks of a part with padded size `padded`:
/// `max(1, ceil(P / CHUNK))` (spec/sealing.md S5).
///
/// A part with padded size 0 is one empty final chunk.
pub const fn chunk_count(padded: u64) -> u64 {
    let k = padded.div_ceil(CHUNK_U64);
    if k == 0 { 1 } else { k }
}

/// The plaintext length of chunk `index` of a part with padded size
/// `padded` (spec/sealing.md S5): `CHUNK` for chunks 0 to `k-2`, the rest
/// (0 to `CHUNK` bytes) for chunk `k-1`.
///
/// # Errors
///
/// [`Error::OutOfRange`] if `index` is not below [`chunk_count`].
pub const fn chunk_plaintext_len(padded: u64, index: u64) -> Result<usize, Error> {
    let k = chunk_count(padded);
    if index >= k {
        return Err(Error::OutOfRange);
    }
    if index + 1 < k {
        return Ok(CHUNK);
    }
    // (k - 1) * CHUNK <= padded, so neither step can overflow, and the
    // result is at most CHUNK.
    let rest = padded - (k - 1) * CHUNK_U64;
    if rest > CHUNK_U64 {
        return Err(Error::OutOfRange);
    }
    Ok(rest as usize)
}

/// The sealed length of chunk `index` of a part with padded size `padded`:
/// its plaintext length plus [`TAG`] (spec/sealing.md S5).
///
/// # Errors
///
/// [`Error::OutOfRange`] if `index` is not below [`chunk_count`].
pub const fn sealed_chunk_len(padded: u64, index: u64) -> Result<usize, Error> {
    match chunk_plaintext_len(padded, index) {
        Ok(len) => Ok(len + TAG),
        Err(e) => Err(e),
    }
}

/// The sealed length of a whole part with padded size `padded`: `padded`
/// plus [`TAG`] per chunk (the "Sealed bytes of the part" column of the
/// table in spec/sealing.md S5).
///
/// # Errors
///
/// [`Error::OutOfRange`] if the result does not fit a `u64`.
pub const fn sealed_part_len(padded: u64) -> Result<u64, Error> {
    // chunk_count is at most 2^44, so the product cannot overflow.
    match padded.checked_add(chunk_count(padded) * TAG_U64) {
        Some(len) => Ok(len),
        None => Err(Error::OutOfRange),
    }
}

/// The nonce of chunk `index`: `be(index, 11) || flag`, where the flag is
/// 0x01 for the final chunk of the part and 0x00 otherwise
/// (spec/sealing.md S5).
///
/// The counter must fit 11 bytes. A `u64` always does (2^64 < 2^88), so
/// no index this function accepts can be out of range.
pub const fn chunk_nonce(index: u64, last: bool) -> [u8; NONCE_LEN] {
    let i = index.to_be_bytes();
    [
        0,
        0,
        0,
        i[0],
        i[1],
        i[2],
        i[3],
        i[4],
        i[5],
        i[6],
        i[7],
        if last { 0x01 } else { 0x00 },
    ]
}

/// Seals chunk `index` of a part under its part key (spec/sealing.md S5):
/// `AEAD.Seal(part_key, chunk_nonce(index, last), aad = "", plaintext)`.
///
/// Returns the ciphertext followed by the 16-byte tag: the bare `chunk` of
/// spec/schema.md.
///
/// `last` says whether this is chunk `k-1` of the part. The caller seals
/// chunks 0 to `k-1` in order with [`chunk_count`] and
/// [`chunk_plaintext_len`].
///
/// # Errors
///
/// [`Error::ChunkLength`] if `plaintext` is longer than [`CHUNK`], or if
/// `last` is false and `plaintext` is not exactly [`CHUNK`] bytes (S5:
/// every chunk but the last is full).
#[cfg(feature = "seal")]
pub fn seal_chunk(
    key: &PartKey,
    index: u64,
    last: bool,
    plaintext: &[u8],
) -> Result<Vec<u8>, Error> {
    if plaintext.len() > CHUNK || (!last && plaintext.len() != CHUNK) {
        return Err(Error::ChunkLength);
    }
    let nonce = chunk_nonce(index, last);
    let mut sealed = vec![0u8; plaintext.len() + TAG];
    libcrux_chacha20poly1305::encrypt(key.as_bytes(), plaintext, &mut sealed, &[], &nonce)
        .map_err(|_| Error::CryptoLibrary)?;
    Ok(sealed)
}

/// Opens chunk `index` of a part under its part key (spec/sealing.md S5):
/// `AEAD.Open(part_key, chunk_nonce(index, last), aad = "", sealed)`.
///
/// `last` is the caller's claim that this is the final chunk of the part.
/// A chunk opens under at most one of the two flags (S5), so a wrong claim
/// fails like a wrong key. Returns the plaintext only after the tag has
/// verified (S15).
///
/// # Errors
///
/// - [`Error::ChunkLength`] if `sealed` is shorter than [`TAG`] or longer
///   than [`FULL`], or if `last` is false and `sealed` is not exactly
///   [`FULL`] bytes (S8: "A non-final chunk is not exactly 1,048,592
///   bytes").
/// - [`Error::OpenFailed`] if the tag does not verify: wrong key, wrong
///   index, wrong flag, or any modified byte.
#[cfg(feature = "open")]
pub fn open_chunk(key: &PartKey, index: u64, last: bool, sealed: &[u8]) -> Result<Vec<u8>, Error> {
    if sealed.len() < TAG || sealed.len() > FULL || (!last && sealed.len() != FULL) {
        return Err(Error::ChunkLength);
    }
    let nonce = chunk_nonce(index, last);
    let mut plaintext = vec![0u8; sealed.len() - TAG];
    libcrux_chacha20poly1305::decrypt(key.as_bytes(), &mut plaintext, sealed, &[], &nonce)
        .map_err(|_| Error::OpenFailed)?;
    Ok(plaintext)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The table in spec/sealing.md S5: padded size, chunks, last chunk
    /// plaintext, sealed bytes of the part.
    #[test]
    fn spec_table() {
        let rows: [(u64, u64, usize, u64); 6] = [
            (0, 1, 0, 16),
            (40, 1, 40, 56),
            (2_048, 1, 2_048, 2_064),
            (1_048_576, 1, 1_048_576, 1_048_592),
            (1_081_344, 2, 32_768, 1_081_376),
            (3_604_480, 4, 458_752, 3_604_544),
        ];
        for (padded, chunks, last, sealed) in rows {
            assert_eq!(chunk_count(padded), chunks, "chunks of {padded}");
            assert_eq!(chunk_plaintext_len(padded, chunks - 1), Ok(last));
            assert_eq!(sealed_chunk_len(padded, chunks - 1), Ok(last + TAG));
            for i in 0..chunks - 1 {
                assert_eq!(chunk_plaintext_len(padded, i), Ok(CHUNK));
                assert_eq!(sealed_chunk_len(padded, i), Ok(FULL));
            }
            assert_eq!(chunk_plaintext_len(padded, chunks), Err(Error::OutOfRange));
            assert_eq!(sealed_part_len(padded), Ok(sealed), "sealed {padded}");
        }
    }

    #[test]
    fn constants() {
        assert_eq!(CHUNK, 1_048_576);
        assert_eq!(TAG, 16);
        assert_eq!(FULL, 1_048_592);
        assert_eq!(NONCE_LEN, 12);
    }

    #[test]
    fn layout_edges() {
        assert_eq!(chunk_count(1), 1);
        assert_eq!(chunk_count(CHUNK_U64 - 1), 1);
        assert_eq!(chunk_count(CHUNK_U64 + 1), 2);
        assert_eq!(chunk_count(2 * CHUNK_U64), 2);
        assert_eq!(chunk_plaintext_len(2 * CHUNK_U64, 1), Ok(CHUNK));
        assert_eq!(chunk_plaintext_len(CHUNK_U64 + 1, 1), Ok(1));
        assert_eq!(chunk_count(u64::MAX), u64::MAX.div_ceil(CHUNK_U64));
        assert_eq!(
            chunk_plaintext_len(u64::MAX, chunk_count(u64::MAX) - 1),
            Ok(CHUNK - 1)
        );
        assert_eq!(chunk_plaintext_len(0, u64::MAX), Err(Error::OutOfRange));
        assert_eq!(sealed_part_len(u64::MAX), Err(Error::OutOfRange));
        assert_eq!(
            sealed_part_len(u64::MAX - (1u64 << 45)),
            Err(Error::OutOfRange)
        );
    }

    /// RFC 8439 section 2.8.2, the AEAD_CHACHA20_POLY1305 test vector,
    /// through the same library calls [`seal_chunk`] and [`open_chunk`]
    /// make. Chunks use an empty AAD; this vector has a 12-byte one, so it
    /// is replayed one level down, at the library call.
    #[cfg(any(feature = "seal", feature = "open"))]
    #[test]
    fn rfc8439_aead_vector() {
        let hex = crate::types::test_util::hex;
        let plaintext = b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";
        let aad = hex("50515253c0c1c2c3c4c5c6c7");
        let key: [u8; 32] = hex("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f")
            .try_into()
            .unwrap();
        // 32-bit fixed-common part, then the 8-byte IV.
        let nonce: [u8; 12] = hex("070000004041424344454647").try_into().unwrap();
        let expected = hex(
            "d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d6\
             3dbea45e8ca9671282fafb69da92728b1a71de0a9e060b2905d6a5b67ecd3b36\
             92ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc\
             3ff4def08e4b7a9de576d26586cec64b6116\
             1ae10b594f09e26a7e902ecbd0600691",
        );
        let mut sealed = vec![0u8; plaintext.len() + TAG];
        libcrux_chacha20poly1305::encrypt(&key, plaintext, &mut sealed, &aad, &nonce).unwrap();
        assert_eq!(sealed, expected);
        let mut opened = vec![0u8; plaintext.len()];
        libcrux_chacha20poly1305::decrypt(&key, &mut opened, &expected, &aad, &nonce).unwrap();
        assert_eq!(opened, plaintext);
        let mut bad = expected.clone();
        bad[0] ^= 1;
        assert!(libcrux_chacha20poly1305::decrypt(&key, &mut opened, &bad, &aad, &nonce).is_err());
    }

    /// The two example nonces in spec/sealing.md S5.
    #[test]
    fn spec_nonces() {
        let hex = crate::types::test_util::hex;
        // Chunk 0 of a one-chunk part.
        assert_eq!(
            chunk_nonce(0, true).to_vec(),
            hex("000000000000000000000001")
        );
        // Chunk 1 of a three-chunk part.
        assert_eq!(
            chunk_nonce(1, false).to_vec(),
            hex("000000000000000000000100")
        );
        assert_eq!(
            chunk_nonce(u64::MAX, true).to_vec(),
            hex("000000ffffffffffffffff01")
        );
        assert_eq!(
            chunk_nonce(0x0102_0304_0506_0708, false).to_vec(),
            hex("000000010203040506070800")
        );
    }
}

/// Chunk sealing and opening under real part keys.
///
/// Sealed chunks for the open-side tests are made with the library call
/// directly (`raw_seal`), so these tests run under `open` alone too; under
/// `seal`, [`seal_chunk`] is checked against the same call.
#[cfg(all(test, any(feature = "seal", feature = "open")))]
mod crypto_tests {
    use alloc::vec;
    use alloc::vec::Vec;

    use super::*;
    use crate::envelope_id::EnvelopeId;
    use crate::part_key::Prk;
    use crate::secret::ContentKey;

    fn part_key(cek: u8, id: u8, part: u64) -> PartKey {
        let prk = Prk::derive(
            &ContentKey::from_bytes_for_test([cek; 32]),
            &EnvelopeId([id; 32]),
        )
        .unwrap();
        prk.part_key(part).unwrap()
    }

    /// `AEAD.Seal(part_key, nonce_i, "", pt)` by hand.
    fn raw_seal(key: &PartKey, index: u64, last: bool, plaintext: &[u8]) -> Vec<u8> {
        let mut out = vec![0u8; plaintext.len() + TAG];
        libcrux_chacha20poly1305::encrypt(
            key.as_bytes(),
            plaintext,
            &mut out,
            &[],
            &chunk_nonce(index, last),
        )
        .unwrap();
        out
    }

    fn pattern(len: usize) -> Vec<u8> {
        (0..len).map(|i| (i % 251) as u8).collect()
    }

    #[test]
    fn sealed_lengths() {
        let key = part_key(1, 2, 1);
        assert_eq!(raw_seal(&key, 0, true, &[]).len(), TAG);
        assert_eq!(raw_seal(&key, 0, false, &pattern(CHUNK)).len(), FULL);
    }

    #[cfg(feature = "seal")]
    #[test]
    fn seal_chunk_is_s5() {
        let key = part_key(1, 2, 1);
        // The empty final chunk of a zero-length part is 16 bytes.
        let empty = seal_chunk(&key, 0, true, &[]).unwrap();
        assert_eq!(empty.len(), 16);
        assert_eq!(empty, raw_seal(&key, 0, true, &[]));
        // A full chunk is 1,048,592 bytes.
        let full = pattern(CHUNK);
        let sealed = seal_chunk(&key, 0, false, &full).unwrap();
        assert_eq!(sealed.len(), 1_048_592);
        assert_eq!(sealed, raw_seal(&key, 0, false, &full));
        let last = seal_chunk(&key, 3, true, &full[..40]).unwrap();
        assert_eq!(last.len(), 56);
        assert_eq!(last, raw_seal(&key, 3, true, &full[..40]));
        // Deterministic: same key, index, flag and plaintext.
        assert_eq!(seal_chunk(&key, 3, true, &full[..40]).unwrap(), last);
        // Index, flag and part each change the output.
        assert_ne!(seal_chunk(&key, 2, true, &full[..40]).unwrap(), last);
        assert_ne!(seal_chunk(&key, 3, false, &full).unwrap()[..56], last[..]);
        assert_ne!(
            seal_chunk(&part_key(1, 2, 2), 3, true, &full[..40]).unwrap(),
            last
        );
    }

    #[cfg(feature = "seal")]
    #[test]
    fn seal_chunk_lengths() {
        let key = part_key(1, 2, 1);
        let big = vec![0u8; CHUNK + 1];
        assert_eq!(seal_chunk(&key, 0, true, &big), Err(Error::ChunkLength));
        assert_eq!(seal_chunk(&key, 0, false, &big), Err(Error::ChunkLength));
        assert_eq!(
            seal_chunk(&key, 0, false, &big[..CHUNK - 1]),
            Err(Error::ChunkLength)
        );
        assert_eq!(seal_chunk(&key, 0, false, &[]), Err(Error::ChunkLength));
        assert!(seal_chunk(&key, 0, true, &big[..CHUNK]).is_ok());
        assert!(seal_chunk(&key, u64::MAX, true, &big[..1]).is_ok());
    }

    #[cfg(feature = "open")]
    #[test]
    fn open_needs_index_flag_part_and_id() {
        let plaintext = pattern(40);
        let key = part_key(1, 2, 1);
        let sealed = raw_seal(&key, 5, true, &plaintext);
        assert_eq!(open_chunk(&key, 5, true, &sealed), Ok(plaintext.clone()));
        // Wrong index.
        assert_eq!(open_chunk(&key, 4, true, &sealed), Err(Error::OpenFailed));
        assert_eq!(open_chunk(&key, 6, true, &sealed), Err(Error::OpenFailed));
        // Wrong final flag (a 56-byte chunk claimed non-final is a length
        // error before any tag check).
        assert_eq!(open_chunk(&key, 5, false, &sealed), Err(Error::ChunkLength));
        // Wrong part number.
        assert_eq!(
            open_chunk(&part_key(1, 2, 2), 5, true, &sealed),
            Err(Error::OpenFailed)
        );
        assert_eq!(
            open_chunk(&part_key(1, 2, 0), 5, true, &sealed),
            Err(Error::OpenFailed)
        );
        // Wrong envelope id.
        assert_eq!(
            open_chunk(&part_key(1, 3, 1), 5, true, &sealed),
            Err(Error::OpenFailed)
        );
        // Wrong content key.
        assert_eq!(
            open_chunk(&part_key(9, 2, 1), 5, true, &sealed),
            Err(Error::OpenFailed)
        );
    }

    #[cfg(feature = "open")]
    #[test]
    fn open_full_chunk_needs_right_flag() {
        let plaintext = pattern(CHUNK);
        let key = part_key(1, 2, 1);
        let non_final = raw_seal(&key, 0, false, &plaintext);
        let final_ = raw_seal(&key, 0, true, &plaintext);
        assert_eq!(non_final.len(), FULL);
        assert_eq!(
            open_chunk(&key, 0, false, &non_final),
            Ok(plaintext.clone())
        );
        assert_eq!(open_chunk(&key, 0, true, &final_), Ok(plaintext));
        // A full chunk opens under exactly one flag.
        assert_eq!(
            open_chunk(&key, 0, true, &non_final),
            Err(Error::OpenFailed)
        );
        assert_eq!(open_chunk(&key, 0, false, &final_), Err(Error::OpenFailed));
    }

    #[cfg(feature = "open")]
    #[test]
    fn every_bit_flip_fails() {
        let key = part_key(1, 2, 1);
        let sealed = raw_seal(&key, 0, true, &pattern(40));
        for byte in 0..sealed.len() {
            for bit in 0..8 {
                let mut bad = sealed.clone();
                bad[byte] ^= 1 << bit;
                assert_eq!(
                    open_chunk(&key, 0, true, &bad),
                    Err(Error::OpenFailed),
                    "byte {byte} bit {bit}"
                );
            }
        }
        // The empty final chunk: its 16 bytes are all tag.
        let empty = raw_seal(&key, 0, true, &[]);
        assert_eq!(open_chunk(&key, 0, true, &empty), Ok(Vec::new()));
        for byte in 0..TAG {
            let mut bad = empty.clone();
            bad[byte] ^= 0x80;
            assert_eq!(open_chunk(&key, 0, true, &bad), Err(Error::OpenFailed));
        }
        // A full chunk: the first and last ciphertext bytes and every tag
        // byte.
        let full = raw_seal(&key, 0, false, &pattern(CHUNK));
        for byte in [0, CHUNK / 2, CHUNK - 1].into_iter().chain(CHUNK..FULL) {
            let mut bad = full.clone();
            bad[byte] ^= 1;
            assert_eq!(open_chunk(&key, 0, false, &bad), Err(Error::OpenFailed));
        }
    }

    #[cfg(feature = "open")]
    #[test]
    fn open_chunk_lengths() {
        let key = part_key(1, 2, 1);
        assert_eq!(
            open_chunk(&key, 0, true, &[0u8; TAG - 1]),
            Err(Error::ChunkLength)
        );
        assert_eq!(open_chunk(&key, 0, true, &[]), Err(Error::ChunkLength));
        let long = vec![0u8; FULL + 1];
        assert_eq!(open_chunk(&key, 0, true, &long), Err(Error::ChunkLength));
        assert_eq!(open_chunk(&key, 0, false, &long), Err(Error::ChunkLength));
        assert_eq!(
            open_chunk(&key, 0, false, &long[..FULL - 1]),
            Err(Error::ChunkLength)
        );
        // Right lengths, garbage bytes: a tag failure.
        assert_eq!(
            open_chunk(&key, 0, false, &long[..FULL]),
            Err(Error::OpenFailed)
        );
        assert_eq!(
            open_chunk(&key, 0, true, &long[..TAG]),
            Err(Error::OpenFailed)
        );
    }

    #[cfg(all(feature = "seal", feature = "open"))]
    #[test]
    fn three_chunk_part_round_trip() {
        let padded = 2 * CHUNK as u64 + 1_000;
        let part = pattern(padded as usize);
        let key = part_key(4, 5, 2);
        let k = chunk_count(padded);
        assert_eq!(k, 3);
        let mut offset = 0;
        let mut sealed = Vec::new();
        for i in 0..k {
            let len = chunk_plaintext_len(padded, i).unwrap();
            let chunk = seal_chunk(&key, i, i + 1 == k, &part[offset..offset + len]).unwrap();
            assert_eq!(chunk.len(), sealed_chunk_len(padded, i).unwrap());
            sealed.push(chunk);
            offset += len;
        }
        let total: usize = sealed.iter().map(Vec::len).sum();
        assert_eq!(total as u64, sealed_part_len(padded).unwrap());
        let mut opened = Vec::new();
        for (i, chunk) in sealed.iter().enumerate() {
            let i = i as u64;
            opened.extend(open_chunk(&key, i, i + 1 == k, chunk).unwrap());
        }
        assert_eq!(opened, part);
        // Swapping chunks 0 and 1 fails at position 0.
        assert_eq!(
            open_chunk(&key, 0, false, &sealed[1]),
            Err(Error::OpenFailed)
        );
        // Truncating after chunk 1: chunk 1 opened as final fails.
        assert_eq!(
            open_chunk(&key, 1, true, &sealed[1]),
            Err(Error::OpenFailed)
        );
    }
}
