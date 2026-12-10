// SPDX-License-Identifier: Apache-2.0 OR MIT
//! A compact envelope in a file, written and read without holding a part
//! in memory (spec/carriers/http.md H30).
//!
//! The file is the deterministic CBOR of `[header, part 0, part 1, ...,
//! part N]` (spec/schema.md, "Compact envelope"), byte for byte what
//! `seal` wrote before 0.3: a large message is simply a large file.
//!
//! - [`write_sealed`] seals a message chunk by chunk from its inputs and
//!   writes the envelope. Part 0 comes second in the file but is sealed
//!   last, so its exact length is computed first (the manifest's length
//!   does not depend on the part hashes, which are fixed-length), its room
//!   is left, and it is written in place once every part is sealed.
//! - [`EnvelopeFile`] reads the header and part 0 into memory (both are
//!   small), checks the layout of every part 1 to N against the header by
//!   reading only the CBOR heads, and then hands out one chunk at a time.

use std::fs::File;
use std::io::{self, BufReader, Read, Seek, SeekFrom, Write};
use std::path::Path;

use nightside_core::{
    CHUNK, EnvelopeHead, FULL, Header, Manifest, PartEntry, Sealer, Sha256, TAG, chunk_count,
    compact_envelope_len, sealed_chunk_len,
};
use zeroize::Zeroizing;

use crate::error::CliError;
use crate::progress::Progress;
use crate::{Io, mem};

/// The largest header read from a file. A header with a few hundred
/// recipients is well under this.
pub(crate) const HEADER_MAX: u64 = 4 << 20;

/// The largest part 0 read from a file: a manifest of many parts with long
/// names. A drop takes at most its compact cap.
pub(crate) const PART0_MAX: u64 = 16 << 20;

/// CBOR major type 2, a byte string, and 4, an array.
const BYTES: u8 = 2;
const ARRAY: u8 = 4;

/// The shortest CBOR head of `major` with argument `arg` (RFC 8949,
/// 4.2.1).
pub(crate) fn cbor_head(major: u8, arg: u64) -> Vec<u8> {
    let m = major << 5;
    if arg < 24 {
        vec![m | arg as u8]
    } else if let Ok(a) = u8::try_from(arg) {
        vec![m | 24, a]
    } else if let Ok(a) = u16::try_from(arg) {
        let mut v = vec![m | 25];
        v.extend_from_slice(&a.to_be_bytes());
        v
    } else if let Ok(a) = u32::try_from(arg) {
        let mut v = vec![m | 26];
        v.extend_from_slice(&a.to_be_bytes());
        v
    } else {
        let mut v = vec![m | 27];
        v.extend_from_slice(&arg.to_be_bytes());
        v
    }
}

fn head_len(arg: u64) -> u64 {
    cbor_head(0, arg).len() as u64
}

/// The sealed lengths of the chunks of part 0 for the manifest a sealer
/// will build: a manifest's encoded length does not depend on the
/// part hashes (each a 32-byte string), so zero hashes give it exactly.
/// `reply` is the manifest's reply key, when the message carries a
/// receipt (spec/sealing.md S18).
pub(crate) fn part0_lens(
    msg_type: &str,
    from: Option<&str>,
    body: Option<nightside_core::PartNo>,
    reply: Option<&nightside_core::HpkePublic>,
    parts: &[nightside_core::PartSpec],
) -> Result<Vec<usize>, CliError> {
    let manifest = Manifest {
        msg_type: msg_type.to_owned(),
        from: from.map(str::to_owned),
        body,
        reply: reply.cloned(),
        parts: parts
            .iter()
            .map(|p| PartEntry {
                kind: p.kind,
                name: p.name.clone(),
                media: p.media.clone(),
                size: p.size,
                sha256: Sha256([0; 32]),
            })
            .collect(),
    };
    let len = manifest
        .encode()
        .map_err(|e| CliError::failure(format!("cannot encode the manifest: {e}")))?
        .len();
    let mut lens = Vec::new();
    let mut left = len;
    loop {
        let take = left.min(CHUNK);
        lens.push(take + TAG);
        left -= take;
        if left == 0 {
            break;
        }
    }
    Ok(lens)
}

/// The length of the compact envelope of a message whose header is
/// `header` and whose part 0 chunks have the sealed lengths `part0`.
pub(crate) fn envelope_len(header: &Header, part0: &[usize]) -> Result<u64, CliError> {
    compact_envelope_len(header, part0)
        .map_err(|e| CliError::failure(format!("cannot compute the envelope length: {e}")))
}

/// Where the plaintext of one part comes from.
pub(crate) enum Source {
    /// A regular file, open, with the size taken from it before sealing.
    File { file: File, shown: String },
    /// Standard input or a file that is not a regular file, read whole.
    Memory(Zeroizing<Vec<u8>>),
}

/// One input part: where its bytes come from and how many there are.
pub(crate) struct Input {
    pub(crate) source: Source,
    pub(crate) size: u64,
}

impl Input {
    /// Opens `path` ('-' for standard input). A regular file is read later,
    /// chunk by chunk; anything else is read whole now.
    pub(crate) fn open(path: &std::ffi::OsStr, io: &mut Io<'_>) -> Result<Self, CliError> {
        if crate::files::is_dash(path) {
            let bytes = crate::files::read_input(path, io)?;
            return Ok(Self {
                size: bytes.len() as u64,
                source: Source::Memory(bytes),
            });
        }
        let shown = Path::new(path).display().to_string();
        let file =
            File::open(path).map_err(|e| CliError::failure(format!("cannot read {shown}: {e}")))?;
        let meta = file
            .metadata()
            .map_err(|e| CliError::failure(format!("cannot read {shown}: {e}")))?;
        if !meta.is_file() {
            let bytes = crate::files::read_input(path, io)?;
            return Ok(Self {
                size: bytes.len() as u64,
                source: Source::Memory(bytes),
            });
        }
        Ok(Self {
            size: meta.len(),
            source: Source::File { file, shown },
        })
    }
}

/// Reads exactly `buf.len()` bytes of part `input` at `offset`.
fn read_part(input: &mut Input, offset: u64, buf: &mut [u8]) -> Result<(), CliError> {
    match &mut input.source {
        Source::Memory(bytes) => {
            let start = usize::try_from(offset).unwrap_or(usize::MAX);
            let slice = bytes
                .get(start..start.saturating_add(buf.len()))
                .ok_or_else(|| CliError::failure("an input is shorter than expected"))?;
            buf.copy_from_slice(slice);
            Ok(())
        }
        Source::File { file, shown } => file.read_exact(buf).map_err(|e| {
            if e.kind() == io::ErrorKind::UnexpectedEof {
                changed(shown)
            } else {
                CliError::failure(format!("cannot read {shown}: {e}"))
            }
        }),
    }
}

fn changed(shown: &str) -> CliError {
    CliError::failure(format!(
        "{shown} changed size while it was being sealed; nothing was sealed (a part that changes cannot open, spec/carriers/http.md H30)"
    ))
}

/// Checks that a part read from a file has no byte past its size.
fn check_end(input: &mut Input) -> Result<(), CliError> {
    if let Source::File { file, shown } = &mut input.source {
        let mut one = [0u8; 1];
        match file.read(&mut one) {
            Ok(0) => Ok(()),
            Ok(_) => Err(changed(shown)),
            Err(e) => Err(CliError::failure(format!("cannot read {shown}: {e}"))),
        }
    } else {
        Ok(())
    }
}

/// Seals every part of `inputs` through `sealer`, chunk by chunk, and
/// writes the whole compact envelope to `out`, from its current position
/// (which must be 0 for a file). `part0` are the sealed lengths of part 0
/// from [`part0_lens`]; the sealed part 0 must have exactly them. Memory:
/// one plaintext chunk here, one in the sealer, one sealed chunk.
pub(crate) fn write_sealed<W: Write + Seek>(
    mut sealer: Sealer,
    inputs: &mut [Input],
    part0: &[usize],
    out: &mut W,
    progress: &mut Progress,
    io: &mut Io<'_>,
) -> Result<(), CliError> {
    let write = |out: &mut W, bytes: &[u8]| {
        out.write_all(bytes)
            .map_err(|e| CliError::failure(format!("cannot write the sealed message: {e}")))
    };
    let sizes = sealer.header().sizes.clone();
    write(out, &cbor_head(ARRAY, sizes.len() as u64 + 2))?;
    write(out, sealer.header_bytes())?;
    // Room for part 0, written last.
    let part0_at = out
        .stream_position()
        .map_err(|e| CliError::failure(format!("cannot write the sealed message: {e}")))?;
    let mut part0_room = cbor_head(ARRAY, part0.len() as u64).len() as u64;
    for &len in part0 {
        part0_room += head_len(len as u64) + len as u64;
    }
    let zeros = vec![0u8; 4096];
    let mut left = part0_room;
    while left > 0 {
        let n = left.min(zeros.len() as u64) as usize;
        write(out, &zeros[..n])?;
        left -= n as u64;
    }

    let mut buf = Zeroizing::new(vec![0u8; CHUNK]);
    let _held = mem::hold(CHUNK);
    let mut fed = vec![0u64; inputs.len()];
    let mut done = 0u64;
    let mut current: Option<usize> = None;
    while let Some(slot) = sealer.next_chunk() {
        let at = usize::try_from(slot.part.get() - 1).unwrap_or(usize::MAX);
        if current != Some(at) {
            if let Some(prev) = current {
                check_end(&mut inputs[prev])?;
            }
            current = Some(at);
            write(out, &cbor_head(ARRAY, chunk_count(sizes[at])))?;
        }
        let input = inputs
            .get_mut(at)
            .ok_or_else(|| CliError::failure("the sealer asked for a part that has no input"))?;
        let data = &mut buf[..slot.data_len];
        read_part(input, fed[at], data)?;
        fed[at] += slot.data_len as u64;
        let sealed = sealer
            .seal_chunk(data)
            .map_err(|e| CliError::failure(format!("cannot seal: {e}")))?;
        let _sealed_held = mem::hold(sealed.chunk.len());
        write(out, &cbor_head(BYTES, sealed.chunk.len() as u64))?;
        write(out, &sealed.chunk)?;
        done += slot.data_len as u64;
        progress.update(done, io)?;
    }
    if let Some(prev) = current {
        check_end(&mut inputs[prev])?;
    }
    drop(buf);
    let chunks = sealer
        .finish()
        .map_err(|e| CliError::failure(format!("cannot seal: {e}")))?;
    let lens: Vec<usize> = chunks.iter().map(Vec::len).collect();
    if lens != part0 {
        return Err(CliError::failure(
            "the sealed manifest does not have the length computed for it",
        ));
    }
    let end = out
        .stream_position()
        .map_err(|e| CliError::failure(format!("cannot write the sealed message: {e}")))?;
    out.seek(SeekFrom::Start(part0_at))
        .map_err(|e| CliError::failure(format!("cannot write the sealed message: {e}")))?;
    write(out, &cbor_head(ARRAY, chunks.len() as u64))?;
    for chunk in &chunks {
        write(out, &cbor_head(BYTES, chunk.len() as u64))?;
        write(out, chunk)?;
    }
    out.seek(SeekFrom::Start(end))
        .map_err(|e| CliError::failure(format!("cannot write the sealed message: {e}")))?;
    progress.finish(io)
}

/// Why a file is not a well-formed envelope.
fn bad(what: impl std::fmt::Display) -> CliError {
    CliError::failure(format!("not a valid envelope: {what}"))
}

/// Reads one CBOR head: major type and argument. Shortest form and
/// definite lengths only (deterministic encoding, RFC 8949 4.2.1).
fn read_head<R: Read>(r: &mut R, raw: Option<&mut Vec<u8>>) -> Result<(u8, u64), CliError> {
    let mut first = [0u8; 1];
    r.read_exact(&mut first).map_err(truncated)?;
    let major = first[0] >> 5;
    let ai = first[0] & 0x1f;
    let mut bytes = vec![first[0]];
    let arg = match ai {
        0..=23 => u64::from(ai),
        24..=27 => {
            let n = 1usize << (ai - 24);
            let mut b = [0u8; 8];
            r.read_exact(&mut b[8 - n..]).map_err(truncated)?;
            bytes.extend_from_slice(&b[8 - n..]);
            let v = u64::from_be_bytes(b);
            if head_len(v) != 1 + n as u64 && major != 7 {
                return Err(bad("an item is not in its shortest form"));
            }
            v
        }
        31 => return Err(bad("an item has an indefinite length")),
        _ => return Err(bad("an item has a reserved additional information value")),
    };
    if let Some(raw) = raw {
        raw.extend_from_slice(&bytes);
    }
    Ok((major, arg))
}

fn truncated(e: io::Error) -> CliError {
    if e.kind() == io::ErrorKind::UnexpectedEof {
        bad("the file ends inside an item")
    } else {
        CliError::failure(format!("cannot read the envelope: {e}"))
    }
}

/// Reads one whole CBOR item into `raw`, at most `cap` bytes in all.
/// Only its structure is checked here; the header is then decoded
/// strictly by the core.
fn read_item<R: Read>(r: &mut R, raw: &mut Vec<u8>, cap: u64, depth: u32) -> Result<(), CliError> {
    if depth > 16 {
        return Err(bad("items are nested too deep"));
    }
    let (major, arg) = read_head(r, Some(raw))?;
    match major {
        0 | 1 | 7 => {}
        2 | 3 => {
            if raw.len() as u64 + arg > cap {
                return Err(bad("the header is too large"));
            }
            let start = raw.len();
            raw.resize(start + arg as usize, 0);
            r.read_exact(&mut raw[start..]).map_err(truncated)?;
        }
        4 | 5 => {
            let items = if major == 5 {
                arg.saturating_mul(2)
            } else {
                arg
            };
            for _ in 0..items {
                read_item(r, raw, cap, depth + 1)?;
                if raw.len() as u64 > cap {
                    return Err(bad("the header is too large"));
                }
            }
        }
        _ => read_item(r, raw, cap, depth + 1)?,
    }
    Ok(())
}

/// A compact envelope in a file: its header and part 0 in memory, and the
/// place of every part 1 to N, whose layout has been checked against the
/// header. Nothing has been opened or verified.
pub(crate) struct EnvelopeFile {
    file: File,
    header_bytes: Vec<u8>,
    header: Header,
    part0: Vec<Vec<u8>>,
    /// For each part 1 to N, the file offset of its first chunk's head.
    starts: Vec<u64>,
    /// The length of the file: the compact envelope length.
    len: u64,
}

impl EnvelopeFile {
    /// Opens `path` and checks its whole layout, reading only the CBOR
    /// heads of parts 1 to N: an array of 2 + N items, a header that
    /// decodes strictly, part 0 of at least one chunk, then each part with
    /// exactly the chunks and chunk lengths its padded size fixes
    /// (spec/sealing.md S5), and nothing after.
    pub(crate) fn open(path: &Path) -> Result<Self, CliError> {
        let shown = path.display();
        let file =
            File::open(path).map_err(|e| CliError::failure(format!("cannot read {shown}: {e}")))?;
        let len = file
            .metadata()
            .map_err(|e| CliError::failure(format!("cannot read {shown}: {e}")))?
            .len();
        let mut r = BufReader::new(file);
        let (major, items) = read_head(&mut r, None)?;
        if major != ARRAY || items < 2 {
            return Err(bad("not an array of a header and parts"));
        }
        let mut header_bytes = Vec::new();
        read_item(&mut r, &mut header_bytes, HEADER_MAX, 0)?;
        let header = Header::decode(&header_bytes).map_err(bad)?;
        if items - 2 != header.sizes.len() as u64 {
            return Err(bad(nightside_core::Error::PartCount));
        }
        let (major, count) = read_head(&mut r, None)?;
        if major != ARRAY || count == 0 {
            return Err(bad("part 0 is not an array of chunks"));
        }
        let mut part0 = Vec::new();
        let mut total = 0u64;
        for _ in 0..count {
            let (major, n) = read_head(&mut r, None)?;
            total += n;
            if major != BYTES || n > FULL as u64 || total > PART0_MAX {
                return Err(bad("part 0 holds something other than chunks"));
            }
            let mut chunk = vec![0u8; n as usize];
            r.read_exact(&mut chunk).map_err(truncated)?;
            part0.push(chunk);
        }
        let mut pos = r
            .stream_position()
            .map_err(|e| CliError::failure(format!("cannot read {shown}: {e}")))?;
        let mut starts = Vec::with_capacity(header.sizes.len());
        for &padded in &header.sizes {
            let (major, count) = read_head(&mut r, None)?;
            if major != ARRAY || count != chunk_count(padded) {
                return Err(bad(nightside_core::Error::ChunkCount));
            }
            pos += head_len(count);
            starts.push(pos);
            for index in 0..count {
                let want = sealed_chunk_len(padded, index).map_err(bad)? as u64;
                let (major, n) = read_head(&mut r, None)?;
                if major != BYTES || n != want {
                    return Err(bad(nightside_core::Error::ChunkLength));
                }
                pos += head_len(n) + n;
                if pos > len {
                    return Err(bad("the file ends inside a chunk"));
                }
                r.seek(SeekFrom::Start(pos))
                    .map_err(|e| CliError::failure(format!("cannot read {shown}: {e}")))?;
            }
        }
        if pos != len {
            return Err(bad(nightside_core::Error::TrailingBytes));
        }
        Ok(Self {
            file: r.into_inner(),
            header_bytes,
            header,
            part0,
            starts,
            len,
        })
    }

    /// The header.
    pub(crate) fn header(&self) -> &Header {
        &self.header
    }

    /// The exact header bytes.
    pub(crate) fn header_bytes(&self) -> &[u8] {
        &self.header_bytes
    }

    /// The chunks of part 0.
    pub(crate) fn part0(&self) -> &[Vec<u8>] {
        &self.part0
    }

    /// The file length, the compact envelope length.
    pub(crate) fn len(&self) -> u64 {
        self.len
    }

    /// The envelope head (H28): the header and part 0.
    pub(crate) fn head(&self) -> Result<EnvelopeHead<'_>, CliError> {
        EnvelopeHead::from_header_bytes(
            &self.header_bytes,
            self.part0.iter().map(Vec::as_slice).collect(),
        )
        .map_err(bad)
    }

    /// Where chunk `index` of part `part` (1 to N) is: its byte offset and
    /// its length.
    pub(crate) fn chunk_place(&self, part: u64, index: u64) -> Result<(u64, usize), CliError> {
        let at = usize::try_from(part.wrapping_sub(1)).unwrap_or(usize::MAX);
        let (Some(&start), Some(&padded)) = (self.starts.get(at), self.header.sizes.get(at)) else {
            return Err(bad("no such part"));
        };
        let len = sealed_chunk_len(padded, index).map_err(bad)?;
        let full_item = head_len(FULL as u64) + FULL as u64;
        let offset = start + index * full_item + head_len(len as u64);
        Ok((offset, len))
    }

    /// Reads chunk `index` of part `part` into `buf`, resized to fit.
    pub(crate) fn read_chunk(
        &mut self,
        part: u64,
        index: u64,
        buf: &mut Vec<u8>,
    ) -> Result<(), CliError> {
        let (offset, len) = self.chunk_place(part, index)?;
        read_at(&mut self.file, offset, len, buf)
    }
}

/// Reads `len` bytes at `offset` of `file` into `buf`, resized to fit.
pub(crate) fn read_at(
    file: &mut File,
    offset: u64,
    len: usize,
    buf: &mut Vec<u8>,
) -> Result<(), CliError> {
    buf.resize(len, 0);
    file.seek(SeekFrom::Start(offset))
        .and_then(|_| file.read_exact(buf))
        .map_err(|e| CliError::failure(format!("cannot read the sealed message: {e}")))
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    /// A file that grows or shrinks after its size was taken stops the
    /// seal with a clear error.
    #[test]
    fn a_file_that_changes_size_is_refused() {
        let dir = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../target/tmp")
            .join(format!("nightside-envfile-{}", std::process::id()));
        fs_reset(&dir);
        let path = dir.join("f.bin");
        let mut stdin: &[u8] = &[];
        let (mut stdout, mut stderr) = (Vec::new(), Vec::new());
        let mut io = Io {
            stdin: &mut stdin,
            stdout: &mut stdout,
            stderr: &mut stderr,
        };
        // Grows: the bytes past the size are seen.
        std::fs::write(&path, [1u8; 10]).unwrap();
        let mut input = Input::open(path.as_os_str(), &mut io).unwrap();
        assert_eq!(input.size, 10);
        std::fs::write(&path, [1u8; 11]).unwrap();
        let mut buf = [0u8; 10];
        read_part(&mut input, 0, &mut buf).unwrap();
        let err = check_end(&mut input).unwrap_err();
        assert!(
            err.message()
                .contains("changed size while it was being sealed"),
            "{err}"
        );
        // Shrinks: the read comes up short.
        std::fs::write(&path, [1u8; 10]).unwrap();
        let mut input = Input::open(path.as_os_str(), &mut io).unwrap();
        std::fs::write(&path, [1u8; 4]).unwrap();
        let err = read_part(&mut input, 0, &mut buf).unwrap_err();
        assert!(err.message().contains("changed size"), "{err}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn fs_reset(dir: &Path) {
        let _ = std::fs::remove_dir_all(dir);
        std::fs::create_dir_all(dir).unwrap();
    }

    #[test]
    fn heads_are_shortest() {
        for (arg, len) in [
            (0u64, 1usize),
            (23, 1),
            (24, 2),
            (255, 2),
            (256, 3),
            (65_535, 3),
            (65_536, 5),
            (FULL as u64, 5),
            (1 << 32, 9),
        ] {
            let head = cbor_head(BYTES, arg);
            assert_eq!(head.len(), len, "{arg}");
            let (major, back) = read_head(&mut head.as_slice(), None).unwrap();
            assert_eq!((major, back), (BYTES, arg));
        }
        // 24 in two bytes, where one would do.
        assert!(read_head(&mut [0x58u8, 0x10].as_slice(), None).is_err());
        assert!(read_head(&mut [0x5fu8].as_slice(), None).is_err());
    }
}
