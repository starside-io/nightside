// SPDX-License-Identifier: Apache-2.0 OR MIT
//! The upload API and reading by pieces on the drop side
//! (spec/carriers/http.md H23 to H29), as store-driven steps of the
//! request handler, and the sweep of dead chunks (H29).
//!
//! Every flow here starts in [`super::handler`], which makes the checks
//! that need no store, and continues through [`Flow::resume`], one store
//! operation at a time. The handler does no I/O of its own: the random
//! generation of a new upload comes in the request, as the time does.
//!
//! # Store work
//!
//! - Open: a `get` of the upload entry; for an upload already open, one
//!   `list` per [`LIST_PAGE`] chunks to build its `upload-state`; a
//!   `hasRoom`; for a new upload, a `list` of the upload entries when the
//!   drop caps how many are open, and the `put`.
//! - Chunk: a `get` of the upload entry, a `hasRoom`, the create-if-absent
//!   `put` of the chunk, and on a repeat a `get` to compare.
//! - Commit: a `get` of the upload entry, one `list` per [`LIST_PAGE`]
//!   chunks to check that every chunk is stored, a `hasRoom`, then the
//!   writes of a compact commit (H6 step 11): the message entry, which
//!   holds the envelope head and the upload's generation, the receipt
//!   entry when the drop offers receipts and the header has a 32-byte
//!   `receipt` (H32, H34), and the index entry, the commit point. No chunk
//!   is moved or copied.
//! - Head and chunk reads: a `get` of the message entry, and for a chunk of
//!   a committed upload a `get` of the chunk entry.

use alloc::boxed::Box;
use alloc::vec::Vec;

use nightside_core::{
    Envelope, EnvelopeHead, Header, ProfileId, ReceiptId, chunk_count, compact_envelope_len,
    sealed_chunk_len,
};

use super::check::part0_layout_ok;
use super::error::ErrorCode;
use super::expiry::{commit_hour, expires_at};
use super::handler::{
    Commit, Response, bare, cbor_response, error, error_with_retry, octet_response,
};
use super::store::{
    CHUNK_PREFIX, GENERATION_LEN, StoreOp, StoreReply, StoredBody, StoredMessage, StoredUpload,
    UPLOAD_PREFIX, chunk_expires_at, chunk_key, chunk_prefix, message_key, parse_chunk_key,
    upload_expires_at, upload_key, upload_message_value, upload_value,
};
use super::wire::{UploadState, decode_part_chunks};

/// The most keys one `list` of chunk or upload entries asks for: about one
/// listing page per 1,000 chunks (H29).
pub const LIST_PAGE: usize = 1_000;

const ID_LEN: usize = 32;

/// The ttl of each profile a drop takes, from its descriptor, carried by a
/// flow that reads the profile from a stored header.
pub(super) type Ttls = Vec<(ProfileId, u64)>;

fn ttl_of(ttls: &Ttls, profile: ProfileId) -> Option<u64> {
    ttls.iter().find(|(p, _)| *p == profile).map(|(_, t)| *t)
}

/// What a flow does next.
#[derive(Debug)]
pub(super) enum Next {
    /// Perform this store operation, then resume the flow.
    Store(StoreOp, Box<Flow>),
    /// Write this response.
    Done(Response),
    /// Perform this `put` of a message entry, then go on as a compact
    /// commit does from H6 step 11 (`State::SendMessage`).
    Commit(StoreOp, Commit),
}

impl Next {
    fn store(op: StoreOp, flow: Flow) -> Self {
        Self::Store(op, Box::new(flow))
    }
}

/// A request of the upload API or an owner read, waiting for a store
/// reply.
#[derive(Debug)]
pub(super) enum Flow {
    /// Open: the upload entry was asked for.
    OpenGet(Open),
    /// Open: a page of the upload's chunks was asked for.
    OpenList(Open),
    /// Open: the quota was asked about.
    OpenRoom(Open),
    /// Open: the upload entries were listed to count them.
    OpenCount(Open),
    /// Open: the new upload entry was put.
    OpenPut(Open),
    /// Chunk: the upload entry was asked for.
    ChunkGet(ChunkPut),
    /// Chunk: the quota was asked about.
    ChunkRoom(ChunkPut),
    /// Chunk: the chunk was put, create if absent.
    ChunkStore(ChunkPut),
    /// Chunk: the chunk already in the slot was asked for.
    ChunkCompare(ChunkPut),
    /// Commit: the upload entry was asked for.
    CommitGet(CommitUpload),
    /// Commit: a page of the upload's chunks was asked for.
    CommitList(CommitUpload),
    /// Commit: the quota was asked about.
    CommitRoom(CommitUpload),
    /// An owner read: the message entry was asked for.
    ReadGet(Read),
    /// A whole fetch of a committed upload: a chunk was asked for.
    Gather(Gather),
    /// A chunk read of a committed upload: the chunk was asked for.
    ReadChunk,
}

/// `POST {addr}/uploads` once H24 steps 1 to 6 pass.
#[derive(Debug)]
pub(super) struct Open {
    id: [u8; ID_LEN],
    header: Vec<u8>,
    sizes: Vec<u64>,
    /// The bytes of every chunk of parts 1 to N.
    declared: u64,
    /// The hour of the open, for a new upload.
    hour: u64,
    /// The generation of a new upload, from the request.
    generation: [u8; GENERATION_LEN],
    max_open: Option<u32>,
    /// The upload already held: its open hour and generation.
    existing: Option<(u64, [u8; GENERATION_LEN])>,
    state: Option<UploadState>,
    /// The bytes of the chunks the upload already holds.
    stored: u64,
    retried: bool,
}

impl Open {
    /// An open of the upload whose header is `header`, decoded as
    /// `decoded`, at `now`, with `generation` for a new upload.
    pub(super) fn new(
        id: [u8; ID_LEN],
        header: &[u8],
        decoded: &Header,
        declared: u64,
        now: u64,
        generation: [u8; GENERATION_LEN],
        max_open: Option<u32>,
    ) -> Self {
        Self {
            id,
            header: header.to_vec(),
            sizes: decoded.sizes.clone(),
            declared,
            hour: commit_hour(now),
            generation,
            max_open,
            existing: None,
            state: None,
            stored: 0,
            retried: false,
        }
    }

    /// The first store operation: the upload entry.
    pub(super) fn first(self) -> Next {
        let op = StoreOp::Get {
            key: upload_key(&self.id),
        };
        Next::store(op, Flow::OpenGet(self))
    }

    /// The answer: 200 and the upload's state.
    fn answer(&self, now: u64) -> Response {
        let state = match (&self.state, self.existing) {
            (Some(state), _) => state.clone(),
            _ => match UploadState::empty(&self.sizes, upload_expires_at(self.hour)) {
                Ok(state) => state,
                Err(_) => return bare(now, 500),
            },
        };
        match state.encode() {
            Ok(body) => cbor_response(now, body),
            Err(_) => bare(now, 500),
        }
    }
}

/// `PUT {addr}/uploads/{id}/{part}/{n}` once its path parsed.
#[derive(Debug)]
pub(super) struct ChunkPut {
    id: [u8; ID_LEN],
    part: u64,
    index: u64,
    /// The body is over `FULL` (H25 step 4): not kept.
    too_large: bool,
    body: Vec<u8>,
    ttls: Ttls,
    key: Vec<u8>,
    expiry: u64,
}

impl ChunkPut {
    /// A chunk for part `part` at `index` of upload `id`. `body` is
    /// dropped when `too_large`.
    pub(super) fn new(
        id: [u8; ID_LEN],
        part: u64,
        index: u64,
        too_large: bool,
        body: &[u8],
        ttls: Ttls,
    ) -> Self {
        Self {
            id,
            part,
            index,
            too_large,
            body: if too_large { Vec::new() } else { body.to_vec() },
            ttls,
            key: Vec::new(),
            expiry: 0,
        }
    }

    /// The first store operation: the upload entry.
    pub(super) fn first(self) -> Next {
        let op = StoreOp::Get {
            key: upload_key(&self.id),
        };
        Next::store(op, Flow::ChunkGet(self))
    }
}

/// `POST {addr}/uploads/{id}/commit` once H26 steps 1 to 3 pass.
#[derive(Debug)]
pub(super) struct CommitUpload {
    id: [u8; ID_LEN],
    body: Vec<u8>,
    message_cap: u64,
    ttls: Ttls,
    now: u64,
    /// Whether the drop offers receipts, so a commit files one (H32).
    receipts: bool,
    upload: Option<UploadParts>,
    state: Option<UploadState>,
}

/// What a commit read from the upload entry.
#[derive(Debug)]
struct UploadParts {
    generation: [u8; GENERATION_LEN],
    header_bytes: Vec<u8>,
    header: Header,
}

impl CommitUpload {
    /// A commit of upload `id` with part 0 as `body`.
    pub(super) fn new(
        id: [u8; ID_LEN],
        body: &[u8],
        message_cap: u64,
        ttls: Ttls,
        now: u64,
        receipts: bool,
    ) -> Self {
        Self {
            id,
            body: body.to_vec(),
            message_cap,
            ttls,
            now,
            receipts,
            upload: None,
            state: None,
        }
    }

    /// The first store operation: the upload entry.
    pub(super) fn first(self) -> Next {
        let op = StoreOp::Get {
            key: upload_key(&self.id),
        };
        Next::store(op, Flow::CommitGet(self))
    }
}

/// What an owner reads (H9, H28).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum ReadKind {
    /// The whole envelope (H9); a message over `cap` gets 413 (decision
    /// 61).
    Whole {
        /// The descriptor's `limits.compact`.
        cap: u64,
    },
    /// The envelope head (H28).
    Head,
    /// One chunk of part `part` at `index` (H28).
    Chunk {
        /// The part, 1 to N.
        part: u64,
        /// The chunk index.
        index: u64,
    },
}

/// An owner read of message `id`.
#[derive(Debug)]
pub(super) struct Read {
    id: [u8; ID_LEN],
    kind: ReadKind,
}

impl Read {
    /// A read of message `id`.
    pub(super) fn new(id: [u8; ID_LEN], kind: ReadKind) -> Self {
        Self { id, kind }
    }

    /// The first store operation: the message entry.
    pub(super) fn first(self) -> Next {
        let op = StoreOp::Get {
            key: message_key(&self.id),
        };
        Next::store(op, Flow::ReadGet(self))
    }
}

/// A whole fetch of a committed upload, assembling the compact envelope
/// from the head and the chunks (H9 for a message of at most the compact
/// cap).
#[derive(Debug)]
pub(super) struct Gather {
    id: [u8; ID_LEN],
    generation: [u8; GENERATION_LEN],
    sizes: Vec<u64>,
    /// The part being read, 1 to N, and the next chunk index in it.
    part: u64,
    index: u64,
    out: Vec<u8>,
    size: u64,
}

impl Gather {
    /// The `get` of the next chunk, or the response once every chunk is in.
    fn next(mut self, now: u64) -> Next {
        loop {
            let Some(&padded) = usize::try_from(self.part - 1)
                .ok()
                .and_then(|p| self.sizes.get(p))
            else {
                return Next::Done(if self.out.len() as u64 == self.size {
                    cbor_response(now, self.out)
                } else {
                    bare(now, 500)
                });
            };
            let count = chunk_count(padded);
            if self.index < count {
                if self.index == 0 {
                    push_head(&mut self.out, 4, count);
                }
                let op = StoreOp::Get {
                    key: chunk_key(&self.id, &self.generation, self.part, self.index),
                };
                return Next::store(op, Flow::Gather(self));
            }
            self.part += 1;
            self.index = 0;
        }
    }
}

/// Appends the CBOR head of major type `major` with argument `arg`,
/// shortest form (RFC 8949, 4.2.1).
fn push_head(out: &mut Vec<u8>, major: u8, arg: u64) {
    let m = major << 5;
    if arg < 24 {
        out.push(m | arg as u8);
    } else if let Ok(a) = u8::try_from(arg) {
        out.extend_from_slice(&[m | 24, a]);
    } else if let Ok(a) = u16::try_from(arg) {
        out.push(m | 25);
        out.extend_from_slice(&a.to_be_bytes());
    } else if let Ok(a) = u32::try_from(arg) {
        out.push(m | 26);
        out.extend_from_slice(&a.to_be_bytes());
    } else {
        out.push(m | 27);
        out.extend_from_slice(&arg.to_be_bytes());
    }
}

/// The sealed length of chunk `index` of part `part` (1 to N) for padded
/// sizes `sizes`, or `None` outside them.
fn slot_len(sizes: &[u64], part: u64, index: u64) -> Option<usize> {
    let padded = *usize::try_from(part.checked_sub(1)?)
        .ok()
        .and_then(|p| sizes.get(p))?;
    sealed_chunk_len(padded, index).ok()
}

/// Adds the chunk keys of one listing page of upload `id` with
/// `generation` to `state`, and their bytes to `stored`. Returns the
/// `start` of the next page when this one was full.
fn take_page(
    keys: &[Vec<u8>],
    id: &[u8; ID_LEN],
    generation: &[u8; GENERATION_LEN],
    sizes: &[u64],
    state: &mut UploadState,
    stored: &mut u64,
) -> Option<Vec<u8>> {
    for key in keys {
        let Some(chunk) = parse_chunk_key(key) else {
            continue;
        };
        if chunk.id != *id || chunk.generation != *generation || state.has(chunk.part, chunk.index)
        {
            continue;
        }
        if let Some(len) = slot_len(sizes, chunk.part, chunk.index)
            && state.set(chunk.part, chunk.index)
        {
            *stored = stored.saturating_add(len as u64);
        }
    }
    if keys.len() >= LIST_PAGE {
        keys.last().cloned()
    } else {
        None
    }
}

/// The `list` of the first page of the chunks of upload `id` with
/// `generation`, or the page after `start`.
fn list_chunks(
    id: &[u8; ID_LEN],
    generation: &[u8; GENERATION_LEN],
    start: Option<Vec<u8>>,
) -> StoreOp {
    let prefix = chunk_prefix(id, generation);
    StoreOp::List {
        start: start.unwrap_or_else(|| prefix.clone()),
        prefix,
        limit: LIST_PAGE,
    }
}

impl Flow {
    /// Resumes with the reply to the store operation this flow asked for.
    /// Any other reply, or [`StoreReply::Failed`], ends the request with
    /// 500 and no body.
    pub(super) fn resume(self, reply: StoreReply, now: u64, retry_after: u64) -> Next {
        let fail = || Next::Done(bare(now, 500));
        let done = |code| Next::Done(error(now, code));
        let full = || Next::Done(error_with_retry(now, ErrorCode::Full, retry_after));
        match (self, reply) {
            // ---- Open (H24 steps 7 and 8) ----
            (Self::OpenGet(mut open), StoreReply::Get(None)) => {
                open.existing = None;
                let op = StoreOp::HasRoom {
                    bytes: open.declared,
                };
                Next::store(op, Self::OpenRoom(open))
            }
            (Self::OpenGet(mut open), StoreReply::Get(Some(value))) => {
                let Some(stored) = StoredUpload::parse(&value) else {
                    return fail();
                };
                if stored.header != open.header.as_slice() {
                    return fail();
                }
                let Ok(state) = UploadState::empty(&open.sizes, stored.expires()) else {
                    return fail();
                };
                open.existing = Some((stored.hour, stored.generation));
                open.state = Some(state);
                open.stored = 0;
                let op = list_chunks(&open.id, &stored.generation, None);
                Next::store(op, Self::OpenList(open))
            }
            (Self::OpenList(mut open), StoreReply::List(keys)) => {
                let (Some((_, generation)), Some(state)) = (open.existing, open.state.as_mut())
                else {
                    return fail();
                };
                let next = take_page(
                    &keys,
                    &open.id,
                    &generation,
                    &open.sizes,
                    state,
                    &mut open.stored,
                );
                if let Some(start) = next {
                    let op = list_chunks(&open.id, &generation, Some(start));
                    return Next::store(op, Self::OpenList(open));
                }
                // Room for the chunks still missing: opening reserves
                // nothing, and the chunks held already count (decision 65).
                let op = StoreOp::HasRoom {
                    bytes: open.declared.saturating_sub(open.stored),
                };
                Next::store(op, Self::OpenRoom(open))
            }
            (Self::OpenRoom(open), StoreReply::HasRoom(room)) => {
                if !room {
                    return full();
                }
                if open.existing.is_some() {
                    return Next::Done(open.answer(now));
                }
                match open.max_open {
                    Some(cap) => {
                        let op = StoreOp::List {
                            prefix: UPLOAD_PREFIX.to_vec(),
                            start: UPLOAD_PREFIX.to_vec(),
                            limit: cap as usize,
                        };
                        Next::store(op, Self::OpenCount(open))
                    }
                    None => put_upload(open),
                }
            }
            (Self::OpenCount(open), StoreReply::List(keys)) => {
                if open.max_open.is_some_and(|cap| keys.len() >= cap as usize) {
                    return full();
                }
                put_upload(open)
            }
            (Self::OpenPut(open), StoreReply::Put(outcome)) => match outcome {
                super::store::PutOutcome::Created => Next::Done(open.answer(now)),
                // Opened by a request in flight: read it back, once.
                super::store::PutOutcome::Existed if !open.retried => {
                    let mut open = open;
                    open.retried = true;
                    open.first()
                }
                super::store::PutOutcome::Existed => fail(),
            },

            // ---- Chunk (H25 steps 3 to 6) ----
            (Self::ChunkGet(_), StoreReply::Get(None)) => done(ErrorCode::NotFound),
            (Self::ChunkGet(mut put), StoreReply::Get(Some(value))) => {
                let Some(stored) = StoredUpload::parse(&value) else {
                    return fail();
                };
                let Ok(header) = Header::decode(stored.header) else {
                    return fail();
                };
                let Some(len) = slot_len(&header.sizes, put.part, put.index) else {
                    return done(ErrorCode::NotFound);
                };
                if put.too_large {
                    return done(ErrorCode::TooLarge);
                }
                if put.body.len() != len {
                    return done(ErrorCode::Layout);
                }
                let ttl = ttl_of(&put.ttls, header.profile).unwrap_or(0);
                put.key = chunk_key(&put.id, &stored.generation, put.part, put.index);
                put.expiry = chunk_expires_at(stored.hour, ttl);
                let op = StoreOp::HasRoom {
                    bytes: put.body.len() as u64,
                };
                Next::store(op, Self::ChunkRoom(put))
            }
            (Self::ChunkRoom(put), StoreReply::HasRoom(room)) => {
                if !room {
                    return full();
                }
                // The bytes stay with the request too: a repeat compares
                // them with the stored copy.
                let op = StoreOp::Put {
                    key: put.key.clone(),
                    value: put.body.clone(),
                    expiry: put.expiry,
                };
                Next::store(op, Self::ChunkStore(put))
            }
            (Self::ChunkStore(put), StoreReply::Put(outcome)) => match outcome {
                super::store::PutOutcome::Created => Next::Done(bare(now, 204)),
                super::store::PutOutcome::Existed => {
                    let op = StoreOp::Get {
                        key: put.key.clone(),
                    };
                    Next::store(op, Self::ChunkCompare(put))
                }
            },
            (Self::ChunkCompare(put), StoreReply::Get(Some(stored))) => {
                // Written once: the same bytes again are a success, other
                // bytes a conflict, and nothing changes (decision 55).
                if stored == put.body {
                    Next::Done(bare(now, 204))
                } else {
                    done(ErrorCode::Conflict)
                }
            }

            // ---- Commit (H26 steps 4 to 10) ----
            (Self::CommitGet(_), StoreReply::Get(None)) => done(ErrorCode::NotFound),
            (Self::CommitGet(mut commit), StoreReply::Get(Some(value))) => {
                let Some(stored) = StoredUpload::parse(&value) else {
                    return fail();
                };
                let Ok(header) = Header::decode(stored.header) else {
                    return fail();
                };
                // 5. Decode, 6. layout of part 0.
                match decode_part_chunks(&commit.body) {
                    Err(_) => return done(ErrorCode::Malformed),
                    Ok(part0) if !part0_layout_ok(&part0) => return done(ErrorCode::Layout),
                    Ok(_) => {}
                }
                let Ok(state) = UploadState::empty(&header.sizes, stored.expires()) else {
                    return fail();
                };
                let generation = stored.generation;
                commit.upload = Some(UploadParts {
                    generation,
                    header_bytes: stored.header.to_vec(),
                    header,
                });
                commit.state = Some(state);
                let op = list_chunks(&commit.id, &generation, None);
                Next::store(op, Self::CommitList(commit))
            }
            (Self::CommitList(mut commit), StoreReply::List(keys)) => {
                let (Some(upload), Some(state)) = (commit.upload.as_ref(), commit.state.as_mut())
                else {
                    return fail();
                };
                let mut stored = 0;
                let next = take_page(
                    &keys,
                    &commit.id,
                    &upload.generation,
                    &upload.header.sizes,
                    state,
                    &mut stored,
                );
                if let Some(start) = next {
                    let op = list_chunks(&commit.id, &upload.generation, Some(start));
                    return Next::store(op, Self::CommitList(commit));
                }
                // 7. Complete.
                if !state.is_complete(&upload.header.sizes) {
                    return done(ErrorCode::Incomplete);
                }
                // 8. Message size, now exact.
                let Ok(part0) = decode_part_chunks(&commit.body) else {
                    return fail();
                };
                let lens: Vec<usize> = part0.iter().map(|c| c.len()).collect();
                let within = compact_envelope_len(&upload.header, &lens)
                    .is_ok_and(|size| size <= commit.message_cap);
                if !within {
                    return done(ErrorCode::TooLarge);
                }
                // 9. Room for part 0, as the message entry holds it, and
                // the receipt entry's value when one is filed (H34).
                let receipt = if commit.receipts && ReceiptId::from_header(&upload.header).is_some()
                {
                    8
                } else {
                    0
                };
                let op = StoreOp::HasRoom {
                    bytes: (34 + 1 + upload.header_bytes.len() + commit.body.len() + receipt)
                        as u64,
                };
                Next::store(op, Self::CommitRoom(commit))
            }
            (Self::CommitRoom(commit), StoreReply::HasRoom(room)) => {
                if !room {
                    return full();
                }
                let Some(upload) = commit.upload.as_ref() else {
                    return fail();
                };
                let Ok(part0) = decode_part_chunks(&commit.body) else {
                    return fail();
                };
                let lens: Vec<usize> = part0.iter().map(|c| c.len()).collect();
                let Ok(size) = compact_envelope_len(&upload.header, &lens) else {
                    return fail();
                };
                let Some(ttl) = ttl_of(&commit.ttls, upload.header.profile) else {
                    return done(ErrorCode::Profile);
                };
                // The envelope head: the header bytes as received at open,
                // then part 0 as received now (H28).
                let mut head =
                    Vec::with_capacity(1 + upload.header_bytes.len() + commit.body.len());
                head.push(0x82);
                head.extend_from_slice(&upload.header_bytes);
                head.extend_from_slice(&commit.body);
                let hour = commit_hour(commit.now);
                let value = upload_message_value(
                    hour,
                    upload.header.profile,
                    &upload.generation,
                    size,
                    &head,
                );
                let op = StoreOp::Put {
                    key: message_key(&commit.id),
                    value,
                    expiry: expires_at(hour, ttl),
                };
                Next::Commit(
                    op,
                    Commit {
                        id: commit.id,
                        hour,
                        ttl,
                        size,
                        receipt: ReceiptId::from_header(&upload.header)
                            .filter(|_| commit.receipts)
                            .map(|r| Box::new(r.0)),
                    },
                )
            }

            // ---- Owner reads (H9, H28) ----
            (Self::ReadGet(_), StoreReply::Get(None)) => done(ErrorCode::NotFound),
            (Self::ReadGet(read), StoreReply::Get(Some(value))) => {
                let Some(stored) = StoredMessage::parse(&value) else {
                    return fail();
                };
                read_stored(read, &stored, now)
            }
            (Self::Gather(mut gather), StoreReply::Get(Some(chunk))) => {
                push_head(&mut gather.out, 2, chunk.len() as u64);
                gather.out.extend_from_slice(&chunk);
                gather.index += 1;
                gather.next(now)
            }
            (Self::ReadChunk, StoreReply::Get(Some(chunk))) => {
                Next::Done(octet_response(now, chunk))
            }
            _ => fail(),
        }
    }
}

/// Puts the entry of a new upload (H24 step 8).
fn put_upload(open: Open) -> Next {
    let op = StoreOp::Put {
        key: upload_key(&open.id),
        value: upload_value(open.hour, &open.generation, &open.header),
        expiry: upload_expires_at(open.hour),
    };
    Next::store(op, Flow::OpenPut(open))
}

/// An owner read once the message entry is read.
fn read_stored(read: Read, stored: &StoredMessage<'_>, now: u64) -> Next {
    let fail = || Next::Done(bare(now, 500));
    let not_found = || Next::Done(error(now, ErrorCode::NotFound));
    match (read.kind, stored.body) {
        (ReadKind::Whole { cap }, _) if stored.size() > cap => {
            Next::Done(error(now, ErrorCode::TooLarge))
        }
        (ReadKind::Whole { .. }, StoredBody::Envelope(envelope)) => {
            Next::Done(cbor_response(now, envelope.to_vec()))
        }
        (
            ReadKind::Whole { .. },
            StoredBody::Upload {
                generation,
                size,
                head,
            },
        ) => {
            let Ok(decoded) = EnvelopeHead::decode(head) else {
                return fail();
            };
            let sizes = decoded.header().sizes.clone();
            let mut out = Vec::with_capacity(usize::try_from(size).unwrap_or(0));
            push_head(&mut out, 4, sizes.len() as u64 + 2);
            // The header and part 0, as they follow the head's own array
            // head of two items.
            out.extend_from_slice(head.get(1..).unwrap_or_default());
            Gather {
                id: read.id,
                generation,
                sizes,
                part: 1,
                index: 0,
                out,
                size,
            }
            .next(now)
        }
        (ReadKind::Head, StoredBody::Envelope(envelope)) => {
            let head = Envelope::decode(envelope).and_then(|e| {
                let part0 = e.parts().first().cloned().unwrap_or_default();
                EnvelopeHead::from_header_bytes(e.header_bytes(), part0)?.encode()
            });
            match head {
                Ok(head) => Next::Done(cbor_response(now, head)),
                Err(_) => fail(),
            }
        }
        (ReadKind::Head, StoredBody::Upload { head, .. }) => {
            Next::Done(cbor_response(now, head.to_vec()))
        }
        (ReadKind::Chunk { part, index }, StoredBody::Envelope(envelope)) => {
            let Ok(envelope) = Envelope::decode(envelope) else {
                return fail();
            };
            let chunk = usize::try_from(part)
                .ok()
                .filter(|&p| p >= 1)
                .and_then(|p| envelope.parts().get(p))
                .and_then(|chunks| usize::try_from(index).ok().and_then(|i| chunks.get(i)));
            match chunk {
                Some(chunk) => Next::Done(octet_response(now, chunk.to_vec())),
                None => not_found(),
            }
        }
        (
            ReadKind::Chunk { part, index },
            StoredBody::Upload {
                generation, head, ..
            },
        ) => {
            let Ok(decoded) = EnvelopeHead::decode(head) else {
                return fail();
            };
            if slot_len(&decoded.header().sizes, part, index).is_none() {
                return not_found();
            }
            let op = StoreOp::Get {
                key: chunk_key(&read.id, &generation, part, index),
            };
            Next::store(op, Flow::ReadChunk)
        }
    }
}

// ---- The sweep (H29) ----

/// What the sweep does next.
#[derive(Debug)]
pub enum SweepStep {
    /// Perform this store operation, then [`SweepPending::resume`].
    Store(StoreOp, SweepPending),
    /// The sweep is done.
    Done(SweepDone),
}

/// The result of a sweep.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SweepDone {
    /// How many dead chunk entries it deleted.
    pub removed: u64,
}

/// What the sweep knows of one envelope id: the generation of its upload
/// entry and of its message entry, where they hold one.
#[derive(Clone, Copy, Debug)]
struct Owners {
    id: [u8; ID_LEN],
    upload: Option<[u8; GENERATION_LEN]>,
    message: Option<[u8; GENERATION_LEN]>,
}

impl Owners {
    fn keeps(&self, generation: &[u8; GENERATION_LEN]) -> bool {
        self.upload.as_ref() == Some(generation) || self.message.as_ref() == Some(generation)
    }
}

/// A sweep waiting for a store reply.
#[derive(Debug)]
pub struct SweepPending {
    keys: Vec<Vec<u8>>,
    at: usize,
    full_page: bool,
    owners: Option<Owners>,
    removed: u64,
    stage: SweepStage,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SweepStage {
    List,
    GetUpload,
    GetMessage,
    Delete,
}

/// Starts a sweep of dead chunks (H29): every chunk entry whose upload
/// entry and message entry both no longer hold its generation (the upload
/// expired uncommitted, the message expired, or an ack deleted them) is
/// deleted. Store expiry removes everything else (H13). A drop runs it at
/// least once every 86,400 seconds.
///
/// `after` is the chunk key to continue after, empty to start from the
/// first: a caller that stops a sweep part way (to bound the work of one
/// call) resumes from [`SweepPending::position`].
pub fn sweep(after: &[u8]) -> SweepStep {
    let start = if after.starts_with(CHUNK_PREFIX) {
        after.to_vec()
    } else {
        CHUNK_PREFIX.to_vec()
    };
    let op = StoreOp::List {
        prefix: CHUNK_PREFIX.to_vec(),
        start,
        limit: LIST_PAGE,
    };
    SweepStep::Store(
        op,
        SweepPending {
            keys: Vec::new(),
            at: 0,
            full_page: false,
            owners: None,
            removed: 0,
            stage: SweepStage::List,
        },
    )
}

impl SweepPending {
    /// The last chunk key this sweep has fully handled, or empty: where a
    /// later [`sweep`] can resume. The key the sweep is working on is not
    /// included, so resuming repeats it, harmlessly.
    pub fn position(&self) -> &[u8] {
        self.at
            .checked_sub(1)
            .and_then(|i| self.keys.get(i))
            .map_or(&[][..], Vec::as_slice)
    }

    /// How many dead chunk entries it has deleted so far.
    pub fn removed(&self) -> u64 {
        self.removed
    }

    /// Resumes with the reply to the store operation the sweep asked for.
    /// A failed operation ends the sweep; it is run again later.
    pub fn resume(mut self, reply: StoreReply) -> SweepStep {
        match (self.stage, reply) {
            (SweepStage::List, StoreReply::List(keys)) => {
                self.full_page = keys.len() >= LIST_PAGE;
                self.keys = keys;
                self.at = 0;
            }
            (SweepStage::GetUpload, StoreReply::Get(value)) => {
                if let Some(owners) = self.owners.as_mut() {
                    owners.upload = value
                        .as_deref()
                        .and_then(StoredUpload::parse)
                        .map(|u| u.generation);
                    let op = StoreOp::Get {
                        key: message_key(&owners.id),
                    };
                    self.stage = SweepStage::GetMessage;
                    return SweepStep::Store(op, self);
                }
                return self.end();
            }
            (SweepStage::GetMessage, StoreReply::Get(value)) => {
                if let Some(owners) = self.owners.as_mut() {
                    owners.message =
                        value
                            .as_deref()
                            .and_then(StoredMessage::parse)
                            .and_then(|m| match m.body {
                                StoredBody::Upload { generation, .. } => Some(generation),
                                StoredBody::Envelope(_) => None,
                            });
                }
            }
            (SweepStage::Delete, StoreReply::Delete) => {
                self.removed += 1;
                self.at += 1;
            }
            _ => return self.end(),
        }
        self.walk()
    }

    fn end(self) -> SweepStep {
        SweepStep::Done(SweepDone {
            removed: self.removed,
        })
    }

    /// Goes through the listed keys from `at`: skips live chunks, asks for
    /// the owners of a new id, deletes a dead chunk, and lists the next
    /// page at the end of a full one.
    fn walk(mut self) -> SweepStep {
        while let Some(key) = self.keys.get(self.at) {
            let Some(chunk) = parse_chunk_key(key) else {
                self.at += 1;
                continue;
            };
            match self.owners {
                Some(owners) if owners.id == chunk.id => {
                    if owners.keeps(&chunk.generation) {
                        self.at += 1;
                        continue;
                    }
                    let op = StoreOp::Delete { key: key.clone() };
                    self.stage = SweepStage::Delete;
                    return SweepStep::Store(op, self);
                }
                _ => {
                    self.owners = Some(Owners {
                        id: chunk.id,
                        upload: None,
                        message: None,
                    });
                    let op = StoreOp::Get {
                        key: upload_key(&chunk.id),
                    };
                    self.stage = SweepStage::GetUpload;
                    return SweepStep::Store(op, self);
                }
            }
        }
        match (self.full_page, self.keys.last()) {
            (true, Some(last)) => {
                let op = StoreOp::List {
                    prefix: CHUNK_PREFIX.to_vec(),
                    start: last.clone(),
                    limit: LIST_PAGE,
                };
                self.stage = SweepStage::List;
                SweepStep::Store(op, self)
            }
            _ => self.end(),
        }
    }
}

/// Runs a whole sweep against a synchronous store.
pub fn sweep_sync<S: super::store::Store + ?Sized>(store: &mut S, now: u64) -> SweepDone {
    let mut step = sweep(&[]);
    loop {
        match step {
            SweepStep::Done(done) => return done,
            SweepStep::Store(op, pending) => {
                let reply = super::store::apply(store, &op, now);
                step = pending.resume(reply);
            }
        }
    }
}
