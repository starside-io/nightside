// SPDX-License-Identifier: Apache-2.0 OR MIT
//! The drop build: the request handler of nightside-carriers
//! (`HttpDrop`, spec/carriers/http.md H1 to H15) driven from JavaScript,
//! whose store is asynchronous.
//!
//! # Steps across the boundary
//!
//! [`Handler::start`] runs every check that needs no store and returns
//! either the response or one store operation. A request waiting for a
//! store operation is a `Pending` that cannot be serialized, so it stays
//! in this handler's table under a fresh `u32` handle, which the step
//! carries out. [`Handler::resume`] takes the handle and the store's
//! reply, removes that request from the table and resumes it.
//!
//! Why this cannot leak or confuse state between concurrent requests:
//!
//! - Each request's state lives only in its own table entry. Handles are
//!   drawn from a counter that skips every handle in use, so two pending
//!   requests never share one, and a handle is not given out again until
//!   the counter wraps (2^32 starts later).
//! - `resume` removes the entry before it does anything else, so a reply
//!   is used at most once: a second `resume` with the same handle, or one
//!   with a handle never given out, fails without touching any other
//!   request.
//! - The table belongs to one handler, so a handle of one drop cannot
//!   resume a request of another drop in the same instance.
//! - The JavaScript wrapper resumes or [`Handler::abort`]s every handle,
//!   in a `finally`, so a failed store call leaves nothing behind.
//!
//! A sweep of dead chunks (spec/carriers/http.md H29) waits in the same
//! table: [`Handler::sweep`] starts one and [`Handler::resume`] drives it
//! like a request, until a step of kind [`STEP_SWEPT`].

use alloc::collections::BTreeMap;
use alloc::string::ToString;
use alloc::vec::Vec;

use nightside_carriers::http::{
    GENERATION_LEN, HttpDrop, Pending, PutOutcome, Request, Response, Step, StoreOp, StoreReply,
    SweepPending, SweepStep,
};

use crate::error::{Code, Error};
use crate::layout::{Reader, Writer};

/// First `u32` of a step: the response to write.
pub const STEP_DONE: u32 = 0;
/// First `u32` of a step: a store operation to perform.
pub const STEP_STORE: u32 = 1;
/// First `u32` of a step: a sweep is done; a `u64` count of the chunk
/// entries it deleted follows.
pub const STEP_SWEPT: u32 = 2;
/// First `u32` of a step: a commit (see [`Handler::commit`]) is done; its
/// `u32` status and `text` error code (empty for none) follow.
pub const STEP_COMMITTED: u32 = 3;

/// Operation and reply kind: `put`.
pub const OP_PUT: u32 = 0;
/// Operation and reply kind: `get`.
pub const OP_GET: u32 = 1;
/// Operation and reply kind: `list`.
pub const OP_LIST: u32 = 2;
/// Operation and reply kind: `delete`.
pub const OP_DELETE: u32 = 3;
/// Operation and reply kind: `hasRoom`.
pub const OP_HAS_ROOM: u32 = 4;
/// Reply kind only: the store operation failed (the handler answers 500).
pub const REPLY_FAILED: u32 = 5;

/// A request or a sweep waiting for a store reply.
enum Waiting {
    Request(Pending),
    Commit(Pending),
    Sweep(SweepPending),
}

/// A drop and its requests waiting for the store.
pub struct Handler {
    drop: HttpDrop,
    pending: BTreeMap<u32, Waiting>,
    next: u32,
}

impl Handler {
    /// A handler for the owner's signed descriptor. Fails as a drop must
    /// refuse to start (H5, H11): bad signature, a profile a 0.1 drop
    /// does not take, a bad address, or no `http` or `onion` address.
    /// `retry_after` is the `Retry-After` of 503 `full`, in seconds; `None`
    /// keeps the handler's default.
    pub fn new(descriptor: &[u8], retry_after: Option<u64>) -> Result<Self, Error> {
        let mut drop = HttpDrop::new(descriptor.to_vec())
            .map_err(|e| Error::Rule(Code::DescriptorInvalid, e.to_string()))?;
        if let Some(seconds) = retry_after {
            drop.set_retry_after(seconds);
        }
        Ok(Self {
            drop,
            pending: BTreeMap::new(),
            next: 0,
        })
    }

    /// Sets the no-script paths, `Onion-Location` and the form bundle
    /// (spec/carriers/http.md H17 to H21, spec/carriers/onion.md O7), all
    /// off by default. Fails with `address-refused` when `onion` is not an
    /// address of an `onion` carrier of the descriptor with a `.onion`
    /// host, and with `descriptor-invalid`, as a drop must refuse to start,
    /// when `bundle` is given and the descriptor's `form` is not SHA-256 of
    /// its script (decision 48).
    pub fn configure(
        &mut self,
        no_script: bool,
        onion: Option<&str>,
        bundle: Option<(Vec<u8>, Vec<u8>)>,
    ) -> Result<(), Error> {
        self.drop.set_no_script(no_script);
        self.drop
            .set_onion_location(onion)
            .map_err(|e| Error::Rule(Code::AddressRefused, e.to_string()))?;
        if let Some((script, wasm)) = bundle {
            self.drop
                .set_form_bundle(script, wasm)
                .map_err(|e| Error::Rule(Code::DescriptorInvalid, e.to_string()))?;
        }
        Ok(())
    }

    /// Serves the modules the form script loads on demand, each when given
    /// (spec/carriers/http.md H21, decision 78). Fails with
    /// `request-invalid` when a module is given without the bundle.
    pub fn configure_form_modules(
        &mut self,
        reply: Option<Vec<u8>>,
        discovery: Option<Vec<u8>>,
    ) -> Result<(), Error> {
        self.drop
            .set_form_modules(reply, discovery)
            .map_err(|e| Error::Rule(Code::RequestInvalid, e.to_string()))
    }

    /// Turns uploads off, or back on when the descriptor allows them
    /// (spec/carriers/http.md H23, decision 51), and caps the number of
    /// uploads held at once (`None` for no cap, H27).
    pub fn configure_uploads(&mut self, uploads: bool, max_open: Option<u32>) {
        self.drop.set_uploads(uploads);
        self.drop.set_max_open_uploads(max_open);
    }

    /// Whether the drop takes uploads.
    pub fn takes_uploads(&self) -> bool {
        self.drop.takes_uploads()
    }

    /// Turns receipts and replies off, or back on (spec/carriers/http.md
    /// H32 to H34, decision 68). On by default.
    pub fn configure_receipts(&mut self, receipts: bool) {
        self.drop.set_receipts(receipts);
    }

    /// Starts a sweep of dead chunks (H29) after the chunk key `after`
    /// (empty for the first). Returns the first step.
    pub fn sweep(&mut self, after: &[u8]) -> Result<Vec<u8>, Error> {
        let step = nightside_carriers::http::sweep(after);
        self.sweep_step(step)
    }

    /// The chunk key a waiting sweep has fully handled, to start a later
    /// sweep after it; `None` for a handle that is not a waiting sweep.
    pub fn sweep_position(&self, handle: u32) -> Option<Vec<u8>> {
        match self.pending.get(&handle) {
            Some(Waiting::Sweep(sweep)) => Some(sweep.position().to_vec()),
            _ => None,
        }
    }

    /// The most body bytes the handler takes for this request (read at
    /// most one more).
    pub fn body_limit(&self, method: &str, target: &str, via: Option<&str>) -> u64 {
        self.drop.body_limit(method, target, via)
    }

    /// The number of requests waiting for a store reply.
    pub fn pending(&self) -> usize {
        self.pending.len()
    }

    /// Starts one request, given in the `request` layout of the crate
    /// documentation. Returns the first step.
    pub fn start(&mut self, request: &[u8]) -> Result<Vec<u8>, Error> {
        let mut r = Reader::new(request);
        let method = r.text()?;
        let target = r.text()?;
        let authorization = r.text_list()?;
        let content_type = r.text_list()?;
        let content_length = match r.opt()? {
            None => None,
            Some(bytes) => Some(u64::from_le_bytes(
                <[u8; 8]>::try_from(bytes).map_err(|_| Error::Layout)?,
            )),
        };
        let body = r.bytes()?;
        let via = r.opt_text()?;
        let now = r.u64()?;
        let random = <[u8; GENERATION_LEN]>::try_from(r.bytes()?).map_err(|_| Error::Layout)?;
        r.finish()?;
        let step = self.drop.start(&Request {
            method,
            target,
            authorization: &authorization,
            content_type: &content_type,
            content_length,
            body,
            via,
            now,
            random,
        });
        self.step(step)
    }

    /// Commits an envelope that came by another carrier than a request
    /// body (`HttpDrop::commit_envelope`): H6 steps 3 to 11 with the
    /// smaller of `cap` and `limits.compact` as the compact cap, at time
    /// `now`. Returns the first step; its last is a `committed` step, not
    /// a response, driven by [`Self::resume`] like a request.
    pub fn commit(&mut self, now: u64, cap: u64, envelope: &[u8]) -> Result<Vec<u8>, Error> {
        let step = self.drop.commit_envelope(now, cap, envelope);
        self.commit_step(step)
    }

    /// Resumes the request of the handle at the front of `reply` with the
    /// store's reply (layout in the crate documentation). The request
    /// leaves the table first, so a malformed reply ends it too.
    pub fn resume(&mut self, reply: &[u8]) -> Result<Vec<u8>, Error> {
        let mut r = Reader::new(reply);
        let handle = r.u32()?;
        let waiting = self.pending.remove(&handle).ok_or_else(|| {
            Error::Rule(Code::Internal, "no request waits with this handle".into())
        })?;
        let reply = read_reply(&mut r)?;
        r.finish()?;
        match waiting {
            Waiting::Request(pending) => self.step(pending.resume(reply)),
            Waiting::Commit(pending) => self.commit_step(pending.resume(reply)),
            Waiting::Sweep(sweep) => self.sweep_step(sweep.resume(reply)),
        }
    }

    /// Forgets a waiting request. A handle not in the table is ignored.
    pub fn abort(&mut self, handle: u32) {
        self.pending.remove(&handle);
    }

    /// A handle no waiting request has.
    fn fresh_handle(&mut self) -> u32 {
        while self.pending.contains_key(&self.next) {
            self.next = self.next.wrapping_add(1);
        }
        let handle = self.next;
        self.next = self.next.wrapping_add(1);
        handle
    }

    fn step(&mut self, step: Step) -> Result<Vec<u8>, Error> {
        match step {
            Step::Done(response) => write_done(&response),
            Step::Store(op, pending) => self.wait(&op, Waiting::Request(pending)),
        }
    }

    fn commit_step(&mut self, step: Step) -> Result<Vec<u8>, Error> {
        match step {
            Step::Done(response) => {
                let code = response.code.map_or("", |c| c.name());
                let mut w = Writer::with_capacity(32);
                w.u32(STEP_COMMITTED);
                w.u32(u32::from(response.status));
                w.text(code)?;
                Ok(w.finish())
            }
            Step::Store(op, pending) => self.wait(&op, Waiting::Commit(pending)),
        }
    }

    fn sweep_step(&mut self, step: SweepStep) -> Result<Vec<u8>, Error> {
        match step {
            SweepStep::Done(done) => {
                let mut w = Writer::with_capacity(12);
                w.u32(STEP_SWEPT);
                w.u64(done.removed);
                Ok(w.finish())
            }
            SweepStep::Store(op, pending) => self.wait(&op, Waiting::Sweep(pending)),
        }
    }

    fn wait(&mut self, op: &StoreOp, waiting: Waiting) -> Result<Vec<u8>, Error> {
        let handle = self.fresh_handle();
        let out = write_store(handle, op)?;
        // Kept only once the step is written, so an error above leaves
        // nothing in the table.
        self.pending.insert(handle, waiting);
        Ok(out)
    }
}

fn write_done(response: &Response) -> Result<Vec<u8>, Error> {
    let mut w = Writer::with_capacity(256 + response.body.len());
    w.u32(STEP_DONE);
    w.u32(u32::from(response.status));
    w.len(response.headers.len())?;
    for (name, value) in &response.headers {
        w.text(name)?;
        w.text(value)?;
    }
    w.bytes(&response.body)?;
    Ok(w.finish())
}

fn write_store(handle: u32, op: &StoreOp) -> Result<Vec<u8>, Error> {
    let mut w = Writer::with_capacity(64);
    w.u32(STEP_STORE);
    w.u32(handle);
    match op {
        StoreOp::Put { key, value, expiry } => {
            w.u32(OP_PUT);
            w.bytes(key)?;
            w.bytes(value)?;
            w.u64(*expiry);
        }
        StoreOp::Get { key } => {
            w.u32(OP_GET);
            w.bytes(key)?;
        }
        StoreOp::List {
            prefix,
            start,
            limit,
        } => {
            w.u32(OP_LIST);
            w.bytes(prefix)?;
            w.bytes(start)?;
            w.len(*limit)?;
        }
        StoreOp::Delete { key } => {
            w.u32(OP_DELETE);
            w.bytes(key)?;
        }
        StoreOp::HasRoom { bytes } => {
            w.u32(OP_HAS_ROOM);
            w.u64(*bytes);
        }
    }
    Ok(w.finish())
}

fn read_flag(r: &mut Reader<'_>) -> Result<bool, Error> {
    match r.u32()? {
        0 => Ok(false),
        1 => Ok(true),
        _ => Err(Error::Layout),
    }
}

fn read_reply(r: &mut Reader<'_>) -> Result<StoreReply, Error> {
    Ok(match r.u32()? {
        OP_PUT => StoreReply::Put(if read_flag(r)? {
            PutOutcome::Existed
        } else {
            PutOutcome::Created
        }),
        OP_GET => StoreReply::Get(r.opt()?.map(<[u8]>::to_vec)),
        OP_LIST => {
            let count = r.u32()?;
            let mut keys = Vec::new();
            for _ in 0..count {
                keys.push(r.bytes()?.to_vec());
            }
            StoreReply::List(keys)
        }
        OP_DELETE => StoreReply::Delete,
        OP_HAS_ROOM => StoreReply::HasRoom(read_flag(r)?),
        REPLY_FAILED => StoreReply::Failed,
        _ => return Err(Error::Layout),
    })
}
