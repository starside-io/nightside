// SPDX-License-Identifier: Apache-2.0 OR MIT
//! The request handler of an HTTP drop, without I/O (spec/carriers/http.md
//! H1, H5 to H10, H15).
//!
//! The caller (a Rust server, a JavaScript function through WebAssembly)
//! reads a request, builds a [`Request`] of strings and bytes, and calls
//! [`HttpDrop::start`]. The handler answers with a [`Step`]: either the
//! [`Response`] to write, or one [`StoreOp`] to perform and a [`Pending`]
//! to resume with its [`StoreReply`]. That shape works for a store whose
//! calls are asynchronous; [`HttpDrop::handle`] drives it for a
//! synchronous [`Store`].
//!
//! # What the caller does
//!
//! - **Rate limiting** (H6 step 1, H14): before calling the handler, and
//!   answering with [`HttpDrop::busy`]. The handler has none.
//! - **Body size**: read at most [`HttpDrop::body_limit`] plus one bytes.
//!   A caller that sees a `Content-Length` over the limit passes it in
//!   [`Request::content_length`] with an empty body, and the handler
//!   answers 413 without the body being read (H6 step 3).
//! - **Quota** (H6 step 10): [`Store::has_room`], asked as
//!   [`StoreOp::HasRoom`]. Its `Retry-After` is [`HttpDrop::set_retry_after`].
//! - **TLS** (H15), `Strict-Transport-Security`, `Content-Length`, and
//!   logging only what H14 allows.

use alloc::string::{String, ToString};
use alloc::vec::Vec;

use nightside_core::{
    AUTHORIZATION_SCHEME, Carrier, Descriptor, EnvelopeId, OwnerAuth, ProfileId, REQUEST_WINDOW,
    ReceivedRequest, base32, body_hash, owner_request, verify_authorization,
};

use super::MEDIA_TYPE;
use super::addr::{REQUEST_TARGET_MAX_LEN, Route, route, split_target};
use super::check::{StartError, api_carriers, check_descriptor, check_message_via, compact_cap};
use super::date::http_date;
use super::error::{ErrorCode, encode_error};
use super::expiry::{commit_hour, expires_at};
use super::store::{
    Cursor, INDEX_PREFIX, PutOutcome, Store, StoreOp, StoreReply, StoredMessage, apply, index_key,
    index_value, message_key, message_value, next_cursor, parse_index_key, parse_index_value,
    replay_key,
};
use super::wire::{Ack, CURSOR_MAX_LEN, Inbox, InboxEntry, PAGE};

/// The largest `POST {addr}/inbox/ack` body, in bytes (H15).
pub const ACK_BODY_MAX_LEN: u64 = 16_384;

/// The `Retry-After` of a 503 `full`, in seconds, until the caller sets
/// another with [`HttpDrop::set_retry_after`]. The specification sets no
/// number.
pub const DEFAULT_RETRY_AFTER: u64 = 3_600;

const ALLOW_DESCRIPTOR: &str = "GET, HEAD, OPTIONS";
const ALLOW_POST: &str = "POST, OPTIONS";
const ALLOW_GET: &str = "GET, OPTIONS";

/// One request, as the caller read it. Header field names are the
/// caller's to match without regard to case.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Request<'a> {
    /// The method, exactly as received (`GET`, `POST`, ...).
    pub method: &'a str,
    /// The request target exactly as received, in origin form: path and
    /// query.
    pub target: &'a str,
    /// Every `Authorization` field value, in order. H7 needs exactly one.
    pub authorization: &'a [&'a str],
    /// Every `Content-Type` field value, in order. A `POST` needs exactly
    /// one, `application/cbor`.
    pub content_type: &'a [&'a str],
    /// The `Content-Length`, if the request had one.
    pub content_length: Option<u64>,
    /// The body bytes read, at most [`HttpDrop::body_limit`] plus one.
    pub body: &'a [u8],
    /// The carrier address the request came through, when the caller
    /// knows it (one listener per address, say). Picks the carrier whose
    /// `max` caps the body (H6 step 3). `None` when it cannot tell.
    pub via: Option<&'a str>,
    /// The drop's clock, Unix time in seconds.
    pub now: u64,
}

/// One response. The caller writes the status, every header, and the
/// body, adding only `Content-Length` (and `Strict-Transport-Security`
/// on TLS if it wishes).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Response {
    /// The status code.
    pub status: u16,
    /// Header fields, name and value, in order.
    pub headers: Vec<(String, String)>,
    /// The body; empty for none.
    pub body: Vec<u8>,
}

impl Response {
    /// The value of the first header field named `name` (ASCII case
    /// ignored).
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

/// What the handler needs next.
#[derive(Debug)]
pub enum Step {
    /// The response to write. The request is handled.
    Done(Response),
    /// A store operation to perform, then [`Pending::resume`] with its
    /// result.
    Store(StoreOp, Pending),
}

/// A request waiting for the result of one store operation.
#[derive(Debug)]
pub struct Pending {
    now: u64,
    retry_after: u64,
    state: State,
}

/// What a request does once owner authentication, including the replay
/// cache, has passed.
#[derive(Debug)]
enum Plan {
    Respond(Response),
    Inbox(Option<Cursor>),
    Fetch([u8; 32]),
    Ack(Vec<[u8; 32]>, Vec<ProfileId>),
}

#[derive(Debug)]
enum State {
    SendRoom {
        message_key: Vec<u8>,
        value: Vec<u8>,
        commit: Commit,
    },
    SendMessage(Commit),
    SendRepair(Commit),
    SendIndex,
    Replay(Plan),
    InboxList(Option<Cursor>),
    InboxGet(InboxPage),
    Fetch,
    AckGet(AckRun),
    AckDeleteIndex(AckRun),
    AckDeleteMessage(AckRun),
}

/// What the index write of a commit needs.
#[derive(Debug)]
struct Commit {
    id: [u8; 32],
    hour: u64,
    ttl: u64,
    size: u32,
}

impl Commit {
    /// The create-if-absent put of the index entry for commit hour
    /// `hour` and envelope length `size`, expiring with the message entry
    /// of that hour.
    fn index_put(&self, hour: u64, size: u32) -> StoreOp {
        StoreOp::Put {
            key: index_key(hour, &self.id),
            value: index_value(size).to_vec(),
            expiry: expires_at(hour, self.ttl),
        }
    }
}

#[derive(Debug)]
struct InboxPage {
    cursor: Option<Cursor>,
    keys: Vec<(u64, [u8; 32])>,
    next: usize,
    more: bool,
    entries: Vec<InboxEntry>,
}

#[derive(Debug)]
struct AckRun {
    ids: Vec<[u8; 32]>,
    next: usize,
    archive: Vec<ProfileId>,
}

/// A drop: its verified descriptor and the addresses it serves.
#[derive(Clone, Debug)]
pub struct HttpDrop {
    bytes: Vec<u8>,
    descriptor: Descriptor,
    /// Every `addrs` entry of the `http` and `onion` carriers.
    addrs: Vec<String>,
    /// The path of each entry of `addrs`.
    paths: Vec<String>,
    /// The index in `descriptor.carriers` of each entry of `addrs`.
    carriers: Vec<usize>,
    retry_after: u64,
}

impl HttpDrop {
    /// A drop for the owner's signed descriptor, given as bytes. Runs
    /// [`check_descriptor`]: a drop must not start with a descriptor that
    /// fails it.
    ///
    /// # Errors
    ///
    /// The [`StartError`] of [`check_descriptor`].
    pub fn new(descriptor: Vec<u8>) -> Result<Self, StartError> {
        let decoded = check_descriptor(&descriptor)?;
        let mut addrs = Vec::new();
        let mut paths = Vec::new();
        let mut carriers = Vec::new();
        for (i, carrier) in decoded.carriers.iter().enumerate() {
            if !api_carriers(&decoded).any(|c| core::ptr::eq(c, carrier)) {
                continue;
            }
            for addr in &carrier.addrs {
                let path = owner_request::addr_path(addr).ok_or(StartError::NoAddress)?;
                paths.push(path.to_string());
                addrs.push(addr.clone());
                carriers.push(i);
            }
        }
        Ok(Self {
            bytes: descriptor,
            descriptor: decoded,
            addrs,
            paths,
            carriers,
            retry_after: DEFAULT_RETRY_AFTER,
        })
    }

    /// Sets the `Retry-After` of a 503 `full`, in seconds.
    pub fn set_retry_after(&mut self, seconds: u64) {
        self.retry_after = seconds;
    }

    /// The verified descriptor.
    pub fn descriptor(&self) -> &Descriptor {
        &self.descriptor
    }

    /// The descriptor bytes exactly as given, served unchanged (H5).
    pub fn descriptor_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// The `http` and `onion` addresses this drop serves.
    pub fn addrs(&self) -> &[String] {
        &self.addrs
    }

    /// The most body bytes the handler takes for a request: the compact
    /// cap for `POST {addr}/messages` (H6 step 3), 16,384 for `POST
    /// {addr}/inbox/ack`, and 0 for everything else (H15). Read at most
    /// one byte more, so the handler can tell a body over the limit.
    pub fn body_limit(&self, method: &str, target: &str, via: Option<&str>) -> u64 {
        let (path, _) = split_target(target);
        match (method, route(&self.paths, path)) {
            ("POST", Some((Route::Messages, base))) => {
                compact_cap(&self.descriptor, self.carrier_of(via, base))
            }
            ("POST", Some((Route::Ack, _))) => ACK_BODY_MAX_LEN,
            _ => 0,
        }
    }

    /// The carrier entry a request came through: the one holding `via`,
    /// or the only one with an address of the matched path; `None` when
    /// that is not one entry.
    fn carrier_of(&self, via: Option<&str>, base: Option<usize>) -> Option<&Carrier> {
        let index = match via.and_then(|v| self.addrs.iter().position(|a| a == v)) {
            Some(i) => self.carriers.get(i).copied(),
            None => {
                let path = self.paths.get(base?)?;
                let mut found = self
                    .paths
                    .iter()
                    .zip(&self.carriers)
                    .filter(|(p, _)| *p == path)
                    .map(|(_, c)| *c);
                let first = found.next()?;
                found.all(|c| c == first).then_some(first)
            }
        };
        self.descriptor.carriers.get(index?)
    }

    /// The 429 `busy` response, with `Retry-After: retry_after`, for a
    /// caller that limits the request rate (H6 step 1).
    pub fn busy(&self, retry_after: u64, now: u64) -> Response {
        error_with_retry(now, ErrorCode::Busy, retry_after)
    }

    /// Handles one request against a synchronous store.
    pub fn handle<S: Store + ?Sized>(&self, request: &Request<'_>, store: &mut S) -> Response {
        let mut step = self.start(request);
        loop {
            match step {
                Step::Done(response) => return response,
                Step::Store(op, pending) => {
                    let reply = apply(store, &op, request.now);
                    step = pending.resume(reply);
                }
            }
        }
    }

    /// Starts handling one request: every check that needs no store, in
    /// the order of H1, H6 and H7, then the first store operation, if
    /// any.
    pub fn start(&self, request: &Request<'_>) -> Step {
        let now = request.now;
        if request.target.len() > REQUEST_TARGET_MAX_LEN {
            return Step::Done(bare(now, 414));
        }
        let (path, query) = split_target(request.target);
        let Some((found, base)) = route(&self.paths, path) else {
            return done_error(now, ErrorCode::NotFound);
        };
        let has_body =
            !request.body.is_empty() || request.content_length.is_some_and(|len| len > 0);
        if request.method == "OPTIONS" {
            // A preflight goes to the URL of the request it precedes,
            // query included, so its query is not checked.
            return Step::Done(if has_body {
                error(now, ErrorCode::Malformed)
            } else {
                preflight(now)
            });
        }
        match found {
            Route::Descriptor => Step::Done(self.descriptor_response(request, query, has_body)),
            Route::Messages => self.send(request, query, base),
            Route::Inbox | Route::Message(_) | Route::Ack => {
                self.owner(request, found, query, has_body)
            }
        }
    }

    /// `GET /.well-known/nightside` (H5).
    fn descriptor_response(
        &self,
        request: &Request<'_>,
        query: Option<&str>,
        has_body: bool,
    ) -> Response {
        let now = request.now;
        let head = match request.method {
            "GET" => false,
            "HEAD" => true,
            _ => return method_not_allowed(now, ALLOW_DESCRIPTOR),
        };
        if query.is_some() || has_body {
            return error(now, ErrorCode::Malformed);
        }
        let mut headers = base_headers(now, "public, max-age=300");
        headers.push(header("Content-Type", MEDIA_TYPE));
        Response {
            status: 200,
            headers,
            body: if head { Vec::new() } else { self.bytes.clone() },
        }
    }

    /// `POST {addr}/messages` (H6): steps 2 to 9 here, then room and
    /// commit through the store.
    fn send(&self, request: &Request<'_>, query: Option<&str>, base: Option<usize>) -> Step {
        let now = request.now;
        if request.method != "POST" {
            return Step::Done(method_not_allowed(now, ALLOW_POST));
        }
        if query.is_some() {
            return done_error(now, ErrorCode::Malformed);
        }
        if request.content_type != [MEDIA_TYPE] {
            return done_error(now, ErrorCode::MediaType);
        }
        let carrier = self.carrier_of(request.via, base);
        let cap = compact_cap(&self.descriptor, carrier);
        if request.content_length.is_some_and(|len| len > cap) {
            return done_error(now, ErrorCode::TooLarge);
        }
        let accepted = match check_message_via(&self.descriptor, carrier, request.body) {
            Ok(accepted) => accepted,
            Err(code) => return done_error(now, code),
        };
        let Ok(size) = u32::try_from(request.body.len()) else {
            return done_error(now, ErrorCode::TooLarge);
        };
        let hour = commit_hour(now);
        let id = accepted.envelope_id.as_bytes();
        let value = message_value(hour, accepted.profile, request.body);
        let bytes = value.len() as u64;
        let pending = Pending {
            now,
            retry_after: self.retry_after,
            state: State::SendRoom {
                message_key: message_key(id),
                value,
                commit: Commit {
                    id: *id,
                    hour,
                    ttl: accepted.ttl,
                    size,
                },
            },
        };
        Step::Store(StoreOp::HasRoom { bytes }, pending)
    }

    /// The three owner endpoints: method, then for ack the media type and
    /// size, then owner authentication (H7) before anything that depends
    /// on the path, the query or the body (H1).
    fn owner(
        &self,
        request: &Request<'_>,
        found: Route<'_>,
        query: Option<&str>,
        has_body: bool,
    ) -> Step {
        let now = request.now;
        let (method, allow) = match found {
            Route::Ack => ("POST", ALLOW_POST),
            _ => ("GET", ALLOW_GET),
        };
        if request.method != method {
            return Step::Done(method_not_allowed(now, allow));
        }
        if found == Route::Ack {
            if request.content_type != [MEDIA_TYPE] {
                return done_error(now, ErrorCode::MediaType);
            }
            if request
                .content_length
                .is_some_and(|len| len > ACK_BODY_MAX_LEN)
                || request.body.len() as u64 > ACK_BODY_MAX_LEN
            {
                return done_error(now, ErrorCode::TooLarge);
            }
        }
        let Some((replay, time)) = self.authenticate(request) else {
            return done_error(now, ErrorCode::Auth);
        };
        let plan = match found {
            Route::Inbox => match (has_body, query.map(read_after)) {
                (true, _) | (_, Some(None)) => Plan::Respond(error(now, ErrorCode::Malformed)),
                (false, None) => Plan::Inbox(None),
                (false, Some(Some(cursor))) => Plan::Inbox(Some(cursor)),
            },
            Route::Message(text) => {
                if query.is_some() || has_body {
                    Plan::Respond(error(now, ErrorCode::Malformed))
                } else {
                    match EnvelopeId::from_base32(text) {
                        Ok(id) => Plan::Fetch(id.0),
                        Err(_) => Plan::Respond(error(now, ErrorCode::NotFound)),
                    }
                }
            }
            _ => match (query, Ack::decode(request.body)) {
                (None, Ok(ack)) => Plan::Ack(ack.0, self.archiving()),
                _ => Plan::Respond(error(now, ErrorCode::Malformed)),
            },
        };
        let op = StoreOp::Put {
            key: replay_key(&replay),
            value: Vec::new(),
            // One past the last second at which check 7 still accepts
            // `time`, so the entry is present for every such second.
            expiry: time.saturating_add(REQUEST_WINDOW + 1),
        };
        let pending = Pending {
            now,
            retry_after: self.retry_after,
            state: State::Replay(plan),
        };
        Step::Store(op, pending)
    }

    /// H7 checks 1 to 8. Returns the replay cache hash and the request's
    /// `time`.
    fn authenticate(&self, request: &Request<'_>) -> Option<([u8; 32], u64)> {
        let [value] = request.authorization else {
            return None;
        };
        let received = ReceivedRequest {
            method: request.method,
            request_target: request.target,
            body: body_hash(request.body).ok()?,
        };
        let hash = verify_authorization(
            value,
            &self.descriptor.owner,
            &self.addrs,
            &received,
            request.now,
        )
        .ok()?;
        let auth = owner_request::parse_authorization(value)
            .and_then(|bytes| OwnerAuth::decode(&bytes))
            .ok()?;
        Some((hash.0, auth.request.time))
    }

    /// The profiles whose ack leaves the message in place.
    fn archiving(&self) -> Vec<ProfileId> {
        self.descriptor
            .profiles
            .iter()
            .filter(|(_, rules)| rules.archive)
            .map(|(p, _)| p)
            .collect()
    }
}

/// The cursor of an inbox query: exactly `after=` and the base32 text of
/// a cursor this drop issued. `None` for anything else (400 `malformed`).
fn read_after(query: &str) -> Option<Cursor> {
    let text = query.strip_prefix("after=")?;
    let bytes = base32::decode(text).ok()?;
    if !(1..=CURSOR_MAX_LEN).contains(&bytes.len()) {
        return None;
    }
    Cursor::decode(&bytes)
}

impl Pending {
    /// Resumes with the result of the store operation this request asked
    /// for. Any other result, or [`StoreReply::Failed`], ends the request
    /// with 500 and no body.
    pub fn resume(self, reply: StoreReply) -> Step {
        let Self {
            now,
            retry_after,
            state,
        } = self;
        let next = |state| Pending {
            now,
            retry_after,
            state,
        };
        match (state, reply) {
            (
                State::SendRoom {
                    message_key,
                    value,
                    commit,
                },
                StoreReply::HasRoom(room),
            ) => {
                if !room {
                    return Step::Done(error_with_retry(now, ErrorCode::Full, retry_after));
                }
                let op = StoreOp::Put {
                    key: message_key,
                    value,
                    expiry: expires_at(commit.hour, commit.ttl),
                };
                Step::Store(op, next(State::SendMessage(commit)))
            }
            (State::SendMessage(commit), StoreReply::Put(outcome)) => match outcome {
                PutOutcome::Created => Step::Store(
                    commit.index_put(commit.hour, commit.size),
                    next(State::SendIndex),
                ),
                // A repeat stores no message and answers as a commit
                // (decision 10). It reads the stored commit hour so that
                // it can complete a commit a crash left without its
                // index entry, never with a later hour or expiry.
                PutOutcome::Existed => {
                    let op = StoreOp::Get {
                        key: message_key(&commit.id),
                    };
                    Step::Store(op, next(State::SendRepair(commit)))
                }
            },
            (State::SendRepair(commit), StoreReply::Get(value)) => match value {
                // Expired since the put: nothing to repair.
                None => Step::Done(bare(now, 204)),
                // The hour and the size are the stored copy's: a repeat
                // with the same header may carry other chunks (H6).
                Some(value) => match StoredMessage::parse(&value)
                    .and_then(|m| Some((m.hour, u32::try_from(m.envelope.len()).ok()?)))
                {
                    Some((hour, size)) => {
                        Step::Store(commit.index_put(hour, size), next(State::SendIndex))
                    }
                    None => Step::Done(bare(now, 500)),
                },
            },
            (State::SendIndex, StoreReply::Put(_)) => Step::Done(bare(now, 204)),
            (State::Replay(plan), StoreReply::Put(outcome)) => {
                if outcome == PutOutcome::Existed {
                    return done_error(now, ErrorCode::Auth);
                }
                match plan {
                    Plan::Respond(response) => Step::Done(response),
                    Plan::Inbox(cursor) => {
                        let start = cursor
                            .as_ref()
                            .map_or_else(|| INDEX_PREFIX.to_vec(), Cursor::start_key);
                        let op = StoreOp::List {
                            prefix: INDEX_PREFIX.to_vec(),
                            start,
                            limit: PAGE + 1,
                        };
                        Step::Store(op, next(State::InboxList(cursor)))
                    }
                    Plan::Fetch(id) => Step::Store(
                        StoreOp::Get {
                            key: message_key(&id),
                        },
                        next(State::Fetch),
                    ),
                    Plan::Ack(ids, archive) => ack_next(
                        next(State::SendIndex),
                        AckRun {
                            ids,
                            next: 0,
                            archive,
                        },
                    ),
                }
            }
            (State::InboxList(cursor), StoreReply::List(mut keys)) => {
                let more = keys.len() > PAGE;
                keys.truncate(PAGE);
                let Some(keys) = keys
                    .iter()
                    .map(|k| parse_index_key(k))
                    .collect::<Option<Vec<_>>>()
                else {
                    return Step::Done(bare(now, 500));
                };
                inbox_next(
                    next(State::SendIndex),
                    InboxPage {
                        cursor,
                        keys,
                        next: 0,
                        more,
                        entries: Vec::new(),
                    },
                )
            }
            (State::InboxGet(mut page), StoreReply::Get(value)) => {
                if let Some(value) = value {
                    let (Some(size), Some(&(time, id))) =
                        (parse_index_value(&value), page.keys.get(page.next))
                    else {
                        return Step::Done(bare(now, 500));
                    };
                    page.entries.push(InboxEntry {
                        id,
                        size: u64::from(size),
                        time,
                    });
                }
                page.next += 1;
                inbox_next(next(State::SendIndex), page)
            }
            (State::Fetch, StoreReply::Get(value)) => match value {
                None => done_error(now, ErrorCode::NotFound),
                Some(value) => match StoredMessage::parse(&value) {
                    Some(stored) => Step::Done(cbor_response(now, stored.envelope.to_vec())),
                    None => Step::Done(bare(now, 500)),
                },
            },
            (State::AckGet(mut run), StoreReply::Get(value)) => {
                let Some(value) = value else {
                    run.next += 1;
                    return ack_next(next(State::SendIndex), run);
                };
                let (Some(stored), Some(id)) =
                    (StoredMessage::parse(&value), run.ids.get(run.next))
                else {
                    return Step::Done(bare(now, 500));
                };
                if run.archive.contains(&stored.profile) {
                    run.next += 1;
                    return ack_next(next(State::SendIndex), run);
                }
                let op = StoreOp::Delete {
                    key: index_key(stored.hour, id),
                };
                Step::Store(op, next(State::AckDeleteIndex(run)))
            }
            (State::AckDeleteIndex(run), StoreReply::Delete) => {
                let Some(id) = run.ids.get(run.next) else {
                    return Step::Done(bare(now, 500));
                };
                let op = StoreOp::Delete {
                    key: message_key(id),
                };
                Step::Store(op, next(State::AckDeleteMessage(run)))
            }
            (State::AckDeleteMessage(mut run), StoreReply::Delete) => {
                run.next += 1;
                ack_next(next(State::SendIndex), run)
            }
            _ => Step::Done(bare(now, 500)),
        }
    }
}

/// The next `get` of an inbox page, or its response once every key is
/// read. `pending` carries the time; its state is replaced.
fn inbox_next(mut pending: Pending, page: InboxPage) -> Step {
    let now = pending.now;
    if let Some(&(hour, id)) = page.keys.get(page.next) {
        pending.state = State::InboxGet(page);
        return Step::Store(
            StoreOp::Get {
                key: index_key(hour, &id),
            },
            pending,
        );
    }
    let next = next_cursor(
        page.cursor.as_ref(),
        page.keys.last().copied(),
        page.more,
        now,
    );
    let inbox = Inbox {
        entries: page.entries,
        next: next.encode(),
        more: page.more,
    };
    match inbox.encode() {
        Ok(body) => Step::Done(cbor_response(now, body)),
        Err(_) => Step::Done(bare(now, 500)),
    }
}

/// The next `get` of an ack, or 204 once every id is done.
fn ack_next(mut pending: Pending, run: AckRun) -> Step {
    let Some(id) = run.ids.get(run.next) else {
        return Step::Done(bare(pending.now, 204));
    };
    let op = StoreOp::Get {
        key: message_key(id),
    };
    pending.state = State::AckGet(run);
    Step::Store(op, pending)
}

fn header(name: &str, value: &str) -> (String, String) {
    (name.to_string(), value.to_string())
}

/// The fields every response carries (H15): `Date`, `Cache-Control`,
/// CORS and `X-Content-Type-Options`. No `Server`, no cookies.
fn base_headers(now: u64, cache: &str) -> Vec<(String, String)> {
    alloc::vec![
        header("Date", &http_date(now)),
        header("Cache-Control", cache),
        header("Access-Control-Allow-Origin", "*"),
        header("Access-Control-Expose-Headers", "Date, Retry-After"),
        header("X-Content-Type-Options", "nosniff"),
    ]
}

/// A response with no body: 204, 414, 500.
fn bare(now: u64, status: u16) -> Response {
    Response {
        status,
        headers: base_headers(now, "no-store"),
        body: Vec::new(),
    }
}

/// 200 with a CBOR body that must not be cached.
fn cbor_response(now: u64, body: Vec<u8>) -> Response {
    let mut headers = base_headers(now, "no-store");
    headers.push(header("Content-Type", MEDIA_TYPE));
    Response {
        status: 200,
        headers,
        body,
    }
}

/// The error response for `code` (H4), with `WWW-Authenticate` on 401.
/// Never echoes the request.
fn error(now: u64, code: ErrorCode) -> Response {
    let mut headers = base_headers(now, "no-store");
    headers.push(header("Content-Type", MEDIA_TYPE));
    if code == ErrorCode::Auth {
        headers.push(header("WWW-Authenticate", AUTHORIZATION_SCHEME));
    }
    Response {
        status: code.status(),
        headers,
        body: encode_error(code),
    }
}

fn done_error(now: u64, code: ErrorCode) -> Step {
    Step::Done(error(now, code))
}

fn error_with_retry(now: u64, code: ErrorCode, retry_after: u64) -> Response {
    let mut response = error(now, code);
    response
        .headers
        .push(header("Retry-After", &retry_after.to_string()));
    response
}

fn method_not_allowed(now: u64, allow: &str) -> Response {
    let mut response = error(now, ErrorCode::Method);
    response.headers.push(header("Allow", allow));
    response
}

/// 204 to a preflight on any known endpoint (H15, decision 27).
fn preflight(now: u64) -> Response {
    let mut response = bare(now, 204);
    response.headers.extend([
        header("Access-Control-Allow-Methods", "GET, POST"),
        header(
            "Access-Control-Allow-Headers",
            "Authorization, Content-Type",
        ),
        header("Access-Control-Max-Age", "7200"),
    ]);
    response
}
