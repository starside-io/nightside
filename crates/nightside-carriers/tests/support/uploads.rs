// SPDX-License-Identifier: Apache-2.0 OR MIT
//! The upload vectors of test-vectors/v1/http/uploads/ (spec/carriers/http.md
//! H23 to H29): uploads, reading a message by head and chunk, expiry, ack and
//! the sweep, each a scenario of requests to one fresh drop.
//!
//! Every expected answer is built here from the wire objects themselves
//! (an `upload-state`, an `inbox`, an envelope head, a chunk), never by
//! running a drop. Large bodies are defined by rule, not stored: a chunk
//! of the scenario's message, the message's compact envelope, or a run of
//! one byte. The multi-chunk message is `xwing-three-chunk-part` of
//! sealed/index.json, sealed again here by streaming from its seed and
//! checked against its header and chunk hashes.

use std::fmt::Write as _;
use std::sync::OnceLock;
use std::vec::Vec;

use nightside_carriers::http::{
    Cursor, ErrorCode, Inbox, InboxEntry, UploadState, encode_error, next_cursor,
};
use nightside_core::{
    CHUNK, Entropy, Envelope, EnvelopeHead, EnvelopeId, FULL, Header, Kid, PartKind, PartNo,
    ProfileId, RecipientPublicKey, RequestParts, Sealer, StreamMessage, SuiteId, owner_request,
    sign_owner_request,
};

use super::{ADDR, hex, json_str, owner, read_v1, seed, sha256, unhex};

// ---- times ----

/// The open time of most scenarios: 2026-12-10T10:00:42Z, in the hour of
/// the H24 example (1796896800).
pub const T0: u64 = 1_796_896_842;

/// The start of T0's hour.
pub const H0: u64 = 1_796_896_800;

/// When an upload opened in H0 expires: H0 + 3,600 + 86,400 (H27), the
/// `expires` of the H24 example.
pub const EXP0: u64 = H0 + 90_000;

const CBOR: Option<&str> = Some("application/cbor");
const OCTET: Option<&str> = Some("application/octet-stream");

// ---- messages ----

/// The message a scenario uploads.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Message {
    /// A stored sealed vector, by its path under test-vectors/v1/.
    File(&'static str),
    /// `xwing-three-chunk-part`, defined by rule in sealed/index.json.
    Streamed,
}

const X: Message = Message::File("sealed/xwing-one-recipient.cbor");
const C3: Message = Message::File("sealed/xwing-three-recipients.cbor");
const T: Message = Message::Streamed;

impl Message {
    pub fn json(self) -> String {
        match self {
            Self::File(path) => json_str(path),
            Self::Streamed => json_str("streamed:xwing-three-chunk-part"),
        }
    }
}

/// A message in pieces: exactly the parts of its compact envelope.
pub struct Pieces {
    pub header: Vec<u8>,
    pub part0: Vec<Vec<u8>>,
    /// Parts 1 to N, each its chunks.
    pub parts: Vec<Vec<Vec<u8>>>,
    pub envelope: Vec<u8>,
}

impl Pieces {
    pub fn decoded(&self) -> Header {
        Header::decode(&self.header).unwrap()
    }

    pub fn id(&self) -> EnvelopeId {
        EnvelopeId::from_header_bytes(&self.header).unwrap()
    }

    pub fn sizes(&self) -> Vec<u64> {
        self.decoded().sizes
    }

    pub fn chunk(&self, part: u64, index: u64) -> &[u8] {
        &self.parts[part as usize - 1][index as usize]
    }

    /// `part-chunks` of part 0: the commit body.
    pub fn part0_cbor(&self) -> Vec<u8> {
        nightside_carriers::http::encode_part_chunks(&self.part0).unwrap()
    }

    /// The envelope head (H28).
    pub fn head(&self) -> Vec<u8> {
        let part0: Vec<&[u8]> = self.part0.iter().map(Vec::as_slice).collect();
        EnvelopeHead::from_header_bytes(&self.header, part0)
            .unwrap()
            .encode()
            .unwrap()
    }

    /// Every slot of parts 1 to N, in order.
    pub fn slots(&self) -> Vec<(u64, u64)> {
        self.parts
            .iter()
            .zip(1u64..)
            .flat_map(|(chunks, p)| (0..chunks.len() as u64).map(move |n| (p, n)))
            .collect()
    }
}

fn from_file(path: &str) -> Pieces {
    let bytes = read_v1(path);
    let envelope = Envelope::decode(&bytes).unwrap();
    let mut parts: Vec<Vec<Vec<u8>>> = envelope
        .parts()
        .iter()
        .map(|p| p.iter().map(|c| c.to_vec()).collect())
        .collect();
    let part0 = parts.remove(0);
    Pieces {
        header: envelope.header_bytes().to_vec(),
        part0,
        parts,
        envelope: bytes.clone(),
    }
}

/// The string value of the first `"key": "value"` in `text`.
fn first_field<'t>(text: &'t str, key: &str) -> &'t str {
    let needle = format!("\"{key}\": \"");
    let start = text.find(&needle).unwrap_or_else(|| panic!("no {key}")) + needle.len();
    let len = text[start..].find('"').unwrap();
    &text[start..start + len]
}

/// `xwing-three-chunk-part`, sealed by streaming from its seed, then
/// checked against sealed/index.json: the header, part 0, every chunk's
/// SHA-256 and the envelope's.
fn streamed() -> Pieces {
    let index = String::from_utf8(read_v1("sealed/index.json")).unwrap();
    let seed_bytes: [u8; 32] = unhex(first_field(&index, "seed")).try_into().unwrap();
    let public_key = unhex(first_field(&index, "public_key"));
    let size = 2 * CHUNK as u64 + 1;
    let specs = [nightside_core::PartSpec {
        kind: PartKind::File,
        name: Some("three-chunks.bin".into()),
        media: Some("application/octet-stream".into()),
        size,
    }];
    let message = StreamMessage {
        suite: SuiteId::XWing,
        profile: ProfileId::File,
        receipt: None,
        gate: None,
        sealed: None,
        msg_type: "file/v1".into(),
        from: None,
        body: None::<PartNo>,
        reply: None,
        parts: &specs,
    };
    let recipients = [RecipientPublicKey {
        kid: Kid::new(b"k1").unwrap(),
        public_key: &public_key,
    }];
    let mut sealer = Sealer::new(&message, &recipients, Entropy::new(seed_bytes)).unwrap();
    let header = sealer.header_bytes().to_vec();
    assert_eq!(hex(&header), first_field(&index, "header"));
    let plain: Vec<u8> = (0..size).map(|i| (i % 251) as u8).collect();
    let mut chunks = Vec::new();
    let mut at = 0;
    while let Some(slot) = sealer.next_chunk() {
        chunks.push(
            sealer
                .seal_chunk(&plain[at..at + slot.data_len])
                .unwrap()
                .chunk,
        );
        at += slot.data_len;
    }
    let part0 = sealer.finish().unwrap();
    assert_eq!(index.matches(&hex(&part0[0])).count(), 1, "part 0");
    for chunk in &chunks {
        assert_eq!(index.matches(&hex(&sha256(chunk))).count(), 1, "chunk hash");
    }
    let mut pieces = Pieces {
        header,
        part0,
        parts: vec![chunks],
        envelope: Vec::new(),
    };
    let part0_refs: Vec<&[u8]> = pieces.part0.iter().map(Vec::as_slice).collect();
    let mut all = vec![part0_refs];
    all.push(pieces.parts[0].iter().map(Vec::as_slice).collect());
    let envelope = Envelope::new(pieces.decoded(), all)
        .unwrap()
        .encode()
        .unwrap();
    assert_eq!(
        index.matches(&hex(&sha256(&envelope))).count(),
        1,
        "envelope"
    );
    pieces.envelope = envelope;
    pieces
}

/// The tip with a receipt of reply/xwing/, the message of the receipt
/// vectors (receipts.rs).
pub const REPLY_MESSAGE: &str = "reply/xwing/message.cbor";

/// The pieces of `message`, built once.
pub fn pieces(message: Message) -> &'static Pieces {
    static X_P: OnceLock<Pieces> = OnceLock::new();
    static C3_P: OnceLock<Pieces> = OnceLock::new();
    static T_P: OnceLock<Pieces> = OnceLock::new();
    static R_P: OnceLock<Pieces> = OnceLock::new();
    match message {
        Message::Streamed => T_P.get_or_init(streamed),
        m if m == X => X_P.get_or_init(|| from_file("sealed/xwing-one-recipient.cbor")),
        m if m == C3 => C3_P.get_or_init(|| from_file("sealed/xwing-three-recipients.cbor")),
        Message::File(REPLY_MESSAGE) => R_P.get_or_init(|| from_file(REPLY_MESSAGE)),
        Message::File(path) => panic!("no pieces for {path}"),
    }
}

/// The header bytes of an envelope made from sealed/xwing-one-recipient
/// with a changed header and the same parts, for the open rejects: what
/// follows the outer array head, up to X's parts. Such an envelope may not
/// decode, so it is cut rather than decoded.
fn header_of(path: &str) -> Vec<u8> {
    let bytes = read_v1(path);
    let x = pieces(X);
    let tail = &x.envelope[1 + x.header.len()..];
    assert_eq!(bytes[0], x.envelope[0], "{path}");
    assert!(bytes.ends_with(tail), "{path}");
    bytes[1..bytes.len() - tail.len()].to_vec()
}

/// X's header with `sizes` in place of its own: another message to open,
/// whose chunks are never sealed (the drop checks lengths only).
pub fn header_with_sizes(sizes: &[u64]) -> Vec<u8> {
    let mut header = pieces(X).decoded();
    header.sizes = sizes.to_vec();
    header.encode().unwrap()
}

// ---- bodies ----

/// A request or response body.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Body {
    /// No body.
    Empty,
    /// These bytes.
    Hex(Vec<u8>),
    /// Chunk `index` of part `part` of the scenario's message.
    Chunk(u64, u64),
    /// `len` bytes of value `byte`.
    Fill(u8, usize),
    /// The scenario's message as one compact envelope.
    Envelope,
}

impl Body {
    pub fn json(&self) -> String {
        match self {
            Self::Empty => "null".into(),
            Self::Hex(bytes) => format!("{{\"hex\": \"{}\"}}", hex(bytes)),
            Self::Chunk(p, n) => format!("{{\"chunk\": [{p}, {n}]}}"),
            Self::Fill(b, len) => format!("{{\"fill\": [{b}, {len}]}}"),
            Self::Envelope => "{\"envelope\": true}".into(),
        }
    }

    /// The bytes, for the scenario's message.
    pub fn bytes(&self, message: Message) -> Vec<u8> {
        match self {
            Self::Empty => Vec::new(),
            Self::Hex(bytes) => bytes.clone(),
            Self::Chunk(p, n) => pieces(message).chunk(*p, *n).to_vec(),
            Self::Fill(b, len) => vec![*b; *len],
            Self::Envelope => pieces(message).envelope.clone(),
        }
    }
}

// ---- scenarios ----

/// One request and the answer to it.
#[derive(Clone, Debug)]
pub struct Req {
    pub method: &'static str,
    /// The request target, `/v1` and the endpoint path.
    pub target: String,
    pub content_type: Option<&'static str>,
    /// Sign it as the owner (H7), at the step's time.
    pub owner: bool,
    /// A `Range` field to send, which the drop ignores (H28).
    pub range: Option<&'static str>,
    pub body: Body,
    pub status: u16,
    pub code: Option<ErrorCode>,
    pub allow: Option<&'static str>,
    /// The expected `Access-Control-Allow-Methods`, on a preflight.
    pub methods: Option<&'static str>,
    pub response: Body,
}

/// One step of a scenario.
#[derive(Clone, Debug)]
pub enum Kind {
    Request(Req),
    /// The drop sweeps (H29), then holds `chunks_left` chunk entries.
    Sweep {
        chunks_left: u64,
    },
}

#[derive(Clone, Debug)]
pub struct Step {
    pub now: u64,
    pub kind: Kind,
}

/// One scenario: a fresh drop, its options, and its steps.
pub struct UploadDef {
    pub name: &'static str,
    pub descriptor: &'static str,
    pub message: Message,
    pub uploads: bool,
    pub max_open_uploads: Option<u32>,
    /// A storage quota in bytes; only 0 is used, so every store gives the
    /// same answers.
    pub quota: Option<u64>,
    pub description: &'static str,
    pub steps: Vec<Step>,
}

const D: &str = "http/descriptors/drop.cbor";
const D_CAP: &str = "http/descriptors/drop-message-cap.cbor";
const D_OFF: &str = "http/descriptors/drop-no-uploads.cbor";
const D_HUGE: &str = "http/descriptors/drop-huge.cbor";
const D_MAX: &str = "http/descriptors/drop-max.cbor";

/// The text id of a message.
pub fn id_of(message: Message) -> String {
    pieces(message).id().to_base32()
}

pub fn req(method: &'static str, target: String) -> Req {
    Req {
        method,
        target,
        content_type: None,
        owner: false,
        range: None,
        body: Body::Empty,
        status: 204,
        code: None,
        allow: None,
        methods: None,
        response: Body::Empty,
    }
}

impl Req {
    pub fn ct(mut self, ct: Option<&'static str>) -> Self {
        self.content_type = ct;
        self
    }
    pub fn body(mut self, body: Body) -> Self {
        self.body = body;
        self
    }
    pub fn ok(mut self, status: u16, response: Body) -> Self {
        self.status = status;
        self.response = response;
        self
    }
    pub fn fails(mut self, code: ErrorCode) -> Self {
        self.status = code.status();
        self.code = Some(code);
        self.response = Body::Hex(encode_error(code));
        self
    }
    pub fn signed(mut self) -> Self {
        self.owner = true;
        self
    }
    pub fn allow(mut self, allow: &'static str) -> Self {
        self.allow = Some(allow);
        self
    }
    pub fn at(self, now: u64) -> Step {
        Step {
            now,
            kind: Kind::Request(self),
        }
    }
}

pub fn sweep_at(now: u64, chunks_left: u64) -> Step {
    Step {
        now,
        kind: Kind::Sweep { chunks_left },
    }
}

/// `POST /v1/uploads` with these header bytes.
pub fn open_bytes(header: Vec<u8>) -> Req {
    req("POST", "/v1/uploads".into())
        .ct(CBOR)
        .body(Body::Hex(header))
}

/// `POST /v1/uploads` with the message's header.
pub fn open(m: Message) -> Req {
    open_bytes(pieces(m).header.clone())
}

/// The `upload-state` of the message with `present` slots, expiring at
/// `expires`.
fn state_of(sizes: &[u64], present: &[(u64, u64)], expires: u64) -> Body {
    let mut state = UploadState::empty(sizes, expires).unwrap();
    for &(p, n) in present {
        assert!(state.set(p, n));
    }
    Body::Hex(state.encode().unwrap())
}

pub fn state(m: Message, present: &[(u64, u64)], expires: u64) -> Body {
    state_of(&pieces(m).sizes(), present, expires)
}

/// `PUT /v1/uploads/{id}/{p}/{n}` of the message's chunk.
pub fn put(m: Message, p: u64, n: u64) -> Req {
    put_at(&id_of(m), &p.to_string(), &n.to_string()).body(Body::Chunk(p, n))
}

/// `PUT /v1/uploads/{id}/{part}/{n}` with segments as given, no body yet.
pub fn put_at(id: &str, part: &str, n: &str) -> Req {
    req("PUT", format!("/v1/uploads/{id}/{part}/{n}")).ct(OCTET)
}

/// `POST /v1/uploads/{id}/commit` with the message's part 0.
pub fn commit(m: Message) -> Req {
    commit_at(&id_of(m)).body(Body::Hex(pieces(m).part0_cbor()))
}

pub fn commit_at(id: &str) -> Req {
    req("POST", format!("/v1/uploads/{id}/commit")).ct(CBOR)
}

/// `POST /v1/messages` with the message's compact envelope.
pub fn post_message(m: Message) -> Req {
    let _ = m;
    req("POST", "/v1/messages".into())
        .ct(CBOR)
        .body(Body::Envelope)
}

pub fn get_head(id: &str) -> Req {
    req("GET", format!("/v1/messages/{id}/head")).signed()
}

pub fn get_chunk(id: &str, part: &str, n: &str) -> Req {
    req("GET", format!("/v1/messages/{id}/{part}/{n}")).signed()
}

pub fn get_whole(id: &str) -> Req {
    req("GET", format!("/v1/messages/{id}")).signed()
}

/// `GET /v1/inbox`, signed, answered with one entry per message given (in
/// commit hour order) at `now`.
pub fn inbox(entries: &[(Message, u64)], now: u64) -> Req {
    let list: Vec<InboxEntry> = entries
        .iter()
        .map(|&(m, hour)| InboxEntry {
            id: pieces(m).id().0,
            size: pieces(m).envelope.len() as u64,
            time: hour,
        })
        .collect();
    let last = list.last().map(|e| (e.time, e.id));
    let body = Inbox {
        entries: list,
        next: next_cursor(None::<&Cursor>, last, false, now).encode(),
        more: false,
    }
    .encode()
    .unwrap();
    req("GET", "/v1/inbox".into())
        .signed()
        .ok(200, Body::Hex(body))
}

pub fn ack(ms: &[Message]) -> Req {
    let ids: Vec<[u8; 32]> = ms.iter().map(|&m| pieces(m).id().0).collect();
    req("POST", "/v1/inbox/ack".into())
        .ct(CBOR)
        .signed()
        .body(Body::Hex(
            nightside_carriers::http::Ack(ids).encode().unwrap(),
        ))
}

/// Every slot of the message, put in order.
pub fn put_all(m: Message, now: u64) -> Vec<Step> {
    pieces(m)
        .slots()
        .into_iter()
        .map(|(p, n)| put(m, p, n).at(now))
        .collect()
}

fn def(
    name: &'static str,
    descriptor: &'static str,
    message: Message,
    description: &'static str,
    steps: Vec<Step>,
) -> UploadDef {
    UploadDef {
        name,
        descriptor,
        message,
        uploads: true,
        max_open_uploads: None,
        quota: None,
        description,
        steps,
    }
}

/// Every scenario, sorted by name.
#[allow(clippy::too_many_lines)]
pub fn upload_defs() -> Vec<UploadDef> {
    use ErrorCode as E;
    let x = id_of(X);
    let t = id_of(T);
    let c3 = id_of(C3);
    let all_x: Vec<(u64, u64)> = pieces(X).slots();
    let all_t: Vec<(u64, u64)> = pieces(T).slots();
    let all_c3: Vec<(u64, u64)> = pieces(C3).slots();
    let n_c3 = all_c3.len() as u64;
    let mut defs = Vec::new();

    // ---- open (H24) ----
    defs.push(def(
        "open-valid",
        D,
        X,
        "The H24 example: the header of sealed/xwing-one-recipient opens an upload in the hour 1796896800; no chunk yet, expires 1796986800. Opening it again later in the hour returns the same upload and state (H27).",
        vec![
            open(X).ok(200, state(X, &[], EXP0)).at(T0),
            open(X).ok(200, state(X, &[], EXP0)).at(H0 + 3_599),
        ],
    ));
    let reject = |name, descriptor, body: Vec<u8>, ct, code, description| {
        def(
            name,
            descriptor,
            X,
            description,
            vec![open_bytes(body).ct(ct).fails(code).at(T0)],
        )
    };
    let xh = pieces(X).header.clone();
    let mut trailing = xh.clone();
    trailing.push(0);
    defs.push(reject(
        "open-media-type-missing",
        D,
        xh.clone(),
        None,
        E::MediaType,
        "Step 2: no Content-Type.",
    ));
    defs.push(reject(
        "open-media-type-octet",
        D,
        xh.clone(),
        OCTET,
        E::MediaType,
        "Step 2: application/octet-stream, the chunk media type, on the open.",
    ));
    defs.push(reject(
        "open-too-large",
        D_MAX,
        xh.clone(),
        CBOR,
        E::TooLarge,
        "Step 3: the 1,195 header bytes against drop-max, whose compact cap is 1,024 when the drop cannot tell the carrier.",
    ));
    defs.push(reject(
        "open-too-large-before-malformed",
        D_MAX,
        vec![0xff; 1_100],
        CBOR,
        E::TooLarge,
        "Step 3 before step 4: 1,100 bytes that are not CBOR, over the cap of 1,024.",
    ));
    defs.push(reject(
        "open-media-type-before-too-large",
        D_MAX,
        xh.clone(),
        Some("text/plain"),
        E::MediaType,
        "Step 2 before step 3.",
    ));
    defs.push(reject(
        "open-malformed-trailing-byte",
        D,
        trailing,
        CBOR,
        E::Malformed,
        "Step 4: a byte after the header.",
    ));
    defs.push(reject(
        "open-malformed-envelope",
        D,
        pieces(X).envelope.clone(),
        CBOR,
        E::Malformed,
        "Step 4: the whole compact envelope instead of its header.",
    ));
    defs.push(reject(
        "open-malformed-duplicate-kid",
        D,
        header_of("http/envelopes/duplicate-kid.cbor"),
        CBOR,
        E::Malformed,
        "Step 4: the header of http/envelopes/duplicate-kid, two wraps with kid k1.",
    ));
    // The header starts {1: 1, ...}: a5 01 01; byte 2 is the version.
    assert_eq!(xh[..3], [0xa5, 0x01, 0x01]);
    let mut v2 = xh.clone();
    v2[2] = 0x02;
    defs.push(reject(
        "open-malformed-version",
        D,
        v2,
        CBOR,
        E::Malformed,
        "Step 4: header v is 2.",
    ));
    defs.push(reject(
        "open-suite",
        "http/descriptors/drop-mlkem-only.cbor",
        xh.clone(),
        CBOR,
        E::Suite,
        "Step 5 (H6 step 5): an xwing header against a descriptor whose suites is [81].",
    ));
    defs.push(reject(
        "open-profile",
        "signed/minimal.cbor",
        pieces(C3).header.clone(),
        CBOR,
        E::Profile,
        "Step 5 (H6 step 6): a contact header against signed/minimal, which offers tip only.",
    ));
    defs.push(reject(
        "open-sealed",
        D,
        header_of("http/envelopes/sealed-marker.cbor"),
        CBOR,
        E::Sealed,
        "Step 5 (H6 step 7): the header has the sealed marker.",
    ));
    defs.push(reject(
        "open-recipient",
        D,
        header_of("sealed/invalid/invalid-wrap-kid-changed.cbor"),
        CBOR,
        E::Recipient,
        "Step 5 (H6 step 8): a wrap with kid k9, which no recipient has.",
    ));
    defs.push(reject(
        "open-message-size",
        D,
        header_with_sizes(&[1 << 31]),
        CBOR,
        E::TooLarge,
        "Step 6: sizes [2^31], 2,048 full chunks: the compact envelope is over limits.message, 2^31 bytes.",
    ));
    defs.push(def(
        "open-message-size-cap",
        D_CAP,
        X,
        "Step 6 against drop-message-cap (compact 1,200, message 1,300): xwing-one-recipient's header passes, its compact envelope being 1,267 bytes with part 0 at 17 bytes; the header of xwing-three-chunk-part does not.",
        vec![
            open(X).ok(200, state(X, &[], EXP0)).at(T0),
            open(T).fails(E::TooLarge).at(T0),
        ],
    ));
    defs.push(UploadDef {
        quota: Some(0),
        ..def(
            "open-full",
            D,
            X,
            "Step 7: a drop with a quota of 0 has no room for the chunks the header declares: 503 full, and no upload is opened (a chunk then gets 404).",
            vec![
                open(X).fails(E::Full).at(T0),
                put(X, 1, 0).fails(E::NotFound).at(T0),
            ],
        )
    });
    defs.push(UploadDef {
        max_open_uploads: Some(1),
        ..def(
            "open-cap",
            D,
            X,
            "A drop that holds at most one upload: a second upload gets 503 full (H27); opening the first again is not refused.",
            vec![
                open(X).ok(200, state(X, &[], EXP0)).at(T0),
                open(T).fails(E::Full).at(T0),
                open(X).ok(200, state(X, &[], EXP0)).at(T0),
            ],
        )
    });
    defs.push(def(
        "open-query-and-method",
        D,
        X,
        "A query on the open is 400 malformed (H1); GET is 405 with Allow; a preflight is 204 and lists PUT (H15).",
        vec![
            req("POST", "/v1/uploads?x=1".into())
                .ct(CBOR)
                .body(Body::Hex(xh.clone()))
                .fails(E::Malformed)
                .at(T0),
            req("GET", "/v1/uploads".into())
                .fails(E::Method)
                .allow("POST, OPTIONS")
                .at(T0),
            Req {
                methods: Some("GET, POST, PUT"),
                ..req("OPTIONS", format!("/v1/uploads/{x}/1/0")).ok(204, Body::Empty)
            }
            .at(T0),
        ],
    ));

    // ---- upload-state encodings (H24, decision 67) ----
    let bitmap = |name, sizes: Vec<u64>, puts: Vec<(u64, u64, usize)>, description| {
        let header = header_with_sizes(&sizes);
        let id = EnvelopeId::from_header_bytes(&header).unwrap().to_base32();
        let mut steps = vec![
            open_bytes(header.clone())
                .ok(200, state_of(&sizes, &[], EXP0))
                .at(T0),
        ];
        let mut present = Vec::new();
        for (p, n, len) in puts {
            steps.push(
                put_at(&id, &p.to_string(), &n.to_string())
                    .body(Body::Fill(0x5a, len))
                    .at(T0),
            );
            present.push((p, n));
            steps.push(
                open_bytes(header.clone())
                    .ok(200, state_of(&sizes, &present, EXP0))
                    .at(T0),
            );
        }
        def(name, D, X, description, steps)
    };
    let c = CHUNK as u64;
    defs.push(bitmap(
        "state-8-chunks",
        vec![8 * c],
        vec![(1, 7, FULL), (1, 0, FULL)],
        "A part of 8 chunks has a 1-byte bitmap: h'00', then h'01' with chunk 7 (the low bit), then h'81' with chunk 0. The drop checks lengths only, so the chunks here are runs of one byte.",
    ));
    defs.push(bitmap(
        "state-9-chunks",
        vec![8 * c + 1],
        vec![(1, 8, 17)],
        "A part of 9 chunks has a 2-byte bitmap: h'0000', then h'0080' with chunk 8 (17 bytes: one padded byte and the tag), the high bit of the second byte.",
    ));
    defs.push(bitmap(
        "state-1024-chunks",
        vec![1_024 * c],
        vec![(1, 1_023, FULL)],
        "A part of 1,024 chunks has a 128-byte bitmap, all zero, then with its last byte h'01' once chunk 1,023 is stored.",
    ));
    defs.push(bitmap(
        "state-several-parts",
        vec![0, 32, 8 * c + 1],
        vec![(1, 0, 16), (3, 8, 17)],
        "Three parts: a zero-length part is one 16-byte chunk and has a 1-byte bitmap; the bitmaps are h'00', h'00', h'0000', then h'80', h'00', h'0080'.",
    ));
    defs.push(def(
        "state-partial",
        D,
        T,
        "xwing-three-chunk-part with chunks 0 and 2 of part 1 stored: h'a0'.",
        vec![
            open(T).ok(200, state(T, &[], EXP0)).at(T0),
            put(T, 1, 2).at(T0),
            put(T, 1, 0).at(T0),
            open(T).ok(200, state(T, &[(1, 0), (1, 2)], EXP0)).at(T0),
        ],
    ));

    // ---- chunks (H25) ----
    defs.push(def(
        "put-valid-and-repeat",
        D,
        X,
        "A chunk of the right length is stored (204), and the same bytes again are 204 too (decision 55); the state shows it.",
        vec![
            open(X).ok(200, state(X, &[], EXP0)).at(T0),
            put(X, 1, 0).at(T0),
            put(X, 1, 0).at(T0),
            open(X).ok(200, state(X, &[(1, 0)], EXP0)).at(T0),
        ],
    ));
    defs.push(def(
        "put-conflict",
        D,
        T,
        "Other bytes of the right length in a filled slot: 409 conflict, nothing changes, and the stored chunk is still the one fetched after commit.",
        vec![
            open(T).ok(200, state(T, &[], EXP0)).at(T0),
            put(T, 1, 0).at(T0),
            put_at(&t, "1", "0")
                .body(Body::Fill(0, FULL))
                .fails(E::Conflict)
                .at(T0),
            put(T, 1, 1).at(T0),
            put(T, 1, 2).at(T0),
            commit(T).at(T0),
            get_chunk(&t, "1", "0")
                .ok(200, Body::Chunk(1, 0))
                .at(T0),
        ],
    ));
    defs.push(def(
        "put-conflict-first",
        D,
        X,
        "A party that knows the id fills a slot before the sender (H23): the sender's own chunk gets 409 conflict.",
        vec![
            open(X).ok(200, state(X, &[], EXP0)).at(T0),
            put_at(&x, "1", "0").body(Body::Fill(7, 48)).at(T0),
            put(X, 1, 0).fails(E::Conflict).at(T0),
        ],
    ));
    defs.push(def(
        "put-length",
        D,
        X,
        "Step 4: 47 and 49 bytes for a 48-byte chunk are 422 layout; 1,048,593 bytes are 413 too-large, even for a slot of another length.",
        vec![
            open(X).ok(200, state(X, &[], EXP0)).at(T0),
            put_at(&x, "1", "0")
                .body(Body::Fill(1, 47))
                .fails(E::Layout)
                .at(T0),
            put_at(&x, "1", "0")
                .body(Body::Fill(1, 49))
                .fails(E::Layout)
                .at(T0),
            put_at(&x, "1", "0")
                .body(Body::Fill(1, FULL + 1))
                .fails(E::TooLarge)
                .at(T0),
            put_at(&x, "1", "0")
                .body(Body::Empty)
                .fails(E::Layout)
                .at(T0),
            open(X).ok(200, state(X, &[], EXP0)).at(T0),
        ],
    ));
    defs.push(def(
        "put-full-chunk-length",
        D,
        T,
        "Every chunk but a part's last is exactly 1,048,592 bytes: 1,048,591 is 422 layout, and the last chunk of 65,552 bytes takes no other length.",
        vec![
            open(T).ok(200, state(T, &[], EXP0)).at(T0),
            put_at(&t, "1", "1")
                .body(Body::Fill(1, FULL - 1))
                .fails(E::Layout)
                .at(T0),
            put_at(&t, "1", "2")
                .body(Body::Fill(1, FULL))
                .fails(E::Layout)
                .at(T0),
            put(T, 1, 1).at(T0),
            open(T).ok(200, state(T, &[(1, 1)], EXP0)).at(T0),
        ],
    ));
    let mut slots = vec![open(X).ok(200, state(X, &[], EXP0)).at(T0)];
    for (part, n, why) in [
        ("0", "0", "part 0"),
        ("2", "0", "a part past N"),
        ("1", "1", "an index past the part's chunks"),
        ("1", "18446744073709551615", "the largest index"),
        (
            "1",
            "18446744073709551616",
            "an index that overflows 64 bits",
        ),
        ("18446744073709551616", "0", "a part that overflows 64 bits"),
        ("01", "0", "a part with a leading zero"),
        ("1", "00", "an index of two zeros"),
        ("+1", "0", "a part with a sign"),
        ("1", "-0", "an index with a sign"),
        ("1", "0x0", "a hexadecimal index"),
    ] {
        let _ = why;
        slots.push(
            put_at(&x, part, n)
                .body(Body::Chunk(1, 0))
                .fails(E::NotFound)
                .at(T0),
        );
    }
    slots.push(
        put_at(&x.to_uppercase(), "1", "0")
            .body(Body::Chunk(1, 0))
            .fails(E::NotFound)
            .at(T0),
    );
    slots.push(
        put_at(&id_of(T), "1", "0")
            .body(Body::Chunk(1, 0))
            .fails(E::NotFound)
            .at(T0),
    );
    slots.push(
        put_at(&x, "2", "0")
            .body(Body::Fill(0, FULL + 1))
            .fails(E::NotFound)
            .at(T0),
    );
    slots.push(open(X).ok(200, state(X, &[], EXP0)).at(T0));
    defs.push(def(
        "put-slot",
        D,
        X,
        "Step 3: 404 not-found for part 0, a part past N, an index past the part, the largest and overflowing numbers, any non-canonical number (leading zero, sign, hexadecimal), an id in upper case, and an upload the drop does not hold; a slot that does not exist is 404 before a body over the cap is 413. Nothing is stored.",
        slots,
    ));
    defs.push(def(
        "put-media-type",
        D,
        X,
        "Step 2: a chunk without Content-Type, or with application/cbor, is 415 media-type, before the slot is checked (part 0 here).",
        vec![
            open(X).ok(200, state(X, &[], EXP0)).at(T0),
            put(X, 1, 0).ct(None).fails(E::MediaType).at(T0),
            put(X, 1, 0).ct(CBOR).fails(E::MediaType).at(T0),
            put_at(&x, "0", "0")
                .ct(Some("application/octet-stream; x=1"))
                .body(Body::Chunk(1, 0))
                .fails(E::MediaType)
                .at(T0),
        ],
    ));
    defs.push(def(
        "put-query-and-method",
        D,
        X,
        "A query on a chunk is 400 malformed; POST on a chunk path is 405 with Allow: PUT, OPTIONS.",
        vec![
            open(X).ok(200, state(X, &[], EXP0)).at(T0),
            req("PUT", format!("/v1/uploads/{x}/1/0?a"))
                .ct(OCTET)
                .body(Body::Chunk(1, 0))
                .fails(E::Malformed)
                .at(T0),
            req("POST", format!("/v1/uploads/{x}/1/0"))
                .ct(OCTET)
                .body(Body::Chunk(1, 0))
                .fails(E::Method)
                .allow("PUT, OPTIONS")
                .at(T0),
        ],
    ));

    // ---- lifetime (H27) ----
    defs.push(def(
        "expiry",
        D,
        X,
        "An upload opened at 10:00:42 expires at its hour + 3,600 + 86,400, 1796986800, not extended by sending (decision 59): a chunk one second before is stored; at that second the upload is gone (404 on chunk and commit), and opening again starts a new upload with no chunk, expiring 90,000 seconds after the start of the new hour.",
        vec![
            open(X).ok(200, state(X, &[], EXP0)).at(T0),
            open(X).ok(200, state(X, &[], EXP0)).at(H0 + 3_600),
            put(X, 1, 0).at(EXP0 - 1),
            open(X).ok(200, state(X, &[(1, 0)], EXP0)).at(EXP0 - 1),
            put(X, 1, 0).fails(E::NotFound).at(EXP0),
            commit(X).fails(E::NotFound).at(EXP0),
            open(X).ok(200, state(X, &[], EXP0 + 90_000)).at(EXP0),
        ],
    ));

    // ---- commit (H26) ----
    let mut valid = vec![open(X).ok(200, state(X, &[], EXP0)).at(T0)];
    valid.extend(put_all(X, T0));
    valid.extend([
        commit(X).at(T0),
        inbox(&[(X, H0)], T0).at(T0),
        get_whole(&x).ok(200, Body::Envelope).at(T0),
        get_head(&x).ok(200, Body::Hex(pieces(X).head())).at(T0),
        get_chunk(&x, "1", "0").ok(200, Body::Chunk(1, 0)).at(T0),
        commit(X).at(T0),
        open(X).ok(200, state(X, &all_x, EXP0)).at(T0),
        put(X, 1, 0).at(T0),
        inbox(&[(X, H0)], T0 + 60).at(T0 + 60),
    ]);
    defs.push(def(
        "commit-valid",
        D,
        X,
        "Open, send the one chunk, commit (204): the inbox lists the message with size 1,332, the compact envelope length (decision 58); the whole fetch, the head and the chunk are the bytes of the compact envelope. A commit sent again is 204 and stores nothing; opening again shows every chunk; the chunk sent again is 204.",
        valid,
    ));
    let mut tsteps = vec![open(T).ok(200, state(T, &[], EXP0)).at(T0)];
    tsteps.extend([
        put(T, 1, 2).at(T0),
        put(T, 1, 0).at(T0),
        put(T, 1, 2).at(T0),
        commit(T).fails(E::Incomplete).at(T0),
        open(T).ok(200, state(T, &[(1, 0), (1, 2)], EXP0)).at(T0),
        put(T, 1, 1).at(T0),
        commit(T).at(T0),
        inbox(&[(T, H0)], T0).at(T0),
        get_whole(&t).fails(E::TooLarge).at(T0),
        get_head(&t).ok(200, Body::Hex(pieces(T).head())).at(T0),
        get_chunk(&t, "1", "1").ok(200, Body::Chunk(1, 1)).at(T0),
        Req {
            range: Some("bytes=0-9"),
            ..get_chunk(&t, "1", "2").ok(200, Body::Chunk(1, 2))
        }
        .at(T0),
        get_chunk(&t, "1", "0").ok(200, Body::Chunk(1, 0)).at(T0),
        get_chunk(&t, "1", "3").fails(E::NotFound).at(T0),
        get_chunk(&t, "2", "0").fails(E::NotFound).at(T0),
        get_chunk(&t, "0", "0").fails(E::NotFound).at(T0),
        get_chunk(&t, "1", "01").fails(E::NotFound).at(T0),
    ]);
    defs.push(def(
        "commit-three-chunks",
        D,
        T,
        "xwing-three-chunk-part, chunks sent out of order and one twice: a commit before the middle chunk is 409 incomplete, then 204. The inbox size is 2,164,071; the whole fetch is 413 too-large, the message being over the compact cap of 262,144 (decision 61); the head and each chunk are served, Range ignored (decision 60); a part or index outside the message is 404.",
        tsteps,
    ));
    defs.push(def(
        "commit-incomplete",
        D,
        X,
        "Step 7: a commit with the one chunk missing is 409 incomplete; the commit after it is sent is 204.",
        vec![
            open(X).ok(200, state(X, &[], EXP0)).at(T0),
            commit(X).fails(E::Incomplete).at(T0),
            put(X, 1, 0).at(T0),
            commit(X).at(T0),
        ],
    ));
    let mut short_final = pieces(X).part0.clone();
    short_final[0].truncate(16);
    let two_small = vec![vec![1u8; 17], vec![2u8; 17]];
    let enc = |chunks: &[Vec<u8>]| nightside_carriers::http::encode_part_chunks(chunks).unwrap();
    defs.push(def(
        "commit-part0",
        D,
        X,
        "Steps 5 and 6: part 0 that is not part-chunks (an empty array, a byte after it, a map) is 400 malformed; a final chunk of 16 bytes, or a non-final chunk that is not 1,048,592 bytes, is 422 layout, before completeness is checked (no chunk is stored).",
        vec![
            open(X).ok(200, state(X, &[], EXP0)).at(T0),
            commit_at(&x)
                .body(Body::Hex(vec![0x80]))
                .fails(E::Malformed)
                .at(T0),
            commit_at(&x)
                .body(Body::Hex({
                    let mut b = pieces(X).part0_cbor();
                    b.push(0);
                    b
                }))
                .fails(E::Malformed)
                .at(T0),
            commit_at(&x)
                .body(Body::Hex(vec![0xa0]))
                .fails(E::Malformed)
                .at(T0),
            commit_at(&x)
                .body(Body::Hex(enc(&short_final)))
                .fails(E::Layout)
                .at(T0),
            commit_at(&x)
                .body(Body::Hex(enc(&two_small)))
                .fails(E::Layout)
                .at(T0),
            commit(X).fails(E::Incomplete).at(T0),
        ],
    ));
    defs.push(def(
        "commit-order",
        D,
        X,
        "Steps 2 to 4 in order: 415 media-type before 413, 413 too-large (part 0 over the compact cap) before 404, and 404 not-found for an upload the drop does not hold before the body is decoded; a query is 400; GET is 405.",
        vec![
            commit_at(&x)
                .ct(Some("text/plain"))
                .body(Body::Fill(0, 262_145))
                .fails(E::MediaType)
                .at(T0),
            commit_at(&x)
                .body(Body::Fill(0, 262_145))
                .fails(E::TooLarge)
                .at(T0),
            commit_at(&x)
                .body(Body::Hex(vec![0xff]))
                .fails(E::NotFound)
                .at(T0),
            commit_at("nope")
                .body(Body::Hex(pieces(X).part0_cbor()))
                .fails(E::NotFound)
                .at(T0),
            req("POST", format!("/v1/uploads/{x}/commit?x"))
                .ct(CBOR)
                .body(Body::Hex(pieces(X).part0_cbor()))
                .fails(E::Malformed)
                .at(T0),
            req("GET", format!("/v1/uploads/{x}/commit"))
                .fails(E::Method)
                .allow("POST, OPTIONS")
                .at(T0),
        ],
    ));
    let mut over = vec![open(X).ok(200, state(X, &[], EXP0)).at(T0)];
    over.extend([
        commit(X).fails(E::Incomplete).at(T0),
        put(X, 1, 0).at(T0),
        commit(X).fails(E::TooLarge).at(T0),
        post_message(X).fails(E::TooLarge).at(T0),
    ]);
    defs.push(def(
        "commit-over-message-cap",
        D_CAP,
        X,
        "Step 8 against drop-message-cap (compact 1,200, message 1,300): the exact compact envelope length, 1,332, is over the message cap, 413 too-large; 409 incomplete comes first. The same envelope posted whole is 413 too, over the compact cap.",
        over,
    ));
    let mut dup = vec![post_message(X).at(T0 - 3_600)];
    dup.push(open(X).ok(200, state(X, &[], EXP0)).at(T0));
    dup.extend(put_all(X, T0));
    dup.extend([
        commit(X).at(T0),
        inbox(&[(X, H0 - 3_600)], T0).at(T0),
        get_whole(&x).ok(200, Body::Envelope).at(T0),
    ]);
    defs.push(def(
        "commit-duplicate",
        D,
        X,
        "Step 10: a commit of a message the drop already holds, posted whole an hour before, stores nothing new and answers 204 (H6, decision 10): the inbox keeps the first commit hour.",
        dup,
    ));
    let mut acked = vec![open(C3).ok(200, state(C3, &[], EXP0)).at(T0)];
    acked.extend(put_all(C3, T0));
    acked.extend([
        commit(C3).at(T0),
        ack(&[C3]).at(T0),
        inbox(&[], T0).at(T0),
        commit(C3).fails(E::NotFound).at(T0),
        put(C3, 1, 0).fails(E::NotFound).at(T0),
        get_head(&c3).fails(E::NotFound).at(T0),
        open(C3).ok(200, state(C3, &[], EXP0)).at(T0),
    ]);
    defs.push(def(
        "ack-deletes-upload",
        D,
        C3,
        "An ack of a message that arrived as an upload (contact, which does not archive) deletes the message and its upload (H10, H27): a commit or a chunk is then 404, and opening the same header again starts an upload with no chunk (H29), its old chunks left to the sweep.",
        acked,
    ));
    let mut archived = vec![open(X).ok(200, state(X, &[], EXP0)).at(T0)];
    archived.extend(put_all(X, T0));
    archived.extend([
        commit(X).at(T0),
        ack(&[X]).at(T0),
        inbox(&[(X, H0)], T0).at(T0),
        commit(X).at(T0),
        open(X).ok(200, state(X, &all_x, EXP0)).at(T0),
    ]);
    defs.push(def(
        "ack-archive-keeps-upload",
        D,
        X,
        "An ack of a tip message, which archives on this descriptor, changes nothing (H11): the message stays listed and its upload stays as it was.",
        archived,
    ));

    // ---- reading (H28) ----
    let unknown = EnvelopeId([9; 32]).to_base32();
    defs.push(def(
        "read-auth-first",
        D,
        X,
        "Owner authentication comes first (H1): without it the head and a chunk of an unknown id are 401 auth, as of a message held; with it, an unknown id is 404, a query 400, and POST 405.",
        vec![
            post_message(X).at(T0),
            req("GET", format!("/v1/messages/{unknown}/head"))
                .fails(E::Auth)
                .at(T0),
            req("GET", format!("/v1/messages/{x}/head"))
                .fails(E::Auth)
                .at(T0),
            req("GET", format!("/v1/messages/{unknown}/1/0"))
                .fails(E::Auth)
                .at(T0),
            req("GET", format!("/v1/messages/{x}/1/99"))
                .fails(E::Auth)
                .at(T0),
            get_head(&unknown).fails(E::NotFound).at(T0),
            get_chunk(&unknown, "1", "0").fails(E::NotFound).at(T0),
            req("GET", format!("/v1/messages/{x}/head?x"))
                .signed()
                .fails(E::Malformed)
                .at(T0),
            req("POST", format!("/v1/messages/{x}/head"))
                .fails(E::Method)
                .allow("GET, OPTIONS")
                .at(T0),
        ],
    ));
    defs.push(def(
        "read-compact",
        D,
        X,
        "A message posted whole is read by head and chunk too (H28): the head is its header and part 0, the chunk its one chunk of part 1, the same bytes as when it arrives as an upload (commit-valid).",
        vec![
            post_message(X).at(T0),
            get_head(&x).ok(200, Body::Hex(pieces(X).head())).at(T0),
            get_chunk(&x, "1", "0").ok(200, Body::Chunk(1, 0)).at(T0),
            get_chunk(&x, "1", "1").fails(E::NotFound).at(T0),
            get_chunk(&x, "2", "0").fails(E::NotFound).at(T0),
            get_whole(&x).ok(200, Body::Envelope).at(T0),
        ],
    ));

    // ---- the same message both ways (decision 58) ----
    let reads = |extra: Vec<Step>| {
        let mut steps = extra;
        steps.extend([
            inbox(&[(T, H0)], T0).at(T0),
            get_whole(&t).ok(200, Body::Envelope).at(T0),
            get_head(&t).ok(200, Body::Hex(pieces(T).head())).at(T0),
        ]);
        for (p, n) in &all_t {
            steps.push(
                get_chunk(&t, &p.to_string(), &n.to_string())
                    .ok(200, Body::Chunk(*p, *n))
                    .at(T0),
            );
        }
        steps
    };
    let compact_steps = reads(vec![post_message(T).at(T0)]);
    let mut upload_steps = vec![open(T).ok(200, state(T, &[], EXP0)).at(T0)];
    upload_steps.extend(put_all(T, T0));
    upload_steps.push(commit(T).at(T0));
    let upload_steps = reads(upload_steps);
    defs.push(def(
        "same-message-compact",
        D_HUGE,
        T,
        "xwing-three-chunk-part posted whole to drop-huge (compact cap 4,194,304): its inbox entry, whole fetch, head and every chunk. same-message-upload must give the same answers byte for byte.",
        compact_steps,
    ));
    defs.push(def(
        "same-message-upload",
        D_HUGE,
        T,
        "xwing-three-chunk-part uploaded to drop-huge: the same inbox entry, whole fetch (the drop assembles the compact envelope, under the compact cap), head and chunks as same-message-compact.",
        upload_steps,
    ));

    // ---- uploads off (decision 51) ----
    let off_steps = |id: &str| {
        vec![
            open(X).fails(E::NotFound).at(T0),
            put_at(id, "1", "0")
                .body(Body::Chunk(1, 0))
                .fails(E::NotFound)
                .at(T0),
            commit_at(id)
                .body(Body::Hex(pieces(X).part0_cbor()))
                .fails(E::NotFound)
                .at(T0),
            req("OPTIONS", "/v1/uploads".into())
                .fails(E::NotFound)
                .at(T0),
            post_message(X).at(T0),
            get_head(id).ok(200, Body::Hex(pieces(X).head())).at(T0),
        ]
    };
    defs.push(def(
        "uploads-off-descriptor",
        D_OFF,
        X,
        "drop-no-uploads sets limits.message equal to limits.compact, so the drop takes no uploads: every upload path is 404 not-found, a preflight included (an unknown path); reading by head stays on.",
        off_steps(&x),
    ));
    defs.push(UploadDef {
        uploads: false,
        ..def(
            "uploads-off-option",
            D,
            X,
            "A drop whose operator turned uploads off (nightside-drop --no-uploads) answers as uploads-off-descriptor.",
            off_steps(&x),
        )
    });

    // ---- the sweep (H29) ----
    let mut swept = vec![open(C3).ok(200, state(C3, &[], EXP0)).at(T0)];
    swept.extend(put_all(C3, T0));
    swept.extend([
        sweep_at(T0, n_c3),
        commit(C3).at(T0),
        sweep_at(T0 + 3_600, n_c3),
        get_chunk(&c3, "1", "0")
            .ok(200, Body::Chunk(1, 0))
            .at(T0 + 3_600),
        ack(&[C3]).at(T0 + 3_600),
        sweep_at(T0 + 3_600, 0),
    ]);
    let mut abandoned = vec![open(X).ok(200, state(X, &[], EXP0)).at(T0)];
    abandoned.extend(put_all(X, T0));
    abandoned.extend([
        sweep_at(EXP0 - 1, 1),
        sweep_at(EXP0, 0),
        open(X).ok(200, state(X, &[], EXP0 + 90_000)).at(EXP0),
    ]);
    defs.push(def(
        "sweep-abandoned",
        D,
        X,
        "An upload never committed: its chunk stays until the upload expires, and the first sweep from that second removes it (H29); opening again starts empty.",
        abandoned,
    ));
    defs.push(def(
        "sweep-acked",
        D,
        C3,
        "The chunks of a committed upload stay while its message is held, after its upload is gone; once an ack deletes the message, the sweep removes them (H29).",
        swept,
    ));
    defs.sort_by_key(|d| d.name);
    defs
}

// ---- JSON ----

/// The signed `Authorization` of a request, at `now`, with entropy from
/// the scenario name and step number.
pub fn authorization(name: &str, step: usize, r: &Req, now: u64, message: Message) -> String {
    let target = r.target.strip_prefix("/v1").unwrap();
    let body = r.body.bytes(message);
    let parts = RequestParts {
        addr: ADDR,
        method: r.method,
        target,
        body: nightside_core::Sha256(sha256(&body)),
    };
    let entropy = Entropy::new(seed(&format!(
        "nightside http upload vector {name} step {step}"
    )));
    let auth = sign_owner_request(&owner().private, &parts, now, entropy).unwrap();
    owner_request::authorization_value(&auth).unwrap()
}

pub fn opt(s: Option<&str>) -> String {
    s.map_or_else(|| "null".into(), json_str)
}

/// The JSON file of one scenario.
pub fn upload_json(d: &UploadDef) -> String {
    let mut out = String::from("{\n");
    writeln!(out, "  \"name\": {},", json_str(d.name)).unwrap();
    writeln!(out, "  \"descriptor\": {},", json_str(d.descriptor)).unwrap();
    writeln!(out, "  \"message\": {},", d.message.json()).unwrap();
    writeln!(out, "  \"uploads\": {},", d.uploads).unwrap();
    writeln!(
        out,
        "  \"max_open_uploads\": {},",
        d.max_open_uploads
            .map_or_else(|| "null".into(), |n| n.to_string())
    )
    .unwrap();
    writeln!(
        out,
        "  \"quota\": {},",
        d.quota.map_or_else(|| "null".into(), |n| n.to_string())
    )
    .unwrap();
    writeln!(out, "  \"description\": {},", json_str(d.description)).unwrap();
    out.push_str("  \"steps\": [\n");
    for (i, step) in d.steps.iter().enumerate() {
        let line = match &step.kind {
            Kind::Sweep { chunks_left } => format!(
                "{{\"now\": {}, \"sweep\": true, \"chunks_left\": {chunks_left}}}",
                step.now
            ),
            Kind::Request(r) => {
                let auth = r
                    .owner
                    .then(|| authorization(d.name, i, r, step.now, d.message));
                format!(
                    "{{\"now\": {}, \"method\": {}, \"target\": {}, \"content_type\": {}, \"range\": {}, \"authorization\": {}, \"body\": {}, \"status\": {}, \"code\": {}, \"allow\": {}, \"methods\": {}, \"response\": {}}}",
                    step.now,
                    json_str(r.method),
                    json_str(&r.target),
                    opt(r.content_type),
                    opt(r.range),
                    opt(auth.as_deref()),
                    r.body.json(),
                    r.status,
                    opt(r.code.map(ErrorCode::name)),
                    opt(r.allow),
                    opt(r.methods),
                    r.response.json(),
                )
            }
        };
        writeln!(
            out,
            "    {line}{}",
            if i + 1 < d.steps.len() { "," } else { "" }
        )
        .unwrap();
    }
    out.push_str("  ]\n}\n");
    out
}

/// The `uploads` list of index.json, with its trailing comma: it is the
/// first list, so every existing line stays as it was.
pub fn index_list() -> String {
    let mut out = String::from("  \"uploads\": [\n");
    let defs = upload_defs();
    for (i, d) in defs.iter().enumerate() {
        writeln!(
            out,
            "    {{\"name\": {}, \"file\": {}, \"descriptor\": {}, \"description\": {}}}{}",
            json_str(d.name),
            json_str(&format!("uploads/{}.json", d.name)),
            json_str(d.descriptor),
            json_str(d.description),
            if i + 1 < defs.len() { "," } else { "" }
        )
        .unwrap();
    }
    out.push_str("  ],\n");
    out
}

/// Every file of the upload vectors.
pub fn files() -> Vec<(String, Vec<u8>)> {
    upload_defs()
        .iter()
        .map(|d| {
            (
                format!("uploads/{}.json", d.name),
                upload_json(d).into_bytes(),
            )
        })
        .collect()
}
