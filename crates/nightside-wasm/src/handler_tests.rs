// SPDX-License-Identifier: Apache-2.0 OR MIT
//! Native tests of the drop handler's layouts and its table of waiting
//! requests, against the HTTP carrier vectors.

use alloc::string::String;
use alloc::vec::Vec;
use std::path::PathBuf;

use nightside_carriers::http::{MemoryStore, PutOutcome, StoreOp, StoreReply, apply};

use crate::error::{Code, Error};
use crate::handler::{
    Handler, OP_DELETE, OP_GET, OP_HAS_ROOM, OP_LIST, OP_PUT, REPLY_FAILED, STEP_COMMITTED,
    STEP_DONE, STEP_STORE,
};
use crate::layout::{ABSENT, Reader, Writer};

pub(crate) fn read(path: &str) -> Vec<u8> {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../test-vectors/v1");
    std::fs::read(root.join(path)).unwrap()
}

fn text(path: &str) -> String {
    String::from_utf8(read(path)).unwrap()
}

/// The string value of `"key": "value"` in a vector JSON. Not a JSON
/// parser.
pub(crate) fn json_str(text: &str, key: &str) -> String {
    let needle = format!("\"{key}\": \"");
    let start = text.find(&needle).unwrap() + needle.len();
    let len = text[start..].find('"').unwrap();
    text[start..start + len].into()
}

/// The number value of `"key": 123`.
fn json_u64(text: &str, key: &str) -> u64 {
    let needle = format!("\"{key}\": ");
    let start = text.find(&needle).unwrap() + needle.len();
    let digits: String = text[start..]
        .chars()
        .take_while(char::is_ascii_digit)
        .collect();
    digits.parse().unwrap()
}

/// The first string of `"authorization": ["..."]`.
fn json_auth(text: &str) -> String {
    let needle = "\"authorization\": [\"";
    let start = text.find(needle).unwrap() + needle.len();
    let len = text[start..].find('"').unwrap();
    text[start..start + len].into()
}

pub(crate) struct Req<'a> {
    pub(crate) method: &'a str,
    pub(crate) target: &'a str,
    pub(crate) authorization: Vec<String>,
    pub(crate) content_type: Option<&'a str>,
    pub(crate) body: &'a [u8],
    pub(crate) now: u64,
}

impl<'a> Req<'a> {
    pub(crate) fn get(target: &'a str, now: u64) -> Self {
        Self {
            method: "GET",
            target,
            authorization: Vec::new(),
            content_type: None,
            body: &[],
            now,
        }
    }

    fn layout(&self) -> Vec<u8> {
        let mut w = Writer::default();
        w.text(self.method).unwrap();
        w.text(self.target).unwrap();
        w.len(self.authorization.len()).unwrap();
        for a in &self.authorization {
            w.text(a).unwrap();
        }
        match self.content_type {
            Some(ct) => {
                w.u32(1);
                w.text(ct).unwrap();
            }
            None => w.u32(0),
        }
        w.bytes(&(self.body.len() as u64).to_le_bytes()).unwrap();
        w.bytes(self.body).unwrap();
        w.u32(ABSENT);
        w.u64(self.now);
        w.bytes(&[7; 16]).unwrap();
        w.finish()
    }
}

/// A step, read back.
enum Out {
    Done(u16, Vec<(String, String)>, Vec<u8>),
    Store(u32, StoreOp),
}

fn parse_step(step: &[u8]) -> Out {
    let mut r = Reader::new(step);
    match r.u32().unwrap() {
        STEP_DONE => {
            let status = u16::try_from(r.u32().unwrap()).unwrap();
            let n = r.u32().unwrap();
            let headers = (0..n)
                .map(|_| (r.text().unwrap().into(), r.text().unwrap().into()))
                .collect();
            let body = r.bytes().unwrap().to_vec();
            r.finish().unwrap();
            Out::Done(status, headers, body)
        }
        STEP_STORE => {
            let handle = r.u32().unwrap();
            let op = match r.u32().unwrap() {
                OP_PUT => StoreOp::Put {
                    key: r.bytes().unwrap().to_vec(),
                    value: r.bytes().unwrap().to_vec(),
                    expiry: r.u64().unwrap(),
                },
                OP_GET => StoreOp::Get {
                    key: r.bytes().unwrap().to_vec(),
                },
                OP_LIST => StoreOp::List {
                    prefix: r.bytes().unwrap().to_vec(),
                    start: r.bytes().unwrap().to_vec(),
                    limit: r.u32().unwrap() as usize,
                },
                OP_DELETE => StoreOp::Delete {
                    key: r.bytes().unwrap().to_vec(),
                },
                OP_HAS_ROOM => StoreOp::HasRoom {
                    bytes: r.u64().unwrap(),
                },
                other => panic!("unknown op {other}"),
            };
            r.finish().unwrap();
            Out::Store(handle, op)
        }
        other => panic!("unknown step {other}"),
    }
}

fn reply_layout(handle: u32, reply: &StoreReply) -> Vec<u8> {
    let mut w = Writer::default();
    w.u32(handle);
    match reply {
        StoreReply::Put(outcome) => {
            w.u32(OP_PUT);
            w.u32(u32::from(*outcome == PutOutcome::Existed));
        }
        StoreReply::Get(value) => {
            w.u32(OP_GET);
            w.opt_bytes(value.as_deref()).unwrap();
        }
        StoreReply::List(keys) => {
            w.u32(OP_LIST);
            w.len(keys.len()).unwrap();
            for k in keys {
                w.bytes(k).unwrap();
            }
        }
        StoreReply::Delete => w.u32(OP_DELETE),
        StoreReply::HasRoom(room) => {
            w.u32(OP_HAS_ROOM);
            w.u32(u32::from(*room));
        }
        StoreReply::Failed => w.u32(REPLY_FAILED),
    }
    w.finish()
}

/// Drives one request to its response against a synchronous store.
pub(crate) fn drive(h: &mut Handler, req: &Req<'_>, store: &mut MemoryStore) -> (u16, Vec<u8>) {
    let mut step = h.start(&req.layout()).unwrap();
    loop {
        match parse_step(&step) {
            Out::Done(status, _, body) => return (status, body),
            Out::Store(handle, op) => {
                let reply = apply(store, &op, req.now);
                step = h.resume(&reply_layout(handle, &reply)).unwrap();
            }
        }
    }
}

fn minimal() -> Handler {
    Handler::new(&read("signed/minimal.cbor"), Some(3_600)).unwrap()
}

/// The valid `inbox` owner request vector, and its clock.
fn inbox_request() -> (String, String, u64) {
    let json = text("http/requests/inbox.json");
    (
        json_str(&json, "target"),
        json_auth(&json),
        json_u64(&json, "now"),
    )
}

#[test]
fn refuses_to_start_as_a_drop_must() {
    let refused = Handler::new(&read("http/descriptors/drop-offers-secret.cbor"), Some(1));
    assert!(
        matches!(&refused, Err(Error::Rule(Code::DescriptorInvalid, t)) if t.contains("secret")),
        "{:?}",
        refused.err()
    );
    let mut tampered = read("signed/minimal.cbor");
    let last = tampered.len() - 1;
    tampered[last] ^= 1;
    assert!(Handler::new(&tampered, Some(1)).is_err());
    assert!(Handler::new(b"not a descriptor", Some(1)).is_err());
    assert!(Handler::new(&read("http/descriptors/drop.cbor"), Some(1)).is_ok());
}

#[test]
fn descriptor_and_body_limits() {
    let mut h = minimal();
    let mut store = MemoryStore::new();
    let (status, body) = drive(
        &mut h,
        &Req::get("/.well-known/nightside", 1_796_637_642),
        &mut store,
    );
    assert_eq!(status, 200);
    assert_eq!(body, read("signed/minimal.cbor"));
    let step = h
        .start(&Req::get("/.well-known/nightside", 1_796_637_642).layout())
        .unwrap();
    let Out::Done(_, headers, _) = parse_step(&step) else {
        panic!("the descriptor needs no store");
    };
    let header = |name: &str| {
        headers
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, v)| v.as_str())
    };
    assert_eq!(header("Cache-Control"), Some("public, max-age=300"));
    assert_eq!(header("Date"), Some("Mon, 07 Dec 2026 10:00:42 GMT"));
    assert_eq!(h.body_limit("POST", "/v1/messages", None), 262_144);
    assert_eq!(h.body_limit("POST", "/v1/inbox/ack", None), 16_384);
    assert_eq!(h.body_limit("GET", "/v1/inbox", None), 0);
    assert_eq!(h.pending(), 0);
}

#[test]
fn a_valid_owner_request_lists_and_its_replay_gets_401() {
    let mut h = minimal();
    let mut store = MemoryStore::new();
    let (target, auth, now) = inbox_request();
    let mut req = Req::get(&target, now);
    req.authorization = alloc::vec![auth];
    let (status, body) = drive(&mut h, &req, &mut store);
    assert_eq!(status, 200);
    // The empty inbox of H8 at this hour.
    assert_eq!(body, read("http/examples/inbox-empty.cbor"));
    let (status, body) = drive(&mut h, &req, &mut store);
    assert_eq!((status, body), (401, read("http/examples/error-auth.cbor")));
    assert_eq!(h.pending(), 0);
}

#[test]
fn two_interleaved_requests_keep_their_own_state() {
    let mut h = minimal();
    let mut store = MemoryStore::new();
    let envelope = read("sealed/xwing-one-recipient.cbor");
    let (target, auth, now) = inbox_request();

    // A: a send, waiting for hasRoom.
    let send = Req {
        method: "POST",
        target: "/v1/messages",
        authorization: Vec::new(),
        content_type: Some("application/cbor"),
        body: &envelope,
        now,
    };
    let Out::Store(a, op_a) = parse_step(&h.start(&send.layout()).unwrap()) else {
        panic!("send asks the store first");
    };
    assert!(matches!(op_a, StoreOp::HasRoom { .. }));

    // B: an owner listing, waiting for its replay cache put.
    let mut inbox = Req::get(&target, now);
    inbox.authorization = alloc::vec![auth];
    let Out::Store(b, op_b) = parse_step(&h.start(&inbox.layout()).unwrap()) else {
        panic!("inbox asks the store first");
    };
    assert!(matches!(op_b, StoreOp::Put { .. }));
    assert_ne!(a, b);
    assert_eq!(h.pending(), 2);

    // B goes first, to its end.
    let mut step = h
        .resume(&reply_layout(b, &apply(&mut store, &op_b, now)))
        .unwrap();
    let inbox_body = loop {
        match parse_step(&step) {
            Out::Done(status, _, body) => {
                assert_eq!(status, 200);
                break body;
            }
            Out::Store(handle, op) => {
                assert_ne!(handle, a, "B never gets A's handle");
                step = h
                    .resume(&reply_layout(handle, &apply(&mut store, &op, now)))
                    .unwrap();
            }
        }
    };
    assert_eq!(inbox_body, read("http/examples/inbox-empty.cbor"));
    assert_eq!(h.pending(), 1);

    // A's handle still holds A: replying to it commits the envelope.
    let mut step = h
        .resume(&reply_layout(a, &apply(&mut store, &op_a, now)))
        .unwrap();
    loop {
        match parse_step(&step) {
            Out::Done(status, _, body) => {
                assert_eq!((status, body.len()), (204, 0));
                break;
            }
            Out::Store(handle, op) => {
                step = h
                    .resume(&reply_layout(handle, &apply(&mut store, &op, now)))
                    .unwrap();
            }
        }
    }
    assert_eq!(h.pending(), 0);
    let prefixes: Vec<&[u8]> = store.entries().map(|(k, _, _)| &k[..2]).collect();
    assert_eq!(prefixes, [b"i/", b"m/", b"r/"]);

    // A finished handle cannot be resumed again.
    let stale = h.resume(&reply_layout(a, &StoreReply::HasRoom(true)));
    assert!(matches!(stale, Err(Error::Rule(Code::Internal, _))));
}

#[test]
fn a_failed_store_answers_500_and_abort_forgets() {
    let mut h = minimal();
    let envelope = read("sealed/xwing-one-recipient.cbor");
    let send = Req {
        method: "POST",
        target: "/v1/messages",
        authorization: Vec::new(),
        content_type: Some("application/cbor"),
        body: &envelope,
        now: 1_796_637_642,
    };
    let Out::Store(a, _) = parse_step(&h.start(&send.layout()).unwrap()) else {
        panic!("store first");
    };
    let done = h.resume(&reply_layout(a, &StoreReply::Failed)).unwrap();
    assert!(matches!(parse_step(&done), Out::Done(500, _, ref b) if b.is_empty()));
    let Out::Store(b, _) = parse_step(&h.start(&send.layout()).unwrap()) else {
        panic!("store first");
    };
    assert_eq!(h.pending(), 1);
    h.abort(b);
    h.abort(b);
    assert_eq!(h.pending(), 0);
    // A malformed reply ends the request too.
    let Out::Store(c, _) = parse_step(&h.start(&send.layout()).unwrap()) else {
        panic!("store first");
    };
    let mut bad = Writer::default();
    bad.u32(c);
    bad.u32(99);
    assert_eq!(h.resume(&bad.finish()), Err(Error::Layout));
    assert_eq!(h.pending(), 0);
    assert_eq!(h.start(&[1, 2]), Err(Error::Layout));
}

/// The no-script paths through the layouts: the raw multipart body and
/// `Content-Type` go in, the vector's page comes out, and the options
/// refuse what the handler refuses.
#[test]
fn no_script_paths() {
    let mut h = Handler::new(&read("http/descriptors/drop.cbor"), None).unwrap();
    let mut store = MemoryStore::new();
    let now = 1_796_637_642;
    // Off by default.
    let (status, _) = drive(&mut h, &Req::get("/v1/paste", now), &mut store);
    assert_eq!(status, 404);
    h.configure(true, None, None).unwrap();
    let (status, body) = drive(&mut h, &Req::get("/v1/paste", now), &mut store);
    assert_eq!(
        (status, body),
        (200, read("http/noscript/pages/paste.html"))
    );
    for (target, file) in [
        ("/v1/paste", "paste-h18-example"),
        ("/v1/file", "file-h18-example"),
    ] {
        let body = read(&format!("http/noscript/requests/{file}.bin"));
        let req = Req {
            method: "POST",
            target,
            authorization: Vec::new(),
            content_type: Some("multipart/form-data; boundary=nightsideexample7d3f"),
            body: &body,
            now,
        };
        let (status, page) = drive(&mut h, &req, &mut store);
        assert_eq!((status, page), (200, read("http/noscript/pages/sent.html")));
    }
    assert_eq!(h.body_limit("POST", "/v1/paste", None), 365_572);
    // The options.
    assert_eq!(
        h.configure(true, Some("https://drop.example.com/v1"), None)
            .unwrap_err()
            .code(),
        Code::AddressRefused
    );
    h.configure(true, Some("http://exampleabcxyz.onion/v1"), None)
        .unwrap();
    assert_eq!(
        h.configure(true, None, Some((b"script".to_vec(), b"wasm".to_vec())))
            .unwrap_err()
            .code(),
        Code::DescriptorInvalid
    );
}

/// The upload API through the layouts (spec/carriers/http.md H24 to H26),
/// the random generation carried in the request, and a sweep driven
/// through the same table of waiting handles (H29).
#[test]
fn uploads_and_sweep() {
    use crate::handler::STEP_SWEPT;
    use nightside_core::{Envelope, EnvelopeId};

    let envelope = read("sealed/xwing-one-recipient.cbor");
    let decoded = Envelope::decode(&envelope).unwrap();
    let header = decoded.header_bytes().to_vec();
    let chunk = decoded.parts()[1][0].to_vec();
    let id = EnvelopeId::from_header_bytes(&header).unwrap().to_base32();
    let now = 1_796_896_842;
    let mut h = Handler::new(&read("http/descriptors/drop.cbor"), Some(3_600)).unwrap();
    assert!(h.takes_uploads());
    let mut store = MemoryStore::new();
    let open = Req {
        method: "POST",
        content_type: Some("application/cbor"),
        body: &header,
        ..Req::get("/v1/uploads", now)
    };
    assert_eq!(
        drive(&mut h, &open, &mut store),
        (200, unhex("a201814100021a6b1bd7b0"))
    );
    let target = format!("/v1/uploads/{id}/1/0");
    let put = Req {
        method: "PUT",
        content_type: Some("application/octet-stream"),
        body: &chunk,
        ..Req::get(&target, now)
    };
    assert_eq!(drive(&mut h, &put, &mut store).0, 204);
    assert_eq!(
        drive(&mut h, &open, &mut store),
        (200, unhex("a201814180021a6b1bd7b0"))
    );
    // A request without its 16 random bytes is a layout error.
    let mut short = open_layout_without_random(&open);
    assert!(h.start(&short).is_err());
    short.extend_from_slice(&[16, 0, 0, 0]);
    short.extend_from_slice(&[1; 15]);
    assert!(h.start(&short).is_err());

    // The upload expires; a sweep then deletes its chunk, in steps.
    let later = now + 90_000;
    store.sweep(later);
    let mut step = h.sweep(&[]).unwrap();
    let removed = loop {
        let mut r = Reader::new(&step);
        match r.u32().unwrap() {
            STEP_SWEPT => break r.u64().unwrap(),
            _ => match parse_step(&step) {
                Out::Store(handle, op) => {
                    assert!(h.sweep_position(handle).is_some());
                    let reply = apply(&mut store, &op, later);
                    step = h.resume(&reply_layout(handle, &reply)).unwrap();
                }
                Out::Done(..) => panic!("a sweep has no response"),
            },
        }
    };
    assert_eq!(removed, 1);
    assert_eq!(h.pending(), 0);
    assert!(store.entries().next().is_none());

    // Off: every upload path is 404.
    h.configure_uploads(false, None);
    assert!(!h.takes_uploads());
    assert_eq!(drive(&mut h, &open, &mut store).0, 404);
    let off = Handler::new(&read("http/descriptors/drop-no-uploads.cbor"), None).unwrap();
    assert!(!off.takes_uploads());
}

/// Receipts through the drop build: a message with a receipt is filed
/// and its receipt is held; `configure_receipts(false)` makes the receipt
/// path 404 (spec/carriers/http.md H32, decision 68).
#[test]
fn receipts_on_and_off() {
    let envelope = read("reply/xwing/message.cbor");
    let now = 1_796_896_842;
    let mut h = Handler::new(&read("http/descriptors/drop.cbor"), None).unwrap();
    let mut store = MemoryStore::new();
    let post = Req {
        method: "POST",
        content_type: Some("application/cbor"),
        body: &envelope,
        ..Req::get("/v1/messages", now)
    };
    assert_eq!(drive(&mut h, &post, &mut store).0, 204);
    // The token of the phrase of reply/xwing/vector.json.
    let token = "/v1/receipts/7rtwbypt6ef3n54rboklfmdvoetmvkldghjvtjkisn6oxctanhha";
    let get = Req::get(token, now);
    assert_eq!(drive(&mut h, &get, &mut store), (200, unhex("a10101")));
    let filed = store
        .entries()
        .filter(|(k, _, _)| k.starts_with(b"t/"))
        .count();
    assert_eq!(filed, 1);
    h.configure_receipts(false);
    assert_eq!(drive(&mut h, &get, &mut store).0, 404);
    assert_eq!(h.pending(), 0);
}

/// The request layout of `req` without the trailing random bytes.
/// Drives one commit to its `committed` step: the status and the code.
fn drive_commit(
    h: &mut Handler,
    now: u64,
    cap: u64,
    envelope: &[u8],
    store: &mut MemoryStore,
) -> (u32, Option<String>) {
    let mut step = h.commit(now, cap, envelope).unwrap();
    loop {
        if step[..4] == STEP_COMMITTED.to_le_bytes() {
            let mut r = Reader::new(&step);
            r.u32().unwrap();
            let status = r.u32().unwrap();
            let code = Some(r.text().unwrap())
                .filter(|c| !c.is_empty())
                .map(String::from);
            r.finish().unwrap();
            return (status, code);
        }
        let Out::Store(handle, op) = parse_step(&step) else {
            panic!("a commit ends with a committed step, not a response");
        };
        let reply = apply(store, &op, now);
        step = h.resume(&reply_layout(handle, &reply)).unwrap();
    }
}

#[test]
fn commit_takes_an_envelope_from_another_carrier() {
    let mut h = minimal();
    let mut store = MemoryStore::new();
    let now = 1_796_637_642;
    let envelope = read("sealed/xwing-one-recipient.cbor");
    let len = envelope.len() as u64;
    assert_eq!(
        drive_commit(&mut h, now, len, &envelope, &mut store),
        (204, None)
    );
    // Held already: taken again.
    assert_eq!(
        drive_commit(&mut h, now, len, &envelope, &mut store),
        (204, None)
    );
    assert_eq!(
        drive_commit(&mut h, now, len - 1, &envelope, &mut store),
        (413, Some("too-large".into()))
    );
    let bad = read("http/envelopes/trailing-byte.cbor");
    assert_eq!(
        drive_commit(&mut h, now, 4_096, &bad, &mut store),
        (400, Some("malformed".into()))
    );
    assert_eq!(h.pending(), 0);
}

fn open_layout_without_random(req: &Req<'_>) -> Vec<u8> {
    let mut full = req.layout();
    full.truncate(full.len() - 20);
    full
}

fn unhex(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
        .collect()
}
