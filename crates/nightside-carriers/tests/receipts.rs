// SPDX-License-Identifier: Apache-2.0 OR MIT
//! Receipts and replies (spec/carriers/http.md H32 to H35) through the
//! handler and the in-memory store: every scenario of
//! test-vectors/v1/http/receipts/ step by step, and what the vectors
//! cannot show: the store after an ack (H34), the order of writes and what
//! a crash between two leaves, the work of a miss and of a hit, steps 6
//! and 8 of H33, hostile tokens, ids and bodies, and the client side.

#![cfg(all(feature = "drop", feature = "client", feature = "test-util"))]

use nightside_carriers::http::{
    ErrorCode, HttpDrop, MemoryStore, Request, Response, Step, Store, StoreOp, apply, decode_error,
    read_receipt, read_reply_post, receipt_request, reply_request,
};
use nightside_core::{
    Entropy, Envelope, EnvelopeId, ReceiptId, ReceiptState, ReceiptStatus, ReceiptToken,
    ReplyObject, base32,
};

#[path = "support/http.rs"]
mod support;

use support::read_v1;
use support::receipts::{self, EXP_CONTACT, R, ReceiptDef, inputs};
use support::uploads::{Body, H0, Kind, T0, pieces};

const D: &str = "http/descriptors/drop.cbor";
const CBOR: &str = "application/cbor";

/// A drop for a scenario, with its store.
struct Drop {
    drop: HttpDrop,
    store: MemoryStore,
    n: u8,
}

impl Drop {
    fn with(drop: HttpDrop, store: MemoryStore) -> Self {
        Self { drop, store, n: 0 }
    }

    fn new(descriptor: &str, receipts: bool, no_script: bool) -> Self {
        let mut drop = HttpDrop::new(read_v1(descriptor)).unwrap();
        drop.set_receipts(receipts);
        drop.set_no_script(no_script);
        Self::with(drop, MemoryStore::new())
    }

    fn of(def: &ReceiptDef) -> Self {
        Self::new(def.descriptor, def.receipts, def.no_script)
    }

    fn request_full(
        &mut self,
        method: &str,
        target: &str,
        content_type: Option<&str>,
        authorization: Option<&str>,
        body: &[u8],
        now: u64,
    ) -> Response {
        self.n = self.n.wrapping_add(1);
        let auth: Vec<&str> = authorization.into_iter().collect();
        let ct: Vec<&str> = content_type.into_iter().collect();
        let limit = self.drop.body_limit(method, target, None);
        // As a server does: a body over the limit is not read.
        let (body, length) = if body.len() as u64 > limit {
            (&[][..], Some(body.len() as u64))
        } else {
            (body, (!body.is_empty()).then_some(body.len() as u64))
        };
        self.drop.handle(
            &Request {
                method,
                target,
                authorization: &auth,
                content_type: &ct,
                content_length: length,
                body,
                via: None,
                now,
                random: [self.n; 16],
            },
            &mut self.store,
        )
    }

    fn post(&mut self, envelope: &[u8], now: u64) -> Response {
        self.request_full("POST", "/v1/messages", Some(CBOR), None, envelope, now)
    }

    fn get(&mut self, target: &str, now: u64) -> Response {
        self.request_full("GET", target, None, None, &[], now)
    }

    /// A request signed as the owner.
    fn signed(&mut self, method: &str, target: &str, body: &[u8], now: u64) -> Response {
        let auth = owner_auth(method, target, body, now);
        let ct = (!body.is_empty()).then_some(CBOR);
        self.request_full(method, target, ct, Some(&auth), body, now)
    }

    /// Every key, value and expiry the store holds.
    fn entries(&self) -> Vec<(Vec<u8>, Vec<u8>, u64)> {
        self.store
            .entries()
            .map(|(k, v, e)| (k.to_vec(), v.to_vec(), e))
            .collect()
    }

    fn keys_with(&self, prefix: &[u8]) -> usize {
        self.store
            .entries()
            .filter(|(k, _, _)| k.starts_with(prefix))
            .count()
    }
}

/// An owner `Authorization` value for a request, with entropy from its
/// parts.
fn owner_auth(method: &str, target: &str, body: &[u8], now: u64) -> String {
    let parts = nightside_core::RequestParts {
        addr: support::ADDR,
        method,
        target: target.strip_prefix("/v1").unwrap(),
        body: nightside_core::Sha256(support::sha256(body)),
    };
    let label = format!(
        "receipts test {method} {target} {} {now}",
        support::hex(&support::sha256(body))
    );
    let auth = nightside_core::sign_owner_request(
        &support::owner().private,
        &parts,
        now,
        Entropy::new(support::seed(&label)),
    )
    .unwrap();
    nightside_core::owner_request::authorization_value(&auth).unwrap()
}

fn id_of(envelope: &[u8]) -> [u8; 32] {
    EnvelopeId::from_header_bytes(Envelope::decode(envelope).unwrap().header_bytes())
        .unwrap()
        .0
}

fn ack_body(envelopes: &[&[u8]]) -> Vec<u8> {
    nightside_carriers::http::Ack(envelopes.iter().map(|e| id_of(e)).collect())
        .encode()
        .unwrap()
}

fn receipt_target() -> String {
    format!("/v1/receipts/{}", inputs().token)
}

fn reply_target() -> String {
    format!("/v1/replies/{}", inputs().id.to_base32())
}

fn state_of(response: &Response) -> Option<ReceiptState> {
    read_receipt(response.status, &response.body).unwrap()
}

/// Every scenario of the receipt vectors gives every listed answer.
#[test]
fn vectors() {
    let defs = receipts::receipt_defs();
    assert!(defs.len() >= 15);
    for def in &defs {
        let mut drop = Drop::of(def);
        for (i, step) in def.steps.iter().enumerate() {
            let at = format!("{} step {i}", def.name);
            let Kind::Request(r) = &step.kind else {
                panic!("{at}: not a request");
            };
            let body = r.body.bytes(def.message);
            let auth = r
                .owner
                .then(|| receipts::authorization(def.name, i, r, step.now, def.message));
            let response = drop.request_full(
                r.method,
                &r.target,
                r.content_type,
                auth.as_deref(),
                &body,
                step.now,
            );
            assert_eq!(response.status, r.status, "{at}");
            assert_eq!(response.code, r.code, "{at}");
            assert_eq!(response.header("Allow"), r.allow, "{at}");
            if let Some(methods) = r.methods {
                assert_eq!(
                    response.header("Access-Control-Allow-Methods"),
                    Some(methods),
                    "{at}"
                );
            }
            let want = r.response.bytes(def.message);
            assert!(response.body == want, "{at}: body differs");
            if let Some(code) = r.code {
                assert_eq!(decode_error(&response.body), Ok(code), "{at}");
            }
            let media = response.header("Content-Type");
            let page = r.target.ends_with("/paste") || r.target.ends_with("/file");
            match &r.response {
                Body::Empty => assert_eq!(media, None, "{at}"),
                _ if page => assert!(media.unwrap().starts_with("text/html"), "{at}"),
                _ => assert_eq!(media, Some(CBOR), "{at}"),
            }
            assert_eq!(response.header("Cache-Control"), Some("no-store"), "{at}");
            assert_eq!(response.header("Access-Control-Allow-Origin"), Some("*"));
        }
    }
}

/// H34: once an ack deletes a message, the store holds its receipt id,
/// the fact of the ack and the reply, and nothing that ties them to the
/// message: no envelope id in any key or value, in bytes, base32 or hex,
/// no commit hour, no header.
#[test]
fn store_after_ack_ties_no_receipt_to_a_message() {
    let i = inputs();
    let mut d = Drop::new(D, true, false);
    assert_eq!(d.post(&i.contact, T0).status, 204);
    assert_eq!(d.signed("POST", &reply_target(), &i.reply, T0).status, 204);
    let ack = ack_body(&[&i.contact]);
    assert_eq!(d.signed("POST", "/v1/inbox/ack", &ack, T0).status, 204);
    let state = state_of(&d.get(&receipt_target(), T0)).unwrap();
    assert_eq!(state.status, ReceiptStatus::Acknowledged);

    let envelope_id = id_of(&i.contact);
    let header = Envelope::decode(&i.contact)
        .unwrap()
        .header_bytes()
        .to_vec();
    let id_text = base32::encode(&envelope_id);
    let id_hex = support::hex(&envelope_id);
    let mut receipt_entries = 0;
    for (key, value, expiry) in d.entries() {
        for needle in [&envelope_id[..], id_text.as_bytes(), id_hex.as_bytes()] {
            assert!(!contains(&key, needle), "{key:?} holds the envelope id");
            assert!(!contains(&value, needle), "a value holds the envelope id");
        }
        assert!(!contains(&value, &header), "a value holds the header");
        assert!(
            !contains(&value, &H0.to_be_bytes()),
            "a value holds the hour"
        );
        match &key[..2] {
            b"t/" | b"a/" | b"p/" => {
                receipt_entries += 1;
                assert_eq!(&key[2..], i.id.as_bytes());
                assert_eq!(expiry, EXP_CONTACT);
                match &key[..2] {
                    b"t/" => assert_eq!(value, EXP_CONTACT.to_be_bytes()),
                    b"a/" => assert!(value.is_empty()),
                    _ => assert_eq!(value, i.reply),
                }
            }
            // The replay cache: hashes of signed requests, nothing else.
            b"r/" => assert!(value.is_empty()),
            other => panic!("unexpected entry {other:?}"),
        }
    }
    assert_eq!(receipt_entries, 3);
    // At the message's expiry all three go with it.
    d.store.sweep(EXP_CONTACT);
    assert_eq!(
        d.keys_with(b"t/") + d.keys_with(b"a/") + d.keys_with(b"p/"),
        0
    );
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && haystack.windows(needle.len()).any(|w| w == needle)
}

/// Runs one request against the drop, performing only the first `ops`
/// store operations: a crash after the `ops`-th write. Returns the kinds
/// of the operations performed.
fn crash_after(d: &mut Drop, request: &Request<'_>, ops: usize) -> Vec<&'static str> {
    let mut step = d.drop.start(request);
    let mut done = Vec::new();
    while let Step::Store(op, pending) = step {
        if done.len() == ops {
            return done;
        }
        done.push(match &op {
            StoreOp::Put { key, .. } => match &key[..2] {
                b"m/" => "put m/",
                b"t/" => "put t/",
                b"i/" => "put i/",
                b"a/" => "put a/",
                b"r/" => "put r/",
                _ => "put",
            },
            StoreOp::Get { .. } => "get",
            StoreOp::Delete { key } => match &key[..2] {
                b"i/" => "delete i/",
                b"m/" => "delete m/",
                _ => "delete",
            },
            StoreOp::HasRoom { .. } => "room",
            StoreOp::List { .. } => "list",
        });
        step = pending.resume(apply(&mut d.store, &op, request.now));
    }
    done
}

fn post_request(envelope: &[u8], now: u64) -> Request<'_> {
    Request {
        method: "POST",
        target: "/v1/messages",
        authorization: &[],
        content_type: &[CBOR],
        content_length: Some(envelope.len() as u64),
        body: envelope,
        via: None,
        now,
        random: [0; 16],
    }
}

fn listed(d: &mut Drop, now: u64) -> usize {
    let r = d.signed("GET", "/v1/inbox", &[], now);
    nightside_carriers::http::Inbox::decode(&r.body)
        .unwrap()
        .entries
        .len()
}

/// The order of the writes of a commit with a receipt is message, receipt,
/// index (H34), and of an ack receipt mark before the index delete. What a
/// crash between two writes leaves, and how the sender's or the owner's
/// repeat completes it.
#[test]
fn write_order_and_crashes() {
    let c = inputs().contact.clone();
    // The full order of a commit.
    let mut d = Drop::new(D, true, false);
    assert_eq!(
        crash_after(&mut d, &post_request(&c, T0), usize::MAX),
        ["room", "put m/", "put t/", "put i/"]
    );

    // A crash after the message entry: not listed, no receipt. The
    // sender had no answer and repeats; the repeat files both.
    let mut d = Drop::new(D, true, false);
    crash_after(&mut d, &post_request(&c, T0), 2);
    assert_eq!((d.keys_with(b"t/"), listed(&mut d, T0)), (0, 0));
    assert_eq!(d.get(&receipt_target(), T0).status, 404);
    assert_eq!(
        crash_after(&mut d, &post_request(&c, T0 + 1), usize::MAX),
        ["room", "put m/", "get", "put t/", "put i/"]
    );
    assert_eq!(listed(&mut d, T0 + 1), 1);
    assert_eq!(
        state_of(&d.get(&receipt_target(), T0 + 1)).unwrap().status,
        ReceiptStatus::Held
    );

    // A crash after the receipt entry: held, not listed yet; the repeat
    // lists it and files nothing new.
    let mut d = Drop::new(D, true, false);
    crash_after(&mut d, &post_request(&c, T0), 3);
    assert_eq!(listed(&mut d, T0), 0);
    assert_eq!(
        state_of(&d.get(&receipt_target(), T0)).unwrap().status,
        ReceiptStatus::Held
    );
    assert_eq!(d.post(&c, T0 + 1).status, 204);
    assert_eq!(listed(&mut d, T0 + 1), 1);
    assert_eq!(d.keys_with(b"t/"), 1);

    // The ack: get the message, get the receipt, put a/, then deletes.
    let mut d = Drop::new(D, true, false);
    assert_eq!(d.post(&c, T0).status, 204);
    let ack = ack_body(&[&c]);
    let auth = owner_auth("POST", "/v1/inbox/ack", &ack, T0);
    let auths = [auth.as_str()];
    let request = Request {
        method: "POST",
        target: "/v1/inbox/ack",
        authorization: &auths,
        content_type: &[CBOR],
        content_length: Some(ack.len() as u64),
        body: &ack,
        via: None,
        now: T0,
        random: [0; 16],
    };
    // A crash after the a/ put: acknowledged, still listed.
    assert_eq!(
        crash_after(&mut d, &request, 4),
        ["put r/", "get", "get", "put a/"]
    );
    assert_eq!(listed(&mut d, T0), 1);
    let state = state_of(&d.get(&receipt_target(), T0)).unwrap();
    assert_eq!(state.status, ReceiptStatus::Acknowledged);
    // The owner, who had no answer, acks again: the rest is done.
    assert_eq!(d.signed("POST", "/v1/inbox/ack", &ack, T0 + 1).status, 204);
    assert_eq!(listed(&mut d, T0 + 1), 0);
    assert_eq!(d.keys_with(b"a/"), 1);
}

/// A drop with receipts off files nothing at commit or ack, and a message
/// whose receipt is not 32 bytes files nothing either.
#[test]
fn nothing_filed_when_off_or_short() {
    let i = inputs();
    let mut d = Drop::new(D, false, false);
    assert_eq!(d.post(&i.contact, T0).status, 204);
    let ack = ack_body(&[&i.contact]);
    assert_eq!(d.signed("POST", "/v1/inbox/ack", &ack, T0).status, 204);
    assert_eq!(d.keys_with(b"t/") + d.keys_with(b"a/"), 0);

    let mut d = Drop::new(D, true, false);
    assert_eq!(d.post(&i.short, T0).status, 204);
    let ack = ack_body(&[&i.short]);
    assert_eq!(d.signed("POST", "/v1/inbox/ack", &ack, T0).status, 204);
    assert_eq!(d.keys_with(b"t/") + d.keys_with(b"a/"), 0);
    // A 0.3-style message (no receipt) is unchanged by receipts on.
    let x = read_v1("sealed/xwing-one-recipient.cbor");
    assert_eq!(d.post(&x, T0).status, 204);
    assert_eq!(d.keys_with(b"t/"), 0);
}

/// `GET {addr}/receipts/{token}` does the same store work on a hit, an
/// unknown token and a token that does not decode: three gets, in the same
/// order of prefixes.
#[test]
fn misses_cost_what_hits_cost() {
    let mut d = Drop::new(D, true, false);
    assert_eq!(d.post(&pieces(R).envelope, T0).status, 204);
    let token = inputs().token.clone();
    let ops = |d: &mut Drop, target: &str| -> Vec<Vec<u8>> {
        let request = Request {
            method: "GET",
            target,
            authorization: &[],
            content_type: &[],
            content_length: None,
            body: &[],
            via: None,
            now: T0,
            random: [0; 16],
        };
        let mut step = d.drop.start(&request);
        let mut prefixes = Vec::new();
        while let Step::Store(op, pending) = step {
            let StoreOp::Get { key } = &op else {
                panic!("not a get");
            };
            prefixes.push(key[..2].to_vec());
            step = pending.resume(apply(&mut d.store, &op, T0));
        }
        prefixes
    };
    let hit = ops(&mut d, &format!("/v1/receipts/{token}"));
    assert_eq!(hit, [b"t/".to_vec(), b"a/".to_vec(), b"p/".to_vec()]);
    for miss in [
        "klhr3mus5vzgccwocxknidoeyu24vuirbzgxl4ledl6yqublvf5a".to_string(),
        token.to_ascii_uppercase(),
        "x".into(),
        "é".repeat(26),
        "%00".repeat(17),
    ] {
        assert_eq!(ops(&mut d, &format!("/v1/receipts/{miss}")), hit, "{miss}");
    }
}

/// The 404 of a miss is the same bytes as for any unknown path.
#[test]
fn miss_answers_are_identical() {
    let mut d = Drop::new(D, true, false);
    assert_eq!(d.post(&pieces(R).envelope, T0).status, 204);
    let answers: Vec<(u16, Vec<u8>)> = [
        "/v1/receipts/klhr3mus5vzgccwocxknidoeyu24vuirbzgxl4ledl6yqublvf5a",
        "/v1/receipts/x",
        "/v1/receipts/%20",
        "/v1/nothing-here",
    ]
    .iter()
    .map(|t| {
        let r = d.get(t, T0);
        (r.status, r.body)
    })
    .collect();
    assert!(answers.iter().all(|a| *a == answers[0]));
    assert_eq!(answers[0].0, 404);
}

/// Hostile tokens, receipt ids and bodies: no panic, no 500.
#[test]
fn hostile_inputs() {
    let mut d = Drop::new(D, true, false);
    assert_eq!(d.post(&pieces(R).envelope, T0).status, 204);
    let long = "a".repeat(500);
    let segments = [
        "",
        "a",
        "=",
        "\u{0}",
        "\u{ffff}",
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa=",
        "77777777777777777777777777777777777777777777777777777",
        "7777777777777777777777777777777777777777777777777777",
        long.as_str(),
        "..",
        "%2F",
    ];
    for s in segments {
        let target = format!("/v1/receipts/{s}");
        let status = d.get(&target, T0).status;
        assert!([404, 414].contains(&status), "{s:?}: {status}");
        let target = format!("/v1/replies/{s}");
        let status = d.signed("POST", &target, b"\xa0", T0).status;
        assert!([401, 404, 414].contains(&status), "{s:?}: {status}");
    }
    // Bodies that break every rule of a reply, signed, for the filed
    // receipt: never a 500 or 2xx.
    let reply = inputs().reply.clone();
    let mut bodies: Vec<Vec<u8>> = vec![
        vec![],
        vec![0x80],
        vec![0x82, 0x80, 0xa0],
        vec![0x9f, 0xff],
        vec![0xff; 64],
        reply[..10].to_vec(),
    ];
    for n in [0, 1, 7, 100, 1_000, reply.len() - 1] {
        let mut b = reply.clone();
        b[n] ^= 0x40;
        bodies.push(b);
    }
    for (n, body) in bodies.iter().enumerate() {
        let r = d.signed("POST", &reply_target(), body, T0 + n as u64);
        assert!(
            (400..500).contains(&r.status),
            "body {n}: status {}",
            r.status
        );
    }
    // The filed receipt still has no reply.
    assert_eq!(state_of(&d.get(&receipt_target(), T0)).unwrap().reply, None);
}

/// A descriptor like drop.cbor with a compact cap of 1,400: it takes the
/// receipt's message as an upload (header 1,230 bytes, part 0 1,312), and
/// the `mlkem1024-p384` reply envelope of 1,867 bytes is over the cap.
fn small_drop(quota: Option<u64>) -> Drop {
    let owner = support::owner();
    let mut unsigned = support::unsigned_descriptor("drop", owner.public.clone());
    unsigned.limits.compact = 1_400;
    let descriptor = unsigned
        .sign(
            &owner.private,
            Entropy::new(support::seed("receipts test small")),
        )
        .unwrap()
        .encode()
        .unwrap();
    let store = quota.map_or_else(MemoryStore::new, MemoryStore::with_quota);
    Drop::with(HttpDrop::new(descriptor).unwrap(), store)
}

/// Uploads R to `d` at T0.
fn upload_r(d: &mut Drop) {
    let p = pieces(R);
    let id = p.id().to_base32();
    let r = d.request_full("POST", "/v1/uploads", Some(CBOR), None, &p.header, T0);
    assert_eq!(r.status, 200);
    for (part, n) in p.slots() {
        let target = format!("/v1/uploads/{id}/{part}/{n}");
        let r = d.request_full(
            "PUT",
            &target,
            Some("application/octet-stream"),
            None,
            p.chunk(part, n),
            T0,
        );
        assert_eq!(r.status, 204);
    }
    let target = format!("/v1/uploads/{id}/commit");
    let r = d.request_full("POST", &target, Some(CBOR), None, &p.part0_cbor(), T0);
    assert_eq!(r.status, 204);
}

/// H33 step 6: a reply's envelope is at most the compact cap, even when
/// the body is under `C + 8,192`.
#[test]
fn reply_envelope_over_the_compact_cap() {
    let i = inputs();
    let mut d = small_drop(None);
    upload_r(&mut d);
    assert_eq!(
        state_of(&d.get(&receipt_target(), T0)).unwrap().status,
        ReceiptStatus::Held
    );
    let reply = ReplyObject::decode(&i.other).unwrap();
    assert_eq!(reply.envelope.len(), 1_867);
    assert!(i.other.len() <= 1_400 + 8_192);
    let r = d.signed("POST", &reply_target(), &i.other, T0);
    assert_eq!((r.status, r.code), (413, Some(ErrorCode::TooLarge)));
    // The xwing reply, 1,323 bytes, fits.
    assert_eq!(d.signed("POST", &reply_target(), &i.reply, T0).status, 204);
}

/// H33 step 8: no room, 503 `full` with `Retry-After`, after every other
/// check; and the quota counts the receipt entry.
#[test]
fn reply_without_room() {
    let i = inputs();
    let mut d = Drop::new(D, true, false);
    assert_eq!(d.post(&i.contact, T0).status, 204);
    let held: u64 = d.entries().iter().map(|(_, v, _)| v.len() as u64).sum();
    // The receipt entry's 8 bytes are counted.
    assert_eq!(d.keys_with(b"t/"), 1);
    let mut full = Drop::with(d.drop.clone(), MemoryStore::with_quota(held + 100));
    for (k, v, e) in d.entries() {
        full.store.put(&k, &v, e, T0).unwrap();
    }
    let r = full.signed("POST", &reply_target(), &i.reply, T0);
    assert_eq!((r.status, r.code), (503, Some(ErrorCode::Full)));
    assert_eq!(r.header("Retry-After"), Some("3600"));
    // A body that fails an earlier step gets that step's answer instead.
    let r = full.signed("POST", &reply_target(), &i.foreign, T0);
    assert_eq!(r.code, Some(ErrorCode::Malformed));
}

/// The client side: the requests are what the drop takes, and the readers
/// read its answers.
#[test]
fn client_pieces() {
    let i = inputs();
    let token = ReceiptToken::from_base32(&i.token).unwrap();
    let request = receipt_request(support::ADDR, &token);
    assert_eq!(request.method, "GET");
    assert_eq!(
        request.url,
        format!("{}/receipts/{}", support::ADDR, i.token)
    );
    assert!(request.headers.is_empty() && request.body.is_empty());

    let mut d = Drop::new(D, true, false);
    let target = request
        .url
        .strip_prefix("https://drop.example.com")
        .unwrap();
    let r = d.get(target, T0);
    assert_eq!(read_receipt(r.status, &r.body), Ok(None));
    assert_eq!(d.post(&i.contact, T0).status, 204);
    let r = d.get(target, T0);
    assert_eq!(
        read_receipt(r.status, &r.body),
        Ok(Some(ReceiptState {
            status: ReceiptStatus::Held,
            reply: None
        }))
    );

    // A reply built and signed by the client is taken, and read back.
    let reply = ReplyObject::decode(&i.reply).unwrap();
    let post = reply_request(
        &support::owner().private,
        support::ADDR,
        &i.id,
        &reply,
        T0,
        Entropy::new([9; 32]),
    )
    .unwrap();
    assert_eq!(post.method, "POST");
    assert_eq!(
        post.url,
        format!("{}/replies/{}", support::ADDR, i.id.to_base32())
    );
    assert_eq!(post.body, i.reply);
    let target = post.url.strip_prefix("https://drop.example.com").unwrap();
    let auth = post
        .headers
        .iter()
        .find(|(n, _)| n == "Authorization")
        .map(|(_, v)| v.clone())
        .unwrap();
    let r = d.request_full("POST", target, Some(CBOR), Some(&auth), &post.body, T0);
    assert_eq!(read_reply_post(r.status, &r.body), Ok(()));
    let r = d.get(&receipt_target(), T0);
    let state = read_receipt(r.status, &r.body).unwrap().unwrap();
    assert_eq!(state.reply, Some(reply.clone()));
    // The sender checks the owner before opening (S19).
    let descriptor = nightside_core::Descriptor::decode(&read_v1(D)).unwrap();
    nightside_core::verify_reply(&descriptor.owner, &i.id, &reply).unwrap();

    // Other answers are errors with their code; a body that does not
    // decode is malformed.
    let conflict = d.signed("POST", &reply_target(), &i.other, T0 + 1);
    assert_eq!(
        read_reply_post(conflict.status, &conflict.body),
        Err(nightside_carriers::http::ClientError::Status {
            status: 409,
            code: Some(ErrorCode::Conflict)
        })
    );
    assert!(matches!(
        read_receipt(200, b"\xa0"),
        Err(nightside_carriers::http::ClientError::Malformed(_))
    ));
    assert!(matches!(
        read_receipt(
            400,
            &nightside_carriers::http::encode_error(ErrorCode::Malformed)
        ),
        Err(nightside_carriers::http::ClientError::Status {
            status: 400,
            code: Some(ErrorCode::Malformed)
        })
    ));
    assert_eq!(ReceiptId::from_base32(&i.id.to_base32()), Ok(i.id));
}

/// A receipt filed through an upload's commit is filed after the message
/// entry and before the index entry, as for a compact commit.
#[test]
fn upload_commit_files_before_the_index() {
    let mut d = Drop::new(D, true, false);
    let p = pieces(R);
    let id = p.id().to_base32();
    assert_eq!(
        d.request_full("POST", "/v1/uploads", Some(CBOR), None, &p.header, T0)
            .status,
        200
    );
    for (part, n) in p.slots() {
        let target = format!("/v1/uploads/{id}/{part}/{n}");
        let chunk = p.chunk(part, n);
        d.request_full(
            "PUT",
            &target,
            Some("application/octet-stream"),
            None,
            chunk,
            T0,
        );
    }
    let body = p.part0_cbor();
    let target = format!("/v1/uploads/{id}/commit");
    let request = Request {
        method: "POST",
        target: &target,
        authorization: &[],
        content_type: &[CBOR],
        content_length: Some(body.len() as u64),
        body: &body,
        via: None,
        now: T0,
        random: [0; 16],
    };
    let ops = crash_after(&mut d, &request, usize::MAX);
    let tail = &ops[ops.len() - 3..];
    assert_eq!(tail, ["put m/", "put t/", "put i/"]);
}
