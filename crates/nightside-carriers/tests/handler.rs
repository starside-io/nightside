// SPDX-License-Identifier: Apache-2.0 OR MIT
//! The request handler with the in-memory store, driven by the client
//! request builders and checked with the client response readers.

#![cfg(all(feature = "drop", feature = "client", feature = "test-util"))]

use std::collections::BTreeSet;

use nightside_carriers::http::{
    self, ClientRequest, Cursor, ErrorCode, HttpDrop, MemoryStore, PutOutcome, Request, Response,
    Step, Store, StoreError, StoreOp, StoreReply, decode_error,
};
use nightside_core::{Entropy, Envelope, EnvelopeId, OwnerKeyPair, ProfileId, ProfileRules};

#[path = "support/http.rs"]
mod support;

use support::{ADDR, NOW, ONION, read_v1};

const HOUR: u64 = 3_600;

/// The hour of NOW, and a time 10 seconds into it.
const H: u64 = NOW - NOW % HOUR;

struct Fixture {
    drop: HttpDrop,
    owner: OwnerKeyPair,
    store: MemoryStore,
    entropy: u64,
}

impl Fixture {
    fn new() -> Self {
        let owner = support::owner();
        let drop = HttpDrop::new(support::descriptor_bytes("drop", &owner)).unwrap();
        Self {
            drop,
            owner,
            store: MemoryStore::new(),
            entropy: 0,
        }
    }

    /// A drop with the `drop` descriptor minus its one archive rule (on
    /// tip), so that an ack deletes every message.
    fn without_archive() -> Self {
        let owner = support::owner();
        let mut unsigned = support::unsigned_descriptor("drop", owner.public.clone());
        unsigned
            .profiles
            .insert(ProfileId::Tip, ProfileRules::default());
        let descriptor = unsigned
            .sign(&owner.private, Entropy::new([0x7a; 32]))
            .unwrap()
            .encode()
            .unwrap();
        Self {
            drop: HttpDrop::new(descriptor).unwrap(),
            owner,
            store: MemoryStore::new(),
            entropy: 0,
        }
    }

    fn entropy(&mut self) -> Entropy {
        self.entropy += 1;
        let mut bytes = [0u8; 32];
        bytes[..8].copy_from_slice(&self.entropy.to_be_bytes());
        Entropy::new(bytes)
    }

    /// Sends a client request through the handler at `now`.
    fn call(&mut self, request: &ClientRequest, now: u64) -> Response {
        let target = request
            .url
            .strip_prefix("https://drop.example.com")
            .or_else(|| request.url.strip_prefix("http://exampleabcxyz.onion"))
            .unwrap();
        let auth: Vec<&str> = header_values(request, "Authorization");
        let content_type: Vec<&str> = header_values(request, "Content-Type");
        let request = Request {
            method: &request.method,
            target,
            authorization: &auth,
            content_type: &content_type,
            content_length: Some(request.body.len() as u64),
            body: &request.body,
            via: None,
            now,
            random: [0; 16],
        };
        let response = self.drop.handle(&request, &mut self.store);
        check_fixed_headers(&response);
        response
    }

    fn send(&mut self, envelope: &[u8], now: u64) -> Response {
        self.call(&http::send_request(ADDR, envelope), now)
    }

    fn inbox(&mut self, cursor: Option<&[u8]>, now: u64) -> http::Inbox {
        let e = self.entropy();
        let request = http::inbox_request(&self.owner.private, ADDR, cursor, now, e).unwrap();
        let response = self.call(&request, now);
        http::read_inbox(response.status, &response.body).unwrap()
    }

    fn fetch(&mut self, id: &EnvelopeId, now: u64) -> Response {
        let e = self.entropy();
        let request = http::fetch_request(&self.owner.private, ADDR, id, now, e).unwrap();
        self.call(&request, now)
    }

    fn ack(&mut self, ids: &[EnvelopeId], now: u64) -> Response {
        let e = self.entropy();
        let request = http::ack_request(&self.owner.private, ADDR, ids, now, e).unwrap();
        self.call(&request, now)
    }

    /// Lists from `cursor` until a page without `more`, and returns every
    /// id seen and the last `next`.
    fn list_all(&mut self, mut cursor: Option<Vec<u8>>, now: u64) -> (Vec<[u8; 32]>, Vec<u8>) {
        let mut ids = Vec::new();
        loop {
            let page = self.inbox(cursor.as_deref(), now);
            assert!(page.entries.len() <= 256);
            ids.extend(page.entries.iter().map(|e| e.id));
            cursor = Some(page.next.clone());
            if !page.more {
                return (ids, page.next);
            }
        }
    }
}

fn header_values<'a>(request: &'a ClientRequest, name: &str) -> Vec<&'a str> {
    request
        .headers
        .iter()
        .filter(|(n, _)| n.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.as_str())
        .collect()
}

/// H15: every response carries these, and never a cookie or a server
/// version.
fn check_fixed_headers(response: &Response) {
    assert!(response.header("Date").is_some_and(|d| d.ends_with(" GMT")));
    assert_eq!(response.header("Access-Control-Allow-Origin"), Some("*"));
    assert_eq!(
        response.header("Access-Control-Expose-Headers"),
        Some("Date, Retry-After")
    );
    assert_eq!(response.header("X-Content-Type-Options"), Some("nosniff"));
    assert!(response.header("Cache-Control").is_some());
    assert!(response.header("Set-Cookie").is_none());
    assert!(response.header("Server").is_none());
    assert!(
        response
            .header("Access-Control-Allow-Credentials")
            .is_none()
    );
    if !response.body.is_empty() {
        assert_eq!(response.header("Content-Type"), Some("application/cbor"));
    }
}

fn code(response: &Response) -> Option<ErrorCode> {
    decode_error(&response.body).ok()
}

fn id_of(envelope: &[u8]) -> EnvelopeId {
    EnvelopeId::from_header_bytes(Envelope::decode(envelope).unwrap().header_bytes()).unwrap()
}

/// sealed/xwing-one-recipient with receipt `n`: a different header, so a
/// different id, that passes every H6 check.
fn numbered(n: u32) -> Vec<u8> {
    let base = read_v1("sealed/xwing-one-recipient.cbor");
    let (mut header, parts) = Envelope::decode(&base).unwrap().into_parts();
    header.receipt = Some(n.to_be_bytes().to_vec());
    Envelope::new(header, parts).unwrap().encode().unwrap()
}

fn raw(fixture: &mut Fixture, method: &str, target: &str, body: &[u8], now: u64) -> Response {
    let request = Request {
        method,
        target,
        authorization: &[],
        content_type: &["application/cbor"],
        content_length: None,
        body,
        via: None,
        now,
        random: [0; 16],
    };
    let response = fixture.drop.handle(&request, &mut fixture.store);
    check_fixed_headers(&response);
    response
}

#[test]
fn send_list_fetch_ack() {
    // Both messages are tip, which the drop descriptor archives; this
    // test is about an ack that deletes.
    let mut f = Fixture::without_archive();
    let xwing = read_v1("sealed/xwing-one-recipient.cbor");
    let mlkem = read_v1("sealed/mlkem1024-p384-one-recipient.cbor");
    let now = H + 10;
    let r = f.send(&mlkem, now - HOUR);
    assert_eq!((r.status, r.body.len()), (204, 0));
    assert_eq!(r.header("Cache-Control"), Some("no-store"));
    http::read_send(r.status, &r.body).unwrap();
    assert_eq!(f.send(&xwing, now).status, 204);

    // The listing of the H8 example: oldest first, hour times, sizes.
    let page = f.inbox(None, now);
    assert!(!page.more);
    let ids: Vec<[u8; 32]> = page.entries.iter().map(|e| e.id).collect();
    assert_eq!(ids, [id_of(&mlkem).0, id_of(&xwing).0]);
    assert_eq!(page.entries[0].time, H - HOUR);
    assert_eq!(page.entries[1].time, H);
    assert_eq!(page.entries[0].size, 1_876);
    assert_eq!(page.entries[1].size, 1_332);
    assert_eq!(page.next, H.to_be_bytes());

    // Fetch returns the exact bytes; the client checks the id.
    let r = f.fetch(&id_of(&xwing), now);
    assert_eq!(r.status, 200);
    assert_eq!(r.body, xwing);
    http::read_fetch(r.status, &r.body, &id_of(&xwing)).unwrap();
    assert_eq!(
        http::read_fetch(r.status, &r.body, &id_of(&mlkem)),
        Err(http::ClientError::IdMismatch)
    );

    // Ack deletes both (tip does not archive); the store is left with
    // replay cache entries only.
    let r = f.ack(&[id_of(&xwing), id_of(&mlkem)], now);
    http::read_ack(r.status, &r.body).unwrap();
    assert!(f.inbox(None, now).entries.is_empty());
    assert_eq!(f.fetch(&id_of(&xwing), now).status, 404);
    assert!(
        f.store
            .entries()
            .all(|(k, v, _)| k.starts_with(b"r/") && v.is_empty())
    );
    // Ack is idempotent, and unknown ids are ignored.
    assert_eq!(f.ack(&[id_of(&xwing)], now).status, 204);
    // After an ack the drop keeps no record: the same envelope commits
    // again as new.
    assert_eq!(f.send(&xwing, now).status, 204);
    assert_eq!(f.inbox(None, now).entries.len(), 1);
}

#[test]
fn descriptor_endpoint() {
    let mut f = Fixture::new();
    let bytes = f.drop.descriptor_bytes().to_vec();
    let r = raw(&mut f, "GET", "/.well-known/nightside", &[], NOW);
    assert_eq!(r.status, 200);
    assert_eq!(r.body, bytes);
    assert_eq!(r.header("Cache-Control"), Some("public, max-age=300"));
    let pin = f.drop.descriptor().fingerprint().unwrap();
    http::read_descriptor(r.status, &r.body, Some(&pin)).unwrap();
    let head = raw(&mut f, "HEAD", "/.well-known/nightside", &[], NOW);
    assert_eq!((head.status, head.body.len()), (200, 0));
    assert_eq!(
        code(&raw(&mut f, "GET", "/.well-known/nightside?x=1", &[], NOW)),
        Some(ErrorCode::Malformed)
    );
    assert_eq!(
        code(&raw(&mut f, "GET", "/.well-known/nightside", b"x", NOW)),
        Some(ErrorCode::Malformed)
    );
    let r = raw(&mut f, "POST", "/.well-known/nightside", &[], NOW);
    assert_eq!((r.status, code(&r)), (405, Some(ErrorCode::Method)));
    assert_eq!(r.header("Allow"), Some("GET, HEAD, OPTIONS"));
    // The client builds the origin-rooted URL.
    assert_eq!(
        http::descriptor_request(ONION).unwrap().url,
        "http://exampleabcxyz.onion/.well-known/nightside"
    );
}

#[test]
fn duplicate_post_is_the_same_and_keeps_expiry() {
    let mut f = Fixture::new();
    let xwing = read_v1("sealed/xwing-one-recipient.cbor");
    let first = f.send(&xwing, H + 10);
    let before: Vec<(Vec<u8>, Vec<u8>, u64)> = f
        .store
        .entries()
        .map(|(k, v, e)| (k.to_vec(), v.to_vec(), e))
        .collect();
    // Two hours later: same status, same (empty) body, nothing changed.
    let again = f.send(&xwing, H + 2 * HOUR + 10);
    assert_eq!(again.status, first.status);
    assert_eq!(again.body, first.body);
    let after: Vec<(Vec<u8>, Vec<u8>, u64)> = f
        .store
        .entries()
        .map(|(k, v, e)| (k.to_vec(), v.to_vec(), e))
        .collect();
    assert_eq!(before, after);
    assert_eq!(after[0].2, H + HOUR + 7_776_000);
    // A full drop answers a repeat and a new message alike.
    let mut full = Fixture::new();
    full.store = MemoryStore::with_quota(0);
    assert_eq!(code(&full.send(&xwing, NOW)), Some(ErrorCode::Full));
    let mut f2 = Fixture::new();
    f2.send(&xwing, NOW);
    f2.store = {
        let mut s = MemoryStore::with_quota(1);
        for (k, v, e) in f2.store.entries() {
            s.put(k, v, e, NOW).unwrap();
        }
        s
    };
    let r = f2.send(&xwing, NOW);
    assert_eq!((r.status, code(&r)), (503, Some(ErrorCode::Full)));
    assert_eq!(r.header("Retry-After"), Some("3600"));
}

#[test]
fn unauthenticated_owner_calls_get_401() {
    let mut f = Fixture::new();
    let xwing = read_v1("sealed/xwing-one-recipient.cbor");
    f.send(&xwing, NOW);
    let held = id_of(&xwing).to_base32();
    let never = EnvelopeId([7; 32]).to_base32();
    let get = |target: String| (String::from("GET"), target);
    let calls = [
        get(format!("/v1/messages/{held}")),
        get(format!("/v1/messages/{never}")),
        get("/v1/messages/NOT-AN-ID".into()),
        get("/v1/inbox".into()),
        get("/v1/inbox?after=!!".into()),
        get("/v1/inbox?bogus=1".into()),
        ("POST".into(), "/v1/inbox/ack".into()),
    ];
    let before: Vec<Vec<u8>> = f.store.entries().map(|(k, _, _)| k.to_vec()).collect();
    for (method, target) in calls {
        let body = if method == "POST" {
            support::unhex(support::ACK_HEX)
        } else {
            Vec::new()
        };
        let r = raw(&mut f, &method, &target, &body, NOW);
        assert_eq!(
            (r.status, code(&r)),
            (401, Some(ErrorCode::Auth)),
            "{target}"
        );
        assert_eq!(r.header("WWW-Authenticate"), Some("Nightside"));
        assert_eq!(r.body, [0xa1, 0x01, 0x09]);
    }
    // Nothing was stored or deleted.
    let after: Vec<Vec<u8>> = f.store.entries().map(|(k, _, _)| k.to_vec()).collect();
    assert_eq!(before, after);
    // Authenticated: the unknown id is 404, a malformed one too.
    let e = f.entropy();
    let request =
        http::fetch_request(&f.owner.private, ADDR, &EnvelopeId([7; 32]), NOW, e).unwrap();
    assert_eq!(code(&f.call(&request, NOW)), Some(ErrorCode::NotFound));
}

#[test]
fn replayed_owner_request_gets_401() {
    let mut f = Fixture::new();
    let e = f.entropy();
    let request = http::inbox_request(&f.owner.private, ADDR, None, NOW, e).unwrap();
    assert_eq!(f.call(&request, NOW).status, 200);
    let r = f.call(&request, NOW + 1);
    assert_eq!((r.status, code(&r)), (401, Some(ErrorCode::Auth)));
    // The replay entry expires at time + 301.
    let replay: Vec<u64> = f
        .store
        .entries()
        .filter(|(k, _, _)| k.starts_with(b"r/"))
        .map(|(_, _, e)| e)
        .collect();
    assert_eq!(replay, [NOW + 301]);
    // Also through the onion address, which is another addr of the same
    // drop: the same signed bytes are still a replay.
    let mut onion = request.clone();
    onion.url = onion
        .url
        .replace("https://drop.example.com", "http://exampleabcxyz.onion");
    assert_eq!(f.call(&onion, NOW + 2).status, 401);
}

#[test]
fn expiry_hides_at_the_exact_second() {
    let mut f = Fixture::new();
    // contact has ttl 86,400 in the drop descriptor.
    let contact = read_v1("sealed/xwing-three-recipients.cbor");
    let id = id_of(&contact);
    assert_eq!(f.send(&contact, H + 59).status, 204);
    let expiry = H + HOUR + 86_400;
    let page = f.inbox(None, expiry - 1);
    assert_eq!(page.entries.len(), 1);
    assert_eq!(f.fetch(&id, expiry - 1).status, 200);
    assert!(f.inbox(None, expiry).entries.is_empty());
    assert_eq!(code(&f.fetch(&id, expiry)), Some(ErrorCode::NotFound));
    // Once expired, the same envelope commits again as new.
    assert_eq!(f.send(&contact, expiry).status, 204);
    assert_eq!(f.inbox(None, expiry).entries.len(), 1);
}

#[test]
fn archive_profile_keeps_message_after_ack() {
    let mut f = Fixture::new();
    // tip has archive: true in the drop descriptor.
    let tip = read_v1("sealed/xwing-one-recipient.cbor");
    let file = read_v1("sealed/mlkem1024-p384-three-recipients.cbor");
    f.send(&tip, NOW);
    f.send(&file, NOW);
    assert_eq!(f.ack(&[id_of(&tip), id_of(&file)], NOW).status, 204);
    let page = f.inbox(None, NOW);
    assert_eq!(page.entries.len(), 1);
    assert_eq!(page.entries[0].id, id_of(&tip).0);
    assert_eq!(f.fetch(&id_of(&tip), NOW).status, 200);
    // It still expires: tip's default ttl is 7,776,000.
    let expiry = H + HOUR + 7_776_000;
    assert!(f.inbox(None, expiry).entries.is_empty());
}

#[test]
fn paging_never_skips() {
    let mut f = Fixture::new();
    let mut committed = BTreeSet::new();
    let mut commit = |f: &mut Fixture, n: u32, now: u64| {
        let envelope = numbered(n);
        assert_eq!(f.send(&envelope, now).status, 204);
        committed.insert(id_of(&envelope).0);
    };
    // 40 in the previous hour, 300 in the current one.
    for n in 0..40 {
        commit(&mut f, n, H - HOUR + 5);
    }
    for n in 40..340 {
        commit(&mut f, n, H + 5);
    }
    let now = H + 100;
    let first = f.inbox(None, now);
    assert!(first.more);
    assert_eq!(first.entries.len(), 256);
    let mut seen: BTreeSet<[u8; 32]> = first.entries.iter().map(|e| e.id).collect();
    // Commits during paging, in the current hour: whatever their ids,
    // they must turn up.
    for n in 340..360 {
        commit(&mut f, n, now);
    }
    let (ids, next) = f.list_all(Some(first.next.clone()), now);
    seen.extend(ids);
    // More commits in the current hour, then the hour rolls over and more
    // land in the new one. Polling from `next` finds everything, in
    // finite pages: the full page that ended in the open hour left a
    // cursor that comes back to its start.
    assert_eq!(Cursor::decode(&next), Some(Cursor::Hour(H)));
    for n in 360..380 {
        commit(&mut f, n, now + 10);
    }
    for n in 380..400 {
        commit(&mut f, n, H + HOUR + 5);
    }
    let (ids, next) = f.list_all(Some(next), H + HOUR + 10);
    seen.extend(ids);
    assert_eq!(seen, committed);
    // Once the old hour is closed, polling makes progress: the next poll
    // returns only the current hour, from its start.
    assert_eq!(Cursor::decode(&next), Some(Cursor::Hour(H + HOUR)));
    let (ids, _) = f.list_all(Some(next), H + HOUR + 20);
    assert_eq!(ids.len(), 20);
}

#[test]
fn cors_preflight() {
    let mut f = Fixture::new();
    let id = EnvelopeId([1; 32]).to_base32();
    for target in [
        "/.well-known/nightside".to_string(),
        "/v1/messages".into(),
        "/v1/inbox".into(),
        "/v1/inbox?after=aaaaaadlcz2za".into(),
        format!("/v1/messages/{id}"),
        "/v1/inbox/ack".into(),
    ] {
        let r = raw(&mut f, "OPTIONS", &target, &[], NOW);
        assert_eq!((r.status, r.body.len()), (204, 0), "{target}");
        assert_eq!(
            r.header("Access-Control-Allow-Methods"),
            Some("GET, POST, PUT")
        );
        assert_eq!(
            r.header("Access-Control-Allow-Headers"),
            Some("Authorization, Content-Type")
        );
        assert_eq!(r.header("Access-Control-Max-Age"), Some("7200"));
        assert_eq!(r.header("Cache-Control"), Some("no-store"));
    }
    assert_eq!(raw(&mut f, "OPTIONS", "/v1/nothing", &[], NOW).status, 404);
    assert_eq!(
        code(&raw(&mut f, "OPTIONS", "/v1/inbox", b"x", NOW)),
        Some(ErrorCode::Malformed)
    );
}

#[test]
fn unknown_path_and_wrong_method() {
    let mut f = Fixture::new();
    let id = EnvelopeId([1; 32]).to_base32();
    for target in [
        "/v2/inbox",
        "/inbox",
        "/v1",
        "/v1/",
        "/v1/inbox/",
        "/v1/messages/",
        "/v1/messages/x/0",
        "/v1/receipts/x",
        "*",
    ] {
        let r = raw(&mut f, "GET", target, &[], NOW);
        assert_eq!(
            (r.status, code(&r)),
            (404, Some(ErrorCode::NotFound)),
            "{target}"
        );
    }
    for (method, target, allow) in [
        ("GET", "/v1/messages".to_string(), "POST, OPTIONS"),
        ("PUT", "/v1/messages".into(), "POST, OPTIONS"),
        ("POST", "/v1/inbox".into(), "GET, OPTIONS"),
        ("HEAD", "/v1/inbox".into(), "GET, OPTIONS"),
        ("DELETE", format!("/v1/messages/{id}"), "GET, OPTIONS"),
        ("GET", "/v1/inbox/ack".into(), "POST, OPTIONS"),
        (
            "DELETE",
            "/.well-known/nightside".into(),
            "GET, HEAD, OPTIONS",
        ),
    ] {
        let r = raw(&mut f, method, &target, &[], NOW);
        assert_eq!(
            (r.status, code(&r)),
            (405, Some(ErrorCode::Method)),
            "{method} {target}"
        );
        assert_eq!(r.header("Allow"), Some(allow));
    }
    let long = format!("/v1/inbox?after={}", "a".repeat(500));
    let r = raw(&mut f, "GET", &long, &[], NOW);
    assert_eq!((r.status, r.body.len()), (414, 0));
}

#[test]
fn request_rules_after_authentication() {
    let mut f = Fixture::new();
    // A query on POST /messages, a POST without media type, a body over
    // the cap announced by Content-Length.
    let xwing = read_v1("sealed/xwing-one-recipient.cbor");
    assert_eq!(
        code(&raw(&mut f, "POST", "/v1/messages?x", &xwing, NOW)),
        Some(ErrorCode::Malformed)
    );
    let oversized = Request {
        method: "POST",
        target: "/v1/messages",
        authorization: &[],
        content_type: &["application/cbor"],
        content_length: Some(262_145),
        body: &[],
        via: None,
        now: NOW,
        random: [0; 16],
    };
    assert_eq!(
        code(&f.drop.handle(&oversized, &mut f.store)),
        Some(ErrorCode::TooLarge)
    );
    assert_eq!(f.drop.body_limit("POST", "/v1/messages", None), 262_144);
    assert_eq!(f.drop.body_limit("POST", "/v1/inbox/ack", None), 16_384);
    assert_eq!(f.drop.body_limit("GET", "/v1/inbox", None), 0);
    // Signed requests with a bad query, a bad cursor, a body on GET, a bad
    // ack body: 400 after authentication.
    let key = support::owner();
    let signed = |f: &mut Fixture, method: &str, target: &str, body: Vec<u8>| {
        let e = f.entropy();
        let parts = nightside_core::RequestParts {
            addr: ADDR,
            method,
            target,
            body: nightside_core::body_hash(&body).unwrap(),
        };
        let auth = nightside_core::sign_owner_request(&key.private, &parts, NOW, e).unwrap();
        let value = nightside_core::owner_request::authorization_value(&auth).unwrap();
        let full = format!("/v1{target}");
        let request = Request {
            method,
            target: &full,
            authorization: &[&value],
            content_type: &["application/cbor"],
            content_length: None,
            body: &body,
            via: None,
            now: NOW,
            random: [0; 16],
        };
        f.drop.handle(&request, &mut f.store)
    };
    for (method, target, body) in [
        ("GET", "/inbox?bogus=1", Vec::new()),
        ("GET", "/inbox?after=aaaaaadlcz2za&x=1", Vec::new()),
        ("GET", "/inbox?after=AAAAAADLCZ2ZA", Vec::new()),
        ("GET", "/inbox?after=", Vec::new()),
        ("GET", "/inbox?after=aaaa", Vec::new()),
        ("GET", "/inbox?", Vec::new()),
        ("GET", "/inbox", b"x".to_vec()),
        ("POST", "/inbox/ack", vec![0x80]),
        ("POST", "/inbox/ack?x", support::unhex(support::ACK_HEX)),
        ("GET", "/messages/abc?x", Vec::new()),
    ] {
        let r = signed(&mut f, method, target, body);
        assert_eq!(
            (r.status, code(&r)),
            (400, Some(ErrorCode::Malformed)),
            "{target}"
        );
    }
    // An ack body over 16,384 bytes, and one without media type.
    let big = vec![0u8; 16_385];
    assert_eq!(
        code(&raw(&mut f, "POST", "/v1/inbox/ack", &big, NOW)),
        Some(ErrorCode::TooLarge)
    );
    let r = f.drop.handle(
        &Request {
            method: "POST",
            target: "/v1/inbox/ack",
            authorization: &[],
            content_type: &[],
            content_length: None,
            body: &[0x80],
            via: None,
            now: NOW,
            random: [0; 16],
        },
        &mut f.store,
    );
    assert_eq!(code(&r), Some(ErrorCode::MediaType));
    // The caller's rate limiter answers with busy().
    let r = f.drop.busy(30, NOW);
    assert_eq!((r.status, code(&r)), (429, Some(ErrorCode::Busy)));
    assert_eq!(r.header("Retry-After"), Some("30"));
}

#[test]
fn reject_table_rows_through_the_handler() {
    // Every message vector runs through the handler in
    // tests/http_vectors.rs; here, each row once more by code, from the
    // definitions, against a fresh store.
    let owner = support::owner();
    let mut rows = BTreeSet::new();
    for def in support::message_defs() {
        let descriptor = if def.descriptor.starts_with("http/descriptors/") {
            let name = def
                .descriptor
                .trim_start_matches("http/descriptors/")
                .trim_end_matches(".cbor");
            support::descriptor_bytes(name, &owner)
        } else {
            read_v1(def.descriptor)
        };
        let Ok(drop) = HttpDrop::new(descriptor) else {
            continue;
        };
        let body = if def.body.starts_with("http/envelopes/") {
            let name = def
                .body
                .trim_start_matches("http/envelopes/")
                .trim_end_matches(".cbor");
            support::envelope_bytes(name)
        } else {
            read_v1(def.body)
        };
        let content_type: Vec<&str> = def.content_type.into_iter().collect();
        let mut store = if def.room {
            MemoryStore::new()
        } else {
            MemoryStore::with_quota(0)
        };
        let r = drop.handle(
            &Request {
                method: "POST",
                target: "/v1/messages",
                authorization: &[],
                content_type: &content_type,
                content_length: None,
                body: &body,
                via: def.via,
                now: NOW,
                random: [0; 16],
            },
            &mut store,
        );
        assert_eq!(code(&r), def.code, "{}", def.name);
        if let Some(c) = def.code {
            assert_eq!(r.status, c.status());
            rows.insert(c.name());
            // Nothing is stored for a rejected message.
            assert_eq!(store.entries().count(), 0);
        }
    }
    assert_eq!(rows.len(), 9);
}

/// A store that fails every call: the handler answers 500 with no body.
struct Broken;

impl Store for Broken {
    fn put(&mut self, _: &[u8], _: &[u8], _: u64, _: u64) -> Result<PutOutcome, StoreError> {
        Err(StoreError)
    }
    fn get(&mut self, _: &[u8], _: u64) -> Result<Option<Vec<u8>>, StoreError> {
        Err(StoreError)
    }
    fn list(&mut self, _: &[u8], _: &[u8], _: usize, _: u64) -> Result<Vec<Vec<u8>>, StoreError> {
        Err(StoreError)
    }
    fn delete(&mut self, _: &[u8]) -> Result<(), StoreError> {
        Err(StoreError)
    }
    fn has_room(&mut self, _: u64) -> Result<bool, StoreError> {
        Err(StoreError)
    }
}

#[test]
fn store_failure_and_step_api() {
    let f = Fixture::new();
    let xwing = read_v1("sealed/xwing-one-recipient.cbor");
    let request = Request {
        method: "POST",
        target: "/v1/messages",
        authorization: &[],
        content_type: &["application/cbor"],
        content_length: None,
        body: &xwing,
        via: None,
        now: NOW,
        random: [0; 16],
    };
    let r = f.drop.handle(&request, &mut Broken);
    assert_eq!((r.status, r.body.len()), (500, 0));
    // The step API: the first operation is the room check, then the
    // message entry, then the index entry.
    let Step::Store(op, pending) = f.drop.start(&request) else {
        panic!("expected a store operation");
    };
    assert!(matches!(op, StoreOp::HasRoom { .. }));
    let Step::Store(op, pending) = pending.resume(StoreReply::HasRoom(true)) else {
        panic!("expected a put");
    };
    assert!(matches!(&op, StoreOp::Put { key, .. } if key.starts_with(b"m/")));
    let Step::Store(op, pending) = pending.resume(StoreReply::Put(PutOutcome::Created)) else {
        panic!("expected a put");
    };
    assert!(matches!(&op, StoreOp::Put { key, .. } if key.starts_with(b"i/")));
    let Step::Done(r) = pending.resume(StoreReply::Put(PutOutcome::Created)) else {
        panic!("expected a response");
    };
    assert_eq!(r.status, 204);
    // A reply of the wrong kind is a 500.
    let Step::Store(_, pending) = f.drop.start(&request) else {
        panic!("expected a store operation");
    };
    let Step::Done(r) = pending.resume(StoreReply::Delete) else {
        panic!("expected a response");
    };
    assert_eq!(r.status, 500);
}

#[test]
fn carrier_max_through_via() {
    let owner = support::owner();
    let drop = HttpDrop::new(support::descriptor_bytes("drop-max", &owner)).unwrap();
    let xwing = read_v1("sealed/xwing-one-recipient.cbor");
    let mut store = MemoryStore::new();
    let mut post = |via| {
        drop.handle(
            &Request {
                method: "POST",
                target: "/v1/messages",
                authorization: &[],
                content_type: &["application/cbor"],
                content_length: None,
                body: &xwing,
                via,
                now: NOW,
                random: [0; 16],
            },
            &mut store,
        )
    };
    assert_eq!(code(&post(Some(ADDR))), Some(ErrorCode::TooLarge));
    assert_eq!(code(&post(None)), Some(ErrorCode::TooLarge));
    assert_eq!(post(Some(ONION)).status, 204);
    assert_eq!(
        drop.body_limit("POST", "/v1/messages", Some(ONION)),
        262_144
    );
    assert_eq!(drop.body_limit("POST", "/v1/messages", Some(ADDR)), 1_024);
}

/// Every entry of the store: key, value, expiry.
fn snapshot(store: &MemoryStore) -> Vec<(Vec<u8>, Vec<u8>, u64)> {
    store
        .entries()
        .map(|(k, v, e)| (k.to_vec(), v.to_vec(), e))
        .collect()
}

#[test]
fn repeat_repairs_a_commit_cut_by_a_crash() {
    let mut f = Fixture::new();
    let xwing = read_v1("sealed/xwing-one-recipient.cbor");
    let id = id_of(&xwing);
    let first = f.send(&xwing, H + 10);
    let committed = snapshot(&f.store);
    let (index_key, index_value, expiry) = committed
        .iter()
        .find(|(k, _, _)| k.starts_with(b"i/"))
        .cloned()
        .unwrap();
    assert_eq!(expiry, H + HOUR + 7_776_000);
    // The crash: the message entry is written, the index entry is not.
    f.store.delete(&index_key).unwrap();
    assert!(f.inbox(None, H + 20).entries.is_empty());
    // The sender retries two hours later: the same answer, and the index
    // entry comes back with the stored hour and the original expiry.
    let again = f.send(&xwing, H + 2 * HOUR + 10);
    assert_eq!((again.status, &again.body), (first.status, &first.body));
    let page = f.inbox(None, H + 2 * HOUR + 20);
    assert_eq!(page.entries.len(), 1);
    assert_eq!(page.entries[0].id, id.0);
    assert_eq!(page.entries[0].time, H);
    let repaired: Vec<_> = snapshot(&f.store)
        .into_iter()
        .filter(|(k, _, _)| !k.starts_with(b"r/"))
        .collect();
    assert_eq!(repaired, committed);
    assert!(repaired.contains(&(index_key, index_value, expiry)));
}

#[test]
fn repeat_of_a_full_commit_changes_nothing() {
    let mut f = Fixture::new();
    let xwing = read_v1("sealed/xwing-one-recipient.cbor");
    let first = f.send(&xwing, H + 10);
    let committed = snapshot(&f.store);
    for later in [H + 11, H + HOUR + 10, H + 30 * 86_400] {
        let again = f.send(&xwing, later);
        assert_eq!((again.status, &again.body), (first.status, &first.body));
        assert_eq!(snapshot(&f.store), committed);
    }
    let page = f.inbox(None, H + 30 * 86_400);
    assert_eq!(page.entries.len(), 1);
    assert_eq!(page.entries[0].time, H);
}

#[test]
fn repair_takes_the_size_of_the_stored_copy() {
    let mut f = Fixture::new();
    let xwing = read_v1("sealed/xwing-one-recipient.cbor");
    // Same header, so the same id, with part 0's only chunk cut from 82
    // to 40 bytes: still a valid layout, 42 bytes shorter.
    let (header, parts) = Envelope::decode(&xwing).unwrap().into_parts();
    let shorter = Envelope::new(header, vec![vec![&parts[0][0][..40]], parts[1].clone()])
        .unwrap()
        .encode()
        .unwrap();
    assert_eq!(id_of(&shorter), id_of(&xwing));
    assert_eq!(shorter.len(), xwing.len() - 42);
    assert_eq!(f.send(&xwing, H + 10).status, 204);
    let index_key = snapshot(&f.store)
        .into_iter()
        .find(|(k, _, _)| k.starts_with(b"i/"))
        .unwrap()
        .0;
    f.store.delete(&index_key).unwrap();
    assert_eq!(f.send(&shorter, H + HOUR + 10).status, 204);
    let page = f.inbox(None, H + HOUR + 20);
    assert_eq!(page.entries.len(), 1);
    assert_eq!(page.entries[0].size, xwing.len() as u64);
    assert_eq!(page.entries[0].time, H);
    assert_eq!(f.fetch(&id_of(&xwing), H + HOUR + 20).body, xwing);
}

/// A signed inbox request, sent through the handler at `now` against
/// `store`.
fn inbox_at(f: &mut Fixture, request: &ClientRequest, store: &mut MemoryStore, now: u64) -> u16 {
    let auth: Vec<&str> = header_values(request, "Authorization");
    let target = request
        .url
        .strip_prefix("https://drop.example.com")
        .unwrap();
    let r = f.drop.handle(
        &Request {
            method: "GET",
            target,
            authorization: &auth,
            content_type: &[],
            content_length: None,
            body: &[],
            via: None,
            now,
            random: [0; 16],
        },
        store,
    );
    r.status
}

#[test]
fn replay_window_has_no_gap() {
    let mut f = Fixture::new();
    let t = NOW;
    let e = f.entropy();
    let request = http::inbox_request(&f.owner.private, ADDR, None, t, e).unwrap();

    // Signed at exactly now - 300: accepted once, and a replay in the
    // same second is refused, because the entry expires at t + 301.
    let mut store = MemoryStore::new();
    assert_eq!(inbox_at(&mut f, &request, &mut store, t + 300), 200);
    assert_eq!(inbox_at(&mut f, &request, &mut store, t + 300), 401);
    let expiry: Vec<u64> = store.entries().map(|(_, _, e)| e).collect();
    assert_eq!(expiry, [t + 301]);

    // Signed at exactly now + 300: accepted at t - 300, and refused at
    // every second up to t + 300, the last one inside the window.
    let mut store = MemoryStore::new();
    assert_eq!(inbox_at(&mut f, &request, &mut store, t - 300), 200);
    for now in t - 300..=t + 300 {
        assert_eq!(inbox_at(&mut f, &request, &mut store, now), 401, "{now}");
    }

    // One second past either end, the time check refuses it, even with
    // an empty replay cache; inside, an empty cache accepts it.
    for (now, status) in [
        (t - 301, 401),
        (t - 300, 200),
        (t + 300, 200),
        (t + 301, 401),
    ] {
        let mut fresh = MemoryStore::new();
        assert_eq!(inbox_at(&mut f, &request, &mut fresh, now), status, "{now}");
        if status == 401 {
            assert_eq!(fresh.entries().count(), 0, "{now}");
        }
    }
}
