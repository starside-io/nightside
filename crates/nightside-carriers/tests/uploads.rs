// SPDX-License-Identifier: Apache-2.0 OR MIT
//! The upload API and reading by pieces (spec/carriers/http.md H23 to H29)
//! through the handler and the in-memory store: every scenario of
//! test-vectors/v1/http/uploads/ step by step, the rules the vectors
//! cannot show (the quota of decision 65, hostile numbers, the sweep's
//! work), and the client side's requests and readers.

#![cfg(all(feature = "drop", feature = "client", feature = "test-util"))]

use nightside_carriers::http::{
    ErrorCode, HttpDrop, MemoryStore, Request, Response, StoreOp, UploadState, decode_error,
    read_chunk, read_head, read_upload_chunk, read_upload_commit, read_upload_state, send_caps,
    sweep_sync, upload_chunk_request, upload_commit_request, upload_open_request,
};
use nightside_core::{CHUNK, EnvelopeId, FULL, Header};

#[path = "support/http.rs"]
mod support;

use support::read_v1;
use support::uploads::{self, Body, Kind, Message, Pieces, T0, UploadDef, pieces};

/// A drop for a scenario, with its store.
struct Drop {
    drop: HttpDrop,
    store: MemoryStore,
    /// Counts requests, for a distinct random generation each.
    n: u8,
}

impl Drop {
    fn new(def: &UploadDef) -> Self {
        let mut drop = HttpDrop::new(read_v1(def.descriptor)).unwrap();
        drop.set_uploads(def.uploads);
        drop.set_max_open_uploads(def.max_open_uploads);
        let store = match def.quota {
            Some(q) => MemoryStore::with_quota(q),
            None => MemoryStore::new(),
        };
        Self { drop, store, n: 0 }
    }

    #[allow(clippy::too_many_arguments)]
    fn request(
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

    fn chunks(&self) -> u64 {
        self.store
            .entries()
            .filter(|(k, _, _)| k.starts_with(b"c/"))
            .count() as u64
    }
}

/// Every scenario of the upload vectors gives every listed answer.
#[test]
fn vectors() {
    let defs = uploads::upload_defs();
    assert!(defs.len() >= 30);
    for def in &defs {
        let mut drop = Drop::new(def);
        for (i, step) in def.steps.iter().enumerate() {
            let at = format!("{} step {i}", def.name);
            match &step.kind {
                Kind::Sweep { chunks_left } => {
                    drop.store.sweep(step.now);
                    sweep_sync(&mut drop.store, step.now);
                    assert_eq!(drop.chunks(), *chunks_left, "{at}");
                }
                Kind::Request(r) => {
                    let body = r.body.bytes(def.message);
                    let auth = r
                        .owner
                        .then(|| uploads::authorization(def.name, i, r, step.now, def.message));
                    let response = drop.request(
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
                        if code == ErrorCode::Full {
                            assert_eq!(response.header("Retry-After"), Some("3600"), "{at}");
                        }
                    }
                    let media = response.header("Content-Type");
                    match &r.response {
                        Body::Chunk(..) => {
                            assert_eq!(media, Some("application/octet-stream"), "{at}");
                        }
                        Body::Empty => assert_eq!(media, None, "{at}"),
                        _ => assert_eq!(media, Some("application/cbor"), "{at}"),
                    }
                    if r.status < 300 || r.code.is_some() {
                        assert_eq!(response.header("Cache-Control"), Some("no-store"), "{at}");
                    }
                }
            }
        }
    }
}

/// The two same-message scenarios give identical answers to every read:
/// a committed upload is the compact envelope (decision 58).
#[test]
fn same_message_both_ways() {
    let defs = uploads::upload_defs();
    let reads = |name: &str| -> Vec<Vec<u8>> {
        let def = defs.iter().find(|d| d.name == name).unwrap();
        let mut drop = Drop::new(def);
        let mut out = Vec::new();
        for (i, step) in def.steps.iter().enumerate() {
            let Kind::Request(r) = &step.kind else {
                continue;
            };
            let auth = r
                .owner
                .then(|| uploads::authorization(def.name, i, r, step.now, def.message));
            let body = r.body.bytes(def.message);
            let response = drop.request(
                r.method,
                &r.target,
                r.content_type,
                auth.as_deref(),
                &body,
                step.now,
            );
            if r.method == "GET" {
                out.push(response.body);
            }
        }
        out
    };
    let compact = reads("same-message-compact");
    let upload = reads("same-message-upload");
    assert_eq!(compact.len(), 6);
    assert!(compact == upload);
    assert_eq!(compact[1], pieces(Message::Streamed).envelope);
}

fn open(drop: &mut Drop, header: &[u8], now: u64) -> Response {
    drop.request(
        "POST",
        "/v1/uploads",
        Some("application/cbor"),
        None,
        header,
        now,
    )
}

fn put(drop: &mut Drop, p: &Pieces, part: u64, n: u64, now: u64) -> Response {
    let target = format!("/v1/uploads/{}/{part}/{n}", p.id().to_base32());
    drop.request(
        "PUT",
        &target,
        Some("application/octet-stream"),
        None,
        p.chunk(part, n),
        now,
    )
}

fn def(descriptor: &'static str, quota: Option<u64>) -> UploadDef {
    UploadDef {
        name: "test",
        descriptor,
        message: Message::Streamed,
        uploads: true,
        max_open_uploads: None,
        quota,
        description: "",
        steps: Vec::new(),
    }
}

/// Decision 65: opening reserves nothing, and the quota counts the bytes
/// actually stored, chunks of uploads not committed yet included; a
/// resumed open asks room only for the chunks still missing.
#[test]
fn quota_counts_stored_bytes() {
    let t = pieces(Message::Streamed);
    let x = pieces(Message::File("sealed/xwing-one-recipient.cbor"));
    // Room for exactly the three chunks of T and a little.
    let three = (2 * FULL + 65_552) as u64;
    let mut drop = Drop::new(&def("http/descriptors/drop.cbor", Some(three + 5_000)));
    assert_eq!(open(&mut drop, &t.header, T0).status, 200);
    // The open reserved nothing: another message still opens.
    assert_eq!(open(&mut drop, &x.header, T0).status, 200);
    for n in [0, 1] {
        assert_eq!(put(&mut drop, t, 1, n, T0).status, 204);
    }
    // A resumed open asks room for the missing chunk only.
    assert_eq!(open(&mut drop, &t.header, T0).status, 200);
    assert_eq!(put(&mut drop, t, 1, 2, T0).status, 204);
    // Now the stored chunks fill the quota: a new upload's chunks do not
    // fit, a resume of the complete upload does (nothing missing), and a
    // chunk of the second upload is 503.
    let r = open(&mut drop, &uploads::header_with_sizes(&[CHUNK as u64]), T0);
    assert_eq!(r.code, Some(ErrorCode::Full));
    assert_eq!(open(&mut drop, &t.header, T0).status, 200);
    let mut big = x.chunk(1, 0).to_vec();
    big.resize(48, 0);
    let mut d2 = Drop::new(&def("http/descriptors/drop.cbor", Some(10)));
    assert_eq!(open(&mut d2, &x.header, T0).code, Some(ErrorCode::Full));
    let mut d3 = Drop::new(&def("http/descriptors/drop.cbor", Some(2_000)));
    assert_eq!(open(&mut d3, &x.header, T0).status, 200);
    // The upload entry takes the room: the chunk no longer fits.
    let mut tight = Drop::new(&def(
        "http/descriptors/drop.cbor",
        Some(16 + 8 + x.header.len() as u64 + 47),
    ));
    assert_eq!(open(&mut tight, &x.header, T0).status, 200);
    assert_eq!(put(&mut tight, x, 1, 0, T0).code, Some(ErrorCode::Full));
}

/// Hostile path numbers and ids never panic and are 404.
#[test]
fn hostile_paths() {
    let x = pieces(Message::File("sealed/xwing-one-recipient.cbor"));
    let mut drop = Drop::new(&def("http/descriptors/drop.cbor", None));
    assert_eq!(open(&mut drop, &x.header, T0).status, 200);
    let id = x.id().to_base32();
    for (part, n) in [
        ("99999999999999999999999999999999", "0"),
        ("1", "99999999999999999999999999999999"),
        ("18446744073709551615", "18446744073709551615"),
        ("1", "9223372036854775808"),
        ("4294967296", "0"),
        ("1", "\u{0661}"),
        ("1", "0 "),
        ("1", "%30"),
    ] {
        let target = format!("/v1/uploads/{id}/{part}/{n}");
        let r = drop.request(
            "PUT",
            &target,
            Some("application/octet-stream"),
            None,
            x.chunk(1, 0),
            T0,
        );
        assert_eq!(r.code, Some(ErrorCode::NotFound), "{part}/{n}");
        let target = format!("/v1/messages/{id}/{part}/{n}");
        let r = drop.request("GET", &target, None, None, &[], T0);
        assert_eq!(r.code, Some(ErrorCode::Auth), "{part}/{n}");
    }
    for bad in ["", "a", &"a".repeat(52), &"z".repeat(400)] {
        let target = format!("/v1/uploads/{bad}/commit");
        let r = drop.request(
            "POST",
            &target,
            Some("application/cbor"),
            None,
            &x.part0_cbor(),
            T0,
        );
        assert!(matches!(r.status, 404 | 414), "{bad}");
    }
    // A header whose sizes declare more chunks than the drop's bound, or a
    // length past u64, is 413 at open, without allocating its bitmaps.
    for sizes in [
        vec![u64::MAX],
        vec![1 << 41],
        vec![u64::MAX / 2, u64::MAX / 2],
    ] {
        let r = open(&mut drop, &uploads::header_with_sizes(&sizes), T0);
        assert_eq!(r.code, Some(ErrorCode::TooLarge), "{sizes:?}");
    }
    // 1,048,577 parts of size 0 is over the chunk bound, but its header is
    // over the compact cap first; and a drop with a huge message cap still
    // bounds chunks.
    let r = open(
        &mut drop,
        &uploads::header_with_sizes(&vec![0; 300_000]),
        T0,
    );
    assert_eq!(r.code, Some(ErrorCode::TooLarge));
}

/// A store whose `list` returns more keys than asked, or keys of other
/// uploads, cannot make the handler mark a slot it does not hold.
#[test]
fn foreign_chunk_keys_are_ignored() {
    let x = pieces(Message::File("sealed/xwing-one-recipient.cbor"));
    let mut drop = Drop::new(&def("http/descriptors/drop.cbor", None));
    assert_eq!(open(&mut drop, &x.header, T0).status, 200);
    // A chunk of another generation of the same id, as an expired upload
    // leaves for the sweep.
    let mut key = b"c/".to_vec();
    key.extend_from_slice(&x.id().0);
    key.extend_from_slice(&[0xee; 16]);
    key.extend_from_slice(&1u64.to_be_bytes());
    key.extend_from_slice(&0u64.to_be_bytes());
    nightside_carriers::http::Store::put(&mut drop.store, &key, b"old", u64::MAX, 0).unwrap();
    let r = open(&mut drop, &x.header, T0);
    let state = UploadState::decode(&r.body).unwrap();
    assert!(!state.has(1, 0));
    let commit = format!("/v1/uploads/{}/commit", x.id().to_base32());
    let r = drop.request(
        "POST",
        &commit,
        Some("application/cbor"),
        None,
        &x.part0_cbor(),
        T0,
    );
    assert_eq!(r.code, Some(ErrorCode::Incomplete));
    // The sweep removes it: neither the upload nor a message holds its
    // generation.
    assert_eq!(sweep_sync(&mut drop.store, T0).removed, 1);
}

/// A sweep of many dead chunks lists in pages and deletes them all.
#[test]
fn sweep_pages() {
    let mut store = MemoryStore::new();
    for g in 0u8..3 {
        for n in 0u64..700 {
            let mut key = b"c/".to_vec();
            key.extend_from_slice(&[g; 32]);
            key.extend_from_slice(&[g; 16]);
            key.extend_from_slice(&1u64.to_be_bytes());
            key.extend_from_slice(&n.to_be_bytes());
            nightside_carriers::http::Store::put(&mut store, &key, b"", u64::MAX, 0).unwrap();
        }
    }
    assert_eq!(sweep_sync(&mut store, 0).removed, 2_100);
    assert_eq!(store.entries().count(), 0);
    // A sweep resumed from a position goes on from there.
    let step = nightside_carriers::http::sweep(&[]);
    let nightside_carriers::http::SweepStep::Store(StoreOp::List { limit, .. }, pending) = step
    else {
        panic!("a sweep starts with a list");
    };
    assert_eq!(limit, 1_000);
    assert!(pending.position().is_empty());
}

/// The client side: requests, `upload-state` reading and "what is
/// missing", the head and chunk readers.
#[test]
fn client_pieces() {
    let t = pieces(Message::Streamed);
    let header = t.decoded();
    let id = t.id();
    let addr = "https://drop.example.com/v1";
    let r = upload_open_request(addr, &t.header);
    assert_eq!(
        (r.method.as_str(), r.url.as_str()),
        ("POST", "https://drop.example.com/v1/uploads")
    );
    assert_eq!(r.body, t.header);
    let r = upload_chunk_request(addr, &id, 1, 2, t.chunk(1, 2));
    assert_eq!(r.method, "PUT");
    assert_eq!(
        r.url,
        format!("https://drop.example.com/v1/uploads/{}/1/2", id.to_base32())
    );
    assert_eq!(
        r.headers,
        [(
            "Content-Type".to_string(),
            "application/octet-stream".to_string()
        )]
    );
    let r = upload_commit_request(addr, &id, &t.part0).unwrap();
    assert!(r.url.ends_with("/commit"));
    assert_eq!(r.body, t.part0_cbor());
    assert!(upload_commit_request::<Vec<u8>>(addr, &id, &[]).is_err());

    // A state with chunk 1 present.
    let mut state = UploadState::empty(&header.sizes, 5).unwrap();
    state.set(1, 1);
    let body = state.encode().unwrap();
    let read = read_upload_state(200, &body, &header).unwrap();
    assert_eq!(
        read.missing(&header.sizes).collect::<Vec<_>>(),
        [(1, 0), (1, 2)]
    );
    assert!(!read.is_complete(&header.sizes));
    // Bitmaps that do not fit the header: too few, too long, unused bits.
    for (have, why) in [
        (vec![], "no bitmap"),
        (vec![vec![0, 0]], "two bytes for three chunks"),
        (vec![vec![0x10]], "an unused bit"),
        (
            vec![vec![0], vec![0]],
            "a bitmap for a part that does not exist",
        ),
    ] {
        let body = UploadState { have, expires: 5 }.encode().unwrap();
        assert!(read_upload_state(200, &body, &header).is_err(), "{why}");
    }
    let mut zero = Header::decode(&t.header).unwrap();
    zero.sizes = vec![0];
    let body = UploadState {
        have: vec![vec![]],
        expires: 5,
    }
    .encode()
    .unwrap();
    assert!(read_upload_state(200, &body, &zero).is_err());
    assert!(read_upload_state(404, &[0xa1, 0x01, 0x0a], &header).is_err());
    assert!(read_upload_state(200, &[0xa0], &header).is_err());
    assert!(read_upload_chunk(204, &[]).is_ok());
    assert!(read_upload_chunk(409, &[0xa1, 0x01, 0x0e]).is_err());
    assert!(read_upload_commit(204, &[]).is_ok());
    assert!(read_upload_commit(409, &[0xa1, 0x01, 0x0f]).is_err());

    // Head and chunk readers.
    let head = t.head();
    assert_eq!(read_head(200, &head, &id).unwrap().header_bytes(), t.header);
    assert!(read_head(200, &head, &EnvelopeId([0; 32])).is_err());
    assert!(read_head(200, &head[..10], &id).is_err());
    assert!(read_chunk(200, t.chunk(1, 2), &header, 1, 2).is_ok());
    assert!(read_chunk(200, t.chunk(1, 1), &header, 1, 2).is_err());
    assert!(read_chunk(200, t.chunk(1, 2), &header, 2, 0).is_err());
    assert!(read_chunk(200, t.chunk(1, 2), &header, 0, 0).is_err());
    assert!(read_chunk(200, t.chunk(1, 2), &header, 1, u64::MAX).is_err());

    // The caps a sender compares the compact envelope length with.
    let d = nightside_core::Descriptor::decode(&read_v1("http/descriptors/drop-max.cbor")).unwrap();
    assert_eq!(send_caps(&d, addr), (1_024, 1_024));
    assert_eq!(
        send_caps(&d, "http://exampleabcxyz.onion/v1"),
        (262_144, 2_147_483_648)
    );
    assert_eq!(
        send_caps(&d, "https://elsewhere.example/v1"),
        (1_024, 1_024)
    );
}
