// SPDX-License-Identifier: Apache-2.0 OR MIT
//! The no-script paths (spec/carriers/http.md H17 to H21) through the
//! request handler: every vector of test-vectors/v1/http/noscript (the
//! files themselves are compared in tests/http_vectors.rs), the stored
//! bytes against `POST {addr}/messages`, duplicates, the exact header set,
//! `Onion-Location`, the form bundle, and a hostile address path.

#![cfg(all(feature = "drop", feature = "client", feature = "test-util"))]

use std::collections::BTreeSet;

use nightside_carriers::http::{
    ConfigError, ErrorCode, HttpDrop, MemoryStore, Request, Response, form_body_cap,
};
use nightside_core::{Carrier, CarrierKind, Entropy, Sha256};

#[path = "support/http.rs"]
mod support;

use support::noscript::{
    Answer, Body, FORM_CONTENT_TYPE, Form, PAGE_CODES, page_file, page_headers, pages, request_defs,
};
use support::{ADDR, NOW, ONION, read_v1};

fn drop_for(descriptor: &str, no_script: bool) -> HttpDrop {
    let mut drop = HttpDrop::new(read_v1(descriptor)).unwrap();
    drop.set_no_script(no_script);
    drop
}

fn post<'a>(
    target: &'a str,
    content_type: &'a [&'a str],
    body: &'a [u8],
    via: Option<&'a str>,
) -> Request<'a> {
    Request {
        method: "POST",
        target,
        authorization: &[],
        content_type,
        content_length: Some(body.len() as u64),
        body,
        via,
        now: NOW,
        random: [0; 16],
    }
}

/// The header fields without `Date`, which must come first.
fn fields(response: &Response) -> Vec<(String, String)> {
    let (first, rest) = response.headers.split_first().unwrap();
    assert_eq!(first.0, "Date");
    assert_eq!(first.1, "Mon, 07 Dec 2026 10:00:42 GMT");
    rest.to_vec()
}

fn expected_html_fields(extra: &[(&str, &str)]) -> Vec<(String, String)> {
    page_headers()
        .iter()
        .chain(extra)
        .map(|(n, v)| ((*n).to_string(), (*v).to_string()))
        .collect()
}

#[test]
fn every_vector() {
    let defs = request_defs();
    for def in &defs {
        let drop = drop_for(def.descriptor, def.no_script);
        let mut store = if def.room {
            MemoryStore::new()
        } else {
            MemoryStore::with_quota(0)
        };
        let body = def.body_bytes();
        let content_type: Vec<&str> = def.content_type.into_iter().collect();
        let request = Request {
            method: def.method,
            target: &def.target,
            authorization: &[],
            content_type: &content_type,
            content_length: (!body.is_empty()).then_some(body.len() as u64),
            body: &body,
            via: def.via,
            now: NOW,
            random: [0; 16],
        };
        // The body cap the caller reads up to.
        if def.method == "POST" && def.no_script {
            let limit = drop.body_limit("POST", &def.target, def.via);
            assert!(limit >= 6_532, "{}", def.name);
        }
        let response = drop.handle(&request, &mut store);
        assert_eq!(response.status, def.status, "{}", def.name);
        assert_eq!(response.code, def.code, "{}", def.name);
        let expected = def.expected_file().map_or_else(Vec::new, |f| read_v1(&f));
        assert!(response.body == expected, "{}: body differs", def.name);
        assert_eq!(response.header("Allow"), def.allow, "{}", def.name);
        assert!(response.header("Set-Cookie").is_none());
        assert!(response.header("Onion-Location").is_none());
        let html = def.answer == Answer::Page || (def.method == "HEAD" && def.status == 200);
        if html {
            let extra: Vec<(&str, &str)> = match def.status {
                429 | 503 => vec![("Retry-After", "3600")],
                _ => vec![],
            };
            assert_eq!(
                fields(&response),
                expected_html_fields(&extra),
                "{}",
                def.name
            );
        } else {
            assert_ne!(
                response.header("Content-Type"),
                Some("text/html; charset=utf-8"),
                "{}",
                def.name
            );
        }
        // A commit stores exactly what POST {addr}/messages stores.
        if def.status == 200 && def.method == "POST" {
            let envelope = match &def.body {
                Body::Form(_, path) => read_v1(path),
                _ => read_v1("sealed/xwing-one-recipient.cbor"),
            };
            let mut direct = MemoryStore::new();
            let cbor = ["application/cbor"];
            let answer = drop.handle(
                &post("/v1/messages", &cbor, &envelope, def.via),
                &mut direct,
            );
            assert_eq!(answer.status, 204, "{}", def.name);
            let a: Vec<_> = store.entries().collect();
            let b: Vec<_> = direct.entries().collect();
            assert_eq!(
                a, b,
                "{}: stored bytes differ from POST /messages",
                def.name
            );
        }
    }
    // Every row of the H18 reject table a vector can show.
    let codes: BTreeSet<&str> = defs
        .iter()
        .filter(|d| d.method == "POST" && d.no_script)
        .filter_map(|d| d.code.map(ErrorCode::name))
        .collect();
    let rows: BTreeSet<&str> = [
        "full",
        "layout",
        "malformed",
        "media-type",
        "profile",
        "recipient",
        "sealed",
        "suite",
        "too-large",
    ]
    .into_iter()
    .collect();
    assert_eq!(codes, rows);
    // Every page file is some answer's body, but busy's, which is the
    // caller's (H18 step 1).
    for (name, _, code, bytes) in pages() {
        if code == Some(ErrorCode::Busy) {
            continue;
        }
        let file = page_file(&name);
        assert!(
            defs.iter()
                .any(|d| d.expected_file().as_deref() == Some(file.as_str())),
            "no request answers with {file}"
        );
        assert_eq!(read_v1(&file), bytes);
    }
}

#[test]
fn h18_example_lengths() {
    // spec/carriers/http.md, H18: 2,000 and 1,501 bytes.
    let xwing = read_v1("sealed/xwing-one-recipient.cbor");
    assert_eq!(Form::Armor.body(&xwing).len(), 2_000);
    assert_eq!(Form::FileBinary.body(&xwing).len(), 1_501);
    // The vectors' armor is spec/armor.md, A2: the armor crate's block.
    let block = nightside_armor::armor(&xwing).unwrap();
    assert_eq!(
        support::noscript::armor_text(&xwing, false),
        block.as_bytes()
    );
    // The cap of decision 39.
    assert_eq!(form_body_cap(262_144), 365_572);
    assert_eq!(form_body_cap(1_024), 6_532);
}

#[test]
fn success_page_is_the_same_for_a_repeat() {
    let drop = drop_for("http/descriptors/drop.cbor", true);
    let mut store = MemoryStore::new();
    let xwing = read_v1("sealed/xwing-one-recipient.cbor");
    let ct = [FORM_CONTENT_TYPE];
    let mut answers = Vec::new();
    for form in Form::ALL {
        let body = form.body(&xwing);
        let target = format!("/v1{}", form.endpoint());
        for _ in 0..2 {
            answers.push(drop.handle(&post(&target, &ct, &body, None), &mut store));
        }
    }
    // Then by CBOR, and by paste again.
    let cbor = ["application/cbor"];
    let direct = drop.handle(&post("/v1/messages", &cbor, &xwing, None), &mut store);
    assert_eq!(direct.status, 204);
    let first = &answers[0];
    assert_eq!(first.status, 200);
    for a in &answers {
        assert_eq!((a.status, &a.body), (first.status, &first.body));
        assert_eq!(fields(a), fields(first));
    }
    assert_eq!(store.entries().count(), 2);
    assert_eq!(first.body, read_v1("http/noscript/pages/sent.html"));
}

#[test]
fn off_by_default() {
    let drop = HttpDrop::new(read_v1("http/descriptors/drop.cbor")).unwrap();
    assert!(!drop.no_script());
    let mut store = MemoryStore::new();
    for (method, target) in [
        ("GET", "/v1/paste"),
        ("HEAD", "/v1/paste"),
        ("POST", "/v1/paste"),
        ("POST", "/v1/file"),
        ("OPTIONS", "/v1/file"),
        ("GET", "/v1/nightside-form.js"),
        ("GET", "/v1/nightside-form.wasm"),
        ("GET", "/v1/nightside-form-reply.wasm"),
        ("HEAD", "/v1/nightside-form-discovery.wasm"),
        ("OPTIONS", "/v1/nightside-form-reply.wasm"),
    ] {
        let r = Request {
            method,
            target,
            authorization: &[],
            content_type: &[],
            content_length: None,
            body: &[],
            via: None,
            now: NOW,
            random: [0; 16],
        };
        let response = drop.handle(&r, &mut store);
        assert_eq!(
            (response.status, response.code),
            (404, Some(ErrorCode::NotFound))
        );
        assert_eq!(drop.body_limit(method, target, None), 0);
    }
}

#[test]
fn body_limits() {
    let drop = drop_for("http/descriptors/drop-max.cbor", true);
    assert_eq!(drop.body_limit("POST", "/v1/paste", None), 6_532);
    assert_eq!(drop.body_limit("POST", "/v1/file", Some(ONION)), 365_572);
    assert_eq!(drop.body_limit("POST", "/v1/file", Some(ADDR)), 6_532);
    assert_eq!(drop.body_limit("GET", "/v1/paste", None), 0);
    // An announced Content-Length over the cap is refused unread.
    let ct = [FORM_CONTENT_TYPE];
    let mut r = post("/v1/paste", &ct, &[], None);
    r.content_length = Some(6_533);
    let response = drop.handle(&r, &mut MemoryStore::new());
    assert_eq!(
        (response.status, response.code),
        (413, Some(ErrorCode::TooLarge))
    );
    assert_eq!(
        response.header("Content-Type"),
        Some("text/html; charset=utf-8")
    );
}

#[test]
fn busy_page() {
    let drop = drop_for("http/descriptors/drop.cbor", true);
    let busy = drop.busy_for("POST", "/v1/file", None, 30, NOW);
    assert_eq!((busy.status, busy.code), (429, Some(ErrorCode::Busy)));
    assert_eq!(busy.body, read_v1("http/noscript/pages/error-busy.html"));
    assert_eq!(
        fields(&busy),
        expected_html_fields(&[("Retry-After", "30")])
    );
    // Elsewhere, the CBOR answer.
    let busy = drop.busy_for("POST", "/v1/messages", None, 30, NOW);
    assert_eq!(busy.body, read_v1("http/examples/error-busy.cbor"));
    let off = drop_for("http/descriptors/drop.cbor", false);
    let busy = off.busy_for("POST", "/v1/paste", None, 30, NOW);
    assert_eq!(busy.body, read_v1("http/examples/error-busy.cbor"));
}

#[test]
fn onion_location() {
    let mut drop = drop_for("http/descriptors/drop.cbor", true);
    for bad in [
        ADDR,
        "http://other.onion/v1",
        "http://exampleabcxyz.onion/v1/",
        "",
    ] {
        assert_eq!(
            drop.set_onion_location(Some(bad)),
            Err(ConfigError::OnionLocation),
            "{bad}"
        );
    }
    drop.set_onion_location(Some(ONION)).unwrap();
    let mut store = MemoryStore::new();
    let get = |via| Request {
        method: "GET",
        target: "/v1/paste",
        authorization: &[],
        content_type: &[],
        content_length: None,
        body: &[],
        via,
        now: NOW,
        random: [0; 16],
    };
    // Through the clearnet address only.
    let page = drop.handle(&get(Some(ADDR)), &mut store);
    assert_eq!(
        fields(&page),
        expected_html_fields(&[("Onion-Location", "http://exampleabcxyz.onion/v1/paste")])
    );
    assert_eq!(page.body, read_v1("http/noscript/pages/paste.html"));
    assert!(
        drop.handle(&get(Some(ONION)), &mut store)
            .header("Onion-Location")
            .is_none()
    );
    assert!(
        drop.handle(&get(None), &mut store)
            .header("Onion-Location")
            .is_none()
    );
    // On the answers to the posts, with the same path.
    let xwing = read_v1("sealed/xwing-one-recipient.cbor");
    let ct = [FORM_CONTENT_TYPE];
    let body = Form::FileBinary.body(&xwing);
    let sent = drop.handle(&post("/v1/file", &ct, &body, Some(ADDR)), &mut store);
    assert_eq!(sent.status, 200);
    assert_eq!(
        sent.header("Onion-Location"),
        Some("http://exampleabcxyz.onion/v1/file")
    );
    let refused = drop.handle(
        &post("/v1/paste", &["text/plain"], &body, Some(ADDR)),
        &mut store,
    );
    assert_eq!(refused.status, 415);
    assert_eq!(
        refused.header("Onion-Location"),
        Some("http://exampleabcxyz.onion/v1/paste")
    );
    // Never on CBOR answers.
    let cbor = ["application/cbor"];
    let direct = drop.handle(&post("/v1/messages", &cbor, &xwing, Some(ADDR)), &mut store);
    assert!(direct.header("Onion-Location").is_none());
    let descriptor = drop.handle(
        &Request {
            target: "/.well-known/nightside",
            ..get(Some(ADDR))
        },
        &mut store,
    );
    assert!(descriptor.header("Onion-Location").is_none());
    drop.set_onion_location(None).unwrap();
    assert!(
        drop.handle(&get(Some(ADDR)), &mut store)
            .header("Onion-Location")
            .is_none()
    );
}

/// A descriptor of `drop` with other carriers and a form hash, signed by
/// the vector owner.
fn descriptor_with(carriers: Vec<Carrier>, form: Option<Sha256>) -> Vec<u8> {
    let owner = support::owner();
    let mut unsigned = support::unsigned_descriptor("drop", owner.public.clone());
    unsigned.carriers = carriers;
    unsigned.form = form;
    unsigned
        .sign(&owner.private, Entropy::new([0x5c; 32]))
        .unwrap()
        .encode()
        .unwrap()
}

#[test]
fn form_bundle() {
    let script = b"/* nightside-form.js */ export {};".to_vec();
    let wasm = b"\0asm\x01\0\0\0".to_vec();
    let http = |addr: &str| Carrier {
        kind: CarrierKind::Http,
        addrs: vec![addr.into()],
        max: None,
    };
    // No form in the descriptor: refused.
    let mut drop = HttpDrop::new(descriptor_with(vec![http(ADDR)], None)).unwrap();
    assert_eq!(
        drop.set_form_bundle(script.clone(), wasm.clone()),
        Err(ConfigError::FormNotPinned)
    );
    // Another script's hash: refused.
    let pinned = Sha256(support::sha256(&script));
    let mut drop = HttpDrop::new(descriptor_with(vec![http(ADDR)], Some(pinned))).unwrap();
    assert_eq!(
        drop.set_form_bundle(b"other".to_vec(), wasm.clone()),
        Err(ConfigError::FormMismatch)
    );
    drop.set_form_bundle(script.clone(), wasm.clone()).unwrap();
    let mut store = MemoryStore::new();
    for (target, body, media) in [
        (
            "/v1/nightside-form.js",
            &script,
            "text/javascript; charset=utf-8",
        ),
        ("/v1/nightside-form.wasm", &wasm, "application/wasm"),
    ] {
        for method in ["GET", "HEAD"] {
            let r = Request {
                method,
                target,
                authorization: &[],
                content_type: &[],
                content_length: None,
                body: &[],
                via: None,
                now: NOW,
                random: [0; 16],
            };
            let response = drop.handle(&r, &mut store);
            assert_eq!(response.status, 200);
            assert_eq!(response.header("Content-Type"), Some(media));
            assert_eq!(
                response.header("Cache-Control"),
                Some("public, max-age=300")
            );
            assert_eq!(response.header("Access-Control-Allow-Origin"), Some("*"));
            let want: &[u8] = if method == "GET" { body } else { &[] };
            assert_eq!(response.body, want);
        }
        let r = Request {
            method: "POST",
            target,
            authorization: &[],
            content_type: &[],
            content_length: None,
            body: &[],
            via: None,
            now: NOW,
            random: [0; 16],
        };
        let response = drop.handle(&r, &mut store);
        assert_eq!(response.status, 405);
        let r = Request {
            method: "GET",
            target: &format!("{target}?v=1"),
            authorization: &[],
            content_type: &[],
            content_length: None,
            body: &[],
            via: None,
            now: NOW,
            random: [0; 16],
        };
        assert_eq!(drop.handle(&r, &mut store).status, 400);
    }
    // The no-script page never loads it.
    drop.set_no_script(true);
    let r = Request {
        method: "GET",
        target: "/v1/paste",
        authorization: &[],
        content_type: &[],
        content_length: None,
        body: &[],
        via: None,
        now: NOW,
        random: [0; 16],
    };
    let page = String::from_utf8(drop.handle(&r, &mut store).body).unwrap();
    assert!(!page.contains("nightside-form"));
}

#[test]
fn hostile_address_path_cannot_inject_markup() {
    let hostile = "https://drop.example.com/v1\"><script>alert(1)</script><x";
    let carriers = vec![Carrier {
        kind: CarrierKind::Http,
        addrs: vec![hostile.into()],
        max: None,
    }];
    let mut drop = HttpDrop::new(descriptor_with(carriers, None)).unwrap();
    drop.set_no_script(true);
    let path = "/v1\"><script>alert(1)</script><x";
    let mut store = MemoryStore::new();
    let target = format!("{path}/paste");
    let r = Request {
        method: "GET",
        target: &target,
        authorization: &[],
        content_type: &[],
        content_length: None,
        body: &[],
        via: None,
        now: NOW,
        random: [0; 16],
    };
    let page = drop.handle(&r, &mut store);
    assert_eq!(page.status, 200);
    let text = String::from_utf8(page.body).unwrap();
    assert!(!text.contains("<script"));
    assert!(!text.contains("<x"));
    assert!(
        text.contains("action=\"/v1&quot;&gt;&lt;script&gt;alert(1)&lt;/script&gt;&lt;x/paste\"")
    );
    // The answer pages link to the same escaped path.
    let ct = [FORM_CONTENT_TYPE];
    let r = post(&target, &ct, b"not a form", None);
    let answer = drop.handle(&r, &mut store);
    assert_eq!(answer.status, 400);
    let text = String::from_utf8(answer.body).unwrap();
    assert!(!text.contains("<script") && !text.contains("<x"));
    assert!(
        text.contains("href=\"/v1&quot;&gt;&lt;script&gt;alert(1)&lt;/script&gt;&lt;x/paste\"")
    );
}

#[test]
fn nothing_from_the_request_reaches_a_page() {
    // Every answer page is one of the fixed page files: no part of any
    // request, the file name included, is in any page.
    let fixed: Vec<Vec<u8>> = pages().into_iter().map(|p| p.3).collect();
    let drop = drop_for("http/descriptors/drop.cbor", true);
    let mut store = MemoryStore::new();
    for def in request_defs()
        .iter()
        .filter(|d| d.answer == Answer::Page && d.method == "POST")
    {
        if def.descriptor != "http/descriptors/drop.cbor" || !def.room || def.via.is_some() {
            continue;
        }
        let body = def.body_bytes();
        let content_type: Vec<&str> = def.content_type.into_iter().collect();
        let response = drop.handle(&post(&def.target, &content_type, &body, None), &mut store);
        assert!(fixed.contains(&response.body), "{}", def.name);
    }
    assert_eq!(fixed.len(), 2 + PAGE_CODES.len());
}

/// The modules the form loads on demand (H21, decision 78): refused
/// without the bundle, each served on its own like the main module, 404
/// when not given, never checked against the descriptor.
#[test]
fn form_modules_on_demand() {
    let script = b"/* nightside-form.js */ export {};".to_vec();
    let wasm = b"\0asm\x01\0\0\0".to_vec();
    let reply = b"\0asm\x01\0\0\0reply".to_vec();
    let discovery = b"\0asm\x01\0\0\0discovery".to_vec();
    let carriers = vec![Carrier {
        kind: CarrierKind::Http,
        addrs: vec![ADDR.into()],
        max: None,
    }];
    let pinned = Sha256(support::sha256(&script));
    let mut drop = HttpDrop::new(descriptor_with(carriers, Some(pinned))).unwrap();
    assert_eq!(
        drop.set_form_modules(Some(reply.clone()), None),
        Err(ConfigError::FormModulesWithoutBundle)
    );
    assert_eq!(drop.set_form_modules(None, None), Ok(()));
    drop.set_form_bundle(script, wasm).unwrap();
    let mut store = MemoryStore::new();
    fn request<'a>(method: &'a str, target: &'a str) -> Request<'a> {
        Request {
            method,
            target,
            authorization: &[],
            content_type: &[],
            content_length: None,
            body: &[],
            via: None,
            now: NOW,
            random: [0; 16],
        }
    }
    // The bundle without modules: both paths are 404, as when it is off.
    for target in [
        "/v1/nightside-form-reply.wasm",
        "/v1/nightside-form-discovery.wasm",
    ] {
        let response = drop.handle(&request("GET", target), &mut store);
        assert_eq!(response.code, Some(ErrorCode::NotFound), "{target}");
    }
    // The reply module only.
    drop.set_form_modules(Some(reply.clone()), None).unwrap();
    let response = drop.handle(
        &request("GET", "/v1/nightside-form-discovery.wasm"),
        &mut store,
    );
    assert_eq!(response.status, 404);
    // Both: served exactly as the main module is.
    drop.set_form_modules(Some(reply.clone()), Some(discovery.clone()))
        .unwrap();
    for (target, body) in [
        ("/v1/nightside-form-reply.wasm", &reply),
        ("/v1/nightside-form-discovery.wasm", &discovery),
    ] {
        for method in ["GET", "HEAD"] {
            let response = drop.handle(&request(method, target), &mut store);
            assert_eq!(response.status, 200);
            assert_eq!(response.header("Content-Type"), Some("application/wasm"));
            assert_eq!(
                response.header("Cache-Control"),
                Some("public, max-age=300")
            );
            assert_eq!(response.header("Access-Control-Allow-Origin"), Some("*"));
            let want: &[u8] = if method == "GET" { body } else { &[] };
            assert_eq!(response.body, want);
        }
        let response = drop.handle(&request("OPTIONS", target), &mut store);
        assert_eq!(response.status, 204);
        assert_eq!(
            response.header("Access-Control-Allow-Methods"),
            Some("GET, POST, PUT")
        );
        let response = drop.handle(&request("POST", target), &mut store);
        assert_eq!(response.code, Some(ErrorCode::Method));
        assert_eq!(response.header("Allow"), Some("GET, HEAD, OPTIONS"));
        let with_query = format!("{target}?x");
        let response = drop.handle(&request("GET", &with_query), &mut store);
        assert_eq!(response.code, Some(ErrorCode::Malformed));
        assert_eq!(drop.body_limit("GET", target, None), 0);
    }
}
