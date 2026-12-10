// SPDX-License-Identifier: Apache-2.0 OR MIT
//! Native tests of the HTTP carrier's client layouts: the sender side, the
//! owner side, and a whole cycle through the drop handler.

use alloc::string::String;
use alloc::vec::Vec;
use std::path::PathBuf;

use crate::carrier::{descriptor_url, read_descriptor, read_send, send_request};
use crate::error::{Code, Error};
use crate::layout::{ABSENT, Reader};

fn read(path: &str) -> Vec<u8> {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../test-vectors/v1");
    std::fs::read(root.join(path)).unwrap()
}

fn rule<T: core::fmt::Debug>(result: Result<T, Error>) -> String {
    match result {
        Err(Error::Rule(_, text)) => text,
        other => panic!("expected a rule error, got {other:?}"),
    }
}

/// The code name of a failed call.
fn code<T: core::fmt::Debug>(result: Result<T, Error>) -> &'static str {
    result.unwrap_err().code().name()
}

/// The status result of a reader: `None` on success, else the code.
fn status_result(out: &[u8]) -> Option<Option<String>> {
    let mut r = Reader::new(out);
    match r.u32().unwrap() {
        0 => None,
        1 => Some(r.opt_text().unwrap().map(String::from)),
        other => panic!("result tag {other}"),
    }
}

/// A request layout, read back: method, URL, header fields, and the
/// reader for what follows.
fn parse_request<'a>(r: &mut Reader<'a>) -> (String, String, Vec<(String, String)>) {
    let method = r.text().unwrap().into();
    let url = r.text().unwrap().into();
    let n = r.u32().unwrap();
    let headers = (0..n)
        .map(|_| (r.text().unwrap().into(), r.text().unwrap().into()))
        .collect();
    (method, url, headers)
}

#[test]
fn descriptor_url_is_origin_rooted_and_https_unless_onion() {
    assert_eq!(
        descriptor_url("https://drop.example.com/v1").unwrap(),
        "https://drop.example.com/.well-known/nightside"
    );
    assert_eq!(
        descriptor_url("https://drop.example.com:8443").unwrap(),
        "https://drop.example.com:8443/.well-known/nightside"
    );
    assert_eq!(
        descriptor_url("http://exampleabcxyz.onion/v1").unwrap(),
        "http://exampleabcxyz.onion/.well-known/nightside"
    );
    for bad in [
        "http://drop.example.com/v1",
        "http://127.0.0.1:8080",
        "ftp://drop.example.com",
        "drop.example.com",
        "https://user@drop.example.com",
    ] {
        assert!(
            rule(descriptor_url(bad)).starts_with("the descriptor location"),
            "{bad}"
        );
    }
}

#[test]
fn read_descriptor_checks_status_signature_and_pin() {
    let minimal = read("signed/minimal.cbor");
    let out = read_descriptor(200, &minimal, None).unwrap();
    let mut r = Reader::new(&out);
    assert_eq!(r.u32().unwrap(), 0);
    assert_eq!(
        out[4..56],
        *b"rr6gbckj44s6mx7eo5bwzfzaeykj4q43q2xi5fsqnzlib3wadfhq"
    );
    assert!(
        read_descriptor(
            200,
            &minimal,
            Some("rr6gbckj44s6mx7eo5bwzfzaeykj4q43q2xi5fsqnzlib3wadfhq")
        )
        .is_ok()
    );
    let other = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    assert!(rule(read_descriptor(200, &minimal, Some(other))).contains("pinned"));
    assert_eq!(
        code(read_descriptor(200, &minimal, Some(other))),
        "fingerprint-mismatch"
    );
    assert!(rule(read_descriptor(200, &minimal, Some("short"))).contains("52 characters"));
    assert_eq!(
        code(read_descriptor(200, &minimal, Some("short"))),
        "fingerprint-invalid"
    );
    let mut tampered = minimal.clone();
    let last = tampered.len() - 1;
    tampered[last] ^= 1;
    assert!(matches!(
        read_descriptor(200, &tampered, None),
        Err(Error::Core(Code::DescriptorInvalid, _))
    ));
    let not_found = read("http/examples/error-not-found.cbor");
    assert_eq!(
        status_result(&read_descriptor(404, &not_found, None).unwrap()),
        Some(Some("not-found".into()))
    );
    assert_eq!(
        status_result(&read_descriptor(502, b"<html>", None).unwrap()),
        Some(None)
    );
}

#[test]
fn send_request_picks_the_address_and_checks_the_cap() {
    let minimal = read("signed/minimal.cbor");
    let drop = read("http/descriptors/drop.cbor");
    let drop_max = read("http/descriptors/drop-max.cbor");
    let envelope = read("sealed/xwing-one-recipient.cbor");

    let out = send_request(&minimal, &envelope, None).unwrap();
    let mut r = Reader::new(&out[32..]);
    assert_eq!(
        hex(&out[..32]),
        "2c60b69aac845481d16d59bf3a8ab8562a18f864d190dc1e52627374f06ebba5"
    );
    assert_eq!(
        r.text().unwrap(),
        "frqlngvmqrkidulnlg7tvcvykyvbr6de2ginyhssmjzxj4doxosq"
    );
    let (method, url, headers) = parse_request(&mut r);
    r.finish().unwrap();
    assert_eq!(method, "POST");
    assert_eq!(url, "https://drop.example.com/v1/messages");
    assert_eq!(
        headers,
        [("Content-Type".into(), "application/cbor".into())]
    );

    // The onion address only when given.
    let out = send_request(&drop, &envelope, None).unwrap();
    assert!(String::from_utf8_lossy(&out).contains("https://drop.example.com/v1/messages"));
    let out = send_request(&drop, &envelope, Some("http://exampleabcxyz.onion/v1")).unwrap();
    assert!(String::from_utf8_lossy(&out).contains("http://exampleabcxyz.onion/v1/messages"));
    assert!(
        rule(send_request(
            &drop,
            &envelope,
            Some("https://other.example/v1")
        ))
        .contains("does not list")
    );
    assert_eq!(
        code(send_request(
            &drop,
            &envelope,
            Some("https://other.example/v1")
        )),
        "address-refused"
    );

    // drop-max: the http carrier's max of 1,024 caps the body.
    assert!(rule(send_request(&drop_max, &envelope, None)).contains("compact cap of 1024"));
    assert_eq!(
        code(send_request(&drop_max, &envelope, None)),
        "over-compact-cap"
    );
    assert!(send_request(&drop_max, &envelope, Some("http://exampleabcxyz.onion/v1")).is_ok());

    // Not an envelope.
    assert!(matches!(
        send_request(&minimal, b"\xa0", None),
        Err(Error::Core(Code::EnvelopeInvalid, _))
    ));
}

#[test]
fn the_description_carries_kinds_maxes_and_limits() {
    let out = read_descriptor(200, &read("http/descriptors/drop-max.cbor"), None).unwrap();
    let mut r = Reader::new(&out[4 + 52..]);
    for _ in 0..3 {
        let n = r.u32().unwrap();
        for _ in 0..n {
            r.text().unwrap();
        }
    }
    assert_eq!(r.u32().unwrap(), 2);
    assert_eq!(r.text().unwrap(), "https://drop.example.com/v1");
    assert_eq!(r.text().unwrap(), "http");
    assert_eq!(r.opt().unwrap(), Some(&1024u64.to_le_bytes()[..]));
    assert_eq!(r.text().unwrap(), "http://exampleabcxyz.onion/v1");
    assert_eq!(r.text().unwrap(), "onion");
    assert_eq!(r.opt().unwrap(), None);
    assert_eq!(r.u64().unwrap(), 262_144);
    assert_eq!(r.u64().unwrap(), 2_147_483_648);
    r.finish().unwrap();
}

#[test]
fn read_send_takes_any_2xx_and_ignores_the_body() {
    assert_eq!(status_result(&read_send(204, b"").unwrap()), None);
    assert_eq!(status_result(&read_send(200, b"anything").unwrap()), None);
    assert_eq!(status_result(&read_send(299, b"\xff").unwrap()), None);
    let suite = read("http/examples/error-suite.cbor");
    assert_eq!(
        status_result(&read_send(422, &suite).unwrap()),
        Some(Some("suite".into()))
    );
    assert_eq!(
        status_result(&read_send(302, b"").unwrap()),
        Some(None),
        "a redirect is not a commit"
    );
    // An error body with a trailing byte is not an `error`.
    assert_eq!(
        status_result(&read_send(422, b"\xa1\x01\x04\x00").unwrap()),
        Some(None)
    );
    let mut absent = Vec::new();
    absent.extend_from_slice(&1u32.to_le_bytes());
    absent.extend_from_slice(&ABSENT.to_le_bytes());
    assert_eq!(read_send(500, b"").unwrap(), absent);
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[cfg(feature = "owner")]
mod owner {
    use alloc::string::String;
    use alloc::vec::Vec;

    use nightside_core::{Entropy, SuiteId, generate_key_pair};

    use super::{code, hex, read, rule, status_result};
    use crate::error::{Code, Error};
    use crate::layout::Writer;
    use crate::owner_carrier::{CALL_INBOX, owner_request, read_ack, read_fetch, read_inbox};

    fn unhex(text: &str) -> Vec<u8> {
        (0..text.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
            .collect()
    }

    fn json_str(text: &str, key: &str) -> String {
        let needle = format!("\"{key}\": \"");
        let start = text.find(&needle).unwrap() + needle.len();
        let len = text[start..].find('"').unwrap();
        text[start..start + len].into()
    }

    /// The owner seeds of signed/minimal.cbor, which also sign every
    /// descriptor of http/descriptors.
    pub fn seeds() -> Vec<u8> {
        let sidecar = String::from_utf8(read("signed/minimal.json")).unwrap();
        let mut seeds = unhex(&json_str(&sidecar, "owner_ed25519_seed"));
        seeds.extend(unhex(&json_str(&sidecar, "owner_ml_dsa_87_seed")));
        seeds
    }

    pub fn inbox_call(time: u64, address: Option<&str>) -> Vec<u8> {
        let mut w = Writer::default();
        w.u32(CALL_INBOX);
        w.opt_text(address.map(String::from).as_ref()).unwrap();
        w.u64(time);
        w.opt_bytes(None).unwrap();
        w.finish()
    }

    #[test]
    fn owner_request_refuses_keys_that_are_not_the_owners() {
        let minimal = read("signed/minimal.cbor");
        let call = inbox_call(1_796_637_642, None);
        let mut wrong = seeds();
        wrong[0] ^= 1;
        assert!(
            rule(owner_request(
                &minimal,
                &call,
                &wrong,
                Entropy::new([1; 32])
            ))
            .contains("not the descriptor's owner key")
        );
        assert_eq!(
            code(owner_request(
                &minimal,
                &call,
                &wrong,
                Entropy::new([1; 32])
            )),
            "key-invalid"
        );
        assert!(
            rule(owner_request(
                &minimal,
                &call,
                &[0; 63],
                Entropy::new([1; 32])
            ))
            .contains("32 bytes")
        );
        assert!(owner_request(&minimal, &call, &seeds(), Entropy::new([1; 32])).is_ok());
        let unknown = {
            let mut c = call.clone();
            c[0] = 9;
            c
        };
        assert_eq!(
            owner_request(&minimal, &unknown, &seeds(), Entropy::new([1; 32])),
            Err(Error::Layout)
        );
    }

    #[test]
    fn readers_map_status_and_check_bodies() {
        let inbox = read("http/examples/inbox.cbor");
        let out = read_inbox(200, &inbox).unwrap();
        assert_eq!(&out[..8], &[0, 0, 0, 0, 2, 0, 0, 0]);
        assert_eq!(
            hex(&out[8..40]),
            "afeb62d4fda5083b425d777b772941f8f4f6ce2418e9d71111cde391996606a0"
        );
        let auth = read("http/examples/error-auth.cbor");
        assert_eq!(
            status_result(&read_inbox(401, &auth).unwrap()),
            Some(Some("auth".into()))
        );
        assert!(matches!(
            read_inbox(200, b"\x00"),
            Err(Error::Rule(Code::ResponseInvalid, _))
        ));
        let envelope = read("sealed/xwing-one-recipient.cbor");
        let id = unhex("2c60b69aac845481d16d59bf3a8ab8562a18f864d190dc1e52627374f06ebba5");
        assert_eq!(
            status_result(&read_fetch(200, &envelope, &id).unwrap()),
            None
        );
        assert_eq!(
            status_result(
                &read_fetch(
                    200,
                    &envelope,
                    b"frqlngvmqrkidulnlg7tvcvykyvbr6de2ginyhssmjzxj4doxosq"
                )
                .unwrap()
            ),
            None
        );
        let mut other = id.clone();
        other[0] ^= 1;
        assert!(rule(read_fetch(200, &envelope, &other)).contains("not the id requested"));
        assert_eq!(code(read_fetch(200, &envelope, &other)), "response-invalid");
        assert!(rule(read_fetch(200, &envelope, b"short")).contains("52-character"));
        assert_eq!(
            code(read_fetch(200, &envelope, b"short")),
            "request-invalid"
        );
        assert_eq!(status_result(&read_ack(204, b"").unwrap()), None);
        assert_eq!(
            status_result(&read_ack(200, b"").unwrap()),
            Some(None),
            "ack succeeds with 204 only"
        );
    }

    const HTTP_FIXTURE: &str = "../../packages/js/test/fixtures/http-drop-recipients.json";

    /// The private keys of the recipients of
    /// test-vectors/v1/http/descriptors/drop.cbor, derived as
    /// crates/nightside-carriers/tests/support/http.rs does:
    /// `generate_key_pair(suite, SHA-256("nightside http vector recipient
    /// drop KID SUITE"))`, kid in hex. Each derived public key must equal
    /// the one in the descriptor.
    fn http_fixture_text() -> String {
        let d = nightside_core::Descriptor::decode(&read("http/descriptors/drop.cbor")).unwrap();
        let mut text = String::from(
            "{\n  \"note\": \"Private keys of the recipients of test-vectors/v1/http/descriptors/drop.cbor, derived as crates/nightside-carriers/tests/support/http.rs does: generate_key_pair(suite, SHA-256(\\\"nightside http vector recipient drop KID SUITE\\\")), kid in hex, suite by name. Checked by crates/nightside-wasm (http_fixture_matches_the_drop_descriptor). Test keys only.\",\n  \"keys\": [\n",
        );
        let mut entries = Vec::new();
        for r in &d.recipients {
            for (suite, public_key) in r.keys.iter() {
                let label = format!(
                    "nightside http vector recipient drop {} {}",
                    hex(r.kid.as_bytes()),
                    suite.name()
                );
                let pair =
                    generate_key_pair(suite, Entropy::new(libcrux_sha2::sha256(label.as_bytes())))
                        .unwrap();
                assert_eq!(&pair.public_key, public_key, "{label}");
                entries.push(format!(
                    "    {{\n      \"kid\": \"{}\",\n      \"suite\": \"{}\",\n      \"private_key\": \"{}\"\n    }}",
                    hex(r.kid.as_bytes()),
                    suite.name(),
                    hex(pair.private_key.as_bytes())
                ));
            }
        }
        assert_eq!(entries.len(), 6);
        assert!(d.suites.contains(&SuiteId::XWing));
        text.push_str(&entries.join(",\n"));
        text.push_str("\n  ]\n}\n");
        text
    }

    #[test]
    fn http_fixture_matches_the_drop_descriptor() {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(HTTP_FIXTURE);
        let expected = http_fixture_text();
        if std::env::var_os("NIGHTSIDE_WRITE_FIXTURE").is_some() {
            std::fs::write(&path, &expected).unwrap();
        }
        let on_disk = std::fs::read_to_string(&path).unwrap();
        assert_eq!(
            on_disk, expected,
            "regenerate with NIGHTSIDE_WRITE_FIXTURE=1 cargo test -p nightside-wasm --all-features"
        );
    }
}

/// A whole cycle through the layouts only: seal, send through the drop
/// handler, list, fetch, ack, list again.
#[cfg(all(feature = "owner", feature = "drop"))]
mod cycle {
    use alloc::string::String;
    use alloc::vec::Vec;

    use nightside_carriers::http::MemoryStore;
    use nightside_core::Entropy;

    use super::owner::{inbox_call, seeds};
    use super::{parse_request, read, status_result};
    use crate::handler::Handler;
    use crate::handler_tests::{Req, drive};
    use crate::layout::{Reader, Writer};
    use crate::owner_carrier::{
        CALL_ACK, CALL_FETCH, owner_request, read_ack, read_fetch, read_inbox,
    };

    const ORIGIN: &str = "https://drop.example.com";
    const NOW: u64 = 1_796_637_642;

    /// Sends a signed owner request to the handler: returns status and body.
    fn call(
        h: &mut Handler,
        store: &mut MemoryStore,
        layout: &[u8],
        entropy: u8,
    ) -> (u16, Vec<u8>, Vec<u8>) {
        let minimal = read("signed/minimal.cbor");
        let out = owner_request(&minimal, layout, &seeds(), Entropy::new([entropy; 32])).unwrap();
        let mut r = Reader::new(&out);
        let (method, url, headers) = parse_request(&mut r);
        let body = r.bytes().unwrap().to_vec();
        r.finish().unwrap();
        let target = url.strip_prefix(ORIGIN).unwrap();
        let req = Req {
            method: &method,
            target,
            authorization: headers
                .iter()
                .filter(|(n, _)| n == "Authorization")
                .map(|(_, v)| v.clone())
                .collect(),
            content_type: headers
                .iter()
                .find(|(n, _)| n == "Content-Type")
                .map(|_| "application/cbor"),
            body: &body,
            now: NOW,
        };
        let (status, response) = drive(h, &req, store);
        (status, response, out)
    }

    #[test]
    fn seal_send_list_fetch_ack() {
        let minimal = read("signed/minimal.cbor");
        let mut h = Handler::new(&minimal, Some(60)).unwrap();
        let mut store = MemoryStore::new();

        // fingerprint, type, profile, suite and from, all absent.
        let mut w = Writer::default();
        for _ in 0..5 {
            w.opt_text(None).unwrap();
        }
        w.bytes(b"hello").unwrap();
        w.u32(0);
        // No receipt phrase.
        w.u32(crate::layout::ABSENT);
        let sealed = crate::sender::seal(&minimal, &w.finish(), Entropy::new([3; 32])).unwrap();
        let (id, envelope) = sealed.split_at(32);

        let out = crate::carrier::send_request(&minimal, envelope, None).unwrap();
        assert_eq!(&out[..32], id);
        let mut r = Reader::new(&out[32..]);
        let id_text: String = r.text().unwrap().into();
        let (method, url, _) = parse_request(&mut r);
        let req = Req {
            method: &method,
            target: url.strip_prefix(ORIGIN).unwrap(),
            authorization: Vec::new(),
            content_type: Some("application/cbor"),
            body: envelope,
            now: NOW,
        };
        let (status, body) = drive(&mut h, &req, &mut store);
        assert_eq!(status, 204);
        assert_eq!(
            status_result(&crate::carrier::read_send(status, &body).unwrap()),
            None
        );

        let (status, body, signed) = call(&mut h, &mut store, &inbox_call(NOW, None), 4);
        let listed = read_inbox(status, &body).unwrap();
        let mut r = Reader::new(&listed);
        assert_eq!((r.u32().unwrap(), r.u32().unwrap()), (0, 1));
        assert_eq!(r.raw(32).unwrap(), id);
        assert_eq!(r.raw(52).unwrap(), id_text.as_bytes());
        assert_eq!(r.u64().unwrap(), envelope.len() as u64);
        assert_eq!(r.u64().unwrap(), NOW - NOW % 3_600);
        assert_eq!(r.bytes().unwrap().len(), 8);
        assert_eq!(r.u32().unwrap(), 0);
        r.finish().unwrap();

        // The same signed request again is a replay: 401 auth.
        let mut r = Reader::new(&signed);
        let (_, url, headers) = parse_request(&mut r);
        let replay = Req {
            method: "GET",
            target: url.strip_prefix(ORIGIN).unwrap(),
            authorization: alloc::vec![headers[0].1.clone()],
            content_type: None,
            body: &[],
            now: NOW,
        };
        let (status, body) = drive(&mut h, &replay, &mut store);
        assert_eq!(
            status_result(&read_inbox(status, &body).unwrap()),
            Some(Some("auth".into()))
        );

        let mut w = Writer::default();
        w.u32(CALL_FETCH);
        w.opt_text(None).unwrap();
        w.u64(NOW);
        w.bytes(id_text.as_bytes()).unwrap();
        let (status, body, _) = call(&mut h, &mut store, &w.finish(), 5);
        assert_eq!(body, envelope);
        assert_eq!(status_result(&read_fetch(status, &body, id).unwrap()), None);

        let mut w = Writer::default();
        w.u32(CALL_ACK);
        w.opt_text(None).unwrap();
        w.u64(NOW);
        w.u32(1);
        w.bytes(id).unwrap();
        let (status, body, _) = call(&mut h, &mut store, &w.finish(), 6);
        assert_eq!(status_result(&read_ack(status, &body).unwrap()), None);

        let (status, body, _) = call(&mut h, &mut store, &inbox_call(NOW, None), 7);
        let listed = read_inbox(status, &body).unwrap();
        assert_eq!(&listed[..8], &[0, 0, 0, 0, 0, 0, 0, 0]);
        assert_eq!(h.pending(), 0);
    }
}
