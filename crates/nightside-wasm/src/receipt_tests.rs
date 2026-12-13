// SPDX-License-Identifier: Apache-2.0 OR MIT
//! Native tests of receipts and replies across the sender, receipt-word,
//! reply and owner builds, against test-vectors/v1/receipt and reply.

use alloc::string::String;
use alloc::vec::Vec;
use std::path::PathBuf;

use nightside_core::Entropy;

use crate::error::Error;
use crate::layout::{ABSENT, Reader, Writer};

fn vectors() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../test-vectors/v1")
}

fn read(path: &str) -> Vec<u8> {
    std::fs::read(vectors().join(path)).unwrap()
}

/// The string value of `"key": "value"` in a sidecar. Not a JSON parser.
fn json_str(text: &str, key: &str) -> String {
    let needle = format!("\"{key}\": \"");
    let start = text.find(&needle).unwrap() + needle.len();
    let len = text[start..].find('"').unwrap();
    text[start..start + len].into()
}

fn hex(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
        .collect()
}

fn code(result: Result<impl core::fmt::Debug, Error>) -> (&'static str, Option<String>) {
    let e = result.unwrap_err();
    (e.code().name(), e.reason())
}

/// Every derivation vector: the token, the receipt id and their text forms,
/// and both reply public keys, from the phrase's bytes alone (no list).
#[test]
fn derivations_equal_every_vector() {
    for name in [
        "drawn-mlkem1024-p384",
        "drawn-xwing",
        "hyphens",
        "s17-example",
        "s17-listed",
    ] {
        let v = String::from_utf8(read(&format!("receipt/{name}.json"))).unwrap();
        let phrase = hex(&json_str(&v, "phrase_hex"));
        let out = crate::receipt::derive(&phrase).unwrap();
        let mut r = Reader::new(&out);
        assert_eq!(r.raw(32).unwrap(), hex(&json_str(&v, "token")), "{name}");
        assert_eq!(r.raw(52).unwrap(), json_str(&v, "token_text").as_bytes());
        assert_eq!(r.raw(32).unwrap(), hex(&json_str(&v, "receipt_id")));
        assert_eq!(
            r.raw(52).unwrap(),
            json_str(&v, "receipt_id_text").as_bytes()
        );
        r.finish().unwrap();
        for (suite, key) in [
            ("mlkem1024-p384", "reply_public_mlkem1024_p384"),
            ("xwing", "reply_public_xwing"),
        ] {
            assert_eq!(
                crate::receipt::reply_public_key(&phrase, suite).unwrap(),
                hex(&json_str(&v, key)),
                "{name} {suite}"
            );
        }
    }
}

/// Drawing from a vector's entropy gives its phrase (the generator is this
/// implementation's: the drawn vectors are informative).
#[test]
fn drawing_reproduces_the_drawn_vectors() {
    for name in ["drawn-mlkem1024-p384", "drawn-xwing"] {
        let v = String::from_utf8(read(&format!("receipt/{name}.json"))).unwrap();
        let seed: [u8; 32] = hex(&json_str(&v, "draw_entropy")).try_into().unwrap();
        let drawn = crate::words::draw(&json_str(&v, "draw_suite"), Entropy::new(seed)).unwrap();
        assert_eq!(drawn, json_str(&v, "phrase").as_bytes(), "{name}");
    }
    assert_eq!(
        code(crate::words::draw("frodokem", Entropy::new([1; 32]))).0,
        "suite-refused"
    );
}

#[test]
fn parsing_normalises_and_refuses_without_echoing_the_input() {
    let canonical = "abacus drop-down felt-tip t-shirt yo-yo zoom abdomen zone unwrapped wrath";
    let typed = "  ABACUS\tDrop-Down\n\nfelt-TIP  t-shirt\r\nYO-YO zoom\x0cabdomen   zone unwrapped WRATH \n";
    assert_eq!(
        crate::words::parse(typed.as_bytes()).unwrap(),
        canonical.as_bytes()
    );
    for bad in [
        "abacus zoom",
        "abacus zoom abdomen zone wrath abacus zoom abdomen zone gadget",
        "",
    ] {
        let e = crate::words::parse(bad.as_bytes()).unwrap_err();
        assert_eq!(e.code().name(), "phrase-invalid");
        assert_eq!(e.reason().as_deref(), Some("InvalidPhrase"));
        assert!(!alloc::format!("{e}").contains("abacus"));
    }
    assert_eq!(code(crate::words::parse(&[0xff, 0xfe])).0, "phrase-invalid");
    // Canonical form only, for the derivations: no list needed.
    assert_eq!(
        code(crate::receipt::derive(b"Abacus zoom")).1.as_deref(),
        Some("InvalidPhrase")
    );
}

/// The receipt-state bodies decode to their status and reply.
#[test]
fn receipt_states_read_back() {
    for suite in ["mlkem1024-p384", "xwing"] {
        let held = read(&format!("reply/{suite}/receipt-state-held.cbor"));
        let out = crate::receipt::read_receipt(200, &held).unwrap();
        let mut r = Reader::new(&out);
        assert_eq!((r.u32().unwrap(), r.u32().unwrap()), (0, 1));
        assert_eq!(r.opt().unwrap(), None);
        r.finish().unwrap();
        let acked = read(&format!("reply/{suite}/receipt-state-acknowledged.cbor"));
        let out = crate::receipt::read_receipt(200, &acked).unwrap();
        let mut r = Reader::new(&out);
        assert_eq!((r.u32().unwrap(), r.u32().unwrap()), (0, 2));
        assert_eq!(
            r.opt().unwrap().unwrap(),
            read(&format!("reply/{suite}/signed-reply.cbor"))
        );
    }
    let out = crate::receipt::read_receipt(404, &[0xa1, 0x01, 0x0a]).unwrap();
    assert_eq!(out, [0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 0xff, 0xff]);
    let out = crate::receipt::read_receipt(429, &[0xa1, 0x01, 0x0c]).unwrap();
    assert_eq!(out[..4], [1, 0, 0, 0]);
    assert_eq!(
        code(crate::receipt::read_receipt(200, b"junk")).0,
        "response-invalid"
    );
}

/// Every reply vector verifies and opens; every invalid one is refused
/// with the error its index names.
#[test]
fn reply_vectors_verify_open_and_refuse() {
    for suite in ["mlkem1024-p384", "xwing"] {
        let v = String::from_utf8(read(&format!("reply/{suite}/vector.json"))).unwrap();
        let ed = hex(&json_str(&v, "owner_ed25519_public"));
        let ml = hex(&json_str(&v, "owner_ml_dsa_87_public"));
        let id = hex(&json_str(&v, "receipt_id"));
        let signed = read(&format!("reply/{suite}/signed-reply.cbor"));
        let out = crate::reply::verify_reply_with(&ed, &ml, &id, &signed).unwrap();
        assert_eq!(out[..32], hex(&json_str(&v, "reply_sha256")));
        let envelope = &out[32..];
        assert_eq!(envelope, read(&format!("reply/{suite}/reply.cbor")));
        let phrase = json_str(&v, "phrase");
        let opened = crate::reply::open_reply(phrase.as_bytes(), envelope).unwrap();
        let mut r = Reader::new(&opened[32..]);
        assert_eq!(r.text().unwrap(), "reply/v1");
        assert_eq!(r.opt().unwrap(), None);
        assert_eq!((r.u32().unwrap(), r.u32().unwrap()), (1, 1));
        assert_eq!(r.text().unwrap(), "text");
        r.opt().unwrap();
        r.opt().unwrap();
        assert_eq!(r.bytes().unwrap(), json_str(&v, "reply_text").as_bytes());
        assert_eq!(r.text().unwrap(), "tip");
        assert_eq!(r.text().unwrap(), suite);
        r.finish().unwrap();

        let s17 = hex("6164b221c1139522cd5b7b395b0e181bc80c0715512821124046277f867a52f4");
        for (file, id, reason) in [
            (
                format!("reply/invalid/{suite}-sig-flipped.cbor"),
                &id,
                "SignatureInvalid",
            ),
            (
                format!("reply/invalid/{suite}-wrong-envelope-hash.cbor"),
                &id,
                "SignatureInvalid",
            ),
            (
                format!("reply/{suite}/signed-reply.cbor"),
                &s17,
                "SignatureInvalid",
            ),
        ] {
            let got = code(crate::reply::verify_reply_with(&ed, &ml, id, &read(&file)));
            assert_eq!(got, ("reply-invalid", Some(reason.into())), "{file}");
        }
        let bad = read(&format!("reply/invalid/{suite}-reply-with-receipt.cbor"));
        assert_eq!(
            code(crate::reply::open_reply(phrase.as_bytes(), &bad)),
            ("reply-invalid", Some("ReplyShape".into()))
        );
        // Another phrase does not open it.
        let other = "abacus abacus abacus abacus abacus abacus abacus abacus abacus abacus";
        assert_eq!(
            code(crate::reply::open_reply(other.as_bytes(), envelope)).0,
            "reply-invalid"
        );
    }
}

/// A seal request with every option absent but the message and the
/// phrase, as the JavaScript wrapper writes it.
fn request(profile: Option<&str>, phrase: Option<&[u8]>) -> Vec<u8> {
    let mut w = Writer::default();
    for text in [None, None, profile, None, None] {
        w.opt_text(text.map(String::from).as_ref()).unwrap();
    }
    w.bytes(b"Meet at nine.").unwrap();
    w.u32(0);
    w.opt_bytes(phrase).unwrap();
    w.finish()
}

#[cfg(feature = "owner")]
mod owner {
    use super::*;

    fn keys(descriptor: &str, suite: &str) -> Vec<u8> {
        let fixture = String::from_utf8(read(
            "../../packages/js/test/fixtures/signed-recipients.json",
        ))
        .unwrap();
        let mut w = Writer::default();
        let mut found = Vec::new();
        for entry in fixture.split('{').skip(2) {
            if entry.contains(&format!("\"descriptor\": \"{descriptor}\""))
                && entry.contains(&format!("\"suite\": \"{suite}\""))
            {
                found.push((
                    hex(&json_str(entry, "kid")),
                    hex(&json_str(entry, "private_key")),
                ));
            }
        }
        w.len(found.len()).unwrap();
        for (kid, key) in &found {
            w.bytes(kid).unwrap();
            w.text(suite).unwrap();
            w.bytes(key).unwrap();
        }
        w.finish()
    }

    /// Seal with a receipt, open as the owner, read the reply target, seal
    /// and sign a reply, then verify and open it as the sender, for both
    /// suites.
    #[test]
    fn the_whole_reply_loop() {
        let name = "several-recipients";
        let descriptor = read(&format!("signed/{name}.cbor"));
        let sidecar = String::from_utf8(read(&format!("signed/{name}.json"))).unwrap();
        let mut seeds = hex(&json_str(&sidecar, "owner_ed25519_seed"));
        seeds.extend(hex(&json_str(&sidecar, "owner_ml_dsa_87_seed")));
        for (n, suite) in ["mlkem1024-p384", "xwing"].into_iter().enumerate() {
            let phrase = crate::words::draw(suite, Entropy::new([n as u8 + 1; 32])).unwrap();
            // The type is needed: the descriptor accepts two.
            let mut w = Writer::default();
            for text in [None, Some("tip/v1"), Some("tip"), Some(suite), None] {
                w.opt_text(text.map(String::from).as_ref()).unwrap();
            }
            w.bytes(b"Meet at nine.").unwrap();
            w.u32(0);
            w.opt_bytes(Some(&phrase)).unwrap();
            let sealed =
                crate::sender::seal(&descriptor, &w.finish(), Entropy::new([7; 32])).unwrap();
            let opened = crate::owner::open(&sealed[32..], &keys(name, suite)).unwrap();
            let derived = crate::receipt::derive(&phrase).unwrap();
            let id = &derived[84..116];
            // The target follows the parts: find it from the end.
            let reply_key = crate::receipt::reply_public_key(&phrase, suite).unwrap();
            let mut target = Writer::default();
            target.u32(1);
            target.raw(id);
            target.raw(&derived[116..168]);
            target.text("tip").unwrap();
            target.text(suite).unwrap();
            target.bytes(&reply_key).unwrap();
            let target = target.finish();
            let mut facts = Writer::default();
            facts.raw(&target);
            facts.text("tip").unwrap();
            assert!(
                opened.ends_with(&facts.finish()),
                "{suite}: the reply target, then the profile"
            );

            // The reply-to file of the target reads back to the same target.
            // As `seal_reply` takes it: no leading u32 1, no id text.
            let given = [&target[4..36], &target[88..]].concat();
            let file = crate::owner_local::reply_to_text(&given).unwrap();
            assert!(file.starts_with("nightside reply target 1\nreceipt "));
            assert!(file.contains("\nprofile tip\n"));
            assert_eq!(
                crate::owner_local::read_reply_to(file.as_bytes()).unwrap(),
                target
            );

            let mut reply = Writer::default();
            reply.raw(&target[4..36]);
            reply.raw(&target[88..]);
            reply.opt_text(None).unwrap();
            reply.bytes(b"Received.").unwrap();
            reply.u32(0);
            let envelope =
                crate::owner_reply::seal_reply(&reply.finish(), Entropy::new([8; 32])).unwrap();
            let body = crate::owner_reply::sign_reply(
                &descriptor,
                id,
                &envelope,
                &seeds,
                Entropy::new([9; 32]),
            )
            .unwrap();
            let checked = crate::reply::verify_reply(&descriptor, id, &body).unwrap();
            assert_eq!(&checked[32..], envelope.as_slice());
            let read_back = crate::reply::open_reply(&phrase, &envelope).unwrap();
            assert!(read_back.windows(9).any(|w| w == b"Received."));

            // The wrong seeds are refused before signing.
            let mut wrong = seeds.clone();
            wrong[0] ^= 1;
            assert_eq!(
                code(crate::owner_reply::sign_reply(
                    &descriptor,
                    id,
                    &envelope,
                    &wrong,
                    Entropy::new([9; 32])
                ))
                .0,
                "key-invalid"
            );
        }
    }

    #[test]
    fn a_receipt_on_a_profile_without_replies_is_refused() {
        let descriptor = read("signed/all-fields.cbor");
        let phrase = crate::words::draw("xwing", Entropy::new([3; 32])).unwrap();
        let mut w = Writer::default();
        for text in [None, Some("secret/v1"), Some("secret"), Some("xwing"), None] {
            w.opt_text(text.map(String::from).as_ref()).unwrap();
        }
        w.bytes(b"x").unwrap();
        w.u32(0);
        w.opt_bytes(Some(&phrase)).unwrap();
        assert_eq!(
            code(crate::sender::seal(
                &descriptor,
                &w.finish(),
                Entropy::new([1; 32])
            )),
            ("receipt-refused", Some("ReceiptNotAllowed".into()))
        );
    }
}

/// The choice a seal would make, and whether its profile takes replies.
#[test]
fn choice_reports_profile_suite_and_replies() {
    let all = read("signed/all-fields.cbor");
    let choice = |fp: Option<&str>, t: Option<&str>, p: Option<&str>| {
        let mut w = Writer::default();
        for text in [fp, t, p, None] {
            w.opt_text(text.map(String::from).as_ref()).unwrap();
        }
        crate::receipt::choice(&all, &w.finish())
    };
    let out = choice(None, Some("secret/v1"), Some("secret")).unwrap();
    let mut r = Reader::new(&out);
    assert_eq!(r.text().unwrap(), "secret");
    assert_eq!(r.text().unwrap(), "mlkem1024-p384");
    assert_eq!(r.u32().unwrap(), 0);
    let out = choice(None, Some("tip/v1"), Some("tip")).unwrap();
    assert_eq!(out[out.len() - 4..], [1, 0, 0, 0]);
    // The order of `seal`: the fingerprint, then the type, then the profile.
    let wrong = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    assert_eq!(
        code(choice(Some(wrong), None, None)).0,
        "fingerprint-mismatch"
    );
    assert_eq!(code(choice(None, None, Some("tip"))).0, "type-refused");
    assert_eq!(
        code(choice(None, Some("tip/v1"), None)).0,
        "profile-refused"
    );
    // A seal request with no phrase still reads.
    let req = request(Some("tip"), None);
    assert!(req.ends_with(&ABSENT.to_le_bytes()));
}

/// The receipt request carries the token in its path and the receipt id
/// before it.
#[test]
fn receipt_request_targets_the_token() {
    let minimal = read("signed/minimal.cbor");
    let v = String::from_utf8(read("receipt/s17-listed.json")).unwrap();
    let phrase = hex(&json_str(&v, "phrase_hex"));
    let out = crate::receipt::receipt_request(&minimal, &phrase, None).unwrap();
    let mut r = Reader::new(&out);
    assert_eq!(r.raw(32).unwrap(), hex(&json_str(&v, "receipt_id")));
    assert_eq!(r.text().unwrap(), "GET");
    assert_eq!(
        r.text().unwrap(),
        format!(
            "https://drop.example.com/v1/receipts/{}",
            json_str(&v, "token_text")
        )
    );
    assert_eq!(r.u32().unwrap(), 0);
    r.finish().unwrap();
    assert_eq!(
        code(crate::receipt::receipt_request(
            &minimal,
            &phrase,
            Some("https://other.example.com/v1")
        ))
        .0,
        "address-refused"
    );
}
