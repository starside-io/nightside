// SPDX-License-Identifier: Apache-2.0 OR MIT
//! `HttpDrop::commit_envelope`: an envelope that came by another carrier
//! than a request body is committed through the H6 checks and the store,
//! with the caller's compact cap (spec/carriers/dns.md, N4).

#![cfg(all(feature = "drop", feature = "test-util"))]

use nightside_carriers::http::{ErrorCode, HttpDrop, MemoryStore};

#[path = "support/http.rs"]
mod support;

use support::{NOW, read_v1};

fn drop() -> HttpDrop {
    HttpDrop::new(read_v1("http/descriptors/drop.cbor")).unwrap()
}

#[test]
fn commits_once_and_takes_a_repeat() {
    let drop = drop();
    let mut store = MemoryStore::new();
    let envelope = read_v1("sealed/xwing-one-recipient.cbor");
    let first = drop.commit_envelope_sync(NOW, 4_096, &envelope, &mut store);
    assert_eq!((first.status, first.code), (204, None));
    let entries = store.entries().count();
    assert!(entries > 0);
    // A repeat of a held envelope is taken again and stored once.
    let again = drop.commit_envelope_sync(NOW, 4_096, &envelope, &mut store);
    assert_eq!((again.status, again.code), (204, None));
    assert_eq!(store.entries().count(), entries);
}

#[test]
fn the_cap_is_the_callers() {
    let drop = drop();
    let mut store = MemoryStore::new();
    let envelope = read_v1("sealed/xwing-one-recipient.cbor");
    let len = envelope.len() as u64;
    let over = drop.commit_envelope_sync(NOW, len - 1, &envelope, &mut store);
    assert_eq!(over.code, Some(ErrorCode::TooLarge));
    assert_eq!(store.entries().count(), 0);
    let exact = drop.commit_envelope_sync(NOW, len, &envelope, &mut store);
    assert_eq!(exact.code, None);
}

#[test]
fn h6_checks_name_the_failure() {
    let drop = drop();
    let mut store = MemoryStore::new();
    for (file, code) in [
        ("http/envelopes/trailing-byte.cbor", ErrorCode::Malformed),
        ("http/envelopes/sealed-marker.cbor", ErrorCode::Sealed),
        ("http/envelopes/enc-wrong-length.cbor", ErrorCode::Recipient),
        (
            "http/envelopes/part0-final-16-bytes.cbor",
            ErrorCode::Layout,
        ),
    ] {
        let response = drop.commit_envelope_sync(NOW, 4_096, &read_v1(file), &mut store);
        assert_eq!(response.code, Some(code), "{file}");
    }
    assert_eq!(store.entries().count(), 0);
}

#[test]
fn no_room_is_full() {
    let drop = drop();
    let mut store = MemoryStore::with_quota(0);
    let envelope = read_v1("sealed/xwing-one-recipient.cbor");
    let response = drop.commit_envelope_sync(NOW, 4_096, &envelope, &mut store);
    assert_eq!(
        (response.status, response.code),
        (503, Some(ErrorCode::Full))
    );
}
