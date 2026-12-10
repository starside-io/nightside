// SPDX-License-Identifier: Apache-2.0 OR MIT
//! Native tests of the discovery build against test-vectors/v1/discovery.
//! The JavaScript tests run every case of the vectors through the module;
//! these check the layouts and the codes.

use alloc::string::String;
use alloc::vec::Vec;
use std::path::PathBuf;

use crate::discovery::{
    CHECK_KEY_ADDRESS, CHECK_PIN, CHECK_RECORD, address, answer, check_fingerprint, lookup, query,
    record,
};
use crate::error::Error;
use crate::layout::{Reader, Writer};

fn read(path: &str) -> Vec<u8> {
    std::fs::read(
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../test-vectors/v1/discovery")
            .join(path),
    )
    .unwrap()
}

fn code(result: Result<impl core::fmt::Debug, Error>) -> (&'static str, Option<String>) {
    let e = result.unwrap_err();
    (e.code().name(), e.reason())
}

const K: &str = "rr6gbckj44s6mx7eo5bwzfzaeykj4q43q2xi5fsqnzlib3wadfhq";
const NAME: &str = "tips._nightside.example.com";

#[test]
fn addresses_of_each_form() {
    let out = address("HTTPS://drop.example.com/v1").unwrap();
    let mut r = Reader::new(&out);
    assert_eq!(r.u32().unwrap(), 0);
    assert_eq!(r.text().unwrap(), "HTTPS://drop.example.com/v1");
    r.finish().unwrap();

    let out = address(&format!("NS1:{}@Drop.Example.COM", K.to_uppercase())).unwrap();
    let mut r = Reader::new(&out);
    assert_eq!(r.u32().unwrap(), 1);
    assert_eq!(r.text().unwrap(), format!("ns1:{K}@drop.example.com"));
    assert_eq!(r.raw(52).unwrap(), K.as_bytes());
    assert_eq!(r.text().unwrap(), "drop.example.com");
    assert_eq!(
        r.text().unwrap(),
        "https://drop.example.com/.well-known/nightside"
    );
    assert_eq!(r.u32().unwrap(), 0);
    r.finish().unwrap();

    let out = address("Tips@Example.COM").unwrap();
    let mut r = Reader::new(&out);
    assert_eq!(r.u32().unwrap(), 2);
    assert_eq!(r.text().unwrap(), "tips@example.com");
    assert_eq!(r.text().unwrap(), NAME);
    r.finish().unwrap();

    for (input, reason) in [
        ("example.com", "NotAnAddress"),
        ("tips@bücher.example", "ULabel"),
        ("tips.desk@example.com", "InvalidNameAddress"),
        ("ns1:abc@drop.example.com", "InvalidKeyAddress"),
    ] {
        assert_eq!(
            code(address(input)),
            ("address-invalid", Some(reason.into())),
            "{input}"
        );
    }
}

#[test]
fn the_query_is_the_vector() {
    assert_eq!(query(NAME).unwrap(), read("doh/query.bin"));
    assert_eq!(code(query("bad name..x")).0, "address-invalid");
}

#[test]
fn answers_and_lookups() {
    let out = answer(&read("doh/ok-authenticated.bin"), NAME).unwrap();
    let mut r = Reader::new(&out);
    assert_eq!(r.u32().unwrap(), 1);
    assert_eq!(r.opt().unwrap(), Some(&300u32.to_le_bytes()[..]));
    assert_eq!(r.u32().unwrap(), 1);
    assert_eq!(r.u32().unwrap(), 2);
    r.bytes().unwrap();
    r.bytes().unwrap();
    r.finish().unwrap();

    let out = lookup(&read("doh/ok-one-record.bin"), NAME, 0).unwrap();
    let mut r = Reader::new(&out);
    assert_eq!(r.u32().unwrap(), 0);
    assert_eq!(r.raw(52).unwrap(), K.as_bytes());
    assert_eq!(
        r.text().unwrap(),
        "https://drop.example.net/.well-known/nightside"
    );
    r.finish().unwrap();
    let onion = lookup(&read("doh/ok-one-record.bin"), NAME, 2).unwrap();
    assert!(onion.ends_with(b"http://exampleabcxyz.onion/.well-known/nightside"));

    for (file, got) in [
        ("doh/servfail.bin", ("lookup-failed", "ServFail")),
        ("doh/refused.bin", ("lookup-failed", "Rcode(5)")),
        ("doh/tc-set.bin", ("lookup-failed", "DnsTruncatedFlag")),
        ("doh/nxdomain.bin", ("record-invalid", "NoRecord")),
    ] {
        assert_eq!(
            code(lookup(&read(file), NAME, 0)),
            (got.0, Some(got.1.into())),
            "{file}"
        );
    }
}

#[test]
fn records_select_one() {
    let mut w = Writer::default();
    w.u32(2);
    w.u32(1);
    w.bytes(b"v=spf1 -all").unwrap();
    w.u32(2);
    w.bytes(format!("v=ns1; k={}", &K[..20]).as_bytes())
        .unwrap();
    w.bytes(format!("{}; o=http://exampleabcxyz.onion/v1", &K[20..]).as_bytes())
        .unwrap();
    let out = record(&w.finish()).unwrap();
    let mut r = Reader::new(&out);
    assert_eq!(r.raw(52).unwrap(), K.as_bytes());
    assert_eq!(r.opt().unwrap(), None);
    assert_eq!(r.opt().unwrap(), None);
    assert_eq!(r.text().unwrap(), "http://exampleabcxyz.onion");
    assert_eq!(r.text().unwrap(), "http://exampleabcxyz.onion/v1");
    r.finish().unwrap();

    let mut w = Writer::default();
    w.u32(0);
    assert_eq!(
        code(record(&w.finish())),
        ("record-invalid", Some("NoRecord".into()))
    );
}

#[test]
fn fingerprint_checks() {
    let other = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    for kind in [CHECK_KEY_ADDRESS, CHECK_RECORD, CHECK_PIN] {
        assert_eq!(check_fingerprint(kind, K, K), Ok(()));
    }
    assert_eq!(
        code(check_fingerprint(CHECK_KEY_ADDRESS, K, other)),
        ("fingerprint-mismatch", Some("FingerprintMismatch".into()))
    );
    assert_eq!(
        code(check_fingerprint(CHECK_RECORD, K, other)),
        ("fingerprint-mismatch", Some("FingerprintMismatch".into()))
    );
    let e = check_fingerprint(CHECK_PIN, K, other).unwrap_err();
    assert_eq!(e.reason().as_deref(), Some("PinMismatch"));
    let text = alloc::format!("{e}");
    assert!(
        text.contains(K) && text.contains(other),
        "both shown: {text}"
    );
    assert_eq!(
        code(check_fingerprint(CHECK_PIN, K, "short")).0,
        "fingerprint-invalid"
    );
}
