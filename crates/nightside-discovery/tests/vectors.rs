// SPDX-License-Identifier: Apache-2.0 OR MIT
//! Checks test-vectors/v1/discovery/: every file equals what
//! tests/support/vectors.rs generates, and every case gives, through the
//! public API, exactly the result written down for it.

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

use nightside_discovery::{
    Address, Record, decode_response, encode_query, parse_address, select_record,
};

#[path = "support/vectors.rs"]
mod vectors;

use vectors::{AddressExpect, DohExpect, RecordExpect};

fn dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../test-vectors/v1/discovery")
}

fn tree(dir: &Path, prefix: &str, out: &mut BTreeSet<String>) {
    for entry in fs::read_dir(dir).unwrap() {
        let entry = entry.unwrap();
        let name = entry.file_name().into_string().unwrap();
        if entry.file_type().unwrap().is_dir() {
            tree(&entry.path(), &format!("{prefix}{name}/"), out);
        } else {
            out.insert(format!("{prefix}{name}"));
        }
    }
}

#[test]
fn files_equal_generator() {
    let files = vectors::all_files();
    let mut on_disk = BTreeSet::new();
    tree(&dir(), "", &mut on_disk);
    let wanted: BTreeSet<String> = files.iter().map(|(n, _)| n.clone()).collect();
    assert_eq!(on_disk, wanted);
    for (name, bytes) in &files {
        assert!(
            fs::read(dir().join(name)).unwrap() == *bytes,
            "discovery/{name} differs from the generator"
        );
    }
}

#[test]
fn addresses() {
    for c in vectors::address_cases() {
        let got = match parse_address(&c.input) {
            Ok(Address::DropUrl(url)) => {
                assert_eq!(url, c.input, "{}", c.name);
                AddressExpect::DropUrl
            }
            Ok(Address::Key(k)) => AddressExpect::Key {
                canonical: k.to_string(),
                fingerprint: k.fingerprint.to_base32(),
                host: k.host.clone(),
                descriptor_url: k.descriptor_url(),
            },
            Ok(Address::Name(n)) => AddressExpect::Name {
                canonical: n.to_string(),
                record_name: n.record_name(),
            },
            Err(e) => AddressExpect::Error(Box::leak(format!("{e:?}").into_boxed_str())),
        };
        assert_eq!(got, c.expect, "{}", c.name);
    }
}

fn record_result(r: Result<Record, nightside_discovery::Error>) -> RecordExpect {
    match r {
        Ok(r) => RecordExpect::Ok {
            fingerprint: Box::leak(r.fingerprint.to_base32().into_boxed_str()),
            d: r.d.map(|s| s.origin),
            o: r.o.map(|s| s.origin),
        },
        Err(e) => RecordExpect::Error(Box::leak(format!("{e:?}").into_boxed_str())),
    }
}

#[test]
fn records() {
    for c in vectors::record_cases() {
        let records: Vec<Vec<&[u8]>> = c
            .records
            .iter()
            .map(|r| r.iter().map(|s| s.as_bytes()).collect())
            .collect();
        assert_eq!(
            record_result(select_record(&records)),
            c.expect,
            "{}",
            c.name
        );
    }
}

#[test]
fn query_and_responses() {
    let query = fs::read(dir().join("doh/query.bin")).unwrap();
    assert_eq!(encode_query(vectors::QNAME).unwrap(), query);
    assert_eq!(query, vectors::query_bytes(vectors::QNAME));
    for c in vectors::doh_cases() {
        let bytes = fs::read(dir().join(format!("doh/{}.bin", c.name))).unwrap();
        let got = match decode_response(&bytes, vectors::QNAME) {
            Ok(a) => DohExpect::Ok {
                records: a.records,
                authenticated: a.authenticated,
                ttl: a.ttl,
            },
            Err(e) => DohExpect::Error(Box::leak(format!("{e:?}").into_boxed_str())),
        };
        assert_eq!(got, c.expect, "{}", c.name);
    }
}

/// The whole chain on the spec example: response, selection, record.
#[test]
fn spec_example_resolves() {
    let bytes = fs::read(dir().join("doh/ok-one-record.bin")).unwrap();
    let answer = decode_response(&bytes, vectors::QNAME).unwrap();
    let record = select_record(&answer.records).unwrap();
    assert_eq!(record.fingerprint.to_base32(), vectors::FP);
    assert_eq!(
        record.d.unwrap().descriptor_url(),
        "https://drop.example.net/.well-known/nightside"
    );
    let nx = fs::read(dir().join("doh/nxdomain.bin")).unwrap();
    let answer = decode_response(&nx, vectors::QNAME).unwrap();
    assert_eq!(
        select_record(&answer.records),
        Err(nightside_discovery::Error::NoRecord)
    );
}
