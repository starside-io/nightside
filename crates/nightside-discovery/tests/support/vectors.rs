// SPDX-License-Identifier: Apache-2.0 OR MIT
//! The discovery test vectors of test-vectors/v1/discovery/, defined once.
//!
//! Shared by tests/vectors.rs (checks the files and runs every case
//! through the API) and examples/discovery-vectors.rs (writes them), each
//! through `#[path]`. Every expected value is written here by hand from
//! spec/discovery.md, not computed by the crate. The DNS responses are
//! built byte by byte below.

#![allow(dead_code)]

use std::fmt::Write as _;
use std::string::String;
use std::vec::Vec;

pub const FP: &str = "rr6gbckj44s6mx7eo5bwzfzaeykj4q43q2xi5fsqnzlib3wadfhq";
pub const FP2: &str = "aaaqeayeaudaocajbifqydiob4ibceqtcqkrmfyydenbwha5dypq";
pub const QNAME: &str = "tips._nightside.example.com";

/// A JSON string literal: ASCII only, every control and non-ASCII
/// character escaped as `\uXXXX`.
pub fn json_str(s: &str) -> String {
    let mut out = String::from("\"");
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            ' '..='~' => out.push(c),
            _ => {
                let mut units = [0u16; 2];
                for unit in c.encode_utf16(&mut units) {
                    write!(out, "\\u{unit:04x}").unwrap();
                }
            }
        }
    }
    out.push('"');
    out
}

fn opt_str(v: &Option<String>) -> String {
    v.as_deref().map_or("null".into(), json_str)
}

// ---- addresses (D1, D2, D3, D4) ----

/// What an address parses to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AddressExpect {
    DropUrl,
    Key {
        canonical: String,
        fingerprint: String,
        host: String,
        descriptor_url: String,
    },
    Name {
        canonical: String,
        record_name: String,
    },
    Error(&'static str),
}

pub struct AddressCase {
    pub name: &'static str,
    pub input: String,
    pub expect: AddressExpect,
    pub note: &'static str,
}

fn key(fp: &str, host: &str, scheme: &str) -> AddressExpect {
    AddressExpect::Key {
        canonical: format!("ns1:{fp}@{host}"),
        fingerprint: fp.into(),
        host: host.into(),
        descriptor_url: format!("{scheme}://{host}/.well-known/nightside"),
    }
}

fn name(local: &str, domain: &str) -> AddressExpect {
    AddressExpect::Name {
        canonical: format!("{local}@{domain}"),
        record_name: format!("{local}._nightside.{domain}"),
    }
}

pub fn address_cases() -> Vec<AddressCase> {
    let l63 = "a".repeat(63);
    let d240 = format!("{l63}.{l63}.{l63}.{}", "b".repeat(48));
    let d241 = format!("{l63}.{l63}.{l63}.{}", "b".repeat(49));
    let h253 = format!("{l63}.{l63}.{l63}.{}", "b".repeat(61));
    vec![
        AddressCase {
            name: "drop-url-https",
            input: "https://drop.example.com/v1".into(),
            expect: AddressExpect::DropUrl,
            note: "D1: starts with https://; returned unchanged.",
        },
        AddressCase {
            name: "drop-url-http-onion",
            input: "http://exampleabcxyz.onion/v1".into(),
            expect: AddressExpect::DropUrl,
            note: "D1: starts with http://.",
        },
        AddressCase {
            name: "drop-url-upper-scheme",
            input: "HTTPS://drop.example.com/v1".into(),
            expect: AddressExpect::DropUrl,
            note: "The scheme prefix is matched without regard to ASCII case.",
        },
        AddressCase {
            name: "key-onion",
            input: format!("ns1:{FP}@exampleabcxyz.onion"),
            expect: key(FP, "exampleabcxyz.onion", "http"),
            note: "The D1 example: an onion host is fetched over http (D2).",
        },
        AddressCase {
            name: "key-https",
            input: format!("ns1:{FP}@drop.example.com"),
            expect: key(FP, "drop.example.com", "https"),
            note: "Any other host is fetched over https.",
        },
        AddressCase {
            name: "key-upper-case",
            input: format!("NS1:{}@Drop.Example.COM", FP.to_ascii_uppercase()),
            expect: key(FP, "drop.example.com", "https"),
            note: "The whole address is folded to lowercase before parsing; the canonical form is lowercase.",
        },
        AddressCase {
            name: "key-a-label",
            input: format!("ns1:{FP}@drop.xn--bcher-kva.example"),
            expect: key(FP, "drop.xn--bcher-kva.example", "https"),
            note: "An A-label host (D4).",
        },
        AddressCase {
            name: "key-host-253",
            input: format!("ns1:{FP}@{h253}"),
            expect: key(FP, &h253, "https"),
            note: "A host of exactly 253 characters.",
        },
        AddressCase {
            name: "key-host-254",
            input: format!("ns1:{FP}@{h253}b"),
            expect: AddressExpect::Error("InvalidHost"),
            note: "A host of 254 characters.",
        },
        AddressCase {
            name: "key-fingerprint-short",
            input: format!("ns1:{}@drop.example.com", &FP[..51]),
            expect: AddressExpect::Error("InvalidKeyAddress"),
            note: "51 characters of fingerprint; not retried as a name address (D1).",
        },
        AddressCase {
            name: "key-fingerprint-bad-char",
            input: format!("ns1:{}1@drop.example.com", &FP[..51]),
            expect: AddressExpect::Error("InvalidKeyAddress"),
            note: "1 is not a base32 character.",
        },
        AddressCase {
            name: "key-fingerprint-trailing-bits",
            input: format!("ns1:{}r@drop.example.com", &FP[..51]),
            expect: AddressExpect::Error("InvalidKeyAddress"),
            note: "Non-zero unused trailing bits: not the canonical base32 of 32 bytes.",
        },
        AddressCase {
            name: "key-no-host",
            input: format!("ns1:{FP}"),
            expect: AddressExpect::Error("InvalidKeyAddress"),
            note: "No @ and no host.",
        },
        AddressCase {
            name: "key-port",
            input: format!("ns1:{FP}@drop.example.com:8443"),
            expect: AddressExpect::Error("InvalidHost"),
            note: "No port (decision 2).",
        },
        AddressCase {
            name: "key-path",
            input: format!("ns1:{FP}@drop.example.com/v1"),
            expect: AddressExpect::Error("InvalidHost"),
            note: "No path (decision 2).",
        },
        AddressCase {
            name: "key-single-label",
            input: format!("ns1:{FP}@localhost"),
            expect: AddressExpect::Error("InvalidHost"),
            note: "host = label 1*(\".\" label): two labels at least.",
        },
        AddressCase {
            name: "key-u-label",
            input: format!("ns1:{FP}@drop.b\u{fc}cher.example"),
            expect: AddressExpect::Error("ULabel"),
            note: "A U-label: convert to A-labels first (D4).",
        },
        AddressCase {
            name: "key-two-at",
            input: format!("ns1:{FP}@a@drop.example.com"),
            expect: AddressExpect::Error("InvalidKeyAddress"),
            note: "A second @.",
        },
        AddressCase {
            name: "name-spec-example",
            input: "tips@example.com".into(),
            expect: name("tips", "example.com"),
            note: "The D1 example and its record name (D3).",
        },
        AddressCase {
            name: "name-upper-case",
            input: "Tips@Example.COM".into(),
            expect: name("tips", "example.com"),
            note: "Folded to lowercase.",
        },
        AddressCase {
            name: "name-hyphen-digit",
            input: "desk-2@news.example.org".into(),
            expect: name("desk-2", "news.example.org"),
            note: "A local part of letters, digits and a hyphen.",
        },
        AddressCase {
            name: "name-a-label",
            input: "tips@xn--bcher-kva.example".into(),
            expect: name("tips", "xn--bcher-kva.example"),
            note: "An A-label domain (D4).",
        },
        AddressCase {
            name: "name-record-253",
            input: format!("t@{d240}"),
            expect: name("t", &d240),
            note: "The longest domain whose record name, t._nightside.{domain}, is 253 characters.",
        },
        AddressCase {
            name: "name-record-254",
            input: format!("t@{d241}"),
            expect: AddressExpect::Error("InvalidNameAddress"),
            note: "Its record name would be 254 characters.",
        },
        AddressCase {
            name: "name-u-label",
            input: "tips@b\u{fc}cher.example".into(),
            expect: AddressExpect::Error("ULabel"),
            note: "A U-label domain: convert to A-labels first (D4).",
        },
        AddressCase {
            name: "name-non-ascii-local",
            input: "t\u{fc}ps@example.com".into(),
            expect: AddressExpect::Error("InvalidNameAddress"),
            note: "A local part with a character outside ASCII is not a name address (D3).",
        },
        AddressCase {
            name: "name-dot-local",
            input: "tips.desk@example.com".into(),
            expect: AddressExpect::Error("InvalidNameAddress"),
            note: "The local part is one label.",
        },
        AddressCase {
            name: "name-plus-local",
            input: "tips+x@example.com".into(),
            expect: AddressExpect::Error("InvalidNameAddress"),
            note: "Only letters, digits and hyphens.",
        },
        AddressCase {
            name: "name-leading-hyphen",
            input: "-tips@example.com".into(),
            expect: AddressExpect::Error("InvalidNameAddress"),
            note: "A label starts with a letter or digit.",
        },
        AddressCase {
            name: "name-empty-local",
            input: "@example.com".into(),
            expect: AddressExpect::Error("InvalidNameAddress"),
            note: "Empty local part.",
        },
        AddressCase {
            name: "name-single-label-domain",
            input: "tips@com".into(),
            expect: AddressExpect::Error("InvalidNameAddress"),
            note: "domain = label 1*(\".\" label).",
        },
        AddressCase {
            name: "name-trailing-dot",
            input: "tips@example.com.".into(),
            expect: AddressExpect::Error("InvalidNameAddress"),
            note: "No trailing dot.",
        },
        AddressCase {
            name: "not-two-at",
            input: "a@b@example.com".into(),
            expect: AddressExpect::Error("NotAnAddress"),
            note: "Two @: no row matches.",
        },
        AddressCase {
            name: "not-bare-domain",
            input: "example.com".into(),
            expect: AddressExpect::Error("NotAnAddress"),
            note: "No prefix and no @.",
        },
        AddressCase {
            name: "not-empty",
            input: String::new(),
            expect: AddressExpect::Error("NotAnAddress"),
            note: "Empty.",
        },
        AddressCase {
            name: "not-other-scheme",
            input: "ftp://example.com".into(),
            expect: AddressExpect::Error("NotAnAddress"),
            note: "Another scheme, and no @.",
        },
    ]
}

pub fn addresses_json() -> String {
    let mut j = String::from("{\n  \"cases\": [\n");
    let cases = address_cases();
    for (i, c) in cases.iter().enumerate() {
        let body = match &c.expect {
            AddressExpect::DropUrl => "\"expect\": \"drop-url\"".into(),
            AddressExpect::Key {
                canonical,
                fingerprint,
                host,
                descriptor_url,
            } => format!(
                "\"expect\": \"key\", \"canonical\": {}, \"fingerprint\": {}, \"host\": {}, \"descriptor_url\": {}",
                json_str(canonical),
                json_str(fingerprint),
                json_str(host),
                json_str(descriptor_url)
            ),
            AddressExpect::Name {
                canonical,
                record_name,
            } => format!(
                "\"expect\": \"name\", \"canonical\": {}, \"record_name\": {}",
                json_str(canonical),
                json_str(record_name)
            ),
            AddressExpect::Error(e) => format!("\"expect\": \"error\", \"error\": \"{e}\""),
        };
        let comma = if i + 1 == cases.len() { "" } else { "," };
        writeln!(
            j,
            "    {{\"name\": {}, \"input\": {}, {body}, \"note\": {}}}{comma}",
            json_str(c.name),
            json_str(&c.input),
            json_str(c.note)
        )
        .unwrap();
    }
    j.push_str("  ]\n}\n");
    j
}

// ---- records (D3, decision 4) ----

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RecordExpect {
    Ok {
        fingerprint: &'static str,
        d: Option<String>,
        o: Option<String>,
    },
    Error(&'static str),
}

pub struct RecordCase {
    pub name: &'static str,
    /// The TXT records at the name, each as its character-strings.
    pub records: Vec<Vec<String>>,
    pub expect: RecordExpect,
    pub note: &'static str,
}

fn one(text: String) -> Vec<Vec<String>> {
    vec![vec![text]]
}

fn ok(d: Option<&str>, o: Option<&str>) -> RecordExpect {
    RecordExpect::Ok {
        fingerprint: FP,
        d: d.map(Into::into),
        o: o.map(Into::into),
    }
}

pub fn spec_record() -> String {
    format!("v=ns1; k={FP}; d=https://drop.example.net/v1; o=http://exampleabcxyz.onion/v1")
}

pub fn record_cases() -> Vec<RecordCase> {
    let spec = spec_record();
    let (a, b) = spec.split_at(60);
    let base = format!("v=ns1; k={FP}; d=https://a.example");
    let pad_1024 = format!("{base}; x={}", "y".repeat(1_024 - base.len() - 4));
    let pad_1025 = format!("{pad_1024}y");
    let err = RecordExpect::Error;
    vec![
        RecordCase {
            name: "spec-example",
            records: one(spec.clone()),
            expect: ok(
                Some("https://drop.example.net"),
                Some("http://exampleabcxyz.onion"),
            ),
            note: "The D3 example record.",
        },
        RecordCase {
            name: "split-strings",
            records: vec![vec![a.into(), b.into()]],
            expect: ok(
                Some("https://drop.example.net"),
                Some("http://exampleabcxyz.onion"),
            ),
            note: "The same record in two character-strings, joined with nothing between.",
        },
        RecordCase {
            name: "among-others",
            records: vec![
                vec!["v=spf1 -all".into()],
                vec![spec.clone()],
                vec!["x".repeat(2_000)],
            ],
            expect: ok(
                Some("https://drop.example.net"),
                Some("http://exampleabcxyz.onion"),
            ),
            note: "Records not beginning with v=ns1 are discarded, whatever their length.",
        },
        RecordCase {
            name: "no-spaces-trailing-semicolon",
            records: one(format!("v=ns1;k={FP};d=https://a.example;")),
            expect: ok(Some("https://a.example"), None),
            note: "No spaces, and a trailing ;.",
        },
        RecordCase {
            name: "spaces-around-equals",
            records: one(format!("v=ns1 ; k = {FP} ;  d = https://a.example/v1 ; ")),
            expect: ok(Some("https://a.example"), None),
            note: "Spaces around = and ;, after v=ns1 as the selection rule needs it.",
        },
        RecordCase {
            name: "unknown-and-r-tags",
            records: one(format!(
                "{base}; r=wss://relay.example,wss://two.example; future_1=x"
            )),
            expect: ok(Some("https://a.example"), None),
            note: "r is accepted and not used; an unknown tag is ignored.",
        },
        RecordCase {
            name: "onion-only",
            records: one(format!("v=ns1; k={FP}; o=http://exampleabcxyz.onion")),
            expect: ok(None, Some("http://exampleabcxyz.onion")),
            note: "o without d.",
        },
        RecordCase {
            name: "d-with-port",
            records: one(format!("v=ns1; k={FP}; d=https://Drop.Example.com:8443/v1")),
            expect: ok(Some("https://drop.example.com:8443"), None),
            note: "A port is kept in the origin; the host is compared in lowercase.",
        },
        RecordCase {
            name: "length-1024",
            records: one(pad_1024),
            expect: ok(Some("https://a.example"), None),
            note: "Exactly 1,024 bytes.",
        },
        RecordCase {
            name: "length-1025",
            records: one(pad_1025),
            expect: err("RecordTooLong"),
            note: "1,025 bytes.",
        },
        RecordCase {
            name: "none",
            records: vec![vec!["v=spf1 -all".into()]],
            expect: err("NoRecord"),
            note: "No record begins with v=ns1.",
        },
        RecordCase {
            name: "empty-rrset",
            records: Vec::new(),
            expect: err("NoRecord"),
            note: "No TXT record at all (also the answer to NXDOMAIN).",
        },
        RecordCase {
            name: "two-records",
            records: vec![vec![spec.clone()], vec![base.clone()]],
            expect: err("SeveralRecords"),
            note: "Two records begin with v=ns1: not exactly one.",
        },
        RecordCase {
            name: "two-one-invalid",
            records: vec![vec![spec.clone()], vec!["v=ns1; junk".into()]],
            expect: err("SeveralRecords"),
            note: "Two records begin with v=ns1 even if one would not parse.",
        },
        RecordCase {
            name: "spaced-version-discarded",
            records: one(format!("v = ns1; k={FP}; d=https://a.example")),
            expect: err("NoRecord"),
            note: "Does not begin with the bytes v=ns1, so it is discarded by the selection rule.",
        },
        RecordCase {
            name: "upper-version-discarded",
            records: one(format!("V=ns1; k={FP}; d=https://a.example")),
            expect: err("NoRecord"),
            note: "V=ns1 does not begin with v=ns1.",
        },
        RecordCase {
            name: "version-ns10",
            records: one(format!("v=ns10; k={FP}; d=https://a.example")),
            expect: err("RecordSyntax"),
            note: "Begins with v=ns1 but its version value is ns10.",
        },
        RecordCase {
            name: "missing-k",
            records: one("v=ns1; d=https://a.example".into()),
            expect: err("MissingTag"),
            note: "k is required.",
        },
        RecordCase {
            name: "missing-d-and-o",
            records: one(format!("v=ns1; k={FP}")),
            expect: err("MissingTag"),
            note: "One of d and o is required.",
        },
        RecordCase {
            name: "upper-tag-name",
            records: one(format!("v=ns1; K={FP}; d=https://a.example")),
            expect: err("MissingTag"),
            note: "Tag names are compared exactly: K is an unknown tag, so k is missing.",
        },
        RecordCase {
            name: "duplicate-k",
            records: one(format!("{base}; k={FP2}")),
            expect: err("DuplicateTag"),
            note: "A tag twice.",
        },
        RecordCase {
            name: "duplicate-v",
            records: one(format!("{base}; v=ns1")),
            expect: err("DuplicateTag"),
            note: "v twice.",
        },
        RecordCase {
            name: "duplicate-unknown",
            records: one(format!("{base}; z=1; z=2")),
            expect: err("DuplicateTag"),
            note: "An unknown tag twice is still a duplicate.",
        },
        RecordCase {
            name: "tab",
            records: one(format!("v=ns1;\tk={FP}; d=https://a.example")),
            expect: err("RecordNotPrintable"),
            note: "A tab is outside 0x20 to 0x7E.",
        },
        RecordCase {
            name: "non-ascii",
            records: one(format!("{base}; n=caf\u{e9}")),
            expect: err("RecordNotPrintable"),
            note: "A byte outside ASCII.",
        },
        RecordCase {
            name: "missing-semicolon",
            records: one(format!("v=ns1 k={FP}; d=https://a.example")),
            expect: err("RecordSyntax"),
            note: "No ; between tags.",
        },
        RecordCase {
            name: "double-semicolon",
            records: one(format!("v=ns1;; k={FP}; d=https://a.example")),
            expect: err("RecordSyntax"),
            note: "An empty tag.",
        },
        RecordCase {
            name: "empty-value",
            records: one(format!("v=ns1; k=; d=https://a.example; x={FP}")),
            expect: err("RecordSyntax"),
            note: "tag-value is one or more characters.",
        },
        RecordCase {
            name: "tag-name-digit-first",
            records: one(format!("{base}; 1x=y")),
            expect: err("RecordSyntax"),
            note: "tag-name starts with a letter.",
        },
        RecordCase {
            name: "k-uppercase",
            records: one(format!(
                "v=ns1; k={}; d=https://a.example",
                FP.to_ascii_uppercase()
            )),
            expect: err("InvalidTagValue"),
            note: "k is lowercase base32.",
        },
        RecordCase {
            name: "k-short",
            records: one(format!("v=ns1; k={}; d=https://a.example", &FP[..51])),
            expect: err("InvalidTagValue"),
            note: "k is 52 characters.",
        },
        RecordCase {
            name: "d-http",
            records: one(format!("v=ns1; k={FP}; d=http://a.example")),
            expect: err("InvalidTagValue"),
            note: "d is an https URL.",
        },
        RecordCase {
            name: "d-query",
            records: one(format!("v=ns1; k={FP}; d=https://a.example/v1?x=1")),
            expect: err("InvalidTagValue"),
            note: "No query.",
        },
        RecordCase {
            name: "d-fragment",
            records: one(format!("v=ns1; k={FP}; d=https://a.example/v1#x")),
            expect: err("InvalidTagValue"),
            note: "No fragment.",
        },
        RecordCase {
            name: "d-userinfo",
            records: one(format!("v=ns1; k={FP}; d=https://user@a.example")),
            expect: err("InvalidTagValue"),
            note: "No user information.",
        },
        RecordCase {
            name: "o-not-onion",
            records: one(format!("v=ns1; k={FP}; o=http://a.example")),
            expect: err("InvalidTagValue"),
            note: "o's host ends in .onion.",
        },
        RecordCase {
            name: "d-bad-port",
            records: one(format!("v=ns1; k={FP}; d=https://a.example:70000")),
            expect: err("InvalidTagValue"),
            note: "A port above 65535.",
        },
    ]
}

pub fn records_json() -> String {
    let mut j = String::from("{\n  \"cases\": [\n");
    let cases = record_cases();
    for (i, c) in cases.iter().enumerate() {
        let records: Vec<String> = c
            .records
            .iter()
            .map(|r| {
                format!(
                    "[{}]",
                    r.iter().map(|s| json_str(s)).collect::<Vec<_>>().join(", ")
                )
            })
            .collect();
        let body = match &c.expect {
            RecordExpect::Ok { fingerprint, d, o } => format!(
                "\"expect\": \"record\", \"k\": {}, \"d_origin\": {}, \"o_origin\": {}",
                json_str(fingerprint),
                opt_str(d),
                opt_str(o)
            ),
            RecordExpect::Error(e) => format!("\"expect\": \"error\", \"error\": \"{e}\""),
        };
        let comma = if i + 1 == cases.len() { "" } else { "," };
        writeln!(
            j,
            "    {{\"name\": {}, \"records\": [{}], {body}, \"note\": {}}}{comma}",
            json_str(c.name),
            records.join(", "),
            json_str(c.note)
        )
        .unwrap();
    }
    j.push_str("  ]\n}\n");
    j
}

// ---- DNS over HTTPS (D5, D6) ----

/// The query for QNAME, written by hand from RFC 1035 and RFC 6891.
pub fn query_bytes(qname: &str) -> Vec<u8> {
    let mut q = vec![0, 0, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 1];
    q.extend(name_bytes(qname));
    q.extend([0, 16, 0, 1]);
    q.extend([0, 0, 41, 0x04, 0xd0, 0, 0, 0x80, 0, 0, 0]);
    q
}

pub fn name_bytes(name: &str) -> Vec<u8> {
    let mut out = Vec::new();
    for label in name.split('.') {
        out.push(label.len() as u8);
        out.extend(label.as_bytes());
    }
    out.push(0);
    out
}

fn header(id: u16, flags: u16, qd: u16, an: u16, ns: u16, ar: u16) -> Vec<u8> {
    let mut h = Vec::new();
    for v in [id, flags, qd, an, ns, ar] {
        h.extend(v.to_be_bytes());
    }
    h
}

fn question(name: &[u8], qtype: u16) -> Vec<u8> {
    let mut q = name.to_vec();
    q.extend(qtype.to_be_bytes());
    q.extend(1u16.to_be_bytes());
    q
}

fn rr(name: &[u8], rtype: u16, class: u16, ttl: u32, rdata: &[u8]) -> Vec<u8> {
    let mut r = name.to_vec();
    r.extend(rtype.to_be_bytes());
    r.extend(class.to_be_bytes());
    r.extend(ttl.to_be_bytes());
    r.extend((rdata.len() as u16).to_be_bytes());
    r.extend(rdata);
    r
}

fn txt(strings: &[&[u8]]) -> Vec<u8> {
    let mut out = Vec::new();
    for s in strings {
        out.push(s.len() as u8);
        out.extend(*s);
    }
    out
}

fn opt(ext_rcode: u8) -> Vec<u8> {
    vec![0, 0, 41, 0x04, 0xd0, ext_rcode, 0, 0x80, 0, 0, 0]
}

/// A pointer to the question name, at offset 12.
const PTR_Q: [u8; 2] = [0xc0, 12];

/// A NOERROR response flag word: QR, RD, RA (and AD when asked).
const fn flags(ad: bool, rcode: u16) -> u16 {
    0x8180 | if ad { 0x0020 } else { 0 } | rcode
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DohExpect {
    Ok {
        records: Vec<Vec<Vec<u8>>>,
        authenticated: bool,
        ttl: Option<u32>,
    },
    Error(&'static str),
}

pub struct DohCase {
    pub name: &'static str,
    pub response: Vec<u8>,
    pub expect: DohExpect,
    pub note: &'static str,
}

pub fn doh_cases() -> Vec<DohCase> {
    let q = name_bytes(QNAME);
    let spec = spec_record();
    let (a, b) = spec.as_bytes().split_at(60);
    let rdata = txt(&[a, b]);
    let base = |fl: u16, an: u16, ar: u16| {
        let mut m = header(0, fl, 1, an, 0, ar);
        m.extend(question(&q, 16));
        m
    };
    let ok_one = {
        let mut m = base(flags(false, 0), 1, 1);
        m.extend(rr(&PTR_Q, 16, 1, 3_600, &rdata));
        m.extend(opt(0));
        m
    };
    let ok_ad = {
        let mut m = base(flags(true, 0), 1, 1);
        m.extend(rr(&q, 16, 1, 300, &rdata));
        m.extend(opt(0));
        m
    };
    let ok_two = {
        let mut m = base(flags(false, 0), 2, 0);
        m.extend(rr(&PTR_Q, 16, 1, 600, &txt(&[b"v=spf1 -all"])));
        m.extend(rr(&PTR_Q, 16, 1, 120, &rdata));
        m
    };
    let target = name_bytes("desk._nightside.example.net");
    let ok_cname = {
        let mut m = base(flags(false, 0), 2, 0);
        // CNAME at the question name; its target written out at offset
        // 12 + question + RR header, then the TXT at a pointer to it.
        let cname_at = q.len() + 4 + 12 + 2 + 10;
        m.extend(rr(&PTR_Q, 5, 1, 900, &target));
        let ptr = [0xc0, cname_at as u8];
        m.extend(rr(&ptr, 16, 1, 60, &rdata));
        m
    };
    let other_class = {
        let mut m = base(flags(false, 0), 1, 0);
        m.extend(rr(&PTR_Q, 16, 3, 60, &rdata));
        m
    };
    let other_owner = {
        let mut m = base(flags(false, 0), 1, 0);
        m.extend(rr(
            &name_bytes("other._nightside.example.com"),
            16,
            1,
            60,
            &rdata,
        ));
        m
    };
    let nxdomain = {
        let mut m = base(flags(false, 3), 0, 1);
        m.extend(opt(0));
        m
    };
    let servfail = base(flags(false, 2), 0, 0);
    let refused = base(flags(false, 5), 0, 0);
    let badvers = {
        let mut m = base(flags(false, 0), 0, 1);
        m.extend(opt(1));
        m
    };
    let tc = base(flags(false, 0) | 0x0200, 0, 0);
    let id_set = {
        let mut m = ok_one.clone();
        m[1] = 7;
        m
    };
    let query_echo = {
        let mut m = ok_one.clone();
        m[2] &= 0x7f;
        m
    };
    let other_q = {
        let mut m = header(0, flags(false, 0), 1, 0, 0, 0);
        m.extend(question(&name_bytes("tips._nightside.example.org"), 16));
        m
    };
    let type_a = {
        let mut m = header(0, flags(false, 0), 1, 0, 0, 0);
        m.extend(question(&q, 1));
        m
    };
    let no_question = header(0, flags(false, 0), 0, 0, 0, 0);
    let upper_q = {
        let mut m = header(0, flags(false, 0), 1, 1, 0, 0);
        m.extend(question(&name_bytes("TIPS._Nightside.EXAMPLE.com"), 16));
        m.extend(rr(&PTR_Q, 16, 1, 3_600, &rdata));
        m
    };
    let truncated = ok_one[..ok_one.len() - 30].to_vec();
    let short_header = vec![0, 0, 0x81, 0x80, 0];
    let loop_ptr = {
        let mut m = base(flags(false, 0), 1, 0);
        let at = m.len();
        // An answer name that is one label then a pointer back to itself.
        let mut name = vec![1, b'x'];
        name.extend([0xc0, at as u8]);
        m.extend(rr(&name, 16, 1, 60, &rdata));
        m
    };
    let forward_ptr = {
        let mut m = base(flags(false, 0), 1, 0);
        m.extend(rr(&[0xc0, 0xff], 16, 1, 60, &rdata));
        m
    };
    let out_of_range_ptr = {
        let mut m = base(flags(false, 0), 1, 0);
        m.extend(rr(&[0xff, 0xff], 16, 1, 60, &rdata));
        m
    };
    let trailing = {
        let mut m = ok_one.clone();
        m.push(0);
        m
    };
    let txt_overrun = {
        let mut m = base(flags(false, 0), 1, 0);
        m.extend(rr(&PTR_Q, 16, 1, 60, &[5, b'v', b'=']));
        m
    };
    let txt_empty = {
        let mut m = base(flags(false, 0), 1, 0);
        m.extend(rr(&PTR_Q, 16, 1, 60, &[]));
        m
    };
    let label_type = {
        let mut m = base(flags(false, 0), 1, 0);
        m.extend(rr(&[0x41, 0], 16, 1, 60, &rdata));
        m
    };
    let two_opt = {
        let mut m = base(flags(false, 0), 0, 2);
        m.extend(opt(0));
        m.extend(opt(0));
        m
    };
    let long_name = {
        // 5 labels of 63 bytes: 321 bytes on the wire.
        let mut name = Vec::new();
        for _ in 0..5 {
            name.push(63);
            name.extend([b'a'; 63]);
        }
        name.push(0);
        let mut m = base(flags(false, 0), 1, 0);
        m.extend(rr(&name, 16, 1, 60, &rdata));
        m
    };
    let rdlen_past_end = {
        let mut m = base(flags(false, 0), 1, 0);
        let mut r = rr(&PTR_Q, 16, 1, 60, &rdata);
        r.truncate(r.len() - 1);
        m.extend(r);
        m
    };
    let spec_strings = vec![a.to_vec(), b.to_vec()];
    let err = DohExpect::Error;
    vec![
        DohCase {
            name: "ok-one-record",
            response: ok_one,
            expect: DohExpect::Ok {
                records: vec![spec_strings.clone()],
                authenticated: false,
                ttl: Some(3_600),
            },
            note: "One TXT record in two strings, owner name compressed to the question, an OPT record; AD clear.",
        },
        DohCase {
            name: "ok-authenticated",
            response: ok_ad,
            expect: DohExpect::Ok {
                records: vec![spec_strings.clone()],
                authenticated: true,
                ttl: Some(300),
            },
            note: "AD set: the server validated the answer (D6).",
        },
        DohCase {
            name: "ok-two-records",
            response: ok_two,
            expect: DohExpect::Ok {
                records: vec![vec![b"v=spf1 -all".to_vec()], spec_strings.clone()],
                authenticated: false,
                ttl: Some(120),
            },
            note: "Two TXT records; both returned, the smallest TTL kept.",
        },
        DohCase {
            name: "ok-cname",
            response: ok_cname,
            expect: DohExpect::Ok {
                records: vec![spec_strings.clone()],
                authenticated: false,
                ttl: Some(60),
            },
            note: "A CNAME to another name and the TXT record there, its owner a pointer into the CNAME data.",
        },
        DohCase {
            name: "ok-upper-case-question",
            response: upper_q,
            expect: DohExpect::Ok {
                records: vec![spec_strings.clone()],
                authenticated: false,
                ttl: Some(3_600),
            },
            note: "The server echoes the question in other ASCII case: names compare without regard to case.",
        },
        DohCase {
            name: "ok-other-class-ignored",
            response: other_class,
            expect: DohExpect::Ok {
                records: Vec::new(),
                authenticated: false,
                ttl: None,
            },
            note: "A TXT record of class CH is not used.",
        },
        DohCase {
            name: "ok-other-owner-ignored",
            response: other_owner,
            expect: DohExpect::Ok {
                records: Vec::new(),
                authenticated: false,
                ttl: None,
            },
            note: "A TXT record at another name is not used.",
        },
        DohCase {
            name: "nxdomain",
            response: nxdomain,
            expect: DohExpect::Ok {
                records: Vec::new(),
                authenticated: false,
                ttl: None,
            },
            note: "NXDOMAIN: no record, so the name address does not resolve (NoRecord at selection).",
        },
        DohCase {
            name: "servfail",
            response: servfail,
            expect: err("ServFail"),
            note: "SERVFAIL, which a validating server answers for a bogus answer: MUST NOT be used (D6).",
        },
        DohCase {
            name: "refused",
            response: refused,
            expect: err("Rcode(5)"),
            note: "REFUSED.",
        },
        DohCase {
            name: "extended-rcode",
            response: badvers,
            expect: err("Rcode(16)"),
            note: "Extended RCODE 1 in the OPT record with RCODE 0: BADVERS (16).",
        },
        DohCase {
            name: "tc-set",
            response: tc,
            expect: err("DnsTruncatedFlag"),
            note: "TC set: DNS over HTTPS has no truncation.",
        },
        DohCase {
            name: "id-not-zero",
            response: id_set,
            expect: err("DnsMismatch"),
            note: "Message ID 7: the query's is 0.",
        },
        DohCase {
            name: "not-a-response",
            response: query_echo,
            expect: err("DnsMismatch"),
            note: "QR clear.",
        },
        DohCase {
            name: "other-question",
            response: other_q,
            expect: err("DnsMismatch"),
            note: "A question for another name.",
        },
        DohCase {
            name: "question-type-a",
            response: type_a,
            expect: err("DnsMismatch"),
            note: "A question of type A.",
        },
        DohCase {
            name: "no-question",
            response: no_question,
            expect: err("DnsMismatch"),
            note: "QDCOUNT 0 on a NOERROR answer.",
        },
        DohCase {
            name: "short-header",
            response: short_header,
            expect: err("DnsTruncated"),
            note: "Five bytes.",
        },
        DohCase {
            name: "truncated",
            response: truncated,
            expect: err("DnsTruncated"),
            note: "The message ends inside the answer.",
        },
        DohCase {
            name: "rdlength-past-end",
            response: rdlen_past_end,
            expect: err("DnsTruncated"),
            note: "RDLENGTH runs past the end of the message.",
        },
        DohCase {
            name: "pointer-loop",
            response: loop_ptr,
            expect: err("DnsPointer"),
            note: "A name whose pointer points back to its own first label.",
        },
        DohCase {
            name: "pointer-forward",
            response: forward_ptr,
            expect: err("DnsPointer"),
            note: "A pointer to offset 255, after itself.",
        },
        DohCase {
            name: "pointer-out-of-range",
            response: out_of_range_ptr,
            expect: err("DnsPointer"),
            note: "A pointer to offset 16383, past the end.",
        },
        DohCase {
            name: "trailing-byte",
            response: trailing,
            expect: err("DnsMalformed"),
            note: "One byte after the last record.",
        },
        DohCase {
            name: "txt-overrun",
            response: txt_overrun,
            expect: err("DnsMalformed"),
            note: "A character-string longer than its RDATA.",
        },
        DohCase {
            name: "txt-empty",
            response: txt_empty,
            expect: err("DnsMalformed"),
            note: "TXT RDATA of length 0: no character-string.",
        },
        DohCase {
            name: "extended-label-type",
            response: label_type,
            expect: err("DnsMalformed"),
            note: "A label length byte 0x41: label type 01, not in use.",
        },
        DohCase {
            name: "two-opt",
            response: two_opt,
            expect: err("DnsMalformed"),
            note: "Two OPT records (RFC 6891, section 6.1.1).",
        },
        DohCase {
            name: "name-too-long",
            response: long_name,
            expect: err("DnsMalformed"),
            note: "An owner name of 321 bytes on the wire.",
        },
    ]
}

fn hexs(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

pub fn index_json() -> String {
    let mut j = String::from("{\n");
    j.push_str("  \"addresses\": {\"file\": \"discovery/addresses.json\", \"description\": \"Address classification and parsing (D1 to D4).\"},\n");
    j.push_str("  \"records\": {\"file\": \"discovery/records.json\", \"description\": \"TXT record selection and parsing (D3, decision 4). Each case gives the TXT records at the name, each as its character-strings.\"},\n");
    writeln!(j, "  \"query\": {{\"name\": {}, \"file\": \"discovery/doh/query.bin\", \"description\": \"The DNS over HTTPS query for the name (D5): ID 0, RD, one question for TXT in IN, an OPT record with payload size 1232 and the DO bit.\"}},", json_str(QNAME)).unwrap();
    j.push_str("  \"responses\": [\n");
    let cases = doh_cases();
    for (i, c) in cases.iter().enumerate() {
        let body = match &c.expect {
            DohExpect::Ok {
                records,
                authenticated,
                ttl,
            } => {
                let recs: Vec<String> = records
                    .iter()
                    .map(|r| {
                        format!(
                            "[{}]",
                            r.iter()
                                .map(|s| format!("\"{}\"", hexs(s)))
                                .collect::<Vec<_>>()
                                .join(", ")
                        )
                    })
                    .collect();
                format!(
                    "\"expect\": \"answer\", \"records_hex\": [{}], \"authenticated\": {authenticated}, \"ttl\": {}",
                    recs.join(", "),
                    ttl.map_or("null".into(), |t| t.to_string())
                )
            }
            DohExpect::Error(e) => format!("\"expect\": \"error\", \"error\": \"{e}\""),
        };
        let comma = if i + 1 == cases.len() { "" } else { "," };
        writeln!(
            j,
            "    {{\"name\": {}, \"file\": \"discovery/doh/{}.bin\", {body}, \"note\": {}}}{comma}",
            json_str(c.name),
            c.name,
            json_str(c.note)
        )
        .unwrap();
    }
    j.push_str("  ]\n}\n");
    j
}

pub fn all_files() -> Vec<(String, Vec<u8>)> {
    let mut files = vec![
        ("index.json".to_string(), index_json().into_bytes()),
        ("addresses.json".to_string(), addresses_json().into_bytes()),
        ("records.json".to_string(), records_json().into_bytes()),
        ("doh/query.bin".to_string(), query_bytes(QNAME)),
    ];
    for c in doh_cases() {
        files.push((format!("doh/{}.bin", c.name), c.response));
    }
    files.sort();
    files
}
