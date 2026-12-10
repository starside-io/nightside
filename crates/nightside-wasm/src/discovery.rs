// SPDX-License-Identifier: Apache-2.0 OR MIT
//! The discovery build (spec/discovery.md D1 to D8): every rule comes from
//! nightside-discovery, so the JavaScript library and the Rust crates read
//! addresses, records and DNS messages the same way. This build holds no
//! cryptography and does no I/O: the wrapper sends the DNS over HTTPS
//! query, fetches the descriptor, and verifies it with the sender build.

use alloc::vec::Vec;

use nightside_discovery::{
    Address, DescriptorSource, Fingerprint, KeyAddress, Record, Route,
    check_key_address_descriptor, check_pin, check_record_descriptor, decode_response,
    encode_query, parse_address, select_record,
};

use crate::error::{Code, Error};
use crate::layout::{Reader, Writer};

/// `u32` kind of a drop URL in the `parse_address` layout.
pub const KIND_URL: u32 = 0;
/// `u32` kind of a key address.
pub const KIND_KEY: u32 = 1;
/// `u32` kind of a name address.
pub const KIND_NAME: u32 = 2;

fn discovery(e: nightside_discovery::Error) -> Error {
    Error::Discovery(e)
}

/// A fingerprint from its 52-character text.
fn fingerprint(text: &str) -> Result<Fingerprint, Error> {
    Fingerprint::from_base32(text).map_err(|_| {
        Error::Rule(
            Code::FingerprintInvalid,
            "fingerprint must be 52 characters of lowercase base32".into(),
        )
    })
}

/// The `parse_address` export (D1 to D4):
///
/// ```text
/// out = u32 0, text url                                  drop URL, as given
///     | u32 1, text canonical, fingerprint (52 bytes), text host,
///       text descriptor URL, u32 onion (0 or 1)          key address
///     | u32 2, text canonical, text record name          name address
/// ```
pub fn address(text: &str) -> Result<Vec<u8>, Error> {
    let mut w = Writer::with_capacity(128 + 2 * text.len());
    match parse_address(text).map_err(discovery)? {
        Address::DropUrl(url) => {
            w.u32(KIND_URL);
            w.text(&url)?;
        }
        Address::Key(key) => {
            w.u32(KIND_KEY);
            w.text(&alloc::format!("{key}"))?;
            w.raw(key.fingerprint.to_base32().as_bytes());
            w.text(&key.host)?;
            w.text(&key.descriptor_url())?;
            w.u32(u32::from(key.is_onion()));
        }
        Address::Name(name) => {
            w.u32(KIND_NAME);
            w.text(&alloc::format!("{name}"))?;
            w.text(&name.record_name())?;
        }
    }
    Ok(w.finish())
}

/// The `dns_query` export: the DNS over HTTPS query for the TXT records at
/// `name` (D5): ID 0, TXT only, the DNSSEC OK bit.
pub fn query(name: &str) -> Result<Vec<u8>, Error> {
    encode_query(name).map_err(discovery)
}

/// The `dns_answer` export: the TXT records a DNS over HTTPS response
/// holds for `name` (D5, D6): `u32 authenticated (0 or 1), opt ttl (4
/// bytes, little-endian), u32 n, n x (u32 k, k x bytes string)`.
pub fn answer(response: &[u8], name: &str) -> Result<Vec<u8>, Error> {
    let answer = decode_response(response, name).map_err(discovery)?;
    let mut w = Writer::with_capacity(64 + response.len());
    w.u32(u32::from(answer.authenticated));
    match answer.ttl {
        Some(ttl) => w.bytes(&ttl.to_le_bytes())?,
        None => w.opt_bytes(None)?,
    }
    w.len(answer.records.len())?;
    for record in &answer.records {
        w.len(record.len())?;
        for string in record {
            w.bytes(string)?;
        }
    }
    Ok(w.finish())
}

/// Writes an optional descriptor source as `opt text origin, opt text
/// url`.
fn write_source(w: &mut Writer, source: Option<&DescriptorSource>) -> Result<(), Error> {
    match source {
        Some(s) => {
            w.text(&s.origin)?;
            w.text(&s.url)
        }
        None => {
            w.opt_bytes(None)?;
            w.opt_bytes(None)
        }
    }
}

/// The `select_record` export (D3): selects and parses the one `v=ns1`
/// record of `records` (`u32 n, n x (u32 k, k x bytes string)`). Returns
/// `fingerprint (52 bytes), opt text d origin, opt text d url, opt text o
/// origin, opt text o url`.
pub fn record(records: &[u8]) -> Result<Vec<u8>, Error> {
    let mut r = Reader::new(records);
    let count = r.u32()?;
    let mut all: Vec<Vec<&[u8]>> = Vec::new();
    for _ in 0..count {
        let k = r.u32()?;
        let mut strings = Vec::new();
        for _ in 0..k {
            strings.push(r.bytes()?);
        }
        all.push(strings);
    }
    r.finish()?;
    let record = select_record(&all).map_err(discovery)?;
    let mut w = Writer::with_capacity(256);
    w.raw(record.fingerprint.to_base32().as_bytes());
    write_source(&mut w, record.d.as_ref())?;
    write_source(&mut w, record.o.as_ref())?;
    Ok(w.finish())
}

/// The `lookup` export: everything between the DNS over HTTPS answer and
/// the descriptor fetch for a name address (D3 steps 1 and 2, D6): reads
/// the answer for `name` (SERVFAIL, a bogus answer, is refused), selects
/// and parses the record, and picks the source for the route (`u32`: 0
/// clearnet, 1 Tor, 2 onion, O4). The caller then checks its pin against
/// the record's `k` with [`check_fingerprint`] before fetching anything
/// (D3 step 4).
///
/// Returns `u32 authenticated (0 or 1), fingerprint (52 bytes), text
/// descriptor URL`.
pub fn lookup(response: &[u8], name: &str, route: u32) -> Result<Vec<u8>, Error> {
    let route = match route {
        0 => Route::Clearnet,
        1 => Route::Tor,
        2 => Route::Onion,
        _ => return Err(Error::Layout),
    };
    let answer = decode_response(response, name).map_err(discovery)?;
    let record = select_record(&answer.records).map_err(discovery)?;
    let source = record.source(route).map_err(discovery)?;
    let mut w = Writer::with_capacity(160);
    w.u32(u32::from(answer.authenticated));
    w.raw(record.fingerprint.to_base32().as_bytes());
    w.text(&source.descriptor_url())?;
    Ok(w.finish())
}

/// What a fingerprint check compares, for `check_fingerprint`: a verified
/// descriptor against a key address (D2), or against a fingerprint the
/// caller pinned.
pub const CHECK_KEY_ADDRESS: u32 = 0;
/// The record's `k` (D3 step 3).
pub const CHECK_RECORD: u32 = 1;
/// The caller's pin against a key address's fingerprint, before anything
/// is fetched: as D3 step 4 for a record, both are shown.
pub const CHECK_PIN: u32 = 2;

/// The `check_fingerprint` export: the checks of D2 (`kind` 0, the
/// verified descriptor's fingerprint `found` against the key address's
/// `pinned`), D3 step 3 (`kind` 1, against the record's `k`) and D3 step 4
/// (`kind` 2, the caller's pin `found` against `pinned`), through
/// nightside-discovery. Fails with `fingerprint-mismatch`.
pub fn check_fingerprint(kind: u32, pinned: &str, found: &str) -> Result<(), Error> {
    let pinned = fingerprint(pinned)?;
    let found = fingerprint(found)?;
    let record = || Record {
        fingerprint: pinned,
        d: None,
        o: None,
    };
    match kind {
        CHECK_KEY_ADDRESS => check_key_address_descriptor(
            &KeyAddress {
                fingerprint: pinned,
                host: alloc::string::String::new(),
            },
            &found,
        ),
        CHECK_RECORD => check_record_descriptor(&record(), &found),
        CHECK_PIN => check_pin(&record(), Some(&found)),
        _ => return Err(Error::Layout),
    }
    .map_err(discovery)
}
