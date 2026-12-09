// SPDX-License-Identifier: Apache-2.0 OR MIT
//! DNS over HTTPS messages for the `_nightside` TXT lookup
//! (spec/discovery.md D5; RFC 8484, RFC 1035, RFC 6891).
//!
//! [`encode_query`] writes the DNS wire format of the one query a client
//! sends: message ID 0 (RFC 8484 section 4.1), recursion desired, one
//! question for TXT in class IN, and an EDNS OPT record with the DNSSEC OK
//! bit so a validating server can report a bogus answer. The caller sends
//! it as `application/dns-message`, by `POST` or by `GET` with the `dns`
//! parameter (base64url without padding).
//!
//! [`decode_response`] reads the answer strictly and without panicking on
//! any input: every read is bounds-checked, compression pointers must
//! point strictly before every label read so far for the name (so a loop
//! or a forward pointer is refused), and names are limited to 255 bytes.

use alloc::vec::Vec;

use crate::error::Error;

/// The DNS type TXT (RFC 1035).
pub const TYPE_TXT: u16 = 16;
/// The DNS type CNAME (RFC 1035).
pub const TYPE_CNAME: u16 = 5;
/// The DNS type OPT (RFC 6891).
pub const TYPE_OPT: u16 = 41;
/// The class IN (RFC 1035).
pub const CLASS_IN: u16 = 1;
/// The UDP payload size the query's OPT record advertises. DNS over HTTPS
/// does not use it; 1,232 is the common EDNS default.
pub const EDNS_PAYLOAD_SIZE: u16 = 1_232;
/// The longest name on the wire, in bytes (RFC 1035 section 2.3.4).
pub const NAME_MAX_WIRE_LEN: usize = 255;
/// The most CNAME records followed in one answer.
pub const MAX_CNAME_HOPS: usize = 8;

/// RCODE NOERROR.
const NOERROR: u16 = 0;
/// RCODE SERVFAIL.
const SERVFAIL: u16 = 2;
/// RCODE NXDOMAIN.
const NXDOMAIN: u16 = 3;

/// The flag bits of the second header word.
const FLAG_QR: u16 = 0x8000;
const FLAG_TC: u16 = 0x0200;
const FLAG_RD: u16 = 0x0100;
const FLAG_AD: u16 = 0x0020;
/// The DNSSEC OK bit in the OPT record's TTL field (RFC 3225).
const EDNS_DO: u32 = 0x0000_8000;

/// The labels of a presentation name, checked for a query: one or more
/// labels of 1 to 63 bytes, each a letter, digit, hyphen or underscore,
/// at most 255 bytes on the wire. No trailing dot.
fn query_labels(name: &str) -> Result<Vec<&[u8]>, Error> {
    let mut wire_len = 1usize;
    let mut labels = Vec::new();
    for label in name.split('.') {
        let b = label.as_bytes();
        if b.is_empty()
            || b.len() > 63
            || !b
                .iter()
                .all(|&c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_')
        {
            return Err(Error::InvalidName);
        }
        wire_len += b.len() + 1;
        labels.push(b);
    }
    if wire_len > NAME_MAX_WIRE_LEN {
        return Err(Error::InvalidName);
    }
    Ok(labels)
}

/// The DNS wire format of the TXT query for `name` (D5): ID 0, RD set,
/// one question (`name`, TXT, IN), and one OPT record (payload size
/// [`EDNS_PAYLOAD_SIZE`], extended RCODE 0, version 0, DO set, no
/// options).
///
/// # Errors
///
/// [`Error::InvalidName`] if `name` cannot be queried.
pub fn encode_query(name: &str) -> Result<Vec<u8>, Error> {
    let labels = query_labels(name)?;
    let mut out = Vec::with_capacity(12 + name.len() + 2 + 4 + 11);
    out.extend_from_slice(&0u16.to_be_bytes()); // ID
    out.extend_from_slice(&FLAG_RD.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT
    out.extend_from_slice(&0u16.to_be_bytes()); // ANCOUNT
    out.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT
    out.extend_from_slice(&1u16.to_be_bytes()); // ARCOUNT
    for label in labels {
        out.push(label.len() as u8);
        out.extend(label.iter().map(u8::to_ascii_lowercase));
    }
    out.push(0);
    out.extend_from_slice(&TYPE_TXT.to_be_bytes());
    out.extend_from_slice(&CLASS_IN.to_be_bytes());
    // OPT: root name, type 41, class = payload size, TTL = extended RCODE,
    // version and flags (DO), no RDATA.
    out.push(0);
    out.extend_from_slice(&TYPE_OPT.to_be_bytes());
    out.extend_from_slice(&EDNS_PAYLOAD_SIZE.to_be_bytes());
    out.extend_from_slice(&EDNS_DO.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    Ok(out)
}

/// The TXT records a response holds for the name.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TxtAnswer {
    /// Each TXT record at the name (after any CNAME in the answer), as its
    /// character-strings in order. Empty when the name has no TXT record
    /// or does not exist (NXDOMAIN). Pass it to [`crate::select_record`].
    pub records: Vec<Vec<Vec<u8>>>,
    /// The AD bit: the server says it validated the answer with DNSSEC.
    /// A client SHOULD show it (D6); it does not require it (decision 5).
    pub authenticated: bool,
    /// The smallest TTL of the records returned, in seconds: a client MAY
    /// reuse the answer no longer than this, and never past the command or
    /// the page (D5). `None` when there is no record.
    pub ttl: Option<u32>,
}

/// One resource record, located in the message.
struct Rr {
    name: Vec<Vec<u8>>,
    rtype: u16,
    class: u16,
    ttl: u32,
    rdata_start: usize,
    rdata_end: usize,
}

/// Reads a big-endian `u16` at `pos`.
fn u16_at(msg: &[u8], pos: usize) -> Result<u16, Error> {
    let b = msg.get(pos..pos.checked_add(2).ok_or(Error::DnsTruncated)?);
    match b {
        Some(&[a, b]) => Ok(u16::from_be_bytes([a, b])),
        _ => Err(Error::DnsTruncated),
    }
}

/// Reads a big-endian `u32` at `pos`.
fn u32_at(msg: &[u8], pos: usize) -> Result<u32, Error> {
    let b = msg.get(pos..pos.checked_add(4).ok_or(Error::DnsTruncated)?);
    match b {
        Some(&[a, b, c, d]) => Ok(u32::from_be_bytes([a, b, c, d])),
        _ => Err(Error::DnsTruncated),
    }
}

/// Reads a possibly compressed name at `pos` (RFC 1035 section 4.1.4).
/// Returns its labels in ASCII lowercase and the position after the name
/// where it starts (after the first pointer, if any).
///
/// Every pointer must point strictly before the lowest position read so
/// far for this name, so positions strictly decrease at each jump: a loop
/// or a forward pointer cannot be followed, and the walk ends.
fn read_name(msg: &[u8], start: usize) -> Result<(Vec<Vec<u8>>, usize), Error> {
    let mut labels = Vec::new();
    let mut pos = start;
    let mut lowest = start;
    let mut after: Option<usize> = None;
    let mut wire_len = 1usize;
    loop {
        let len = *msg.get(pos).ok_or(Error::DnsTruncated)?;
        match len & 0xc0 {
            0x00 => {
                if len == 0 {
                    let next = pos.checked_add(1).ok_or(Error::DnsTruncated)?;
                    return Ok((labels, after.unwrap_or(next)));
                }
                let first = pos.checked_add(1).ok_or(Error::DnsTruncated)?;
                let end = first
                    .checked_add(usize::from(len))
                    .ok_or(Error::DnsTruncated)?;
                let label = msg.get(first..end).ok_or(Error::DnsTruncated)?;
                wire_len += usize::from(len) + 1;
                if wire_len > NAME_MAX_WIRE_LEN {
                    return Err(Error::DnsMalformed);
                }
                labels.push(label.to_ascii_lowercase());
                pos = end;
            }
            0xc0 => {
                let low = *msg
                    .get(pos.checked_add(1).ok_or(Error::DnsTruncated)?)
                    .ok_or(Error::DnsTruncated)?;
                let target = (usize::from(len & 0x3f) << 8) | usize::from(low);
                if target >= lowest {
                    return Err(Error::DnsPointer);
                }
                if after.is_none() {
                    after = Some(pos + 2);
                }
                lowest = target;
                pos = target;
            }
            // 0x40 and 0x80: extended label types (RFC 6891 section 5),
            // not in use.
            _ => return Err(Error::DnsMalformed),
        }
    }
}

/// Reads one resource record at `pos`.
fn read_rr(msg: &[u8], pos: usize) -> Result<(Rr, usize), Error> {
    let (name, pos) = read_name(msg, pos)?;
    let rtype = u16_at(msg, pos)?;
    let class = u16_at(msg, pos + 2)?;
    let ttl = u32_at(msg, pos + 4)?;
    let rdlen = usize::from(u16_at(msg, pos + 8)?);
    let rdata_start = pos + 10;
    let rdata_end = rdata_start + rdlen;
    if rdata_end > msg.len() {
        return Err(Error::DnsTruncated);
    }
    Ok((
        Rr {
            name,
            rtype,
            class,
            ttl,
            rdata_start,
            rdata_end,
        },
        rdata_end,
    ))
}

/// The character-strings of TXT RDATA, which must fill it exactly and hold
/// at least one string (RFC 1035 section 3.3.14).
fn txt_strings(rdata: &[u8]) -> Result<Vec<Vec<u8>>, Error> {
    if rdata.is_empty() {
        return Err(Error::DnsMalformed);
    }
    let mut strings = Vec::new();
    let mut pos = 0usize;
    while pos < rdata.len() {
        let len = usize::from(*rdata.get(pos).ok_or(Error::DnsMalformed)?);
        let s = rdata
            .get(pos + 1..pos + 1 + len)
            .ok_or(Error::DnsMalformed)?;
        strings.push(s.to_vec());
        pos += 1 + len;
    }
    Ok(strings)
}

/// Reads the response to [`encode_query`] for `name` (D5, D6).
///
/// Checks, in order: the 12-byte header; QR set, opcode 0 (QUERY), ID 0,
/// TC clear; every section parsed in full, with nothing after it, and at
/// most one OPT record; the RCODE with its EDNS extension (NOERROR and
/// NXDOMAIN are answers, SERVFAIL is [`Error::ServFail`], anything else
/// [`Error::Rcode`]); exactly one question, equal to `name` (ASCII case
/// ignored), TXT, IN. Then it follows CNAME records in the answer from
/// `name` (at most [`MAX_CNAME_HOPS`]) and returns the TXT records of class
/// IN at the final name.
///
/// # Errors
///
/// [`Error::InvalidName`] if `name` cannot be queried, and
/// [`Error::DnsTruncated`], [`Error::DnsMalformed`], [`Error::DnsPointer`],
/// [`Error::DnsTruncatedFlag`], [`Error::DnsMismatch`],
/// [`Error::ServFail`] or [`Error::Rcode`] as above.
pub fn decode_response(response: &[u8], name: &str) -> Result<TxtAnswer, Error> {
    let expected: Vec<Vec<u8>> = query_labels(name)?
        .into_iter()
        .map(<[u8]>::to_ascii_lowercase)
        .collect();
    let id = u16_at(response, 0)?;
    let flags = u16_at(response, 2)?;
    let qdcount = u16_at(response, 4)?;
    let ancount = u16_at(response, 6)?;
    let nscount = u16_at(response, 8)?;
    let arcount = u16_at(response, 10)?;
    let opcode = (flags >> 11) & 0x0f;
    if flags & FLAG_QR == 0 || opcode != 0 || id != 0 {
        return Err(Error::DnsMismatch);
    }
    if flags & FLAG_TC != 0 {
        return Err(Error::DnsTruncatedFlag);
    }

    // The question section.
    let mut pos = 12usize;
    let mut questions = Vec::new();
    for _ in 0..qdcount {
        let (qname, next) = read_name(response, pos)?;
        let qtype = u16_at(response, next)?;
        let qclass = u16_at(response, next + 2)?;
        questions.push((qname, qtype, qclass));
        pos = next + 4;
    }
    // The answer, authority and additional sections.
    let mut answers = Vec::new();
    for _ in 0..ancount {
        let (rr, next) = read_rr(response, pos)?;
        answers.push(rr);
        pos = next;
    }
    for _ in 0..nscount {
        pos = read_rr(response, pos)?.1;
    }
    let mut extended: Option<u16> = None;
    for _ in 0..arcount {
        let (rr, next) = read_rr(response, pos)?;
        if rr.rtype == TYPE_OPT {
            if extended.is_some() || !rr.name.is_empty() {
                return Err(Error::DnsMalformed);
            }
            extended = Some((rr.ttl >> 24) as u16);
        }
        pos = next;
    }
    if pos != response.len() {
        return Err(Error::DnsMalformed);
    }

    let rcode = (extended.unwrap_or(0) << 4) | (flags & 0x0f);
    match rcode {
        NOERROR | NXDOMAIN => {}
        SERVFAIL => return Err(Error::ServFail),
        other => return Err(Error::Rcode(other)),
    }
    match questions.as_slice() {
        [(qname, TYPE_TXT, CLASS_IN)] if *qname == expected => {}
        _ => return Err(Error::DnsMismatch),
    }

    // Follow CNAME records from the name, then take its TXT records.
    let mut owner = expected;
    for _ in 0..MAX_CNAME_HOPS {
        let cname = answers
            .iter()
            .find(|rr| rr.rtype == TYPE_CNAME && rr.class == CLASS_IN && rr.name == owner);
        match cname {
            Some(rr) => {
                let (target, end) = read_name(response, rr.rdata_start)?;
                if end != rr.rdata_end {
                    return Err(Error::DnsMalformed);
                }
                owner = target;
            }
            None => break,
        }
    }
    let mut records = Vec::new();
    let mut ttl: Option<u32> = None;
    for rr in &answers {
        if rr.rtype == TYPE_TXT && rr.class == CLASS_IN && rr.name == owner {
            let rdata = response
                .get(rr.rdata_start..rr.rdata_end)
                .ok_or(Error::DnsTruncated)?;
            records.push(txt_strings(rdata)?);
            ttl = Some(ttl.map_or(rr.ttl, |t| t.min(rr.ttl)));
        }
    }
    Ok(TxtAnswer {
        records,
        authenticated: flags & FLAG_AD != 0,
        ttl,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn query_bytes() {
        let q = encode_query("tips._nightside.example.com").unwrap();
        let mut expected = alloc::vec![
            0x00, 0x00, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 4,
        ];
        expected.extend_from_slice(b"tips");
        expected.push(10);
        expected.extend_from_slice(b"_nightside");
        expected.push(7);
        expected.extend_from_slice(b"example");
        expected.push(3);
        expected.extend_from_slice(b"com");
        expected.extend_from_slice(&[0, 0x00, 0x10, 0x00, 0x01]);
        expected.extend_from_slice(&[0, 0x00, 0x29, 0x04, 0xd0, 0, 0, 0x80, 0, 0, 0]);
        assert_eq!(q, expected);
    }

    #[test]
    fn query_names() {
        assert_eq!(encode_query(""), Err(Error::InvalidName));
        assert_eq!(encode_query("a..b"), Err(Error::InvalidName));
        assert_eq!(encode_query("a.b."), Err(Error::InvalidName));
        assert_eq!(encode_query("a b.c"), Err(Error::InvalidName));
        assert_eq!(encode_query(&"a".repeat(64)), Err(Error::InvalidName));
        let long = alloc::format!("{0}.{0}.{0}.{1}", "a".repeat(63), "b".repeat(62));
        assert_eq!(long.len(), 254);
        assert_eq!(encode_query(&long), Err(Error::InvalidName));
        assert!(encode_query(&long[1..]).is_ok());
    }

    /// A pointer to itself, a forward pointer, a two-pointer loop and a
    /// pointer past the end are all refused.
    #[test]
    fn pointers() {
        let mut msg = alloc::vec![0u8; 12];
        msg.extend_from_slice(&[0xc0, 12]);
        assert_eq!(read_name(&msg, 12).err(), Some(Error::DnsPointer));
        let mut fwd = alloc::vec![0u8; 12];
        fwd.extend_from_slice(&[0xc0, 14, 0]);
        assert_eq!(read_name(&fwd, 12).err(), Some(Error::DnsPointer));
        // Label at 12, then a pointer back to 12 at 14: a loop.
        let mut lp = alloc::vec![0u8; 12];
        lp.extend_from_slice(&[1, b'a', 0xc0, 12]);
        assert_eq!(read_name(&lp, 12).err(), Some(Error::DnsPointer));
        let mut far = alloc::vec![0u8; 12];
        far.extend_from_slice(&[1, b'a', 0]);
        far.extend_from_slice(&[0xc0, 12]);
        let (labels, next) = read_name(&far, 15).unwrap();
        assert_eq!(labels, [b"a".to_vec()]);
        assert_eq!(next, 17);
        assert_eq!(read_name(&[0x40], 0).err(), Some(Error::DnsMalformed));
        assert_eq!(read_name(&[3, b'a'], 0).err(), Some(Error::DnsTruncated));
        assert_eq!(read_name(&[0xc0], 0).err(), Some(Error::DnsTruncated));
    }

    #[test]
    fn txt_rdata() {
        assert_eq!(
            txt_strings(&[2, b'a', b'b', 0, 1, b'c']).unwrap(),
            [b"ab".to_vec(), Vec::new(), b"c".to_vec()]
        );
        assert_eq!(txt_strings(&[]).err(), Some(Error::DnsMalformed));
        assert_eq!(txt_strings(&[3, b'a']).err(), Some(Error::DnsMalformed));
    }
}
