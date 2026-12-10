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
//!
//! [`encode_query_with_id`] and [`decode_response_with_id`] are the same
//! with a message ID of the caller's, for a query over UDP or TCP.
//!
//! For an authoritative name server (spec/carriers/dns.md, N4 and N5):
//! [`parse_query`] reads a query as strictly, keeping the case of the
//! question name and ignoring an EDNS OPT record's options;
//! [`encode_response`] writes an answer with TXT, NS and SOA records, an
//! empty NOERROR answer or an error RCODE, compressing names only against
//! the question; [`tcp_frame`] and [`tcp_length`] are the two-byte length
//! prefix of DNS over TCP. No I/O.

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
    encode_query_with_id(name, 0)
}

/// [`encode_query`] with message ID `id`, for a query over UDP or TCP
/// (RFC 1035), where a random ID makes a forged answer harder to slip in.
/// DNS over HTTPS uses ID 0 ([`encode_query`]).
///
/// # Errors
///
/// [`Error::InvalidName`] if `name` cannot be queried.
pub fn encode_query_with_id(name: &str, id: u16) -> Result<Vec<u8>, Error> {
    let labels = query_labels(name)?;
    let mut out = Vec::with_capacity(12 + name.len() + 2 + 4 + 11);
    out.extend_from_slice(&id.to_be_bytes()); // ID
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
    read_name_as(msg, start, true)
}

/// [`read_name`], keeping the case of every label as sent when `lower` is
/// false: a server echoes the question exactly (DNS 0x20).
fn read_name_as(msg: &[u8], start: usize, lower: bool) -> Result<(Vec<Vec<u8>>, usize), Error> {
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
                labels.push(if lower {
                    label.to_ascii_lowercase()
                } else {
                    label.to_vec()
                });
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
    decode_response_with_id(response, name, 0)
}

/// [`decode_response`] for the answer to [`encode_query_with_id`] with
/// message ID `id`: the same checks, with `id` in place of 0. A response
/// with TC set is [`Error::DnsTruncatedFlag`], which over UDP means "ask
/// again over TCP" (RFC 7766).
///
/// # Errors
///
/// As [`decode_response`].
pub fn decode_response_with_id(response: &[u8], name: &str, id: u16) -> Result<TxtAnswer, Error> {
    let expected_id = id;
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
    if flags & FLAG_QR == 0 || opcode != 0 || id != expected_id {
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

// ---------------------------------------------------------------- server side
//
// What an authoritative name server needs (spec/carriers/dns.md, N4 and
// N5): reading a query strictly, without panicking on any input, and
// writing an answer with TXT, NS and SOA records. Names in an answer are
// compressed only against the question, whose position is known, so a
// written message never holds a pointer that loops.

/// The DNS type A (RFC 1035).
pub const TYPE_A: u16 = 1;
/// The DNS type NS (RFC 1035).
pub const TYPE_NS: u16 = 2;
/// The DNS type SOA (RFC 1035).
pub const TYPE_SOA: u16 = 6;

/// RCODE NOERROR (RFC 1035).
pub const RCODE_NOERROR: u8 = 0;
/// RCODE FORMERR: the query could not be read.
pub const RCODE_FORMERR: u8 = 1;
/// RCODE SERVFAIL.
pub const RCODE_SERVFAIL: u8 = 2;
/// RCODE NXDOMAIN. An authoritative server of the DNS carrier never
/// sends it (spec/carriers/dns.md, N4).
pub const RCODE_NXDOMAIN: u8 = 3;
/// RCODE NOTIMP: an opcode other than QUERY.
pub const RCODE_NOTIMP: u8 = 4;
/// RCODE REFUSED: a name the server is not authoritative for.
pub const RCODE_REFUSED: u8 = 5;

/// The largest DNS message over UDP without EDNS (RFC 1035, section
/// 4.2.1).
pub const UDP_PLAIN_MAX: usize = 512;
/// The largest DNS message, the most a TCP length prefix can say (RFC
/// 1035, section 4.2.2).
pub const MESSAGE_MAX: usize = 65_535;
/// The most additional records a query may carry: an OPT record and a
/// few others, which are read and ignored.
pub const QUERY_ADDITIONAL_MAX: u16 = 4;

/// The AA flag: an authoritative answer.
const FLAG_AA: u16 = 0x0400;

/// A query as an authoritative server reads it: one question, and the
/// EDNS payload size if it has an OPT record. The OPT record's options,
/// an EDNS Client Subnet option included (RFC 7871), are read past and
/// kept nowhere.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Query {
    /// The message ID, echoed in the answer.
    pub id: u16,
    /// The RD flag, echoed in the answer.
    pub rd: bool,
    /// The question name's labels, in the case they were sent (DNS 0x20).
    pub labels: Vec<Vec<u8>>,
    /// The question type.
    pub qtype: u16,
    /// The question class.
    pub qclass: u16,
    /// The UDP payload size of the query's OPT record, when it has one.
    pub edns: Option<u16>,
}

impl Query {
    /// The question name's labels in ASCII lowercase.
    pub fn lower_labels(&self) -> Vec<Vec<u8>> {
        self.labels.iter().map(|l| l.to_ascii_lowercase()).collect()
    }

    /// The largest answer to send over UDP: [`UDP_PLAIN_MAX`] without
    /// EDNS, otherwise the size the OPT record advertises, at least
    /// [`UDP_PLAIN_MAX`] (RFC 6891, section 6.2.5) and at most
    /// [`EDNS_PAYLOAD_SIZE`].
    pub fn udp_max(&self) -> usize {
        match self.edns {
            None => UDP_PLAIN_MAX,
            Some(size) => usize::from(size).clamp(UDP_PLAIN_MAX, usize::from(EDNS_PAYLOAD_SIZE)),
        }
    }
}

/// A query that is not answered with records.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum QueryError {
    /// Not answered at all: shorter than a header, longer than a DNS
    /// message, or a response (QR set), so that two servers never answer
    /// each other in a loop.
    Ignored,
    /// Answered with `rcode` and no question ([`Self::reply`]): FORMERR
    /// for a query that cannot be read, NOTIMP for another opcode.
    Refused {
        /// The message ID.
        id: u16,
        /// The opcode, echoed.
        opcode: u8,
        /// The RD flag, echoed.
        rd: bool,
        /// The RCODE of the answer.
        rcode: u8,
    },
}

impl QueryError {
    /// The answer to send: a header with QR and `rcode` and no record,
    /// or `None` for [`Self::Ignored`].
    pub fn reply(&self) -> Option<Vec<u8>> {
        match *self {
            Self::Ignored => None,
            Self::Refused {
                id,
                opcode,
                rd,
                rcode,
            } => {
                let mut flags =
                    FLAG_QR | (u16::from(opcode & 0x0f) << 11) | u16::from(rcode & 0x0f);
                if rd {
                    flags |= FLAG_RD;
                }
                let mut out = Vec::with_capacity(12);
                out.extend_from_slice(&id.to_be_bytes());
                out.extend_from_slice(&flags.to_be_bytes());
                out.extend_from_slice(&[0; 8]);
                Some(out)
            }
        }
    }
}

/// Reads a query (RFC 1035, RFC 6891) strictly and without panicking on
/// any input: a 12-byte header with QR clear and opcode QUERY, exactly one
/// question, no answer or authority record, at most
/// [`QUERY_ADDITIONAL_MAX`] additional records of which at most one OPT
/// record with the root name, and nothing after the last record. Names
/// are read as [`decode_response`] reads them: bounded, pointers strictly
/// backwards. The question name keeps its case.
///
/// # Errors
///
/// [`QueryError::Ignored`] or [`QueryError::Refused`] as their docs say.
pub fn parse_query(msg: &[u8]) -> Result<Query, QueryError> {
    if msg.len() < 12 || msg.len() > MESSAGE_MAX {
        return Err(QueryError::Ignored);
    }
    let id = u16_at(msg, 0).map_err(|_| QueryError::Ignored)?;
    let flags = u16_at(msg, 2).map_err(|_| QueryError::Ignored)?;
    if flags & FLAG_QR != 0 {
        return Err(QueryError::Ignored);
    }
    let opcode = ((flags >> 11) & 0x0f) as u8;
    let rd = flags & FLAG_RD != 0;
    let refuse = |rcode| QueryError::Refused {
        id,
        opcode,
        rd,
        rcode,
    };
    if opcode != 0 {
        return Err(refuse(RCODE_NOTIMP));
    }
    let formerr = |_| refuse(RCODE_FORMERR);
    let qdcount = u16_at(msg, 4).map_err(formerr)?;
    let ancount = u16_at(msg, 6).map_err(formerr)?;
    let nscount = u16_at(msg, 8).map_err(formerr)?;
    let arcount = u16_at(msg, 10).map_err(formerr)?;
    if qdcount != 1 || ancount != 0 || nscount != 0 || arcount > QUERY_ADDITIONAL_MAX {
        return Err(refuse(RCODE_FORMERR));
    }
    let (labels, pos) = read_name_as(msg, 12, false).map_err(formerr)?;
    let qtype = u16_at(msg, pos).map_err(formerr)?;
    let qclass = u16_at(msg, pos + 2).map_err(formerr)?;
    let mut pos = pos + 4;
    let mut edns = None;
    for _ in 0..arcount {
        let (rr, next) = read_rr(msg, pos).map_err(formerr)?;
        if rr.rtype == TYPE_OPT {
            if edns.is_some() || !rr.name.is_empty() {
                return Err(refuse(RCODE_FORMERR));
            }
            edns = Some(rr.class);
        }
        pos = next;
    }
    if pos != msg.len() {
        return Err(refuse(RCODE_FORMERR));
    }
    Ok(Query {
        id,
        rd,
        labels,
        qtype,
        qclass,
        edns,
    })
}

/// A name in an answer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Name<'a> {
    /// The question name, as sent: written as a pointer to the question.
    Question,
    /// A name in presentation form without a trailing dot (`""` is the
    /// root): labels of 1 to 63 bytes other than `.`, at most 255 bytes
    /// on the wire. Compressed against the question when they share a
    /// suffix (ASCII case ignored).
    Text(&'a str),
}

/// The data of a record in an answer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Rdata<'a> {
    /// TXT: one or more character-strings of at most 255 bytes each.
    Txt(&'a [&'a [u8]]),
    /// NS: the name server's host name.
    Ns(&'a str),
    /// SOA (RFC 1035, section 3.3.13). `minimum` also bounds how long a
    /// resolver caches a negative answer (RFC 2308, section 5).
    Soa {
        /// The primary name server.
        mname: &'a str,
        /// The mailbox of the person responsible, as a name.
        rname: &'a str,
        /// The serial number.
        serial: u32,
        /// The refresh interval, seconds.
        refresh: u32,
        /// The retry interval, seconds.
        retry: u32,
        /// The expire limit, seconds.
        expire: u32,
        /// The MINIMUM field, seconds.
        minimum: u32,
    },
}

/// One record of class IN in an answer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ResourceRecord<'a> {
    /// The owner name.
    pub owner: Name<'a>,
    /// The TTL, seconds.
    pub ttl: u32,
    /// The type and data.
    pub data: Rdata<'a>,
}

/// An authoritative answer to a [`Query`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Response<'a> {
    /// The RCODE (0 to 15).
    pub rcode: u8,
    /// The answer section.
    pub answers: &'a [ResourceRecord<'a>],
    /// The authority section, such as the zone's SOA record in an empty
    /// answer (RFC 2308, section 3).
    pub authority: &'a [ResourceRecord<'a>],
}

/// The labels of a presentation name for an answer.
fn answer_labels(name: &str) -> Result<Vec<&[u8]>, Error> {
    if name.is_empty() {
        return Ok(Vec::new());
    }
    let mut wire_len = 1usize;
    let mut labels = Vec::new();
    for label in name.split('.') {
        let b = label.as_bytes();
        if b.is_empty() || b.len() > 63 {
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

/// The question as written: its labels and the position of each.
struct Written<'q> {
    labels: &'q [Vec<u8>],
    offsets: Vec<usize>,
}

impl Written<'_> {
    /// Writes `name`, compressed against the question.
    fn name(&self, out: &mut Vec<u8>, name: Name<'_>) -> Result<(), Error> {
        let labels = match name {
            Name::Question => {
                match self.offsets.first() {
                    Some(&at) => out.extend_from_slice(&(0xc000 | at as u16).to_be_bytes()),
                    None => out.push(0),
                }
                return Ok(());
            }
            Name::Text(text) => answer_labels(text)?,
        };
        let q = self.labels.len();
        for i in 0..labels.len() {
            let suffix = &labels[i..];
            if suffix.len() <= q {
                let start = q - suffix.len();
                let same = self.labels[start..]
                    .iter()
                    .zip(suffix)
                    .all(|(a, b)| a.eq_ignore_ascii_case(b));
                if same && let Some(&at) = self.offsets.get(start) {
                    out.extend_from_slice(&(0xc000 | at as u16).to_be_bytes());
                    return Ok(());
                }
            }
            out.push(labels[i].len() as u8);
            out.extend_from_slice(labels[i]);
        }
        out.push(0);
        Ok(())
    }

    /// Writes one record of class IN.
    fn record(&self, out: &mut Vec<u8>, rr: &ResourceRecord<'_>) -> Result<(), Error> {
        self.name(out, rr.owner)?;
        let rtype = match rr.data {
            Rdata::Txt(_) => TYPE_TXT,
            Rdata::Ns(_) => TYPE_NS,
            Rdata::Soa { .. } => TYPE_SOA,
        };
        out.extend_from_slice(&rtype.to_be_bytes());
        out.extend_from_slice(&CLASS_IN.to_be_bytes());
        out.extend_from_slice(&rr.ttl.to_be_bytes());
        let len_at = out.len();
        out.extend_from_slice(&[0, 0]);
        match rr.data {
            Rdata::Txt(strings) => {
                if strings.is_empty() {
                    return Err(Error::DnsMalformed);
                }
                for s in strings {
                    let len = u8::try_from(s.len()).map_err(|_| Error::DnsMalformed)?;
                    out.push(len);
                    out.extend_from_slice(s);
                }
            }
            Rdata::Ns(host) => self.name(out, Name::Text(host))?,
            Rdata::Soa {
                mname,
                rname,
                serial,
                refresh,
                retry,
                expire,
                minimum,
            } => {
                self.name(out, Name::Text(mname))?;
                self.name(out, Name::Text(rname))?;
                for v in [serial, refresh, retry, expire, minimum] {
                    out.extend_from_slice(&v.to_be_bytes());
                }
            }
        }
        let rdlen = u16::try_from(out.len() - len_at - 2).map_err(|_| Error::DnsMalformed)?;
        out[len_at..len_at + 2].copy_from_slice(&rdlen.to_be_bytes());
        Ok(())
    }
}

/// The OPT record of an answer to a query that had one: payload size
/// [`EDNS_PAYLOAD_SIZE`], no flag, no option (no Client Subnet echoed,
/// RFC 7871).
const ANSWER_OPT: [u8; 11] = [0, 0, 41, 0x04, 0xd0, 0, 0, 0, 0, 0, 0];

/// Writes the authoritative answer to `query`: the header (its ID and RD
/// echoed, QR and AA set, RCODE `response.rcode`), the question exactly
/// as sent, the answer and authority records, and an OPT record when the
/// query had one. If the message would be longer than `max_len` (see
/// [`Query::udp_max`]), it is cut to the header and question with TC set,
/// so the client asks again over TCP (RFC 7766).
///
/// # Errors
///
/// [`Error::InvalidName`] for a name that cannot be written, and
/// [`Error::DnsMalformed`] for TXT data that is empty or has a string
/// over 255 bytes, or a record or message over 65,535 bytes.
pub fn encode_response(
    query: &Query,
    response: &Response<'_>,
    max_len: usize,
) -> Result<Vec<u8>, Error> {
    let mut flags = FLAG_QR | FLAG_AA | u16::from(response.rcode & 0x0f);
    if query.rd {
        flags |= FLAG_RD;
    }
    let an = u16::try_from(response.answers.len()).map_err(|_| Error::DnsMalformed)?;
    let ns = u16::try_from(response.authority.len()).map_err(|_| Error::DnsMalformed)?;
    let ar = u16::from(query.edns.is_some());
    let mut out = Vec::with_capacity(512);
    out.extend_from_slice(&query.id.to_be_bytes());
    out.extend_from_slice(&flags.to_be_bytes());
    for count in [1, an, ns, ar] {
        out.extend_from_slice(&count.to_be_bytes());
    }
    let mut offsets = Vec::with_capacity(query.labels.len());
    let mut wire_len = 1usize;
    for label in &query.labels {
        let len = u8::try_from(label.len()).map_err(|_| Error::InvalidName)?;
        if len == 0 || len > 63 {
            return Err(Error::InvalidName);
        }
        wire_len += label.len() + 1;
        offsets.push(out.len());
        out.push(len);
        out.extend_from_slice(label);
    }
    if wire_len > NAME_MAX_WIRE_LEN {
        return Err(Error::InvalidName);
    }
    out.push(0);
    out.extend_from_slice(&query.qtype.to_be_bytes());
    out.extend_from_slice(&query.qclass.to_be_bytes());
    let question_end = out.len();
    let written = Written {
        labels: &query.labels,
        offsets,
    };
    for rr in response.answers.iter().chain(response.authority) {
        written.record(&mut out, rr)?;
    }
    if query.edns.is_some() {
        out.extend_from_slice(&ANSWER_OPT);
    }
    if out.len() > max_len.min(MESSAGE_MAX) {
        out.truncate(question_end);
        out[2..4].copy_from_slice(&(flags | FLAG_TC).to_be_bytes());
        out[6..10].copy_from_slice(&[0; 4]);
        if query.edns.is_some() {
            out.extend_from_slice(&ANSWER_OPT);
        }
    }
    Ok(out)
}

/// A message with the two-byte length prefix of DNS over TCP (RFC 1035,
/// section 4.2.2).
///
/// # Errors
///
/// [`Error::DnsMalformed`] for a message over [`MESSAGE_MAX`] bytes.
pub fn tcp_frame(msg: &[u8]) -> Result<Vec<u8>, Error> {
    let len = u16::try_from(msg.len()).map_err(|_| Error::DnsMalformed)?;
    let mut out = Vec::with_capacity(msg.len() + 2);
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(msg);
    Ok(out)
}

/// The length a TCP length prefix announces.
pub const fn tcp_length(prefix: [u8; 2]) -> usize {
    u16::from_be_bytes(prefix) as usize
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
