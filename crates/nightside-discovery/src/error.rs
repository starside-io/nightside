// SPDX-License-Identifier: Apache-2.0 OR MIT
//! The error type of discovery.

use core::fmt;

use nightside_core::Fingerprint;

/// Everything that can go wrong while reading an address, a DNS message or
/// a `_nightside` record, or in a trust check (spec/discovery.md).
///
/// No variant carries input bytes. [`Error::PinMismatch`] carries the two
/// fingerprints, which are public, so the client can show both (D3 step
/// 4, decision 6).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Error {
    /// None of the three address forms of D1: not a drop URL, no `ns1:`
    /// prefix, and not exactly one `@`.
    NotAnAddress,
    /// Starts with `ns1:` but breaks the key address grammar of D2: no
    /// `@`, or a fingerprint that is not 52 characters of base32.
    InvalidKeyAddress,
    /// Has exactly one `@` but breaks the name address grammar of D3: a
    /// local part that is not one label of ASCII letters, digits and
    /// hyphens, or a domain that is not two or more such labels, or a
    /// record name longer than a DNS name can be.
    InvalidNameAddress,
    /// A host that is not a DNS name in A-label form of two or more labels
    /// and at most 253 characters (D2), or that carries a port, a path or
    /// user information.
    InvalidHost,
    /// A domain or host with characters outside ASCII: a U-label. It must
    /// be converted to A-labels with IDNA2008 first (D4); this crate
    /// carries no IDNA tables, so it does not convert.
    ULabel,
    /// A DNS name that cannot be queried: an empty label, a label over 63
    /// bytes, a character other than a letter, digit, hyphen or
    /// underscore, or more than 255 bytes on the wire.
    InvalidName,
    /// No TXT record at the name begins with `v=ns1` (D3, "Record
    /// selection"): the name address does not resolve.
    NoRecord,
    /// More than one TXT record at the name begins with `v=ns1`: the name
    /// address does not resolve.
    SeveralRecords,
    /// The record's text, its character-strings joined, is longer than
    /// 1,024 bytes (D3, "Strings").
    RecordTooLong,
    /// The record's text holds a byte outside 0x20 to 0x7E.
    RecordNotPrintable,
    /// The record's text breaks the `ns-record` grammar of D3.
    RecordSyntax,
    /// A tag appears twice in the record (D3, decision 4).
    DuplicateTag,
    /// The record has no `k`, or neither `d` nor `o`.
    MissingTag,
    /// A `k` that is not 52 characters of lowercase base32, or a `d` or
    /// `o` that is not a URL of the form D3 allows.
    InvalidTagValue,
    /// The record has no address for the route asked for: no `o` when the
    /// user asked for onion, no `d` when Tor is not in use (O4).
    NoAddressForRoute,
    /// A DNS message that ends inside an item.
    DnsTruncated,
    /// A DNS message that is not well formed: an extended label type, a
    /// name over 255 bytes, TXT data that does not fill its length, two
    /// OPT records, or bytes after the last record.
    DnsMalformed,
    /// A name compression pointer that does not point strictly before
    /// every label read so far for the name: out of range, forward, or a
    /// loop.
    DnsPointer,
    /// A DNS response with the TC (truncated) flag set: DNS over HTTPS has
    /// no truncation (RFC 8484, section 6), so it is not used.
    DnsTruncatedFlag,
    /// A DNS message that is not the answer to the query: not a response,
    /// another opcode, a message ID other than 0, or a question other than
    /// the TXT question for the name.
    DnsMismatch,
    /// SERVFAIL: the server failed, or found the answer bogus under DNSSEC
    /// (D6). The answer MUST NOT be used.
    ServFail,
    /// Another error RCODE (with the extended RCODE bits of EDNS).
    Rcode(u16),
    /// The verified descriptor's fingerprint is not the one the address
    /// or the record pins (D2, D3 step 3). Seal nothing.
    FingerprintMismatch,
    /// The record's `k` differs from the fingerprint the user gave (D3
    /// step 4, decision 6). Stop, send nothing, and show both.
    PinMismatch {
        /// The record's `k`.
        record: Fingerprint,
        /// The fingerprint the user gave.
        pin: Fingerprint,
    },
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotAnAddress => f.write_str("not a drop URL, key address or name address"),
            Self::InvalidKeyAddress => f.write_str("invalid key address"),
            Self::InvalidNameAddress => f.write_str("invalid name address"),
            Self::InvalidHost => f.write_str("invalid host"),
            Self::ULabel => f.write_str("non-ASCII domain: convert it to A-labels (xn--) first"),
            Self::InvalidName => f.write_str("invalid DNS name"),
            Self::NoRecord => f.write_str("no v=ns1 record at the name"),
            Self::SeveralRecords => f.write_str("more than one v=ns1 record at the name"),
            Self::RecordTooLong => f.write_str("record longer than 1,024 bytes"),
            Self::RecordNotPrintable => f.write_str("record holds a non-printable byte"),
            Self::RecordSyntax => f.write_str("record syntax error"),
            Self::DuplicateTag => f.write_str("record has a duplicate tag"),
            Self::MissingTag => f.write_str("record lacks a required tag"),
            Self::InvalidTagValue => f.write_str("record has an invalid tag value"),
            Self::NoAddressForRoute => f.write_str("record has no address for this route"),
            Self::DnsTruncated => f.write_str("DNS message truncated"),
            Self::DnsMalformed => f.write_str("DNS message malformed"),
            Self::DnsPointer => f.write_str("DNS compression pointer out of range or looping"),
            Self::DnsTruncatedFlag => f.write_str("DNS response truncated (TC set)"),
            Self::DnsMismatch => f.write_str("DNS response does not answer the query"),
            Self::ServFail => f.write_str("DNS server failure or bogus answer"),
            Self::Rcode(code) => write!(f, "DNS error RCODE {code}"),
            Self::FingerprintMismatch => {
                f.write_str("descriptor fingerprint differs from the pinned one")
            }
            Self::PinMismatch { record, pin } => write!(
                f,
                "record fingerprint {} differs from the given fingerprint {}",
                record.to_base32(),
                pin.to_base32()
            ),
        }
    }
}
