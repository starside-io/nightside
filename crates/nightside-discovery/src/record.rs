// SPDX-License-Identifier: Apache-2.0 OR MIT
//! The `_nightside` TXT record (spec/discovery.md D3, decision 4):
//! selecting the one record among the TXT records at the name, joining
//! its character-strings, and parsing its tag list.
//!
//! ```abnf
//! ns-record = "v" *WSP "=" *WSP "ns1" *WSP *( ";" *WSP tag *WSP ) [";" *WSP]
//! tag       = tag-name *WSP "=" *WSP tag-value
//! tag-name  = ALPHA *(ALPHA / DIGIT / "_")
//! tag-value = 1*(%x21-3A / %x3C-7E)        ; printable, no space, no ";"
//! ```

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use nightside_core::Fingerprint;

use crate::address::{WELL_KNOWN_PATH, is_host, is_onion};
use crate::error::Error;

/// What a record must begin with to be considered at all (D3, "Record
/// selection").
pub const RECORD_PREFIX: &[u8; 5] = b"v=ns1";

/// The longest record text after joining its strings, in bytes (D3).
pub const RECORD_MAX_LEN: usize = 1_024;

/// Where to fetch the descriptor: a `d` or `o` URL of the record (D3).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DescriptorSource {
    /// The tag value exactly as in the record.
    pub url: String,
    /// Its origin: scheme, host in lowercase, and the port if one is given.
    pub origin: String,
}

impl DescriptorSource {
    /// `/.well-known/nightside` on the URL's origin (D3, H5).
    pub fn descriptor_url(&self) -> String {
        format!("{}{WELL_KNOWN_PATH}", self.origin)
    }

    /// Whether the host is an onion address.
    pub fn is_onion(&self) -> bool {
        self.origin
            .rsplit_once("://")
            .map(|(_, host)| host.split(':').next().is_some_and(is_onion))
            .unwrap_or(false)
    }

    /// Parses a `d` (`onion` false) or `o` (`onion` true) value: an
    /// `https` URL (`d`), or an `http` or `https` URL whose host ends in
    /// `.onion` (`o`), with no query, fragment or user information. The
    /// scheme is lowercase; the host is a DNS name of two or more labels
    /// (compared in lowercase); a port of 1 to 65535 is allowed.
    fn parse(value: &str, onion: bool) -> Result<Self, Error> {
        let (scheme, rest) = value.split_once("://").ok_or(Error::InvalidTagValue)?;
        let scheme_ok = match scheme {
            "https" => true,
            "http" => onion,
            _ => false,
        };
        if !scheme_ok || value.contains(['?', '#']) {
            return Err(Error::InvalidTagValue);
        }
        let authority = rest.split('/').next().unwrap_or_default();
        if authority.contains('@') {
            return Err(Error::InvalidTagValue);
        }
        let (host, port) = match authority.split_once(':') {
            Some((host, port)) => (host, Some(port)),
            None => (authority, None),
        };
        let host = host.to_ascii_lowercase();
        if !is_host(&host) || (onion && !is_onion(&host)) {
            return Err(Error::InvalidTagValue);
        }
        let origin = match port {
            None => format!("{scheme}://{host}"),
            Some(port) => {
                let ok = !port.is_empty()
                    && port.len() <= 5
                    && port.bytes().all(|b| b.is_ascii_digit())
                    && !port.starts_with('0')
                    && port.parse::<u32>().is_ok_and(|p| p <= 65_535);
                if !ok {
                    return Err(Error::InvalidTagValue);
                }
                format!("{scheme}://{host}:{port}")
            }
        };
        Ok(Self {
            url: value.into(),
            origin,
        })
    }
}

/// The route a client takes for an operation (spec/carriers/onion.md
/// O4), which decides between `o` and `d` (D3, "Resolving", step 2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Route {
    /// The user asked for onion: `o`, or an error when it is absent.
    Onion,
    /// A Tor proxy is configured and the user asked for nothing else: `o`
    /// when present, `d` otherwise.
    Tor,
    /// No Tor proxy, or the user asked for http: `d`, or an error when it
    /// is absent.
    Clearnet,
}

/// A parsed `_nightside` record (D3).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Record {
    /// `k`: the owner fingerprint that pins the descriptor.
    pub fingerprint: Fingerprint,
    /// `d`: the descriptor's origin on the clearnet, if given.
    pub d: Option<DescriptorSource>,
    /// `o`: the descriptor's origin on an onion address, if given.
    pub o: Option<DescriptorSource>,
}

impl Record {
    /// Parses the text of one record, its character-strings already
    /// joined, by every rule of D3 and decision 4: at most 1,024 bytes,
    /// every byte 0x20 to 0x7E, the grammar with `v=ns1` first, tag names
    /// compared exactly, no tag twice, `k` required and valid, `d` or `o`
    /// (or both) and valid. `r` and every tag this version does not define
    /// are accepted and not used.
    ///
    /// # Errors
    ///
    /// [`Error::RecordTooLong`], [`Error::RecordNotPrintable`],
    /// [`Error::RecordSyntax`], [`Error::DuplicateTag`],
    /// [`Error::MissingTag`] or [`Error::InvalidTagValue`].
    pub fn parse(text: &[u8]) -> Result<Self, Error> {
        if text.len() > RECORD_MAX_LEN {
            return Err(Error::RecordTooLong);
        }
        if !text.iter().all(|&b| (0x20..=0x7e).contains(&b)) {
            return Err(Error::RecordNotPrintable);
        }
        let tags = tag_list(text)?;
        let mut k = None;
        let mut d = None;
        let mut o = None;
        for (name, value) in &tags {
            match *name {
                b"k" => k = Some(*value),
                b"d" => d = Some(*value),
                b"o" => o = Some(*value),
                _ => {}
            }
        }
        let k = k.ok_or(Error::MissingTag)?;
        if d.is_none() && o.is_none() {
            return Err(Error::MissingTag);
        }
        // Printable ASCII was checked above, so every value is UTF-8.
        let fingerprint = Fingerprint::from_base32(utf8(k)?).map_err(|_| Error::InvalidTagValue)?;
        let d = d
            .map(|v| DescriptorSource::parse(utf8(v)?, false))
            .transpose()?;
        let o = o
            .map(|v| DescriptorSource::parse(utf8(v)?, true))
            .transpose()?;
        Ok(Self { fingerprint, d, o })
    }

    /// The source to fetch the descriptor from for `route` (O4).
    ///
    /// # Errors
    ///
    /// [`Error::NoAddressForRoute`] when the record has no address for
    /// the route.
    pub fn source(&self, route: Route) -> Result<&DescriptorSource, Error> {
        match route {
            Route::Onion => self.o.as_ref(),
            Route::Tor => self.o.as_ref().or(self.d.as_ref()),
            Route::Clearnet => self.d.as_ref(),
        }
        .ok_or(Error::NoAddressForRoute)
    }
}

/// Selects the record among the TXT records at the name (D3, "Record
/// selection") and parses it. Each record is given as its
/// character-strings, in order; they are joined with nothing in between
/// (D3, "Strings"). Records whose joined text does not begin with `v=ns1`
/// are discarded; exactly one must be left.
///
/// # Errors
///
/// [`Error::NoRecord`] if none is left, [`Error::SeveralRecords`] if more
/// than one is, and every error of [`Record::parse`] for the one left.
pub fn select_record<R, S>(records: &[R]) -> Result<Record, Error>
where
    R: AsRef<[S]>,
    S: AsRef<[u8]>,
{
    let mut chosen: Option<Vec<u8>> = None;
    for record in records {
        let text = join_strings(record.as_ref());
        if text.starts_with(RECORD_PREFIX) {
            if chosen.is_some() {
                return Err(Error::SeveralRecords);
            }
            chosen = Some(text);
        }
    }
    Record::parse(&chosen.ok_or(Error::NoRecord)?)
}

/// Joins character-strings in order with nothing in between.
pub fn join_strings<S: AsRef<[u8]>>(strings: &[S]) -> Vec<u8> {
    let mut text = Vec::new();
    for s in strings {
        text.extend_from_slice(s.as_ref());
    }
    text
}

/// A cursor over the record text.
struct Cursor<'t> {
    text: &'t [u8],
    pos: usize,
}

impl<'t> Cursor<'t> {
    fn peek(&self) -> Option<u8> {
        self.text.get(self.pos).copied()
    }

    fn skip_wsp(&mut self) {
        // WSP is space or tab; a tab is already refused as non-printable.
        while matches!(self.peek(), Some(b' ' | b'\t')) {
            self.pos += 1;
        }
    }

    fn expect(&mut self, literal: &[u8]) -> Result<(), Error> {
        let end = self.pos + literal.len();
        if self.text.get(self.pos..end) == Some(literal) {
            self.pos = end;
            Ok(())
        } else {
            Err(Error::RecordSyntax)
        }
    }

    fn take_while(&mut self, f: impl Fn(u8) -> bool) -> &'t [u8] {
        let start = self.pos;
        while self.peek().is_some_and(&f) {
            self.pos += 1;
        }
        self.text.get(start..self.pos).unwrap_or_default()
    }
}

/// One tag: its name and its value.
type Tag<'t> = (&'t [u8], &'t [u8]);

/// Parses the grammar and returns every tag after `v`, with `v` itself
/// first, rejecting duplicates.
fn tag_list(text: &[u8]) -> Result<Vec<Tag<'_>>, Error> {
    let mut c = Cursor { text, pos: 0 };
    c.expect(b"v")?;
    c.skip_wsp();
    c.expect(b"=")?;
    c.skip_wsp();
    let version = c.take_while(tag_value_byte);
    if version != b"ns1" {
        return Err(Error::RecordSyntax);
    }
    let mut tags: Vec<Tag<'_>> = alloc::vec![(b"v".as_slice(), version)];
    c.skip_wsp();
    loop {
        match c.peek() {
            None => break,
            Some(b';') => c.pos += 1,
            Some(_) => return Err(Error::RecordSyntax),
        }
        c.skip_wsp();
        if c.peek().is_none() {
            break;
        }
        if !c.peek().is_some_and(|b| b.is_ascii_alphabetic()) {
            return Err(Error::RecordSyntax);
        }
        let name = c.take_while(|b| b.is_ascii_alphanumeric() || b == b'_');
        c.skip_wsp();
        c.expect(b"=")?;
        c.skip_wsp();
        let value = c.take_while(tag_value_byte);
        if value.is_empty() {
            return Err(Error::RecordSyntax);
        }
        if tags.iter().any(|(n, _)| *n == name) {
            return Err(Error::DuplicateTag);
        }
        tags.push((name, value));
        c.skip_wsp();
    }
    Ok(tags)
}

/// A tag value as text. Printable ASCII was checked first, so it is UTF-8.
fn utf8(v: &[u8]) -> Result<&str, Error> {
    core::str::from_utf8(v).map_err(|_| Error::RecordNotPrintable)
}

/// `tag-value` bytes: printable, no space, no `;`.
const fn tag_value_byte(b: u8) -> bool {
    matches!(b, 0x21..=0x3a | 0x3c..=0x7e)
}

#[cfg(test)]
mod tests {
    use super::*;

    const FP: &str = "rr6gbckj44s6mx7eo5bwzfzaeykj4q43q2xi5fsqnzlib3wadfhq";

    fn example() -> String {
        format!("v=ns1; k={FP}; d=https://drop.example.net/v1; o=http://exampleabcxyz.onion/v1")
    }

    #[test]
    fn spec_example() {
        let r = Record::parse(example().as_bytes()).unwrap();
        assert_eq!(r.fingerprint.to_base32(), FP);
        let d = r.d.as_ref().unwrap();
        assert_eq!(d.origin, "https://drop.example.net");
        assert_eq!(
            d.descriptor_url(),
            "https://drop.example.net/.well-known/nightside"
        );
        assert!(!d.is_onion());
        let o = r.o.as_ref().unwrap();
        assert_eq!(o.origin, "http://exampleabcxyz.onion");
        assert!(o.is_onion());
        assert_eq!(r.source(Route::Onion), Ok(o));
        assert_eq!(r.source(Route::Tor), Ok(o));
        assert_eq!(r.source(Route::Clearnet), Ok(d));
    }

    #[test]
    fn grammar_variants() {
        for text in [
            format!("v=ns1;k={FP};d=https://a.example"),
            format!("v = ns1 ; k = {FP} ; d = https://a.example ;"),
            format!("v=ns1; k={FP}; d=https://a.example; "),
            format!("v=ns1; k={FP}; d=https://a.example; x_1=anything; r=wss://r.example"),
            format!("v=ns1; k={FP}; d=https://a.example:8443/v1"),
            format!("v=ns1; k={FP}; o=https://abc.onion"),
        ] {
            assert!(Record::parse(text.as_bytes()).is_ok(), "{text}");
        }
    }

    #[test]
    fn errors() {
        let cases: [(String, Error); 18] = [
            (format!("v=ns1; k={FP}"), Error::MissingTag),
            ("v=ns1; d=https://a.example".into(), Error::MissingTag),
            (
                format!("v=ns1; k={FP}; k={FP}; d=https://a.example"),
                Error::DuplicateTag,
            ),
            (
                format!("v=ns1; k={FP}; d=https://a.example; v=ns1"),
                Error::DuplicateTag,
            ),
            (
                format!("v=ns1; k={FP}; d=https://a.example; z=1; z=2"),
                Error::DuplicateTag,
            ),
            (
                format!("v=ns2; k={FP}; d=https://a.example"),
                Error::RecordSyntax,
            ),
            (
                format!("v=ns1 k={FP}; d=https://a.example"),
                Error::RecordSyntax,
            ),
            (
                format!("v=ns1;; k={FP}; d=https://a.example"),
                Error::RecordSyntax,
            ),
            (
                format!("v=ns1; k=; d=https://a.example; k2={FP}"),
                Error::RecordSyntax,
            ),
            (
                format!("v=ns1; 1k={FP}; d=https://a.example"),
                Error::RecordSyntax,
            ),
            (
                format!("v=ns1; K={FP}; d=https://a.example"),
                Error::MissingTag,
            ),
            (
                format!("v=ns1; k={}; d=https://a.example", FP.to_ascii_uppercase()),
                Error::InvalidTagValue,
            ),
            (
                format!("v=ns1; k={FP}; d=http://a.example"),
                Error::InvalidTagValue,
            ),
            (
                format!("v=ns1; k={FP}; d=https://a.example/?x=1"),
                Error::InvalidTagValue,
            ),
            (
                format!("v=ns1; k={FP}; d=https://u@a.example"),
                Error::InvalidTagValue,
            ),
            (
                format!("v=ns1; k={FP}; o=http://a.example"),
                Error::InvalidTagValue,
            ),
            (
                format!("v=ns1; k={FP}; d=https://a.example:0"),
                Error::InvalidTagValue,
            ),
            (
                format!("v=ns1; k={FP}; d=https://a.example\x7f"),
                Error::RecordNotPrintable,
            ),
        ];
        for (text, error) in cases {
            assert_eq!(Record::parse(text.as_bytes()), Err(error), "{text:?}");
        }
        let long = format!(
            "v=ns1; k={FP}; d=https://a.example; x={}",
            "y".repeat(1_024)
        );
        assert_eq!(Record::parse(long.as_bytes()), Err(Error::RecordTooLong));
    }

    #[test]
    fn selection() {
        let ours = example();
        let (a, b) = ours.split_at(100);
        let spf: &[&[u8]] = &[b"v=spf1 -all"];
        let split: &[&[u8]] = &[a.as_bytes(), b.as_bytes()];
        assert!(select_record(&[spf, split]).is_ok());
        assert_eq!(select_record(&[spf]), Err(Error::NoRecord));
        let none: [&[&[u8]]; 0] = [];
        assert_eq!(select_record(&none), Err(Error::NoRecord));
        assert_eq!(select_record(&[split, split]), Err(Error::SeveralRecords));
        // A second v=ns1 record that is invalid still makes two.
        let bad: &[&[u8]] = &[b"v=ns1; junk"];
        assert_eq!(select_record(&[split, bad]), Err(Error::SeveralRecords));
        // A long non-Nightside record is discarded, not refused.
        let big = alloc::vec![b'x'; 2_000];
        let other: &[&[u8]] = &[&big];
        assert!(select_record(&[other, split]).is_ok());
        let onion_text = format!("v=ns1; k={FP}; o=http://abc.onion");
        let onions: &[&[u8]] = &[onion_text.as_bytes()];
        let r = select_record(&[onions]).unwrap();
        assert_eq!(r.source(Route::Clearnet), Err(Error::NoAddressForRoute));
        assert!(r.source(Route::Tor).is_ok());
    }
}
