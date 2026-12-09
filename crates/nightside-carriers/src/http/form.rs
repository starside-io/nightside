// SPDX-License-Identifier: Apache-2.0 OR MIT
//! `multipart/form-data` for the no-script paths (spec/carriers/http.md,
//! H17, and H18 steps 2 and 4), written for exactly what they take: one
//! part, its name and its content.
//!
//! - [`boundary`] reads the `Content-Type` values of a request: exactly
//!   one, `multipart/form-data` (case-insensitive, RFC 9110, 8.3.1) with
//!   one valid `boundary` parameter (RFC 7578, 4.1; RFC 2046, 5.1.1).
//!   Anything else is 415 `media-type`.
//! - [`single_part`] parses the body against that boundary and returns
//!   its one part. Anything else is 400 `malformed`.
//!
//! The rules, all from RFC 2046, 5.1.1 and RFC 7578, 4, made strict where
//! they leave room:
//!
//! - A preamble before the first delimiter line and an epilogue after the
//!   close delimiter are ignored, as RFC 2046 says. Every line that starts
//!   with `--` and the boundary must be a delimiter: the boundary, then
//!   optional spaces and tabs (transport padding), then CR LF, or `--` for
//!   the close delimiter.
//! - Lines end in CR LF. A lone CR or LF in a header line, and a header
//!   line that starts with a space or tab (obsolete line folding), are
//!   malformed.
//! - Exactly one part, ended by the close delimiter: no part, two or
//!   more parts, or a body that ends before the close delimiter, is
//!   malformed.
//! - The part has exactly one `Content-Disposition`, of type `form-data`,
//!   with exactly one `name` parameter (a token or a quoted string). A `Content-Transfer-Encoding`
//!   field is malformed (RFC 7578, 4.7). The part's `Content-Type`, its
//!   `filename` and every other field or parameter are skipped unread: no
//!   value of theirs is kept, returned or compared.
//!
//! Nothing here allocates: the part's content is a slice of the body.
//! Every index is checked, so no input can panic.

use super::error::ErrorCode;

/// The media type the no-script `POST` endpoints take (H17, decision 36).
pub const FORM_MEDIA_TYPE: &str = "multipart/form-data";

/// The longest boundary, in bytes (RFC 2046, 5.1.1).
pub const BOUNDARY_MAX_LEN: usize = 70;

/// The one part of a form body.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Part<'a> {
    /// The `name` parameter as it appears between `=` and the next `;` or
    /// the end, quotes included when it is a quoted string.
    name: &'a [u8],
    /// The part's content: the bytes between the blank line after its
    /// header fields and the CR LF before the close delimiter.
    pub content: &'a [u8],
}

impl Part<'_> {
    /// Whether the part's name is exactly `expected`, byte for byte, as a
    /// token or between the quotes of a quoted string. A quoted pair is not
    /// undone (browsers percent-encode in names, HTML 4.10.22.8), so a name
    /// with a backslash is never `armor` or `file`.
    pub fn has_name(&self, expected: &str) -> bool {
        let name = self.name;
        let inner = name
            .strip_prefix(b"\"")
            .and_then(|n| n.strip_suffix(b"\""))
            .unwrap_or(name);
        inner == expected.as_bytes()
    }
}

/// RFC 9110 `tchar`.
fn is_tchar(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b)
}

/// RFC 2046 `bcharsnospace`, and the space, which may not end a boundary.
fn is_bchar(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b"'()+_,-./:=? ".contains(&b)
}

fn is_ows(b: u8) -> bool {
    b == b' ' || b == b'\t'
}

fn skip_ows(s: &[u8]) -> &[u8] {
    let n = s.iter().take_while(|&&b| is_ows(b)).count();
    s.get(n..).unwrap_or_default()
}

fn trim_ows(s: &[u8]) -> &[u8] {
    let s = skip_ows(s);
    let n = s.iter().rev().take_while(|&&b| is_ows(b)).count();
    s.get(..s.len() - n).unwrap_or_default()
}

/// Splits a leading token off `s`: `(token, rest)`. The token may be
/// empty.
fn token(s: &[u8]) -> (&[u8], &[u8]) {
    let n = s.iter().take_while(|&&b| is_tchar(b)).count();
    (
        s.get(..n).unwrap_or_default(),
        s.get(n..).unwrap_or_default(),
    )
}

/// Splits a leading quoted string off `s` (starting at its `"`):
/// `(the string with its quotes, rest)`. `None` if it does not close.
fn quoted(s: &[u8]) -> Option<(&[u8], &[u8])> {
    if s.first() != Some(&b'"') {
        return None;
    }
    let mut i = 1;
    loop {
        match s.get(i)? {
            b'"' => return Some((s.get(..=i)?, s.get(i + 1..)?)),
            b'\\' => i += 2,
            b'\r' | b'\n' => return None,
            _ => i += 1,
        }
    }
}

/// A parameter value, a token or a quoted string: `(value, rest)`.
fn value(s: &[u8]) -> Option<(&[u8], &[u8])> {
    if s.first() == Some(&b'"') {
        quoted(s)
    } else {
        let (v, rest) = token(s);
        (!v.is_empty()).then_some((v, rest))
    }
}

/// Reads `*( OWS ";" OWS [ name "=" value ] ) OWS` after a type and
/// returns the value of the one parameter named `wanted` (any case), or
/// `Some(None)` when there is none. `None` if malformed, or if `wanted`
/// appears twice.
fn parameter<'a>(mut s: &'a [u8], wanted: &[u8]) -> Option<Option<&'a [u8]>> {
    let mut found = None;
    loop {
        s = skip_ows(s);
        if s.is_empty() {
            return Some(found);
        }
        s = skip_ows(s.strip_prefix(b";")?);
        if s.is_empty() || s.first() == Some(&b';') {
            continue;
        }
        let (name, rest) = token(s);
        if name.is_empty() {
            return None;
        }
        let (v, rest) = value(rest.strip_prefix(b"=")?)?;
        if name.eq_ignore_ascii_case(wanted) {
            if found.is_some() {
                return None;
            }
            found = Some(v);
        }
        s = rest;
    }
}

/// The boundary of a no-script `POST` (H18 step 2): `content_type` must be
/// exactly one value, `multipart/form-data` (any case) with exactly one
/// `boundary` parameter of 1 to 70 RFC 2046 boundary characters, not
/// ending in a space. Other parameters are allowed and ignored.
///
/// # Errors
///
/// [`ErrorCode::MediaType`] for anything else.
pub fn boundary<'a>(content_type: &[&'a str]) -> Result<&'a [u8], ErrorCode> {
    let [value] = content_type else {
        return Err(ErrorCode::MediaType);
    };
    let bytes = value.as_bytes();
    let (kind, rest) = token(bytes);
    let rest = rest.strip_prefix(b"/").ok_or(ErrorCode::MediaType)?;
    let (sub, rest) = token(rest);
    let media = FORM_MEDIA_TYPE.as_bytes();
    let matches = kind.len() + 1 + sub.len() == media.len()
        && media
            .get(..kind.len())
            .is_some_and(|m| m.eq_ignore_ascii_case(kind))
        && media
            .get(kind.len() + 1..)
            .is_some_and(|m| m.eq_ignore_ascii_case(sub));
    if !matches {
        return Err(ErrorCode::MediaType);
    }
    let v = parameter(rest, b"boundary")
        .flatten()
        .ok_or(ErrorCode::MediaType)?;
    let b = match v.strip_prefix(b"\"") {
        Some(q) => q.strip_suffix(b"\"").ok_or(ErrorCode::MediaType)?,
        None => v,
    };
    if b.is_empty()
        || b.len() > BOUNDARY_MAX_LEN
        || !b.iter().all(|&c| is_bchar(c))
        || b.last() == Some(&b' ')
    {
        return Err(ErrorCode::MediaType);
    }
    Ok(b)
}

/// Whether `s` starts with `--` and the boundary.
fn starts_with_dash_boundary(s: &[u8], boundary: &[u8]) -> bool {
    s.strip_prefix(b"--")
        .is_some_and(|rest| rest.starts_with(boundary))
}

/// The offset of the first CR LF `--` boundary in `s` at or after `from`.
fn find_delimiter(s: &[u8], from: usize, boundary: &[u8]) -> Option<usize> {
    let mut i = from;
    loop {
        let at = s.get(i..)?.iter().position(|&b| b == b'\r')? + i;
        if s.get(at + 1) == Some(&b'\n')
            && starts_with_dash_boundary(s.get(at + 2..).unwrap_or_default(), boundary)
        {
            return Some(at);
        }
        i = at + 1;
    }
}

/// What follows `--` and the boundary.
enum After<'a> {
    /// Transport padding and CR LF: a part follows.
    Part(&'a [u8]),
    /// `--`: the close delimiter.
    Close(&'a [u8]),
}

fn after_boundary(s: &[u8]) -> Option<After<'_>> {
    if let Some(rest) = s.strip_prefix(b"--") {
        return Some(After::Close(rest));
    }
    skip_ows(s).strip_prefix(b"\r\n").map(After::Part)
}

/// Reads the part's header fields from `s` (just after its delimiter
/// line) up to and including the blank line. Returns the `name` value and
/// the rest of the body.
fn part_head(mut s: &[u8]) -> Option<(&[u8], &[u8])> {
    let mut name = None;
    loop {
        let end = s.windows(2).position(|w| w == b"\r\n")?;
        let line = s.get(..end)?;
        s = s.get(end + 2..)?;
        if line.is_empty() {
            return Some((name?, s));
        }
        if line.first().is_some_and(|&b| is_ows(b))
            || line.iter().any(|&b| b == b'\r' || b == b'\n')
        {
            return None;
        }
        let colon = line.iter().position(|&b| b == b':')?;
        let field = line.get(..colon)?;
        if field.is_empty() || !field.iter().all(|&b| is_tchar(b)) {
            return None;
        }
        let v = trim_ows(line.get(colon + 1..)?);
        if field.eq_ignore_ascii_case(b"content-transfer-encoding") {
            return None;
        }
        if field.eq_ignore_ascii_case(b"content-disposition") {
            if name.is_some() {
                return None;
            }
            name = Some(disposition_name(v)?);
        }
    }
}

/// The `name` of a `form-data` disposition value.
fn disposition_name(v: &[u8]) -> Option<&[u8]> {
    let (kind, rest) = token(v);
    if !kind.eq_ignore_ascii_case(b"form-data") {
        return None;
    }
    parameter(rest, b"name")?
}

/// The one part of a no-script form body (H18 step 4), for a `boundary`
/// from [`boundary`]. The caller checks the part's name with
/// [`Part::has_name`].
///
/// # Errors
///
/// [`ErrorCode::Malformed`] for any body that breaks the rules of the
/// module documentation.
pub fn single_part<'a>(body: &'a [u8], boundary: &[u8]) -> Result<Part<'a>, ErrorCode> {
    single(body, boundary).ok_or(ErrorCode::Malformed)
}

fn single<'a>(body: &'a [u8], boundary: &[u8]) -> Option<Part<'a>> {
    if boundary.is_empty() {
        return None;
    }
    // The first line that starts with the boundary, after any preamble.
    let open = if starts_with_dash_boundary(body, boundary) {
        0
    } else {
        find_delimiter(body, 0, boundary)? + 2
    };
    let after = body.get(open + 2 + boundary.len()..)?;
    let After::Part(rest) = after_boundary(after)? else {
        return None;
    };
    let (name, rest) = part_head(rest)?;
    let end = find_delimiter(rest, 0, boundary)?;
    let content = rest.get(..end)?;
    let after = rest.get(end + 4 + boundary.len()..)?;
    let After::Close(tail) = after_boundary(after)? else {
        return None;
    };
    // Transport padding, then the end of the body or CR LF and an
    // epilogue, which is ignored.
    let tail = skip_ows(tail);
    if !(tail.is_empty() || tail.starts_with(b"\r\n")) {
        return None;
    }
    Some(Part { name, content })
}

#[cfg(test)]
mod tests {
    use alloc::format;
    use alloc::string::String;
    use alloc::vec::Vec;

    use super::*;

    const B: &str = "nightsideexample7d3f";

    fn body(parts: &[(&str, &[u8])]) -> Vec<u8> {
        let mut out = Vec::new();
        for (head, content) in parts {
            out.extend_from_slice(format!("--{B}\r\n{head}\r\n\r\n").as_bytes());
            out.extend_from_slice(content);
            out.extend_from_slice(b"\r\n");
        }
        out.extend_from_slice(format!("--{B}--\r\n").as_bytes());
        out
    }

    fn one(name: &str, content: &[u8]) -> Vec<u8> {
        body(&[(
            &format!("Content-Disposition: form-data; name=\"{name}\""),
            content,
        )])
    }

    fn parse(body: &[u8]) -> Result<Part<'_>, ErrorCode> {
        single_part(body, B.as_bytes())
    }

    #[test]
    fn content_type() {
        for ok in [
            "multipart/form-data; boundary=nightsideexample7d3f",
            "Multipart/Form-Data;boundary=\"nightsideexample7d3f\"",
            "multipart/form-data; charset=utf-8; BOUNDARY=nightsideexample7d3f",
            "multipart/form-data ; boundary=nightsideexample7d3f ;",
        ] {
            assert_eq!(boundary(&[ok]), Ok(B.as_bytes()), "{ok}");
        }
        assert_eq!(
            boundary(&["multipart/form-data; boundary=\"a b'()+_,-./:=?\""]),
            Ok(&b"a b'()+_,-./:=?"[..])
        );
        let long = format!("multipart/form-data; boundary={}", "a".repeat(70));
        assert!(boundary(&[&long]).is_ok());
        let too_long = format!("multipart/form-data; boundary={}", "a".repeat(71));
        for bad in [
            "application/x-www-form-urlencoded",
            "multipart/form-data",
            "multipart/form-data; boundary=",
            "multipart/form-data; boundary=\"\"",
            "multipart/form-data; boundary=\"ab \"",
            "multipart/form-data; boundary=a; boundary=b",
            "multipart/form-data; boundary=\"a\\\"b\"",
            "multipart/form-data; boundary=a;;x",
            "multipart/form-data; boundary",
            "multipart/form-data-x; boundary=a",
            "multipart/mixed; boundary=a",
            "text/plain",
            "multipart/form-data; boundary=a\u{e9}",
            "multipart/form-data; boundary=\"unterminated",
            "multipart/form-data boundary=a",
            "",
            &too_long,
        ] {
            assert_eq!(boundary(&[bad]), Err(ErrorCode::MediaType), "{bad:?}");
        }
        // Empty parameters between semicolons are allowed (RFC 9110).
        assert!(boundary(&["multipart/form-data;; boundary=a"]).is_ok());
        assert_eq!(boundary(&[]), Err(ErrorCode::MediaType));
        assert_eq!(
            boundary(&[
                "multipart/form-data; boundary=a",
                "multipart/form-data; boundary=a"
            ]),
            Err(ErrorCode::MediaType)
        );
    }

    #[test]
    fn one_part() {
        let b = one("armor", b"hello\r\nworld");
        let part = parse(&b).unwrap();
        assert!(part.has_name("armor"));
        assert!(!part.has_name("file"));
        assert!(!part.has_name("armo"));
        assert!(!part.has_name("armorx"));
        assert_eq!(part.content, b"hello\r\nworld");
        // Without a final CR LF after the close delimiter.
        let mut b = one("file", b"x");
        b.truncate(b.len() - 2);
        assert_eq!(parse(&b).unwrap().content, b"x");
    }

    #[test]
    fn quoted_and_unquoted_names() {
        for (head, name) in [
            ("Content-Disposition: form-data; name=armor", "armor"),
            ("content-disposition:form-data;name=\"armor\"", "armor"),
            ("CONTENT-DISPOSITION: FORM-DATA; NAME=\"armor\"", "armor"),
        ] {
            let b = body(&[(head, b"x")]);
            let part = parse(&b).unwrap();
            assert!(part.has_name(name), "{head}");
        }
        let b = body(&[("Content-Disposition: form-data; name=\"Armor\"", b"x")]);
        assert!(!parse(&b).unwrap().has_name("armor"));
        let b = body(&[("Content-Disposition: form-data; name=\"\"", b"x")]);
        assert!(!parse(&b).unwrap().has_name("armor"));
        let b = body(&[("Content-Disposition: form-data; name=\"ar\\mor\"", b"x")]);
        assert!(!parse(&b).unwrap().has_name("armor"));
    }

    #[test]
    fn filename_is_ignored() {
        let names: [&[u8]; 6] = [
            b"\"message.nightside\"",
            b"\"\xc3\xa9t\xc3\xa9 \xe2\x80\x8b<script>.txt\"",
            b"\"a;b=c; name=evil\"",
            b"\"%22%0D%0A\"",
            b"\"back\\\\slash\\\"q\"",
            b"plain.txt",
        ];
        for name in names {
            let mut head = b"Content-Disposition: form-data; name=\"file\"; filename=".to_vec();
            head.extend_from_slice(name);
            head.extend_from_slice(b"\r\nContent-Type: application/octet-stream");
            let mut b = format!("--{B}\r\n").into_bytes();
            b.extend_from_slice(&head);
            b.extend_from_slice(b"\r\n\r\n\x83\x01\r\n");
            b.extend_from_slice(format!("--{B}--\r\n").as_bytes());
            let part = parse(&b).unwrap();
            assert!(part.has_name("file"));
            assert_eq!(part.content, b"\x83\x01");
        }
        // filename before name, and filename*.
        let b = body(&[(
            "Content-Disposition: form-data; filename=\"n\"; filename*=UTF-8''x; name=file",
            b"y",
        )]);
        assert!(parse(&b).unwrap().has_name("file"));
    }

    #[test]
    fn preamble_and_epilogue() {
        let mut b = b"this is a preamble\r\nwith --two lines\r\n".to_vec();
        b.extend(one("armor", b"x"));
        b.extend_from_slice(b"an epilogue\r\n--nightsideexample7d3f\r\nignored");
        assert_eq!(parse(&b).unwrap().content, b"x");
        // Transport padding after the boundaries.
        let b = format!(
            "--{B} \t\r\nContent-Disposition: form-data; name=armor\r\n\r\nx\r\n--{B}-- \t\r\n"
        );
        assert_eq!(parse(b.as_bytes()).unwrap().content, b"x");
        // Padding then something other than CR LF after the close.
        let b =
            format!("--{B}\r\nContent-Disposition: form-data; name=armor\r\n\r\nx\r\n--{B}-- x");
        assert!(parse(b.as_bytes()).is_err());
    }

    #[test]
    fn empty_content_and_empty_part() {
        let b = one("file", b"");
        assert_eq!(parse(&b).unwrap().content, b"");
        // A part with no header fields at all.
        let b = format!("--{B}\r\n\r\nx\r\n--{B}--\r\n");
        assert!(parse(b.as_bytes()).is_err());
        // No part: the close delimiter at once.
        let b = format!("--{B}--\r\n");
        assert!(parse(b.as_bytes()).is_err());
        assert!(parse(b"").is_err());
    }

    #[test]
    fn rejects() {
        let cases: Vec<String> = alloc::vec![
            // Missing final boundary; final boundary without --.
            format!("--{B}\r\nContent-Disposition: form-data; name=armor\r\n\r\nx"),
            format!("--{B}\r\nContent-Disposition: form-data; name=armor\r\n\r\nx\r\n--{B}\r\n"),
            format!("--{B}\r\nContent-Disposition: form-data; name=armor\r\n\r\nx\r\n--{B}"),
            // LF only line endings.
            format!("--{B}\nContent-Disposition: form-data; name=armor\n\nx\n--{B}--\n"),
            format!("--{B}\r\nContent-Disposition: form-data; name=armor\n\r\nx\r\n--{B}--\r\n"),
            // A lone CR in a header line.
            format!(
                "--{B}\r\nContent-Disposition: form-data;\r name=armor\r\n\r\nx\r\n--{B}--\r\n"
            ),
            // Header folding.
            format!(
                "--{B}\r\nContent-Disposition: form-data;\r\n name=armor\r\n\r\nx\r\n--{B}--\r\n"
            ),
            // Content-Transfer-Encoding, in any case.
            format!(
                "--{B}\r\nContent-Disposition: form-data; name=armor\r\nContent-Transfer-Encoding: binary\r\n\r\nx\r\n--{B}--\r\n"
            ),
            format!(
                "--{B}\r\ncontent-transfer-encoding: 8bit\r\nContent-Disposition: form-data; name=armor\r\n\r\nx\r\n--{B}--\r\n"
            ),
            // Two Content-Disposition fields; two names; no name; other type.
            format!(
                "--{B}\r\nContent-Disposition: form-data; name=armor\r\nContent-Disposition: form-data; name=armor\r\n\r\nx\r\n--{B}--\r\n"
            ),
            format!(
                "--{B}\r\nContent-Disposition: form-data; name=armor; name=armor\r\n\r\nx\r\n--{B}--\r\n"
            ),
            format!("--{B}\r\nContent-Disposition: form-data\r\n\r\nx\r\n--{B}--\r\n"),
            format!("--{B}\r\nContent-Disposition: attachment; name=armor\r\n\r\nx\r\n--{B}--\r\n"),
            format!("--{B}\r\nContent-Disposition: form-data; name*=armor\r\n\r\nx\r\n--{B}--\r\n"),
            format!(
                "--{B}\r\nContent-Disposition: form-data; name=\"armor\r\n\r\nx\r\n--{B}--\r\n"
            ),
            format!("--{B}\r\nContent-Disposition: form-data; name=\r\n\r\nx\r\n--{B}--\r\n"),
            // No Content-Disposition at all.
            format!("--{B}\r\nContent-Type: text/plain\r\n\r\nx\r\n--{B}--\r\n"),
            // A header line without a colon, and with a bad field name.
            format!(
                "--{B}\r\nContent-Disposition: form-data; name=armor\r\nnocolon\r\n\r\nx\r\n--{B}--\r\n"
            ),
            format!(
                "--{B}\r\nContent-Disposition: form-data; name=armor\r\nBad Name: x\r\n\r\nx\r\n--{B}--\r\n"
            ),
            // Header section that never ends.
            format!("--{B}\r\nContent-Disposition: form-data; name=armor\r\n"),
            // Duplicate parts, same name and different names.
            format!(
                "--{B}\r\nContent-Disposition: form-data; name=armor\r\n\r\nx\r\n--{B}\r\nContent-Disposition: form-data; name=armor\r\n\r\ny\r\n--{B}--\r\n"
            ),
            format!(
                "--{B}\r\nContent-Disposition: form-data; name=armor\r\n\r\nx\r\n--{B}\r\nContent-Disposition: form-data; name=file\r\n\r\ny\r\n--{B}--\r\n"
            ),
            // Another boundary, a boundary that only starts the same.
            "--other\r\nContent-Disposition: form-data; name=armor\r\n\r\nx\r\n--other--\r\n"
                .into(),
            format!("--{B}x\r\nContent-Disposition: form-data; name=armor\r\n\r\nx\r\n--{B}--\r\n"),
            format!("--{B}\r\nContent-Disposition: form-data; name=armor\r\n\r\nx\r\n--{B}x--\r\n"),
            // No delimiter at all.
            "just some text".into(),
            // A boundary line in the preamble that is not a delimiter.
            format!(
                "pre\r\n--{B}junk\r\n--{B}\r\nContent-Disposition: form-data; name=armor\r\n\r\nx\r\n--{B}--\r\n"
            ),
        ];
        for case in &cases {
            assert_eq!(
                parse(case.as_bytes()),
                Err(ErrorCode::Malformed),
                "{case:?}"
            );
        }
        assert_eq!(single_part(b"--\r\n", b""), Err(ErrorCode::Malformed));
    }

    #[test]
    fn every_cut_rejects() {
        let mut full = b"pre\r\n".to_vec();
        full.extend(body(&[(
            "Content-Disposition: form-data; name=\"file\"; filename=\"a.nightside\"\r\nContent-Type: application/octet-stream",
            b"\x83\xa5\x01\x01 some content\r\n with lines",
        )]));
        // Without its last CR LF, the body still ends in the close
        // delimiter, so cuts are rejected up to that point.
        let close = full.len() - 2;
        assert!(parse(&full).is_ok());
        assert!(parse(&full[..close]).is_ok());
        for cut in 0..close {
            assert!(parse(&full[..cut]).is_err(), "cut at {cut}");
        }
        // Every single-byte change must not panic either.
        for i in 0..full.len() {
            for b in [0u8, b'\r', b'\n', b'-', b'"', b'\\', b' ', 0xff] {
                let mut changed = full.clone();
                changed[i] = b;
                let _ = parse(&changed);
            }
        }
    }

    #[test]
    fn noise_never_panics() {
        // A fixed linear congruential generator: the same inputs every run.
        let mut state: u64 = 0x2545_f491_4f6c_dd1d;
        let alphabet = b"-\r\n\"\\;= :abnightsideexample7d3fContent-Disposition form-data name";
        for len in 0..400 {
            let mut input = Vec::with_capacity(len);
            for _ in 0..len {
                state = state
                    .wrapping_mul(6_364_136_223_846_793_005)
                    .wrapping_add(1_442_695_040_888_963_407);
                let i = (state >> 33) as usize % alphabet.len();
                input.push(alphabet[i]);
            }
            let _ = parse(&input);
            let _ = single_part(&input, b"a");
            if let Ok(text) = core::str::from_utf8(&input) {
                let _ = boundary(&[text]);
            }
        }
    }
}
