// SPDX-License-Identifier: Apache-2.0 OR MIT
//! Endpoints and addresses (spec/carriers/http.md, H1, H2, H3).
//!
//! - A carrier address of kind `http` or `onion` is the API base
//!   (decision 1): an absolute URL, no query, fragment or user
//!   information, no trailing `/`. [`check_addr`] checks one.
//! - Every endpoint is the address followed by a fixed path, with no
//!   normalization. The descriptor is origin-rooted: [`descriptor_url`].
//! - A drop matches a received request target against the paths of its
//!   addresses with [`route`].

use alloc::string::String;
use core::fmt;

use nightside_core::CarrierKind;

/// The descriptor's path on the origin of every address (H2, H5).
pub const DESCRIPTOR_PATH: &str = "/.well-known/nightside";

/// `POST {addr}/messages` (H6) and the prefix of `GET
/// {addr}/messages/{id}` (H9).
pub const MESSAGES_PATH: &str = "/messages";

/// `GET {addr}/inbox` (H8).
pub const INBOX_PATH: &str = "/inbox";

/// `POST {addr}/inbox/ack` (H10).
pub const ACK_PATH: &str = "/inbox/ack";

/// `GET {addr}/paste` and `POST {addr}/paste` (H18, H20), when the drop
/// offers the no-script paths.
pub const PASTE_PATH: &str = "/paste";

/// `POST {addr}/file` (H18), when the drop offers the no-script paths.
pub const FILE_PATH: &str = "/file";

/// `GET {addr}/nightside-form.js` (H21), when the drop serves the form
/// bundle.
pub const FORM_SCRIPT_PATH: &str = "/nightside-form.js";

/// `GET {addr}/nightside-form.wasm` (H21), when the drop serves the form
/// bundle.
pub const FORM_WASM_PATH: &str = "/nightside-form.wasm";

/// `GET {addr}/nightside-form-reply.wasm` (H21, decision 78), when the drop
/// serves the form bundle and was given this module.
pub const FORM_REPLY_WASM_PATH: &str = "/nightside-form-reply.wasm";

/// `GET {addr}/nightside-form-discovery.wasm` (H21, decision 78), when the
/// drop serves the form bundle and was given this module.
pub const FORM_DISCOVERY_WASM_PATH: &str = "/nightside-form-discovery.wasm";

/// `POST {addr}/uploads` (H24), and the prefix of `PUT
/// {addr}/uploads/{id}/{part}/{n}` (H25) and `POST
/// {addr}/uploads/{id}/commit` (H26), when the drop takes uploads.
pub const UPLOADS_PATH: &str = "/uploads";

/// The prefix of `GET {addr}/receipts/{token}` (H32), when the drop offers
/// receipts.
pub const RECEIPTS_PATH: &str = "/receipts";

/// The prefix of `POST {addr}/replies/{receipt-id}` (H33), when the drop
/// offers receipts.
pub const REPLIES_PATH: &str = "/replies";

/// The last segment of `POST {addr}/uploads/{id}/commit` (H26).
pub const COMMIT_SEGMENT: &str = "commit";

/// The last segment of `GET {addr}/messages/{id}/head` (H28).
pub const HEAD_SEGMENT: &str = "head";

/// The longest request target a drop takes, in bytes (H15). Over it, 414
/// with no body.
pub const REQUEST_TARGET_MAX_LEN: usize = 512;

/// Why a carrier address breaks H2 (or H15 for the scheme).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum AddrError {
    /// The carrier kind is not `http` or `onion`.
    Kind,
    /// A byte outside printable ASCII, or a space.
    Character,
    /// The scheme is not `https://`, or `http://` with a `.onion` host
    /// on an `onion` carrier. An `http` carrier is `https` only (H15).
    Scheme,
    /// The host is empty, or the port is not digits.
    Host,
    /// User information (`@`) in the authority.
    UserInfo,
    /// A query (`?`).
    Query,
    /// A fragment (`#`).
    Fragment,
    /// The address ends in `/`.
    TrailingSlash,
}

impl fmt::Display for AddrError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Kind => "carrier kind is not http or onion",
            Self::Character => "character not allowed in an address",
            Self::Scheme => "scheme not allowed for this carrier",
            Self::Host => "missing host or invalid port",
            Self::UserInfo => "user information in the address",
            Self::Query => "query in the address",
            Self::Fragment => "fragment in the address",
            Self::TrailingSlash => "trailing slash in the address",
        })
    }
}

/// Splits `scheme://authority/path` into its scheme (`https` or `http`),
/// authority and path. The path is empty or starts with `/`.
fn split_url(addr: &str) -> Option<(&str, &str, &str)> {
    let (scheme, rest) = addr.split_once("://")?;
    let end = rest.find('/').unwrap_or(rest.len());
    let (authority, path) = rest.split_at(end);
    Some((scheme, authority, path))
}

/// The host of an authority, and whether what follows it is empty or a
/// port of one or more digits.
fn host_of(authority: &str) -> Option<&str> {
    let (host, rest) = if authority.starts_with('[') {
        let end = authority.find(']')?;
        authority.split_at(end + 1)
    } else {
        let end = authority.find(':').unwrap_or(authority.len());
        authority.split_at(end)
    };
    let port_ok = match rest.strip_prefix(':') {
        None => rest.is_empty(),
        Some(port) => !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()),
    };
    (!host.is_empty() && port_ok).then_some(host)
}

/// Checks one `addrs` entry of a carrier of kind `kind` against H2: an
/// absolute URL with scheme `https`, or `http` when the carrier is
/// `onion` and the host ends in `.onion` (H15, decision 26); no query, no
/// fragment, no user information, no trailing `/`; any path. Schemes are
/// compared as written, in lower case, since addresses are used without
/// normalization.
///
/// # Errors
///
/// The first rule the address breaks, in the order of [`AddrError`].
pub fn check_addr(kind: CarrierKind, addr: &str) -> Result<(), AddrError> {
    if !matches!(kind, CarrierKind::Http | CarrierKind::Onion) {
        return Err(AddrError::Kind);
    }
    if addr.bytes().any(|b| !(0x21..=0x7e).contains(&b)) {
        return Err(AddrError::Character);
    }
    let (scheme, authority, path) = split_url(addr).ok_or(AddrError::Scheme)?;
    if authority.contains('@') {
        return Err(AddrError::UserInfo);
    }
    if addr.contains('?') {
        return Err(AddrError::Query);
    }
    if addr.contains('#') {
        return Err(AddrError::Fragment);
    }
    let host = host_of(authority).ok_or(AddrError::Host)?;
    match scheme {
        "https" => {}
        "http" if kind == CarrierKind::Onion && host.len() > 6 && host.ends_with(".onion") => {}
        _ => return Err(AddrError::Scheme),
    }
    if path.ends_with('/') {
        return Err(AddrError::TrailingSlash);
    }
    Ok(())
}

/// The origin of an address, `scheme://authority`, as a slice of it.
/// `None` if `addr` has no `://`.
pub fn origin(addr: &str) -> Option<&str> {
    let (scheme, authority, _) = split_url(addr)?;
    addr.get(..scheme.len() + 3 + authority.len())
}

/// The descriptor's URL for an address: `/.well-known/nightside` on its
/// origin, whatever its path (H2, RFC 8615).
pub fn descriptor_url(addr: &str) -> Option<String> {
    let origin = origin(addr)?;
    let mut url = String::with_capacity(origin.len() + DESCRIPTOR_PATH.len());
    url.push_str(origin);
    url.push_str(DESCRIPTOR_PATH);
    Some(url)
}

/// One endpoint of H1, from the path of a received request.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Route<'a> {
    /// `/.well-known/nightside` (H5).
    Descriptor,
    /// `{addr}/messages` (H6).
    Messages,
    /// `{addr}/inbox` (H8).
    Inbox,
    /// `{addr}/messages/{id}` (H9). Holds the `{id}` segment as received,
    /// not yet checked: an id that is not a valid text form is an id the
    /// drop does not hold, 404 after owner authentication (H3).
    Message(&'a str),
    /// `{addr}/inbox/ack` (H10).
    Ack,
    /// `{addr}/paste` (H18, H20). A path the drop knows only when it
    /// offers the no-script paths; the handler answers 404 otherwise.
    Paste,
    /// `{addr}/file` (H18), as [`Route::Paste`].
    File,
    /// `{addr}/nightside-form.js` (H21). Known only when the drop serves
    /// the form bundle; the handler answers 404 otherwise.
    FormScript,
    /// `{addr}/nightside-form.wasm` (H21), as [`Route::FormScript`].
    FormWasm,
    /// `{addr}/nightside-form-reply.wasm` (H21, decision 78). Known only
    /// when the drop serves the form bundle and was given this module; the
    /// handler answers 404 otherwise.
    FormReplyWasm,
    /// `{addr}/nightside-form-discovery.wasm` (H21, decision 78), as
    /// [`Route::FormReplyWasm`].
    FormDiscoveryWasm,
    /// `{addr}/uploads` (H24). Known only when the drop takes uploads; the
    /// handler answers 404 otherwise, as for every upload path.
    Uploads,
    /// `{addr}/uploads/{id}/{part}/{n}` (H25). Holds the three segments as
    /// received, not yet checked (H25 step 3).
    UploadChunk {
        /// The `{id}` segment.
        id: &'a str,
        /// The `{part}` segment.
        part: &'a str,
        /// The `{n}` segment.
        index: &'a str,
    },
    /// `{addr}/uploads/{id}/commit` (H26). Holds the `{id}` segment as
    /// received.
    UploadCommit(&'a str),
    /// `{addr}/messages/{id}/head` (H28). Holds the `{id}` segment as
    /// received, checked after owner authentication.
    MessageHead(&'a str),
    /// `{addr}/messages/{id}/{part}/{n}` (H28). Holds the three segments as
    /// received, checked after owner authentication.
    MessageChunk {
        /// The `{id}` segment.
        id: &'a str,
        /// The `{part}` segment.
        part: &'a str,
        /// The `{n}` segment.
        index: &'a str,
    },
    /// `{addr}/receipts/{token}` (H32). Holds the `{token}` segment as
    /// received, not yet checked: a token that does not decode is a
    /// receipt the drop does not hold, 404. Known only when the drop
    /// offers receipts; the handler answers 404 otherwise.
    Receipt(&'a str),
    /// `{addr}/replies/{receipt-id}` (H33). Holds the `{receipt-id}`
    /// segment as received, checked after owner authentication. Known
    /// only when the drop offers receipts, as [`Route::Receipt`].
    Reply(&'a str),
}

/// Reads a `{part}` or `{n}` path segment: decimal with no sign and no
/// leading zero, at most `u64::MAX` (H25, H28). `None` for anything else,
/// which the drop answers 404 `not-found`.
pub fn parse_number(text: &str) -> Option<u64> {
    let bytes = text.as_bytes();
    let canonical = match bytes {
        [] => false,
        [b'0'] => true,
        [first, ..] => *first != b'0' && bytes.iter().all(u8::is_ascii_digit),
    };
    if !canonical {
        return None;
    }
    let mut value: u64 = 0;
    for &b in bytes {
        value = value
            .checked_mul(10)?
            .checked_add(u64::from(b.wrapping_sub(b'0')))?;
    }
    Some(value)
}

/// Splits a request target (origin form) into its path and its query.
/// The query is `None` without `?`, and `Some("")` for a bare `?`.
pub fn split_target(target: &str) -> (&str, Option<&str>) {
    match target.split_once('?') {
        Some((path, query)) => (path, Some(query)),
        None => (target, None),
    }
}

/// The endpoint a path after an address path names, if any.
fn endpoint(rest: &str) -> Option<Route<'_>> {
    match rest {
        MESSAGES_PATH => Some(Route::Messages),
        INBOX_PATH => Some(Route::Inbox),
        ACK_PATH => Some(Route::Ack),
        PASTE_PATH => Some(Route::Paste),
        FILE_PATH => Some(Route::File),
        FORM_SCRIPT_PATH => Some(Route::FormScript),
        FORM_WASM_PATH => Some(Route::FormWasm),
        FORM_REPLY_WASM_PATH => Some(Route::FormReplyWasm),
        FORM_DISCOVERY_WASM_PATH => Some(Route::FormDiscoveryWasm),
        UPLOADS_PATH => Some(Route::Uploads),
        _ if rest.starts_with(RECEIPTS_PATH) || rest.starts_with(REPLIES_PATH) => {
            // `/receipts/` or `/replies/`, then exactly one segment, not
            // empty.
            let (reply, tail) = match rest.strip_prefix(RECEIPTS_PATH) {
                Some(tail) => (false, tail),
                None => (true, rest.strip_prefix(REPLIES_PATH)?),
            };
            let segment = tail.strip_prefix('/')?;
            if segment.is_empty() || segment.contains('/') {
                return None;
            }
            Some(if reply {
                Route::Reply(segment)
            } else {
                Route::Receipt(segment)
            })
        }
        _ => {
            // `/messages/` or `/uploads/`, then one to three segments, none
            // of them empty.
            let (uploads, tail) = match rest.strip_prefix(MESSAGES_PATH) {
                Some(tail) => (false, tail),
                None => (true, rest.strip_prefix(UPLOADS_PATH)?),
            };
            let mut segments = tail.strip_prefix('/')?.split('/');
            let first = segments.next()?;
            let second = segments.next();
            let third = segments.next();
            if segments.next().is_some()
                || first.is_empty()
                || second.is_some_and(str::is_empty)
                || third.is_some_and(str::is_empty)
            {
                return None;
            }
            match (uploads, second, third) {
                (false, None, None) => Some(Route::Message(first)),
                (false, Some(HEAD_SEGMENT), None) => Some(Route::MessageHead(first)),
                (true, Some(COMMIT_SEGMENT), None) => Some(Route::UploadCommit(first)),
                (false, Some(part), Some(index)) => Some(Route::MessageChunk {
                    id: first,
                    part,
                    index,
                }),
                (true, Some(part), Some(index)) => Some(Route::UploadChunk {
                    id: first,
                    part,
                    index,
                }),
                _ => None,
            }
        }
    }
}

/// Matches the path of a received request (without its query) against
/// the address paths a drop serves.
///
/// Returns the endpoint and, except for the descriptor, the index in
/// `addr_paths` of the address path it was found under. When several
/// address paths give an endpoint, the longest wins. `None` is an unknown
/// path: 404 `not-found` (H1).
pub fn route<'p, P: AsRef<str>>(
    addr_paths: &[P],
    path: &'p str,
) -> Option<(Route<'p>, Option<usize>)> {
    if path == DESCRIPTOR_PATH {
        return Some((Route::Descriptor, None));
    }
    let mut best: Option<(Route<'p>, usize, usize)> = None;
    for (i, base) in addr_paths.iter().enumerate() {
        let base = base.as_ref();
        let Some(rest) = path.strip_prefix(base) else {
            continue;
        };
        let Some(found) = endpoint(rest) else {
            continue;
        };
        if best.is_none_or(|(_, _, len)| base.len() > len) {
            best = Some((found, i, base.len()));
        }
    }
    best.map(|(found, i, _)| (found, Some(i)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn h2_addresses() {
        use CarrierKind::{Dns, Http, Onion};
        for ok in [
            "https://drop.example.com/v1",
            "https://drop.example.com",
            "https://drop.example.com:8443/api/v1",
            "https://[2001:db8::1]:443/v1",
        ] {
            assert_eq!(check_addr(Http, ok), Ok(()), "{ok}");
            assert_eq!(check_addr(Onion, ok), Ok(()), "{ok}");
        }
        assert_eq!(check_addr(Onion, "http://exampleabcxyz.onion/v1"), Ok(()));
        for (kind, bad, why) in [
            (Http, "http://exampleabcxyz.onion/v1", AddrError::Scheme),
            (Onion, "http://drop.example.com/v1", AddrError::Scheme),
            (Http, "ftp://drop.example.com/v1", AddrError::Scheme),
            (Http, "HTTPS://drop.example.com/v1", AddrError::Scheme),
            (Http, "drop.example.com/v1", AddrError::Scheme),
            (
                Http,
                "https://drop.example.com/v1/",
                AddrError::TrailingSlash,
            ),
            (Http, "https://drop.example.com/", AddrError::TrailingSlash),
            (Http, "https://drop.example.com/v1?x=1", AddrError::Query),
            (Http, "https://drop.example.com/v1#x", AddrError::Fragment),
            (
                Http,
                "https://user@drop.example.com/v1",
                AddrError::UserInfo,
            ),
            (Http, "https:///v1", AddrError::Host),
            (Http, "https://drop.example.com:/v1", AddrError::Host),
            (Http, "https://drop.example.com:x/v1", AddrError::Host),
            (Http, "https://drop.example.com/v 1", AddrError::Character),
            (Dns, "in.drop.example.com", AddrError::Kind),
        ] {
            assert_eq!(check_addr(kind, bad), Err(why), "{bad}");
        }
    }

    #[test]
    fn origin_rooted_descriptor() {
        assert_eq!(
            descriptor_url("https://drop.example.com/v1").as_deref(),
            Some("https://drop.example.com/.well-known/nightside")
        );
        assert_eq!(
            descriptor_url("http://exampleabcxyz.onion/v1").as_deref(),
            Some("http://exampleabcxyz.onion/.well-known/nightside")
        );
        assert_eq!(
            origin("https://drop.example.com:8443"),
            Some("https://drop.example.com:8443")
        );
        assert_eq!(origin("nope"), None);
    }

    #[test]
    fn routing() {
        let paths = ["/v1", "", "/v1/x"];
        assert_eq!(
            route(&paths, "/.well-known/nightside"),
            Some((Route::Descriptor, None))
        );
        assert_eq!(
            route(&paths, "/v1/messages"),
            Some((Route::Messages, Some(0)))
        );
        assert_eq!(route(&paths, "/messages"), Some((Route::Messages, Some(1))));
        assert_eq!(route(&paths, "/v1/x/inbox"), Some((Route::Inbox, Some(2))));
        assert_eq!(route(&paths, "/v1/inbox/ack"), Some((Route::Ack, Some(0))));
        assert_eq!(route(&paths, "/v1/paste"), Some((Route::Paste, Some(0))));
        assert_eq!(route(&paths, "/file"), Some((Route::File, Some(1))));
        assert_eq!(
            route(&paths, "/v1/nightside-form.js"),
            Some((Route::FormScript, Some(0)))
        );
        assert_eq!(
            route(&paths, "/v1/x/nightside-form.wasm"),
            Some((Route::FormWasm, Some(2)))
        );
        assert_eq!(
            route(&paths, "/v1/nightside-form-reply.wasm"),
            Some((Route::FormReplyWasm, Some(0)))
        );
        assert_eq!(
            route(&paths, "/nightside-form-discovery.wasm"),
            Some((Route::FormDiscoveryWasm, Some(1)))
        );
        assert_eq!(
            route(&paths, "/v1/messages/abc"),
            Some((Route::Message("abc"), Some(0)))
        );
        assert_eq!(
            route(&paths, "/v1/messages/a/0/1"),
            Some((
                Route::MessageChunk {
                    id: "a",
                    part: "0",
                    index: "1"
                },
                Some(0)
            ))
        );
        assert_eq!(
            route(&paths, "/v1/messages/a/head"),
            Some((Route::MessageHead("a"), Some(0)))
        );
        assert_eq!(route(&paths, "/uploads"), Some((Route::Uploads, Some(1))));
        assert_eq!(
            route(&paths, "/v1/uploads/a/commit"),
            Some((Route::UploadCommit("a"), Some(0)))
        );
        assert_eq!(
            route(&paths, "/v1/uploads/a/1/00"),
            Some((
                Route::UploadChunk {
                    id: "a",
                    part: "1",
                    index: "00"
                },
                Some(0)
            ))
        );
        assert_eq!(
            route(&paths, "/v1/receipts/tok"),
            Some((Route::Receipt("tok"), Some(0)))
        );
        assert_eq!(
            route(&paths, "/replies/id"),
            Some((Route::Reply("id"), Some(1)))
        );
        // "/v1/messages/abc" under "" would be an unknown path; "/v1" wins.
        for unknown in [
            "/v1/messages/",
            "/v1/messages/a/0/1/2",
            "/v1/messages/a/0",
            "/v1/messages/a//1",
            "/v1/messages/a/0/",
            "/v1/messages//head",
            "/v1/uploads/",
            "/v1/uploads/a",
            "/v1/uploads/a/head",
            "/v1/uploads//commit",
            "/v1/receipts",
            "/v1/receipts/",
            "/v1/receipts/a/b",
            "/v1/receiptsx/a",
            "/v1/replies",
            "/v1/replies/",
            "/v1/replies/a/",
            "/v1/repliesa",
            "/v2/inbox",
            "/v1/inbox/",
            "/v1",
        ] {
            assert_eq!(route(&paths, unknown), None, "{unknown}");
        }
        assert_eq!(
            split_target("/v1/inbox?after=x"),
            ("/v1/inbox", Some("after=x"))
        );
        assert_eq!(split_target("/v1/inbox?"), ("/v1/inbox", Some("")));
        assert_eq!(split_target("/v1/inbox"), ("/v1/inbox", None));
    }

    #[test]
    fn numbers_in_paths() {
        assert_eq!(parse_number("0"), Some(0));
        assert_eq!(parse_number("7"), Some(7));
        assert_eq!(parse_number("1024"), Some(1_024));
        assert_eq!(parse_number("18446744073709551615"), Some(u64::MAX));
        for bad in [
            "",
            "00",
            "01",
            "+1",
            "-1",
            " 1",
            "1 ",
            "1e3",
            "0x1",
            "18446744073709551616",
            "99999999999999999999999999",
            "\u{661}",
        ] {
            assert_eq!(parse_number(bad), None, "{bad:?}");
        }
    }
}
