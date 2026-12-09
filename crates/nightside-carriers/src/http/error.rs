// SPDX-License-Identifier: Apache-2.0 OR MIT
//! Errors (spec/carriers/http.md, H4): the 15 error codes, the status
//! each is sent with, and the `error` body, `{1: error-code}`.

use alloc::vec::Vec;
use core::fmt;

use nightside_core::Error;
use nightside_core::cbor;

/// An `error-code`, with the HTTP status of the H4 table.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ErrorCode {
    /// 1: a body that fails strict decode, a header of another wire
    /// version, a query that is not allowed, or a cursor the drop did not
    /// issue. 400.
    Malformed,
    /// 2: a body over the cap for the endpoint. 413.
    TooLarge,
    /// 3: a `POST` body without `Content-Type: application/cbor`. 415.
    MediaType,
    /// 4: the header's suite is not in the descriptor's `suites`. 422.
    Suite,
    /// 5: the header's profile is not offered, or not taken by a 0.1
    /// drop. 422.
    Profile,
    /// 6: a wrap's kid, `enc` or `key` does not fit the descriptor. 422.
    Recipient,
    /// 7: the chunk lengths do not match the header. 422.
    Layout,
    /// 8: the header has the `sealed` marker. 422.
    Sealed,
    /// 9: owner authentication fails or is missing. 401, with
    /// `WWW-Authenticate: Nightside`.
    Auth,
    /// 10: an unknown path, or an id the drop does not hold. 404.
    NotFound,
    /// 11: a known path with a method it does not take. 405, with `Allow`.
    Method,
    /// 12: the drop limits the request rate. 429, with `Retry-After`.
    Busy,
    /// 13: the drop has no room for the message. 503, with `Retry-After`.
    Full,
    /// 14: a chunk slot of an upload already holds other bytes (H25). 409.
    Conflict,
    /// 15: a commit before every chunk of the upload is stored (H26). 409.
    Incomplete,
}

impl ErrorCode {
    /// Every code, in wire order.
    pub const ALL: [Self; 15] = [
        Self::Malformed,
        Self::TooLarge,
        Self::MediaType,
        Self::Suite,
        Self::Profile,
        Self::Recipient,
        Self::Layout,
        Self::Sealed,
        Self::Auth,
        Self::NotFound,
        Self::Method,
        Self::Busy,
        Self::Full,
        Self::Conflict,
        Self::Incomplete,
    ];

    /// The unsigned integer this code has on the wire.
    pub const fn to_wire(self) -> u64 {
        match self {
            Self::Malformed => 1,
            Self::TooLarge => 2,
            Self::MediaType => 3,
            Self::Suite => 4,
            Self::Profile => 5,
            Self::Recipient => 6,
            Self::Layout => 7,
            Self::Sealed => 8,
            Self::Auth => 9,
            Self::NotFound => 10,
            Self::Method => 11,
            Self::Busy => 12,
            Self::Full => 13,
            Self::Conflict => 14,
            Self::Incomplete => 15,
        }
    }

    /// Looks up a code by its wire integer.
    ///
    /// # Errors
    ///
    /// [`Error::UnknownId`] for any other integer.
    pub const fn from_wire(value: u64) -> Result<Self, Error> {
        Ok(match value {
            1 => Self::Malformed,
            2 => Self::TooLarge,
            3 => Self::MediaType,
            4 => Self::Suite,
            5 => Self::Profile,
            6 => Self::Recipient,
            7 => Self::Layout,
            8 => Self::Sealed,
            9 => Self::Auth,
            10 => Self::NotFound,
            11 => Self::Method,
            12 => Self::Busy,
            13 => Self::Full,
            14 => Self::Conflict,
            15 => Self::Incomplete,
            _ => return Err(Error::UnknownId),
        })
    }

    /// The name used in spec/carriers/http.md.
    pub const fn name(self) -> &'static str {
        match self {
            Self::Malformed => "malformed",
            Self::TooLarge => "too-large",
            Self::MediaType => "media-type",
            Self::Suite => "suite",
            Self::Profile => "profile",
            Self::Recipient => "recipient",
            Self::Layout => "layout",
            Self::Sealed => "sealed",
            Self::Auth => "auth",
            Self::NotFound => "not-found",
            Self::Method => "method",
            Self::Busy => "busy",
            Self::Full => "full",
            Self::Conflict => "conflict",
            Self::Incomplete => "incomplete",
        }
    }

    /// The HTTP status this code is sent with (H4 table).
    pub const fn status(self) -> u16 {
        match self {
            Self::Malformed => 400,
            Self::Auth => 401,
            Self::NotFound => 404,
            Self::Method => 405,
            Self::Conflict | Self::Incomplete => 409,
            Self::TooLarge => 413,
            Self::MediaType => 415,
            Self::Suite | Self::Profile | Self::Recipient | Self::Layout | Self::Sealed => 422,
            Self::Busy => 429,
            Self::Full => 503,
        }
    }
}

impl fmt::Display for ErrorCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

/// The `error` body for `code`: `{1: code}`, three bytes.
pub fn encode_error(code: ErrorCode) -> Vec<u8> {
    // A map with one uint entry always encodes; the fallback is never
    // taken, and is still the right bytes.
    cbor::encode(|e| e.map(|m| m.uint(1, code.to_wire())))
        .unwrap_or_else(|_| alloc::vec![0xa1, 0x01, code.to_wire() as u8])
}

/// Strictly decodes an `error` body.
///
/// # Errors
///
/// Any codec error, and [`Error::UnknownId`] for a code outside the
/// registry.
pub fn decode_error(body: &[u8]) -> Result<ErrorCode, Error> {
    cbor::decode(body, |d| {
        d.map(|m| m.required(1, |d| ErrorCode::from_wire(d.uint()?)))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn h4_examples() {
        assert_eq!(encode_error(ErrorCode::Suite), [0xa1, 0x01, 0x04]);
        assert_eq!(encode_error(ErrorCode::Auth), [0xa1, 0x01, 0x09]);
        assert_eq!(encode_error(ErrorCode::NotFound), [0xa1, 0x01, 0x0a]);
    }

    #[test]
    fn round_trip_every_code() {
        for (i, code) in ErrorCode::ALL.iter().enumerate() {
            assert_eq!(code.to_wire(), i as u64 + 1);
            assert_eq!(ErrorCode::from_wire(code.to_wire()), Ok(*code));
            let body = encode_error(*code);
            assert_eq!(body.len(), 3);
            assert_eq!(decode_error(&body), Ok(*code));
        }
        assert_eq!(ErrorCode::from_wire(0), Err(Error::UnknownId));
        assert_eq!(ErrorCode::from_wire(16), Err(Error::UnknownId));
    }

    #[test]
    fn decode_is_strict() {
        assert_eq!(decode_error(&[0xa1, 0x01, 0x10]), Err(Error::UnknownId));
        assert_eq!(
            decode_error(&[0xa1, 0x01, 0x04, 0x00]),
            Err(Error::TrailingBytes)
        );
        assert_eq!(
            decode_error(&[0xa1, 0x01, 0x18, 0x04]),
            Err(Error::NonShortest)
        );
        assert_eq!(decode_error(&[0xa1, 0x02, 0x04]), Err(Error::MissingKey));
        assert_eq!(
            decode_error(&[0xa2, 0x01, 0x04, 0x02, 0x04]),
            Err(Error::UnknownKey)
        );
        assert_eq!(decode_error(&[0xa0]), Err(Error::MissingKey));
    }

    #[test]
    fn statuses() {
        let statuses: Vec<u16> = ErrorCode::ALL.iter().map(|c| c.status()).collect();
        assert_eq!(
            statuses,
            [
                400, 413, 415, 422, 422, 422, 422, 422, 401, 404, 405, 429, 503, 409, 409
            ]
        );
    }
}
