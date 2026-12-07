// SPDX-License-Identifier: Apache-2.0 OR MIT
//! Base64url as RFC 4648 section 5 defines it, without padding: the token
//! form of an owner request (spec/carriers/http.md, H7, "Shape").
//!
//! The decoder is strict, so every byte string has exactly one text form:
//! it rejects padding (`=`), the characters of the standard alphabet that
//! the URL-safe one replaces (`+`, `/`), any other character outside the
//! alphabet, a length no byte string encodes to, and unused trailing bits
//! that are not zero (RFC 4648 section 3.5).

use alloc::string::String;
use alloc::vec::Vec;

use crate::error::Error;

/// The RFC 4648 section 5 alphabet.
const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

/// The length of the unpadded encoding of `len` bytes.
pub const fn encoded_len(len: usize) -> usize {
    (len * 8).div_ceil(6)
}

/// Base64url of `bytes`, without padding.
pub fn encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(encoded_len(bytes.len()));
    let mut buffer: u16 = 0;
    let mut bits: u32 = 0;
    for &byte in bytes {
        buffer = (buffer << 8) | u16::from(byte);
        bits += 8;
        while bits >= 6 {
            bits -= 6;
            out.push(char::from(ALPHABET[usize::from((buffer >> bits) & 0x3f)]));
        }
        buffer &= (1 << bits) - 1;
    }
    if bits > 0 {
        out.push(char::from(
            ALPHABET[usize::from((buffer << (6 - bits)) & 0x3f)],
        ));
    }
    out
}

/// The value of one character of the URL-safe alphabet.
fn value(c: u8) -> Result<u16, Error> {
    match c {
        b'A'..=b'Z' => Ok(u16::from(c - b'A')),
        b'a'..=b'z' => Ok(u16::from(c - b'a') + 26),
        b'0'..=b'9' => Ok(u16::from(c - b'0') + 52),
        b'-' => Ok(62),
        b'_' => Ok(63),
        _ => Err(Error::InvalidBase64),
    }
}

/// Strictly decodes base64url without padding.
///
/// # Errors
///
/// [`Error::InvalidBase64`] for a character outside the URL-safe alphabet
/// (`=`, `+` and `/` included), a length that no byte string encodes to
/// (1 character past a multiple of 4), or non-zero unused trailing bits.
pub fn decode(text: &str) -> Result<Vec<u8>, Error> {
    if text.len() % 4 == 1 {
        return Err(Error::InvalidBase64);
    }
    let mut out = Vec::with_capacity(text.len() * 3 / 4);
    let mut buffer: u16 = 0;
    let mut bits: u32 = 0;
    for &c in text.as_bytes() {
        buffer = (buffer << 6) | value(c)?;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            // Truncation keeps the 8 bits just completed.
            out.push((buffer >> bits) as u8);
        }
        buffer &= (1 << bits) - 1;
    }
    // Fewer than 6 bits are left; they must be zero.
    if buffer != 0 {
        return Err(Error::InvalidBase64);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// RFC 4648 section 10, with the padding stripped. The alphabet is the
    /// same as base64 for these inputs.
    const RFC_4648: [(&str, &str); 7] = [
        ("", ""),
        ("f", "Zg"),
        ("fo", "Zm8"),
        ("foo", "Zm9v"),
        ("foob", "Zm9vYg"),
        ("fooba", "Zm9vYmE"),
        ("foobar", "Zm9vYmFy"),
    ];

    #[test]
    fn rfc_4648_section_10() {
        for (plain, text) in RFC_4648 {
            assert_eq!(encode(plain.as_bytes()), text, "{plain}");
            assert_eq!(decode(text).unwrap(), plain.as_bytes(), "{text}");
            assert_eq!(encoded_len(plain.len()), text.len());
        }
    }

    #[test]
    fn url_safe_alphabet() {
        // 0xfb 0xff: standard base64 "+/8", URL-safe "-_8".
        assert_eq!(encode(&[0xfb, 0xff]), "-_8");
        assert_eq!(decode("-_8").unwrap(), [0xfb, 0xff]);
        assert_eq!(decode("+/8"), Err(Error::InvalidBase64));
        assert_eq!(decode("-/8"), Err(Error::InvalidBase64));
    }

    #[test]
    fn round_trips_every_length() {
        let data: Vec<u8> = (0u8..=255).collect();
        for len in 0..=64 {
            let text = encode(&data[..len]);
            assert_eq!(text.len(), encoded_len(len));
            assert_eq!(decode(&text).unwrap(), &data[..len]);
        }
    }

    #[test]
    fn rejects_padding_and_foreign_characters() {
        for text in ["Zg==", "Zg=", "Zm8=", "Z g", " Zg", "Zg\n", "Zm9v.", "Zé"] {
            assert_eq!(decode(text), Err(Error::InvalidBase64), "{text}");
        }
    }

    #[test]
    fn rejects_impossible_lengths() {
        for text in ["Z", "Zm9vY", "Zm9vYmFyZ"] {
            assert_eq!(decode(text), Err(Error::InvalidBase64), "{text}");
        }
    }

    #[test]
    fn rejects_non_canonical_trailing_bits() {
        // "f" is "Zg": 'g' holds 2 bits of 'f' and 4 zero bits.
        assert_eq!(decode("Zh"), Err(Error::InvalidBase64));
        assert_eq!(decode("Zm9"), Err(Error::InvalidBase64));
        assert!(decode("Zm8").is_ok());
        // A full group of 4 has no unused bits.
        assert!(decode("Zm9v").is_ok());
    }
}
