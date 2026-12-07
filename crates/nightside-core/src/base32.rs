// SPDX-License-Identifier: Apache-2.0 OR MIT
//! Base32 as RFC 4648 section 6 defines it, in the form spec/schema.md
//! decision 11 gives the owner fingerprint: lowercase, no padding.
//!
//! The decoder is strict, so every byte string has exactly one text form:
//! it rejects uppercase letters, padding (`=`), any character outside the
//! lowercase alphabet, a length no byte string encodes to, and unused
//! trailing bits that are not zero (RFC 4648 section 3.5).

use alloc::string::String;
use alloc::vec::Vec;

use crate::error::Error;

/// The RFC 4648 base32 alphabet, lowercased.
const ALPHABET: &[u8; 32] = b"abcdefghijklmnopqrstuvwxyz234567";

/// The length of the unpadded encoding of `len` bytes.
pub(crate) const fn encoded_len(len: usize) -> usize {
    (len * 8).div_ceil(5)
}

/// Lowercase base32 of `bytes`, without padding.
pub(crate) fn encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(encoded_len(bytes.len()));
    let mut buffer: u16 = 0;
    let mut bits: u32 = 0;
    for &byte in bytes {
        buffer = (buffer << 8) | u16::from(byte);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(char::from(ALPHABET[usize::from((buffer >> bits) & 0x1f)]));
        }
        buffer &= (1 << bits) - 1;
    }
    if bits > 0 {
        out.push(char::from(
            ALPHABET[usize::from((buffer << (5 - bits)) & 0x1f)],
        ));
    }
    out
}

/// The value of one character of the lowercase alphabet.
fn value(c: u8) -> Result<u16, Error> {
    match c {
        b'a'..=b'z' => Ok(u16::from(c - b'a')),
        b'2'..=b'7' => Ok(u16::from(c - b'2') + 26),
        _ => Err(Error::InvalidBase32),
    }
}

/// Strictly decodes lowercase unpadded base32.
///
/// # Errors
///
/// [`Error::InvalidBase32`] for a character outside the lowercase
/// alphabet (uppercase and `=` included), a length that no byte string
/// encodes to (1, 3 or 6 characters past a multiple of 8), or non-zero
/// unused trailing bits.
pub(crate) fn decode(text: &str) -> Result<Vec<u8>, Error> {
    if matches!(text.len() % 8, 1 | 3 | 6) {
        return Err(Error::InvalidBase32);
    }
    let mut out = Vec::with_capacity(text.len() * 5 / 8);
    let mut buffer: u16 = 0;
    let mut bits: u32 = 0;
    for &c in text.as_bytes() {
        buffer = (buffer << 5) | value(c)?;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            // Truncation keeps the 8 bits just completed.
            out.push((buffer >> bits) as u8);
        }
        buffer &= (1 << bits) - 1;
    }
    // Fewer than 5 bits are left; they must be zero.
    if buffer != 0 {
        return Err(Error::InvalidBase32);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// RFC 4648 section 10, lowercased with the padding stripped.
    const RFC_4648: [(&str, &str); 7] = [
        ("", ""),
        ("f", "my"),
        ("fo", "mzxq"),
        ("foo", "mzxw6"),
        ("foob", "mzxw6yq"),
        ("fooba", "mzxw6ytb"),
        ("foobar", "mzxw6ytboi"),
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
    fn round_trips_every_length() {
        let data: Vec<u8> = (0u8..=255).collect();
        for len in 0..=64 {
            let text = encode(&data[..len]);
            assert_eq!(text.len(), encoded_len(len));
            assert_eq!(decode(&text).unwrap(), &data[..len]);
        }
        assert_eq!(encoded_len(32), 52);
    }

    #[test]
    fn rejects_uppercase_padding_and_foreign_characters() {
        for text in [
            "MY",
            "mY",
            "my======",
            "my=",
            "mzxw6ytboi=",
            "m1",
            "m8",
            "m0",
            "m ",
            " my",
            "m-",
        ] {
            assert_eq!(decode(text), Err(Error::InvalidBase32), "{text}");
        }
    }

    #[test]
    fn rejects_impossible_lengths() {
        for text in ["a", "abc", "abcdef", "abcdefgha", "abcdefghabc"] {
            assert_eq!(decode(text), Err(Error::InvalidBase32), "{text}");
        }
    }

    #[test]
    fn rejects_non_canonical_trailing_bits() {
        // "f" is "my": 'y' holds 3 bits of 'f' and 2 zero bits. "mz" sets
        // the last unused bit.
        assert_eq!(decode("mz"), Err(Error::InvalidBase32));
        assert_eq!(decode("mzxr"), Err(Error::InvalidBase32));
        assert_eq!(decode("mzxw7"), Err(Error::InvalidBase32));
        assert_eq!(decode("mzxw6yr"), Err(Error::InvalidBase32));
        assert_eq!(decode("mzxw6ytboj"), Err(Error::InvalidBase32));
        // A full group of 8 has no unused bits.
        assert!(decode("mzxw6ytb").is_ok());
    }
}
