// SPDX-License-Identifier: Apache-2.0 OR MIT
//! Base64 as RFC 4648 section 4 defines it: the standard alphabet with `=`
//! padding (section 3.2), for the body of an armor block (spec/armor.md, A2
//! and A3).
//!
//! The encoder writes the canonical form of A2: 64 characters per line,
//! each line followed by `LF`, zero pad bits. The decoder takes a body that
//! has already had every whitespace byte removed and is strict, so every
//! byte string has exactly one body: it rejects any byte outside the
//! alphabet and `=`, `=` anywhere but as the last one or two characters, a
//! length that is not a multiple of 4, and pad bits that are not zero
//! (section 3.5).

use alloc::string::String;
use alloc::vec::Vec;

/// The RFC 4648 section 4 alphabet.
const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// Characters per body line of the canonical encoding (A2).
pub(crate) const LINE: usize = 64;

/// The value of one alphabet character, or `None` for any other byte.
const fn value(c: u8) -> Option<u8> {
    match c {
        b'A'..=b'Z' => Some(c - b'A'),
        b'a'..=b'z' => Some(c - b'a' + 26),
        b'0'..=b'9' => Some(c - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

/// The number of base64 characters of `len` bytes, padding included:
/// `4 * ceil(len / 3)`. `None` on overflow.
pub(crate) const fn encoded_len(len: usize) -> Option<usize> {
    len.div_ceil(3).checked_mul(4)
}

/// Appends the base64 of `bytes` to `out` in lines of [`LINE`] characters,
/// each followed by `LF`; the last line has 1 to 64 characters. Appends
/// nothing for no bytes.
pub(crate) fn push_lines(out: &mut String, bytes: &[u8]) {
    let mut column = 0;
    let mut push = |c: u8| {
        out.push(char::from(c));
        column += 1;
        if column == LINE {
            out.push('\n');
            column = 0;
        }
    };
    for group in bytes.chunks(3) {
        let b0 = group[0];
        let b1 = group.get(1).copied().unwrap_or(0);
        let b2 = group.get(2).copied().unwrap_or(0);
        push(ALPHABET[usize::from(b0 >> 2)]);
        push(ALPHABET[usize::from(((b0 & 0x03) << 4) | (b1 >> 4))]);
        push(if group.len() > 1 {
            ALPHABET[usize::from(((b1 & 0x0f) << 2) | (b2 >> 6))]
        } else {
            b'='
        });
        push(if group.len() > 2 {
            ALPHABET[usize::from(b2 & 0x3f)]
        } else {
            b'='
        });
    }
    if column != 0 {
        out.push('\n');
    }
}

/// Why a body is not the strict base64 of any bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Fault {
    /// A byte that is not in the alphabet and is not `=`.
    Character,
    /// `=` other than as the last one or two characters.
    Padding,
    /// A length that is not a multiple of 4.
    Length,
    /// The pad bits of the last group are not zero.
    PadBits,
}

/// Strictly decodes a body with no whitespace in it. The checks run in
/// this order: characters, `=` placement, length, pad bits.
pub(crate) fn decode(body: &[u8]) -> Result<Vec<u8>, Fault> {
    if body.iter().any(|&c| c != b'=' && value(c).is_none()) {
        return Err(Fault::Character);
    }
    let pad = body.iter().rev().take_while(|&&c| c == b'=').count();
    let data = &body[..body.len() - pad];
    if pad > 2 || data.contains(&b'=') {
        return Err(Fault::Padding);
    }
    if !body.len().is_multiple_of(4) {
        return Err(Fault::Length);
    }
    // With the length a multiple of 4 and at most two `=`, the last group
    // of `data` has 4, 3 or 2 characters.
    let mut out = Vec::with_capacity(data.len() / 4 * 3 + 2);
    for group in data.chunks(4) {
        let mut v = [0u8; 4];
        for (slot, &c) in v.iter_mut().zip(group) {
            // Every byte of `data` was checked above.
            *slot = value(c).unwrap_or(0);
        }
        out.push((v[0] << 2) | (v[1] >> 4));
        match group.len() {
            2 if v[1] & 0x0f != 0 => return Err(Fault::PadBits),
            3 if v[2] & 0x03 != 0 => return Err(Fault::PadBits),
            _ => {}
        }
        if group.len() > 2 {
            out.push((v[1] << 4) | (v[2] >> 2));
        }
        if group.len() > 3 {
            out.push((v[2] << 6) | v[3]);
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use alloc::string::String;
    use alloc::vec::Vec;

    use super::{Fault, LINE, decode, encoded_len, push_lines};

    fn encode(bytes: &[u8]) -> String {
        let mut out = String::new();
        push_lines(&mut out, bytes);
        out.retain(|c| c != '\n');
        out
    }

    /// RFC 4648 section 10.
    const RFC: [(&str, &str); 7] = [
        ("", ""),
        ("f", "Zg=="),
        ("fo", "Zm8="),
        ("foo", "Zm9v"),
        ("foob", "Zm9vYg=="),
        ("fooba", "Zm9vYmE="),
        ("foobar", "Zm9vYmFy"),
    ];

    #[test]
    fn rfc4648_section_10() {
        for (plain, text) in RFC {
            assert_eq!(encode(plain.as_bytes()), text);
            assert_eq!(encoded_len(plain.len()), Some(text.len()));
            if !text.is_empty() {
                assert_eq!(decode(text.as_bytes()).unwrap(), plain.as_bytes());
            }
        }
    }

    #[test]
    fn every_byte_value_round_trips() {
        let all: Vec<u8> = (0..=255).collect();
        for len in 0..all.len() {
            let text = encode(&all[..len]);
            assert_eq!(text.len(), encoded_len(len).unwrap());
            if len > 0 {
                assert_eq!(decode(text.as_bytes()).unwrap(), &all[..len]);
            }
        }
        // Every alphabet character, in order.
        assert_eq!(
            encode(&decode(super::ALPHABET).unwrap()),
            core::str::from_utf8(super::ALPHABET).unwrap()
        );
    }

    #[test]
    fn lines_are_64_characters() {
        for len in [1, 47, 48, 49, 96, 97, 1332] {
            let mut out = String::new();
            push_lines(&mut out, &alloc::vec![0xa5; len]);
            let lines: Vec<&str> = out.split_terminator('\n').collect();
            assert!(out.ends_with('\n'));
            let (last, full) = lines.split_last().unwrap();
            assert!(full.iter().all(|l| l.len() == LINE), "{len}");
            assert!((1..=LINE).contains(&last.len()), "{len}");
        }
        let mut out = String::new();
        push_lines(&mut out, &[]);
        assert!(out.is_empty());
    }

    #[test]
    fn strict_rejections() {
        let cases: [(&[u8], Fault); 13] = [
            (b"Zm9v-g==", Fault::Character),
            (b"Zm9v_g==", Fault::Character),
            (b"Zm9v.g==", Fault::Character),
            (b"Zm9v\xc3\xa9g=", Fault::Character),
            (b"Zm9v Yg==", Fault::Character),
            (b"Zm9vYg", Fault::Length),
            (b"Zm9vY", Fault::Length),
            (b"Zm9=Yg==", Fault::Padding),
            (b"Zm9vY===", Fault::Padding),
            (b"====", Fault::Padding),
            (b"Zm9vYg==Zm9v", Fault::Padding),
            (b"Zm9vYh==", Fault::PadBits),
            (b"Zm9vYmF=", Fault::PadBits),
        ];
        for (text, fault) in cases {
            assert_eq!(decode(text), Err(fault), "{text:?}");
        }
    }

    #[test]
    fn every_nonzero_pad_bit_is_rejected() {
        // "Zg==": the low 4 bits of the second character are pad bits.
        for c in super::ALPHABET {
            let text = [b'Z', *c, b'=', b'='];
            let ok = super::value(*c).unwrap() & 0x0f == 0;
            assert_eq!(decode(&text).is_ok(), ok, "{}", char::from(*c));
        }
        // "Zm8=": the low 2 bits of the third character are pad bits.
        for c in super::ALPHABET {
            let text = [b'Z', b'm', *c, b'='];
            let ok = super::value(*c).unwrap() & 0x03 == 0;
            assert_eq!(decode(&text).is_ok(), ok, "{}", char::from(*c));
        }
    }
}
