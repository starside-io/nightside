// SPDX-License-Identifier: Apache-2.0 OR MIT
//! UTF-8 (RFC 3629) checked over data given in pieces, for `text` parts
//! (spec/sealing.md S16) that are sealed or opened chunk by chunk.
//!
//! The result is exactly that of `core::str::from_utf8` on the whole data:
//! the pieces are checked with it, and a sequence cut by a piece boundary
//! (at most 3 bytes) is carried over and checked once it is complete.

use zeroize::Zeroize;

/// The state of one streaming check.
#[derive(Debug, Default)]
pub(crate) struct Utf8Stream {
    /// The start of a sequence cut at the end of the last piece.
    carry: [u8; 4],
    /// How many bytes of `carry` are used: 0 to 3.
    len: usize,
    /// A piece has failed. Sticky.
    bad: bool,
}

/// The length of the sequence a lead byte starts. Only called on the first
/// byte of a prefix `from_utf8` reported as incomplete, which is a valid
/// lead byte of a 2, 3 or 4-byte sequence.
const fn sequence_len(lead: u8) -> usize {
    if lead < 0xe0 {
        2
    } else if lead < 0xf0 {
        3
    } else {
        4
    }
}

impl Utf8Stream {
    /// Checks the next piece. Returns false, now and on every later call,
    /// once the data so far is not a prefix of valid UTF-8.
    pub(crate) fn feed(&mut self, mut data: &[u8]) -> bool {
        if self.bad {
            return false;
        }
        if self.len > 0 {
            let need = sequence_len(self.carry[0]);
            let take = (need - self.len).min(data.len());
            let (head, rest) = data.split_at(take);
            self.carry[self.len..self.len + take].copy_from_slice(head);
            self.len += take;
            data = rest;
            match core::str::from_utf8(&self.carry[..self.len]) {
                Ok(_) => self.len = 0,
                // Still cut short: `data` was all used.
                Err(e) if e.error_len().is_none() => return true,
                Err(_) => {
                    self.bad = true;
                    return false;
                }
            }
        }
        match core::str::from_utf8(data) {
            Ok(_) => true,
            Err(e) if e.error_len().is_none() => {
                // A valid prefix of one sequence, at most 3 bytes, ends
                // the piece.
                let tail = data.get(e.valid_up_to()..).unwrap_or_default();
                self.carry[..tail.len()].copy_from_slice(tail);
                self.len = tail.len();
                true
            }
            Err(_) => {
                self.bad = true;
                false
            }
        }
    }

    /// Whether all the data fed is valid UTF-8: no piece failed and no
    /// sequence is left cut short.
    pub(crate) fn is_complete(&self) -> bool {
        !self.bad && self.len == 0
    }
}

impl Drop for Utf8Stream {
    fn drop(&mut self) {
        self.carry.zeroize();
    }
}

#[cfg(test)]
mod tests {
    use alloc::vec::Vec;

    use super::*;

    fn streamed(data: &[u8], cuts: &[usize]) -> bool {
        let mut s = Utf8Stream::default();
        let mut start = 0;
        let mut ok = true;
        for &cut in cuts.iter().chain(core::iter::once(&data.len())) {
            ok &= s.feed(&data[start..cut]);
            start = cut;
        }
        ok && s.is_complete()
    }

    /// Every input below, cut at every one and every two points, gives the
    /// result of `from_utf8` on the whole.
    #[test]
    fn equals_from_utf8_at_every_cut() {
        let inputs: [&[u8]; 14] = [
            b"",
            b"plain",
            "caf\u{e9} \u{2713} \u{1f319}".as_bytes(),
            b"a\x80",
            b"\xff",
            b"\xc0\xae",
            b"\xed\xa0\x80",
            b"\xe2\x9c",
            b"\xf0\x9f\x8c",
            b"\xf4\x90\x80\x80",
            b"\xe2\x9c\x93\xe2",
            b"\xc3\xa9\xc3",
            b"x\xf0\x9f\x8c\x99y\xe2\x9c\x93",
            b"\xf0\x9f\x8c\x99\xc3\x28",
        ];
        for data in inputs {
            let want = core::str::from_utf8(data).is_ok();
            assert_eq!(streamed(data, &[]), want, "{data:02x?}");
            for i in 0..=data.len() {
                assert_eq!(streamed(data, &[i]), want, "{data:02x?} at {i}");
                for j in i..=data.len() {
                    assert_eq!(streamed(data, &[i, j]), want, "{data:02x?} at {i}, {j}");
                }
            }
        }
    }

    /// One byte at a time over every 3-byte string of a mixed alphabet.
    #[test]
    fn byte_by_byte_small_alphabet() {
        let alphabet = [
            0x00u8, 0x41, 0x7f, 0x80, 0xbf, 0xc2, 0xdf, 0xe0, 0xed, 0xef, 0xf0, 0xf4, 0xf5, 0xff,
        ];
        for &a in &alphabet {
            for &b in &alphabet {
                for &c in &alphabet {
                    let data = [a, b, c, 0x80];
                    for len in 1..=data.len() {
                        let data = &data[..len];
                        let cuts: Vec<usize> = (1..len).collect();
                        assert_eq!(
                            streamed(data, &cuts),
                            core::str::from_utf8(data).is_ok(),
                            "{data:02x?}"
                        );
                    }
                }
            }
        }
    }
}
