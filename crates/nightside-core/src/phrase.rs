// SPDX-License-Identifier: Apache-2.0 OR MIT
//! The receipt phrase (spec/sealing.md S17, spec/schema.md decision 39):
//! ten words drawn independently and uniformly from the EFF large
//! wordlist, whose bytes are the words in lowercase ASCII joined by single
//! spaces.
//!
//! - [`ReceiptPhrase::from_canonical_bytes`] takes a phrase already in
//!   canonical bytes and needs no list.
//! - [`ReceiptPhrase::parse`] (feature `receipt`) reads a phrase typed by
//!   a person, and [`ReceiptPhrase::draw`] (feature `receipt` with `seal`
//!   or `open`) draws a new one. Both need the wordlist, which only the
//!   feature `receipt` compiles in.

use core::fmt;

use zeroize::Zeroize;

use crate::error::Error;
#[cfg(feature = "receipt")]
use crate::receipt::WORD_MAX_LEN;
#[cfg(all(feature = "receipt", any(feature = "seal", feature = "open")))]
use crate::receipt::WORDLIST_LEN;
use crate::receipt::{PHRASE_MAX_LEN, PHRASE_WORDS};

/// The EFF large wordlist, one word per line, in EFF's order (see
/// `NOTICE`): <https://www.eff.org/files/2016/07/18/eff_large_wordlist.txt>,
/// SHA-256 `addd35536511597a02fa0a9ff1e5284677b8883b83e986e43f15a3db996b903e`
/// for EFF's file, from which only the dice numbers and tabs were removed.
#[cfg(feature = "receipt")]
const WORDLIST: &str = include_str!("eff_large_wordlist.txt");

/// The 7,776 words of the EFF large wordlist, in EFF's order (index 0 is
/// dice roll 11111, index 7,775 is 66666). Compiled in only with the
/// feature `receipt`. Attribution: the Electronic Frontier Foundation,
/// CC BY 4.0 (see the crate's `NOTICE`).
#[cfg(feature = "receipt")]
pub fn eff_large_wordlist() -> impl Iterator<Item = &'static str> {
    WORDLIST.lines()
}

/// A receipt phrase in canonical bytes. Wiped on drop.
///
/// It has no `Debug` that prints it, no `Display`, no `Clone` and no
/// `PartialEq`. [`ReceiptPhrase::as_str`] gives the text to show the
/// sender once (spec/carriers/http.md H35); never write it to a disk, a
/// browser store or a log.
pub struct ReceiptPhrase {
    bytes: [u8; PHRASE_MAX_LEN],
    len: usize,
}

impl ReceiptPhrase {
    const fn empty() -> Self {
        Self {
            bytes: [0; PHRASE_MAX_LEN],
            len: 0,
        }
    }

    /// Appends one word, with a space before every word but the first.
    #[cfg(feature = "receipt")]
    fn push_word(&mut self, word: &[u8]) -> Result<(), Error> {
        let space = usize::from(self.len > 0);
        let end = self
            .len
            .checked_add(space + word.len())
            .ok_or(Error::InvalidPhrase)?;
        let slot = self
            .bytes
            .get_mut(self.len..end)
            .ok_or(Error::InvalidPhrase)?;
        let (sep, rest) = slot.split_at_mut(space);
        sep.fill(b' ');
        rest.copy_from_slice(word);
        self.len = end;
        Ok(())
    }

    /// Takes a phrase already in canonical bytes: ten words joined by
    /// single spaces (0x20), nothing before or after, each word one or
    /// more lowercase ASCII letters or hyphens, at most
    /// [`PHRASE_MAX_LEN`] bytes in all.
    ///
    /// This checks the form only, not that the words are on the EFF list:
    /// that needs the list ([`ReceiptPhrase::parse`], feature `receipt`).
    /// Every derivation (S17, S18) is defined on these bytes, so a client
    /// that already holds a canonical phrase derives from it without the
    /// list.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidPhrase`] for anything else.
    pub fn from_canonical_bytes(bytes: &[u8]) -> Result<Self, Error> {
        if bytes.len() > PHRASE_MAX_LEN {
            return Err(Error::InvalidPhrase);
        }
        let mut words = 0usize;
        for word in bytes.split(|&b| b == b' ') {
            words += 1;
            if word.is_empty() || !word.iter().all(|&b| b.is_ascii_lowercase() || b == b'-') {
                return Err(Error::InvalidPhrase);
            }
        }
        if words != PHRASE_WORDS {
            return Err(Error::InvalidPhrase);
        }
        let mut phrase = Self::empty();
        let slot = phrase
            .bytes
            .get_mut(..bytes.len())
            .ok_or(Error::InvalidPhrase)?;
        slot.copy_from_slice(bytes);
        phrase.len = bytes.len();
        Ok(phrase)
    }

    /// The canonical bytes: the input key material of `PRK_r` (S17).
    pub fn as_bytes(&self) -> &[u8] {
        self.bytes.get(..self.len).unwrap_or_default()
    }

    /// The canonical text, to show the sender once (H35).
    pub fn as_str(&self) -> &str {
        // Only ASCII is ever stored, so this never falls back.
        core::str::from_utf8(self.as_bytes()).unwrap_or_default()
    }

    /// Reads a phrase typed by a person (S17): folds ASCII letters to
    /// lowercase, splits on any run of ASCII whitespace (space, tab, line
    /// feed, form feed, carriage return), and accepts it only if it is
    /// exactly ten words of the EFF large wordlist; then rebuilds the
    /// canonical bytes.
    ///
    /// Each word is checked against the whole list, without stopping at a
    /// match.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidPhrase`] if `text` holds any character outside
    /// ASCII, has another number of words than ten, or holds a word that
    /// is not on the list.
    #[cfg(feature = "receipt")]
    pub fn parse(text: &str) -> Result<Self, Error> {
        if !text.is_ascii() {
            return Err(Error::InvalidPhrase);
        }
        let mut phrase = Self::empty();
        let mut words = 0usize;
        let mut lower = zeroize::Zeroizing::new([0u8; WORD_MAX_LEN]);
        for word in text.split_ascii_whitespace() {
            words += 1;
            if words > PHRASE_WORDS || word.len() > WORD_MAX_LEN {
                return Err(Error::InvalidPhrase);
            }
            let folded = lower.get_mut(..word.len()).ok_or(Error::InvalidPhrase)?;
            folded.copy_from_slice(word.as_bytes());
            folded.make_ascii_lowercase();
            let mut listed = false;
            for listed_word in WORDLIST.lines() {
                listed |= listed_word.as_bytes() == &*folded;
            }
            if !listed {
                return Err(Error::InvalidPhrase);
            }
            phrase.push_word(folded)?;
        }
        if words != PHRASE_WORDS {
            return Err(Error::InvalidPhrase);
        }
        Ok(phrase)
    }

    /// Draws a new phrase for a message of `suite` from caller randomness
    /// (S10, S17), applying the redraw rule of S18.
    ///
    /// `entropy` seeds the crate's generator (see [`crate::Entropy`]).
    /// Each word is drawn from it as two bytes read as a big-endian
    /// integer `v`: below 62,208 (8 times 7,776) the word is `v mod 7,776`;
    /// otherwise both bytes are discarded and two more drawn, so every
    /// word is uniform over the list. Ten words make a phrase.
    ///
    /// Right after drawing a phrase, the reply key for `suite` is derived
    /// from it (S18). If key generation fails (possible for
    /// `mlkem1024-p384`, with negligible probability), the phrase is
    /// discarded and the next is drawn from the same generator, so a
    /// phrase this returns always gives a reply key for `suite`.
    ///
    /// # Errors
    ///
    /// [`Error::CryptoLibrary`] if the generator refuses its seed, or if
    /// 16 phrases in a row give no reply key, which a working KEM never
    /// does.
    #[cfg(all(feature = "receipt", any(feature = "seal", feature = "open")))]
    pub fn draw(
        suite: crate::ids::SuiteId,
        entropy: crate::secret::Entropy,
    ) -> Result<Self, Error> {
        let mut prng = entropy.into_prng()?;
        Self::draw_until(&mut prng, |phrase| {
            crate::receipt_key::ReceiptSecret::derive(phrase)
                .and_then(|secret| secret.reply_seed(suite))
                .and_then(|seed| seed.public_key())
                .is_ok()
        })
    }

    /// The draw loop of [`ReceiptPhrase::draw`]: phrases from `prng` until
    /// `accept` takes one, at most [`MAX_DRAWS`] of them.
    #[cfg(all(feature = "receipt", any(feature = "seal", feature = "open")))]
    pub(crate) fn draw_until(
        prng: &mut hpke_rs_libcrux::HpkeLibcruxPrng,
        mut accept: impl FnMut(&Self) -> bool,
    ) -> Result<Self, Error> {
        for _ in 0..MAX_DRAWS {
            let phrase = Self::draw_one(prng)?;
            if accept(&phrase) {
                return Ok(phrase);
            }
        }
        Err(Error::CryptoLibrary)
    }

    /// Ten uniform words from `prng`.
    #[cfg(all(feature = "receipt", any(feature = "seal", feature = "open")))]
    fn draw_one(prng: &mut hpke_rs_libcrux::HpkeLibcruxPrng) -> Result<Self, Error> {
        use hpke_rs_crypto::TryRng;

        /// The largest multiple of 7,776 at most 2^16.
        const LIMIT: u16 = 8 * WORDLIST_LEN as u16;
        let mut phrase = Self::empty();
        let mut pair = zeroize::Zeroizing::new([0u8; 2]);
        for _ in 0..PHRASE_WORDS {
            let index = loop {
                prng.try_fill_bytes(pair.as_mut())
                    .map_err(|_| Error::CryptoLibrary)?;
                let v = u16::from_be_bytes(*pair);
                if v < LIMIT {
                    break usize::from(v) % WORDLIST_LEN;
                }
            };
            phrase.push_word(word_at(index).as_bytes())?;
        }
        Ok(phrase)
    }
}

/// How many phrases [`ReceiptPhrase::draw`] tries before it gives up.
#[cfg(all(feature = "receipt", any(feature = "seal", feature = "open")))]
pub(crate) const MAX_DRAWS: usize = 16;

/// The word at `index`, found by a scan of the whole list.
#[cfg(all(feature = "receipt", any(feature = "seal", feature = "open")))]
fn word_at(index: usize) -> &'static str {
    let mut found = "";
    for (i, word) in WORDLIST.lines().enumerate() {
        if i == index {
            found = word;
        }
    }
    found
}

impl Drop for ReceiptPhrase {
    fn drop(&mut self) {
        self.bytes.zeroize();
        self.len = 0;
    }
}

impl fmt::Debug for ReceiptPhrase {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ReceiptPhrase(..)")
    }
}

#[cfg(test)]
mod tests {
    use alloc::format;

    use super::*;

    const S17: &str = "absurd baffle cable dagger eagle fabric gadget habitat ice jaguar";

    #[test]
    fn canonical_bytes_form_only() {
        let p = ReceiptPhrase::from_canonical_bytes(S17.as_bytes()).unwrap();
        assert_eq!(p.as_str(), S17);
        assert_eq!(p.as_bytes().len(), 65);
        assert_eq!(format!("{p:?}"), "ReceiptPhrase(..)");
        let hyphen = "t-shirt yo-yo a b c d e f g h";
        assert!(ReceiptPhrase::from_canonical_bytes(hyphen.as_bytes()).is_ok());
        for bad in [
            "",
            "a b c d e f g h i",
            "a b c d e f g h i j k",
            " a b c d e f g h i j",
            "a b c d e f g h i j ",
            "a  b c d e f g h i j",
            "A b c d e f g h i j",
            "a\tb c d e f g h i j",
            "a b c d e f g h i 7",
            "\u{e9} b c d e f g h i j",
        ] {
            assert_eq!(
                ReceiptPhrase::from_canonical_bytes(bad.as_bytes()).err(),
                Some(Error::InvalidPhrase),
                "{bad:?}"
            );
        }
        let long = "abcdefghij ".repeat(9) + "abcdefghi";
        assert_eq!(long.len(), 108);
        assert!(ReceiptPhrase::from_canonical_bytes(long.as_bytes()).is_err());
    }

    #[cfg(all(feature = "receipt", any(feature = "seal", feature = "open")))]
    #[test]
    fn wordlist_is_eff_large() {
        use alloc::collections::BTreeSet;
        let words: alloc::vec::Vec<&str> = eff_large_wordlist().collect();
        assert_eq!(words.len(), WORDLIST_LEN);
        let unique: BTreeSet<&str> = words.iter().copied().collect();
        assert_eq!(unique.len(), WORDLIST_LEN);
        assert!(words.windows(2).all(|w| w[0] < w[1]), "sorted bytewise");
        assert!(words.iter().all(|w| {
            !w.is_empty()
                && w.len() <= WORD_MAX_LEN
                && w.bytes().all(|b| b.is_ascii_lowercase() || b == b'-')
        }));
        assert_eq!(words.iter().map(|w| w.len()).max(), Some(WORD_MAX_LEN));
        assert_eq!(words[0], "abacus");
        assert_eq!(words[WORDLIST_LEN - 1], "zoom");
        assert!(word_index("drop-down").is_some());
    }

    #[cfg(feature = "receipt")]
    fn word_index(word: &str) -> Option<usize> {
        eff_large_wordlist().position(|w| w == word)
    }

    /// The list rebuilt with its dice numbers is EFF's file, byte for byte.
    #[cfg(all(feature = "receipt", any(feature = "seal", feature = "open")))]
    #[test]
    fn wordlist_rebuilds_eff_file() {
        let mut file = alloc::vec::Vec::new();
        for (i, word) in eff_large_wordlist().enumerate() {
            let mut n = i;
            let mut dice = [0u8; 5];
            for d in dice.iter_mut().rev() {
                *d = b'1' + (n % 6) as u8;
                n /= 6;
            }
            file.extend_from_slice(&dice);
            file.push(b'\t');
            file.extend_from_slice(word.as_bytes());
            file.push(b'\n');
        }
        assert_eq!(
            crate::envelope_id::sha256(&file).unwrap().to_vec(),
            crate::types::test_util::hex(
                "addd35536511597a02fa0a9ff1e5284677b8883b83e986e43f15a3db996b903e"
            )
        );
    }

    #[cfg(feature = "receipt")]
    #[test]
    fn parse_normalises() {
        let canonical = "abacus zoom drop-down yo-yo t-shirt felt-tip abdomen zone \
                         unwrapped wrath";
        let p = ReceiptPhrase::parse(canonical).unwrap();
        assert_eq!(p.as_str(), canonical);
        let typed = "  ABACUS\tZoom\n\ndrop-DOWN  yo-yo\r\nT-Shirt felt-tip abdomen \
                     zone\x0cunwrapped   WRATH \n";
        assert_eq!(ReceiptPhrase::parse(typed).unwrap().as_str(), canonical);
    }

    #[cfg(feature = "receipt")]
    #[test]
    fn parse_refuses() {
        let nine = "abacus zoom abdomen zone wrath abacus zoom abdomen zone";
        let eleven = "abacus zoom abdomen zone wrath abacus zoom abdomen zone wrath zoom";
        let unlisted = "abacus zoom abdomen zone wrath abacus zoom abdomen zone gadget";
        let non_ascii = "abacus zoom abdomen zone wrath abacus zoom abdomen zone zo\u{f6}m";
        let nbsp = "abacus\u{a0}zoom abdomen zone wrath abacus zoom abdomen zone wrath";
        let vertical_tab = "abacus\x0bzoom abdomen zone wrath abacus zoom abdomen zone wrath";
        let long_word = "abacus zoom abdomen zone wrath abacus zoom abdomen zone abacusabacus";
        let hyphen_only = "abacus zoom abdomen zone wrath abacus zoom abdomen zone -";
        for bad in [
            "",
            "   ",
            nine,
            eleven,
            unlisted,
            non_ascii,
            nbsp,
            vertical_tab,
            long_word,
            hyphen_only,
        ] {
            assert_eq!(
                ReceiptPhrase::parse(bad).err(),
                Some(Error::InvalidPhrase),
                "{bad:?}"
            );
        }
        // The earlier S17 example's words are not all on the list; the
        // spec now prints the listed `s17-listed` phrase instead.
        assert_eq!(ReceiptPhrase::parse(S17).err(), Some(Error::InvalidPhrase));
        assert_eq!(word_index("gadget"), None);
        assert_eq!(word_index("jaguar"), None);
    }

    #[cfg(all(feature = "receipt", any(feature = "seal", feature = "open")))]
    #[test]
    fn draw_is_deterministic_and_listed() {
        use crate::ids::SuiteId;
        use crate::secret::Entropy;
        for &suite in SuiteId::ALL {
            let a = ReceiptPhrase::draw(suite, Entropy::new([3; 32])).unwrap();
            let b = ReceiptPhrase::draw(suite, Entropy::new([3; 32])).unwrap();
            let c = ReceiptPhrase::draw(suite, Entropy::new([4; 32])).unwrap();
            assert_eq!(a.as_str(), b.as_str());
            assert_ne!(a.as_str(), c.as_str());
            assert_eq!(a.as_str().split(' ').count(), 10);
            assert_eq!(
                ReceiptPhrase::parse(a.as_str()).unwrap().as_str(),
                a.as_str()
            );
        }
    }

    /// The draw takes two generator bytes per word and rejects values at or
    /// above 62,208.
    #[cfg(all(feature = "receipt", any(feature = "seal", feature = "open")))]
    #[test]
    fn draw_rejection_sampling() {
        use hpke_rs_crypto::TryRng;
        let mut prng = crate::secret::Entropy::new([9; 32]).into_prng().unwrap();
        let phrase = ReceiptPhrase::draw_until(&mut prng, |_| true).unwrap();
        let mut replay = crate::secret::Entropy::new([9; 32]).into_prng().unwrap();
        let mut words = alloc::vec::Vec::new();
        while words.len() < 10 {
            let mut pair = [0u8; 2];
            replay.try_fill_bytes(&mut pair).unwrap();
            let v = u16::from_be_bytes(pair);
            if v < 62_208 {
                words.push(word_at(usize::from(v) % 7_776));
            }
        }
        assert_eq!(phrase.as_str(), words.join(" "));
    }

    /// The redraw rule (S18): a phrase whose reply key fails is discarded
    /// and the next one is drawn from the same generator.
    #[cfg(all(feature = "receipt", any(feature = "seal", feature = "open")))]
    #[test]
    fn redraw_takes_the_next_phrase() {
        let entropy = || crate::secret::Entropy::new([5; 32]).into_prng().unwrap();
        let mut prng = entropy();
        let first = ReceiptPhrase::draw_one(&mut prng).unwrap();
        let second = ReceiptPhrase::draw_one(&mut prng).unwrap();
        let mut calls = 0;
        let mut prng = entropy();
        let drawn = ReceiptPhrase::draw_until(&mut prng, |_| {
            calls += 1;
            calls > 1
        })
        .unwrap();
        assert_eq!(drawn.as_str(), second.as_str());
        assert_ne!(drawn.as_str(), first.as_str());
        let mut prng = entropy();
        assert_eq!(
            ReceiptPhrase::draw_until(&mut prng, |_| false).err(),
            Some(Error::CryptoLibrary)
        );
    }
}
