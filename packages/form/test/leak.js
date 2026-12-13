// SPDX-License-Identifier: Apache-2.0 OR MIT
// Looking for a receipt phrase where it must not be, soundly. The ten words
// are ordinary English drawn at random, so one of them may well appear in
// the page's own text ("send", "drop", "address"): searching for single
// words fails by chance, not by a leak. A leak is looked for as:
//
// - every run of two or more adjacent words of the phrase (the whole phrase
//   included), joined the ways a page or a request could join them: a
//   space or any run of whitespace, nothing at all (the text of list items
//   read together), `+` and `%20` (a URL);
// - single words only if they never occur in the baseline: the text the
//   page shows and exposes before any phrase exists;
//
// in any case. A run that the baseline itself contains is not checkable
// and is left out (no real phrase is expected to have one; the forced test
// in receipt.test.js makes sure the rest still decides).

const SEPARATORS = [" ", "", "+", "%20"];

/**
 * Every word of `text`, lowercased: each hyphenated word whole (the EFF
 * list has `drop-down`, `felt-tip`, `t-shirt`, `yo-yo`) and each of its
 * parts, so that a hyphenated phrase word is found as itself and a plain
 * one is still found inside a hyphenated word.
 */
export function wordsOf(text) {
  const words = new Set();
  for (const word of text.toLowerCase().match(/[a-z]+(?:-[a-z]+)*/g) ?? []) {
    words.add(word);
    for (const part of word.split("-")) {
      words.add(part);
    }
  }
  return words;
}

/** The text to look in, lowercased, with every run of whitespace as one space. */
function flat(text) {
  return text.toLowerCase().replace(/\s+/g, " ");
}

/**
 * What can be checked for `phrase` against `baseline` (text captured before
 * any phrase existed): the runs not in it, and the single words not in it.
 */
export function checkable(phrase, baseline) {
  const words = phrase.toLowerCase().split(" ");
  const base = flat(baseline);
  const known = wordsOf(baseline);
  const runs = [];
  for (let i = 0; i < words.length; i++) {
    for (let j = i + 2; j <= words.length; j++) {
      for (const separator of SEPARATORS) {
        const run = words.slice(i, j).join(separator);
        if (!base.includes(run)) {
          runs.push(run);
        }
      }
    }
  }
  return { runs, singles: words.filter((w) => !known.has(w)) };
}

/**
 * Each way `phrase` shows in `text`, as a list of what was found; empty when
 * it does not. `singles: false` looks for runs only: for text with random
 * tokens in it (request URLs carry base32 tokens, in which a short word
 * can occur by chance).
 */
export function leaks(phrase, text, baseline, { singles: withSingles = true } = {}) {
  const { runs, singles } = checkable(phrase, baseline);
  if (!withSingles) {
    singles.length = 0;
  }
  const where = flat(text);
  const found = runs.filter((run) => where.includes(run));
  const words = wordsOf(text);
  for (const word of singles) {
    if (words.has(word)) {
      found.push(word);
    }
  }
  return found;
}
