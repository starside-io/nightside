// SPDX-License-Identifier: Apache-2.0 OR MIT
// The leak check of leak.js on its own: a phrase word that holds a hyphen
// (the EFF list has `drop-down`, `felt-tip`, `t-shirt` and `yo-yo`) is
// found when it leaks alone, as any other word is.

import assert from "node:assert/strict";
import { test } from "node:test";
import { checkable, leaks, wordsOf } from "./leak.js";

const HYPHENATED = ["drop-down", "felt-tip", "t-shirt", "yo-yo"];
const PHRASE = `${HYPHENATED.join(" ")} acorn bucket candle dolphin easel fabric`;
const BASELINE = "Send a message to the drop. Your words: shown once, after it is sent.";

test("wordsOf keeps a hyphenated word whole, and its parts", () => {
  const words = wordsOf("A T-Shirt, a yo-yo and a drop-down list.");
  for (const word of [
    "t-shirt",
    "t",
    "shirt",
    "yo-yo",
    "yo",
    "drop-down",
    "drop",
    "down",
    "list",
  ]) {
    assert.ok(words.has(word), word);
  }
});

test("each hyphenated phrase word is checkable, and found when it leaks alone", () => {
  assert.deepEqual(
    checkable(PHRASE, BASELINE).singles.filter((w) => w.includes("-")),
    HYPHENATED,
  );
  for (const word of HYPHENATED) {
    for (const written of [word, word.toUpperCase(), `(${word}).`]) {
      const found = leaks(PHRASE, `Your message was sent. ${written} Thank you.`, BASELINE);
      assert.ok(found.includes(word), `${written}: ${JSON.stringify(found)}`);
    }
  }
  // Every other word of the phrase leaking alone is still found too.
  for (const word of PHRASE.split(" ").filter((w) => !w.includes("-"))) {
    assert.ok(leaks(PHRASE, `Sent. ${word}`, BASELINE).includes(word), word);
  }
});

test("a part of a hyphenated word in the baseline does not hide the whole word", () => {
  // The page shows "shirt" and "down": `t-shirt` and `drop-down` stay checkable.
  const baseline = `${BASELINE} Pick a shirt colour from the list below, then scroll down.`;
  const { singles } = checkable(PHRASE, baseline);
  assert.ok(singles.includes("t-shirt") && singles.includes("drop-down"), singles.join(" "));
  assert.ok(leaks(PHRASE, "t-shirt", baseline).includes("t-shirt"));
  // The whole hyphenated word in the baseline is ordinary page text.
  assert.ok(!checkable(PHRASE, `${baseline} yo-yo`).singles.includes("yo-yo"));
});

test("a run of hyphenated words is found joined in every way a page or a URL joins words", () => {
  for (const separator of [" ", "", "+", "%20"]) {
    const run = HYPHENATED.slice(0, 2).join(separator);
    assert.ok(leaks(PHRASE, `x ${run} y`, BASELINE, { singles: false }).includes(run), separator);
  }
});

test("text without the phrase finds nothing", () => {
  assert.deepEqual(leaks(PHRASE, `${BASELINE} A shirt, a tip, a drop.`, BASELINE), []);
});
