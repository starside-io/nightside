// SPDX-License-Identifier: Apache-2.0 OR MIT
// Receipt phrases through the sender WebAssembly build (spec/sealing.md
// S17, S18): drawing one for a seal, reading one a person typed, and the
// values derived from it. The phrase crosses into WebAssembly as a fresh
// copy of its bytes, which the module wipes; nothing here keeps it.

import { LayoutReader, LayoutWriter } from "./layout.js";
import { entropy } from "./load.js";
import { phraseBytes, ReceiptPhrase } from "./phrase.js";
import { senderWasm } from "./sender-wasm.js";

type SenderGlue = Awaited<ReturnType<typeof senderWasm>>;

/** The profiles that get a receipt unless the caller turns it off (decision 77). */
const BY_DEFAULT = new Set(["tip", "contact"]);

const encoder = new TextEncoder();
const decoder = new TextDecoder();

/** The options of a seal that decide its receipt. */
export interface ReceiptChoice {
  fingerprint?: string | undefined;
  type?: string | undefined;
  profile?: string | undefined;
  suite?: string | undefined;
  receipt?: boolean | undefined;
}

/**
 * The phrase a seal carries: none when `receipt` is false; a fresh one
 * when it is true (the module refuses it on a profile without replies), or
 * when it is absent and the profile the seal will use is `tip` or
 * `contact` (spec/carriers/http.md H35, decision 77).
 */
export function receiptFor(
  glue: SenderGlue,
  descriptor: Uint8Array,
  options: ReceiptChoice,
): ReceiptPhrase | undefined {
  if (options.receipt === false) {
    return undefined;
  }
  const w = new LayoutWriter();
  w.optText(options.fingerprint);
  w.optText(options.type);
  w.optText(options.profile);
  w.optText(options.suite);
  const r = new LayoutReader(glue.receipt_choice(descriptor, w.finish()));
  const profile = r.text();
  const suite = r.text();
  const replies = r.u32() === 1;
  r.finish();
  if (options.receipt === true || (replies && BY_DEFAULT.has(profile))) {
    return draw(glue, suite);
  }
  return undefined;
}

/** A fresh phrase for `suite`, drawn in the module from 32 bytes of `crypto.getRandomValues`. */
function draw(glue: SenderGlue, suite: string): ReceiptPhrase {
  const random = entropy();
  try {
    return new ReceiptPhrase(glue.draw_phrase(suite, random));
  } finally {
    random.fill(0);
  }
}

/**
 * Reads a receipt phrase a person typed (spec/sealing.md S17): letters in
 * any case, words separated by any whitespace, exactly ten words of the
 * EFF large wordlist. Rejects with `phrase-invalid` otherwise; the
 * message never repeats what was typed.
 */
export async function parsePhrase(text: string): Promise<ReceiptPhrase> {
  const glue = await senderWasm();
  const typed = encoder.encode(text);
  try {
    return new ReceiptPhrase(glue.parse_phrase(typed));
  } finally {
    typed.fill(0);
  }
}

/** The values a phrase gives (S17), for tests and the conformance suite. */
export interface DerivedReceipt {
  token: Uint8Array;
  tokenText: string;
  receiptId: Uint8Array;
  receiptIdText: string;
}

/** @internal The receipt token and receipt id of a phrase, for tests. */
export async function deriveReceipt(phrase: ReceiptPhrase): Promise<DerivedReceipt> {
  const glue = await senderWasm();
  const r = new LayoutReader(glue.receipt_derive(phraseBytes(phrase)));
  const token = r.raw(32).slice();
  const tokenText = decoder.decode(r.raw(52));
  const receiptId = r.raw(32).slice();
  const receiptIdText = decoder.decode(r.raw(52));
  r.finish();
  return { token, tokenText, receiptId, receiptIdText };
}

/** @internal The reply public key of a phrase for a suite (S18), for tests. */
export async function replyPublicKey(phrase: ReceiptPhrase, suite: string): Promise<Uint8Array> {
  const glue = await senderWasm();
  return glue.reply_public_key(phraseBytes(phrase), suite);
}

/** @internal A phrase from bytes already in canonical form, for tests: no wordlist check. */
export function canonicalPhrase(bytes: Uint8Array): ReceiptPhrase {
  return new ReceiptPhrase(bytes.slice());
}
