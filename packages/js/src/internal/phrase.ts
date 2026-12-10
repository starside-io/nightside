// SPDX-License-Identifier: Apache-2.0 OR MIT
// The receipt phrase (spec/sealing.md S17): the sender's secret, held in
// an object that does not show it unless asked by name.

const SHOWN = "[receipt phrase]";
const decoder = new TextDecoder();

/** The canonical bytes of each phrase, kept out of the object's own properties. */
const secrets = new WeakMap<ReceiptPhrase, Uint8Array>();

/**
 * A receipt phrase: ten words that let the sender, and only the sender,
 * ask the drop whether the owner has the message and read the owner's
 * reply (spec/sealing.md S17, S18; spec/carriers/http.md H35).
 *
 * `words()` returns the ten words, to show the person once with the drop
 * address and an instruction to write both down. Nothing else reveals
 * them: `String(phrase)`, `JSON.stringify` and `console.log` show
 * `[receipt phrase]`. Never write the words to a log, a URL, a cookie,
 * `localStorage`, `sessionStorage`, IndexedDB or any other store: a stored
 * phrase is a trace on the device. `wipe()` zeroes the bytes once the
 * page no longer needs them.
 */
export class ReceiptPhrase {
  /** @internal Phrases come from `seal`, `sealStream` and `parsePhrase`. */
  constructor(canonical: Uint8Array) {
    secrets.set(this, canonical);
  }

  /** The ten words, lowercase, joined by single spaces. Throws after `wipe()`. */
  words(): string {
    const bytes = secrets.get(this);
    if (bytes === undefined) {
      throw new Error("the receipt phrase has been wiped");
    }
    return decoder.decode(bytes);
  }

  /** Zeroes the phrase's bytes; `words()` throws afterwards. */
  wipe(): void {
    secrets.get(this)?.fill(0);
    secrets.delete(this);
  }

  /** Reveals nothing. */
  toString(): string {
    return SHOWN;
  }

  /** Reveals nothing: `JSON.stringify` shows `"[receipt phrase]"`. */
  toJSON(): string {
    return SHOWN;
  }

  /** Reveals nothing in Node's `util.inspect` and `console.log`. */
  [Symbol.for("nodejs.util.inspect.custom")](): string {
    return SHOWN;
  }
}

/**
 * A fresh copy of a phrase's canonical bytes, for one call into
 * WebAssembly, which wipes it. Throws if the phrase was wiped.
 */
export function phraseBytes(phrase: ReceiptPhrase): Uint8Array {
  const bytes = secrets.get(phrase);
  if (bytes === undefined) {
    throw new Error("the receipt phrase has been wiped");
  }
  return bytes.slice();
}
