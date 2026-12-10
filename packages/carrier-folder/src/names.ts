// SPDX-License-Identifier: Apache-2.0 OR MIT
// The rules of the folder carrier with no I/O (spec/carriers/folder.md):
// the names of F2, the reader decision of F4 once the envelope id is known,
// the stale rule and the start of the hour, the clock passed in. The same
// rules as the `folder` module of the nightside-carriers crate.

/** The suffix of a message name, `{id}.nightside` (F2). */
export const MESSAGE_SUFFIX = ".nightside";
/** The suffix of a temporary name, `.{id}.{r}.tmp` (F2, F3 step 3). */
export const TEMP_SUFFIX = ".tmp";
/** The owner's signed descriptor in the folder (F6). */
export const DESCRIPTOR_NAME = "nightside-descriptor.cbor";
/** The length of `{id}`: 32 bytes in lowercase base32 without padding. */
export const ID_TEXT_LENGTH = 52;
/** The length of `{r}` in a temporary name. */
export const RANDOM_LENGTH = 8;
/**
 * Seconds after which an undecodable message file is reported (F4 step 3)
 * and a temporary file removed (F4 step 6).
 */
export const STALE_AFTER = 86_400;
/** The precision of the modification time a sender sets (F3 step 5). */
export const HOUR = 3_600;

const ALPHABET = "abcdefghijklmnopqrstuvwxyz234567";

function isAlphabet(code: number): boolean {
  return (code >= 0x61 && code <= 0x7a) || (code >= 0x32 && code <= 0x37);
}

function isBase32(text: string, length: number): boolean {
  if (text.length !== length) {
    return false;
  }
  for (let i = 0; i < text.length; i++) {
    if (!isAlphabet(text.charCodeAt(i))) {
      return false;
    }
  }
  return true;
}

/** Lowercase base32 without padding (RFC 4648 section 6). */
function base32(bytes: Uint8Array): string {
  let out = "";
  let bits = 0;
  let value = 0;
  for (const byte of bytes) {
    value = ((value << 8) | byte) & 0xffff;
    bits += 8;
    while (bits >= 5) {
      out += ALPHABET[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits > 0) {
    out += ALPHABET[(value << (5 - bits)) & 31];
  }
  return out;
}

/** `{id}`, the text form of a 32-byte envelope id (spec/carriers/http.md H3). */
export function idText(id: Uint8Array): string {
  if (id.length !== 32) {
    throw new RangeError("an envelope id is 32 bytes");
  }
  return base32(id);
}

function asIdText(id: Uint8Array | string): string {
  if (typeof id !== "string") {
    return idText(id);
  }
  if (!isBase32(id, ID_TEXT_LENGTH)) {
    throw new RangeError("an envelope id is 52 characters of lowercase base32");
  }
  return id;
}

/** The message name of an envelope id, 32 bytes or its text: `{id}.nightside` (F2). */
export function messageName(id: Uint8Array | string): string {
  return `${asIdText(id)}${MESSAGE_SUFFIX}`;
}

/**
 * `{r}`: 8 characters of the base32 alphabet from 5 bytes (40 bits), each
 * of the 32 equally likely. Without `random`, 5 fresh bytes from
 * `crypto.getRandomValues`.
 */
export function randomChars(random?: Uint8Array): string {
  let bytes = random;
  if (bytes === undefined) {
    const fresh = new Uint8Array(5);
    globalThis.crypto.getRandomValues(fresh);
    bytes = fresh;
  }
  if (bytes.length !== 5) {
    throw new RangeError("randomChars takes 5 bytes");
  }
  return base32(bytes);
}

/**
 * The temporary name `.{id}.{r}.tmp` of F3 step 3. `r` is 8 characters of
 * the base32 alphabet; anything else throws a `RangeError`.
 */
export function tempName(id: Uint8Array | string, r: string): string {
  if (!isBase32(r, RANDOM_LENGTH)) {
    throw new RangeError("r is 8 characters of lowercase base32");
  }
  return `.${asIdText(id)}.${r}${TEMP_SUFFIX}`;
}

/** What a directory entry is, found without following a link. */
export type EntryKind = "file" | "directory" | "other";

/** What a name at the top level of a folder is (F2). */
export type EntryClass =
  /** `{id}.nightside`, a regular file; `id` is not yet checked against the bytes. */
  | { class: "message"; id: string }
  /** `.{id}.{r}.tmp`, a regular file: a message being written. */
  | { class: "temporary"; id: string }
  /** `nightside-descriptor.cbor`, a regular file (F6). */
  | { class: "descriptor" }
  /** Anything else, which a reader ignores: another name, a directory, a link. */
  | { class: "ignored" };

/**
 * Classifies a name at the top level of a folder (F2, F4 step 1), byte for
 * byte: an uppercase id, a wrong length, a character outside the alphabet,
 * another suffix, or an entry that is not a regular file is ignored.
 */
export function classify(name: string, kind: EntryKind): EntryClass {
  if (kind !== "file") {
    return { class: "ignored" };
  }
  if (name === DESCRIPTOR_NAME) {
    return { class: "descriptor" };
  }
  if (name.endsWith(MESSAGE_SUFFIX)) {
    const id = name.slice(0, -MESSAGE_SUFFIX.length);
    if (isBase32(id, ID_TEXT_LENGTH)) {
      return { class: "message", id };
    }
  }
  if (name.startsWith(".") && name.endsWith(TEMP_SUFFIX)) {
    const rest = name.slice(1, -TEMP_SUFFIX.length);
    const dot = rest.indexOf(".");
    if (dot >= 0) {
      const id = rest.slice(0, dot);
      const r = rest.slice(dot + 1);
      if (isBase32(id, ID_TEXT_LENGTH) && isBase32(r, RANDOM_LENGTH)) {
        return { class: "temporary", id };
      }
    }
  }
  return { class: "ignored" };
}

/**
 * Whether a file can be a binary envelope: it starts with a CBOR array
 * head, 0x80 to 0x9B (F2). Armor text and an empty file cannot.
 */
export function firstByteOk(bytes: Uint8Array): boolean {
  const first = bytes[0];
  return first !== undefined && first >= 0x80 && first <= 0x9b;
}

/**
 * What the owner's reader does with a message file (F4):
 * - `skip`: the owner already holds this id; not read, not opened; removed.
 * - `leave`: does not decode strictly as an envelope (yet); tried again on
 *   the next run, and reported once `isStale`.
 * - `report`: decodes, but its envelope id is not the name's; left,
 *   reported, never opened.
 * - `open`: store it locally and open it, then remove the file.
 */
export type Decision = "skip" | "leave" | "report" | "open";

/**
 * F4 steps 2 to 5 for the message file named `{nameId}.nightside`: `held`
 * says whether the owner already holds that id, and `found` is the envelope
 * id text of the file's bytes, or `undefined` when they do not decode.
 */
export function decide(nameId: string, held: boolean, found: string | undefined): Decision {
  if (held) {
    return "skip";
  }
  if (found === undefined) {
    return "leave";
  }
  return found === nameId ? "open" : "report";
}

/** Whether the reader removes the file after the decision (F4 step 6). */
export function removes(decision: Decision): boolean {
  return decision === "skip" || decision === "open";
}

/**
 * Whether `modified` (Unix seconds) is more than 86,400 seconds before
 * `now`: an undecodable message file to report, a temporary file to remove.
 * A time in the future is not stale.
 */
export function isStale(modified: number, now: number): boolean {
  return now - modified > STALE_AFTER;
}

/** The start of the hour of `now` (Unix seconds), the mtime a sender sets (F3 step 5). */
export function startOfHour(now: number): number {
  return now - (now % HOUR);
}
