// SPDX-License-Identifier: Apache-2.0 OR MIT
// @starside-io/nightside-carrier-file: the file carrier
// (spec/carriers/file.md). A sealed message or a signed descriptor as a
// file: its kind told by the first byte (E3), its default name (E2), and a
// Blob with the right media type for a browser download. It reads and
// writes no file system: the caller passes bytes. Armor text is read and
// written by @starside-io/nightside/armor, whose WebAssembly is loaded on
// the first armor call only.

import { armor, dearmor, envelopeId, NightsideError } from "@starside-io/nightside/armor";

export { NightsideError };

/** What a file holds, by its first byte alone (E3). */
export type FileKind = "envelope" | "descriptor" | "armor";

/** The two forms of a message file (E2). */
export type Form = "binary" | "armored";

/** What a reader expects a file to hold (E3). */
export type Expected = "message" | "descriptor";

/** The extension of a message file, binary or armored, with its dot (E2). */
export const MESSAGE_EXTENSION = ".nightside";

/** The name of a descriptor file (E2), the one the no-script page uses. */
export const DESCRIPTOR_FILE_NAME = "nightside-descriptor.cbor";

/** The media type of a binary message file (E2): registered by RFC 8949. */
export const BINARY_MEDIA_TYPE = "application/cbor";

/** The media type of an armored message file (E2). */
export const ARMOR_MEDIA_TYPE = "text/plain; charset=us-ascii";

/** The media type of a descriptor file (E2). */
export const DESCRIPTOR_MEDIA_TYPE = "application/cbor";

/**
 * A file of another kind than the reader expects (E3): `code` is
 * `file-wrong-kind`. The file is not read as the kind expected.
 */
export class FileKindError extends NightsideError {
  /** What the reader expects. */
  readonly expected: Expected;
  /** What the first byte says the file is. */
  readonly found: FileKind;

  constructor(expected: Expected, found: FileKind) {
    super(
      `the file is ${describe(found)}, not a ${expected} (its first byte says so)`,
      "file-wrong-kind",
    );
    this.name = "FileKindError";
    this.expected = expected;
    this.found = found;
  }
}

function describe(kind: FileKind): string {
  switch (kind) {
    case "envelope":
      return "a binary envelope (a sealed message)";
    case "descriptor":
      return "a descriptor";
    default:
      return "text, read as an armor block (a sealed message)";
  }
}

/**
 * The kind of a file by its first byte (E3, decision 4): 0x80 to 0x9B (a
 * CBOR array head) is a binary envelope, 0xA0 to 0xBB (a CBOR map head) a
 * descriptor, and anything else, an empty file included, armor text. Never
 * the name or the media type.
 */
export function fileKind(bytes: Uint8Array): FileKind {
  const first = bytes[0];
  if (first === undefined) {
    return "armor";
  }
  if (first >= 0x80 && first <= 0x9b) {
    return "envelope";
  }
  if (first >= 0xa0 && first <= 0xbb) {
    return "descriptor";
  }
  return "armor";
}

/** Options of {@link readFile}. */
export interface ReadFileOptions {
  /**
   * The kind the caller expects. A file of another kind is refused with a
   * {@link FileKindError}. Binary and armored envelopes are both messages.
   */
  expect?: Expected;
  /**
   * The largest envelope taken, in bytes (E5): a binary file longer than
   * this, or armor text longer than its armor cap, is refused with
   * `armor-too-large`. Default: no cap, as for a local reader.
   */
  compactCap?: number;
}

/** What a file holds (E3). */
export type ReadFile =
  | {
      readonly kind: "envelope";
      /** The file's form. */
      readonly form: Form;
      /** The envelope's bytes, exactly (E1): the file itself when binary. */
      readonly bytes: Uint8Array;
    }
  | {
      readonly kind: "descriptor";
      /** The descriptor's bytes: the file itself, not yet verified (E6). */
      readonly bytes: Uint8Array;
    };

const NO_CAP = Number.MAX_SAFE_INTEGER;

function capOf(compactCap: number | undefined): number {
  if (compactCap === undefined) {
    return NO_CAP;
  }
  if (!Number.isSafeInteger(compactCap) || compactCap < 0) {
    throw new RangeError(
      `the compact cap must be a non-negative safe integer, not ${String(compactCap)}`,
    );
  }
  return compactCap;
}

/**
 * Reads a file by its first byte (E3): a binary envelope (its bytes), a
 * descriptor (its bytes), or armor text, decoded under spec/armor.md, A3,
 * text before the block and a byte order mark included. An empty file is
 * armor text, and invalid.
 *
 * Neither the envelope nor the descriptor is decoded here: `open` decodes
 * the envelope strictly (E7), and `readDescriptor` of
 * `@starside-io/nightside/seal` verifies a descriptor (E6).
 *
 * Rejects with a {@link FileKindError} for a file of another kind than
 * `options.expect`, and with a `NightsideError` of code `armor-invalid`
 * or `armor-too-large` for armor text that is not a valid block or a file
 * over `options.compactCap`.
 */
export async function readFile(
  bytes: Uint8Array,
  options: ReadFileOptions = {},
): Promise<ReadFile> {
  const cap = capOf(options.compactCap);
  const kind = fileKind(bytes);
  const expected = options.expect;
  if (expected === "message" && kind === "descriptor") {
    throw new FileKindError(expected, kind);
  }
  if (expected === "descriptor" && kind !== "descriptor") {
    throw new FileKindError(expected, kind);
  }
  switch (kind) {
    case "descriptor":
      return { kind, bytes };
    case "envelope":
      if (bytes.length > cap) {
        throw new NightsideError(
          `the file is ${bytes.length} bytes, over the compact cap of ${cap}`,
          "armor-too-large",
        );
      }
      return { kind, form: "binary", bytes };
    default:
      return { kind: "envelope", form: "armored", bytes: await dearmor(bytes, cap) };
  }
}

const BASE32 = "abcdefghijklmnopqrstuvwxyz234567";

function base32(bytes: Uint8Array): string {
  let out = "";
  let buffer = 0;
  let bits = 0;
  for (const byte of bytes) {
    buffer = ((buffer << 8) | byte) & 0xfff;
    bits += 8;
    while (bits >= 5) {
      bits -= 5;
      out += BASE32[(buffer >> bits) & 0x1f];
    }
  }
  if (bits > 0) {
    out += BASE32[(buffer << (5 - bits)) & 0x1f];
  }
  return out;
}

/** The length of an envelope id in bytes. No envelope is this short. */
const ID_LEN = 32;

/**
 * What {@link fileName} names: a compact envelope's bytes, its 32-byte
 * envelope id, a sealed message (`{ id }`, as `seal` returns it), or the
 * id's 52-character text form.
 */
export type Nameable = Uint8Array | string | { readonly id: Uint8Array };

/**
 * The name a writer gives a message file (E2, decision 3):
 * `{id}.nightside`, `{id}` the envelope id in its 52-character text form
 * (lowercase base32 without padding). Nothing else goes in the name.
 *
 * Given an envelope's bytes, the id is computed by `envelopeId` of
 * `@starside-io/nightside/armor`, in WebAssembly, and the call rejects
 * with `envelope-invalid` when the bytes are not an envelope. Given 32
 * bytes, a sealed message or a text form, it is that id. Rejects anything
 * else with a TypeError.
 */
export async function fileName(of: Nameable): Promise<string> {
  if (typeof of === "string") {
    if (!/^[a-z2-7]{51}[aq]$/.test(of)) {
      throw new TypeError("an envelope id's text form is 52 characters of lowercase base32");
    }
    return `${of}${MESSAGE_EXTENSION}`;
  }
  const bytes = of instanceof Uint8Array ? of : of.id;
  if (!(bytes instanceof Uint8Array)) {
    throw new TypeError("not an envelope, an envelope id or a sealed message");
  }
  if (bytes.length === ID_LEN) {
    return `${base32(bytes)}${MESSAGE_EXTENSION}`;
  }
  if (of !== bytes) {
    throw new TypeError("an envelope id is 32 bytes");
  }
  return `${base32(await envelopeId(bytes))}${MESSAGE_EXTENSION}`;
}

/**
 * A Blob of an envelope for a browser download (E2), labelled with the
 * form's media type: the envelope's bytes as `application/cbor`, or its
 * canonical armor block (spec/armor.md, A2) as
 * `text/plain; charset=us-ascii`. Name the download with {@link fileName}.
 *
 * Rejects with a {@link FileKindError} when `envelope` does not start
 * with an array head, and, for `armored`, with `envelope-invalid` when it
 * does not strictly decode as an envelope.
 */
export async function toBlob(envelope: Uint8Array, form: Form = "binary"): Promise<Blob> {
  const kind = fileKind(envelope);
  if (kind !== "envelope") {
    throw new FileKindError("message", kind);
  }
  if (form === "armored") {
    return new Blob([await armor(envelope)], { type: ARMOR_MEDIA_TYPE });
  }
  return new Blob([envelope.slice()], { type: BINARY_MEDIA_TYPE });
}
