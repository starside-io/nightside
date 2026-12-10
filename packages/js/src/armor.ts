// SPDX-License-Identifier: Apache-2.0 OR MIT
// @starside-io/nightside/armor: the armor text block and the .nightside file
// form (spec/armor.md), and the envelope id a .nightside file is named
// after (spec/carriers/file.md, E2). armor, armorCap and envelopeId load
// the sender build; dearmor and readNightsideFile load the owner build;
// each on its first call, never at import. All encoding, decoding, hashing
// and checks run in WebAssembly.

import { LayoutReader } from "./internal/layout.js";
import { ownerWasm } from "./internal/owner-wasm.js";
import { senderWasm } from "./internal/sender-wasm.js";

export { NightsideError } from "./internal/errors.js";

/** A compact cap as given: a non-negative safe integer, or a RangeError. */
function compactCapOf(compactCap: number): number {
  if (!Number.isSafeInteger(compactCap) || compactCap < 0) {
    throw new RangeError(
      `the compact cap must be a non-negative safe integer, not ${String(compactCap)}`,
    );
  }
  return compactCap;
}

/**
 * The armor block of an envelope (spec/armor.md, A2): the begin line, the
 * base64 of the envelope in lines of 64 characters, and the end line, each
 * followed by "\n". Every envelope has exactly one block. Rejects with
 * `envelope-invalid` when the bytes do not strictly decode as an envelope.
 */
export async function armor(envelope: Uint8Array): Promise<string> {
  const glue = await senderWasm();
  return glue.armor(envelope);
}

/**
 * The envelope bytes of an armor block (spec/armor.md, A3), for the
 * compact cap `compactCap` (the largest envelope taken, in bytes). Takes
 * the text as pasted: any line ending, a byte order mark, spaces and tabs,
 * any line width, text before and after the block. A string is read as
 * UTF-8. Rejects with `armor-too-large` when the text is longer than
 * `armorCap(compactCap)` or the envelope longer than `compactCap`, and
 * with `armor-invalid` otherwise. The envelope's CBOR is not decoded:
 * `open` and `send` do that.
 */
export async function dearmor(text: string | Uint8Array, compactCap: number): Promise<Uint8Array> {
  const cap = compactCapOf(compactCap);
  const bytes = typeof text === "string" ? new TextEncoder().encode(text) : text;
  const glue = await ownerWasm();
  return glue.dearmor(bytes, cap);
}

/**
 * The envelope of a `.nightside` file (spec/armor.md, A5): binary when its
 * first byte is 0x80 to 0x9B (the bytes are the envelope), armor text
 * otherwise, read as `dearmor` reads it. Rejects as `dearmor` does; a
 * binary file longer than `compactCap` rejects with `armor-too-large`.
 */
export async function readNightsideFile(
  bytes: Uint8Array,
  compactCap: number,
): Promise<Uint8Array> {
  const cap = compactCapOf(compactCap);
  const glue = await ownerWasm();
  return glue.read_nightside_file(bytes, cap);
}

/**
 * The armor cap A(C) of a compact cap (spec/armor.md, A4): the most bytes
 * of text `dearmor` reads. For the compact cap of 262,144 bytes it is
 * 361,476.
 */
export async function armorCap(compactCap: number): Promise<number> {
  const cap = compactCapOf(compactCap);
  const glue = await senderWasm();
  return glue.armor_cap(cap);
}

/**
 * The envelope id of a compact envelope (spec/sealing.md, S3): SHA-256 of
 * its exact header bytes, 32 bytes, the `id` that `seal` returns. A
 * `.nightside` file is named after it (spec/carriers/file.md, E2). Rejects
 * with `envelope-invalid` when the bytes do not strictly decode as an
 * envelope.
 */
export async function envelopeId(envelope: Uint8Array): Promise<Uint8Array> {
  const glue = await senderWasm();
  return new LayoutReader(glue.envelope_pieces(envelope)).raw(32).slice();
}
