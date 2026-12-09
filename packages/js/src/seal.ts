// SPDX-License-Identifier: Apache-2.0 OR MIT
// @starside-io/nightside/seal: read a descriptor, seal to it and send it, through the
// sender WebAssembly build. The module is fetched and instantiated on the
// first call, never at import. All checks and all cryptography run in
// WebAssembly.

import { type Drop, type DropCarrier, type DropLimits, readDrop } from "./internal/drop.js";
import { LayoutReader, LayoutWriter } from "./internal/layout.js";
import { entropy } from "./internal/load.js";
import { senderWasm as wasm } from "./internal/sender-wasm.js";

export {
  type DescriptorOptions,
  getDescriptor,
  type SendOptions,
  type SendResult,
  send,
} from "./carrier/sender.js";
export { NightsideError } from "./internal/errors.js";
export { type CallOptions, CarrierError } from "./internal/http.js";
export type { WasmSource } from "./internal/load.js";
export { setSenderWasm } from "./internal/sender-wasm.js";
export type { Drop, DropCarrier, DropLimits };

/** A file to seal, when it is not a `Blob`. */
export interface SealFile {
  /** The manifest `name`, optional. */
  name?: string;
  bytes: Uint8Array;
}

export interface SealOptions {
  /** Part 1, kind `text`, and the manifest body. A string is sealed as UTF-8. */
  message?: string | Uint8Array;
  /** Each file is the next part, kind `file`, named after `File.name` or `name`. */
  files?: ReadonlyArray<Blob | SealFile>;
  /** Message type. Required unless the descriptor accepts exactly one. */
  type?: string;
  /** Profile name. Required unless the descriptor offers exactly one. */
  profile?: string;
  /** Suite name. Default: the descriptor's first. */
  suite?: string;
  /**
   * Sender details, the manifest `from`: free text, sealed for the owner
   * only. Empty or whitespace only means none, so the manifest has a
   * `from` only when the sender typed one.
   */
  from?: string;
  /** The owner fingerprint you expect. If it differs, nothing is sealed. */
  fingerprint?: string;
}

export interface Sealed {
  /** The compact envelope. */
  envelope: Uint8Array;
  /** The envelope id, 32 bytes. */
  id: Uint8Array;
}

function isBlob(file: Blob | SealFile): file is Blob {
  return typeof Blob !== "undefined" && file instanceof Blob;
}

/**
 * Decodes a descriptor and verifies both owner signatures. Rejects if
 * either fails.
 */
export async function readDescriptor(bytes: Uint8Array): Promise<Drop> {
  const glue = await wasm();
  // A copy (Buffer#slice would share memory), so later changes to `bytes` do not show.
  const own = new Uint8Array(bytes);
  return readDrop(new LayoutReader(glue.describe(own)), own);
}

/**
 * Seals a message and files to every recipient in the descriptor with a
 * key for the chosen suite. The descriptor's signatures are verified again
 * first, whatever `drop` is. Everything is read into memory: there is no
 * streaming yet.
 */
export async function seal(drop: Drop | Uint8Array, options: SealOptions): Promise<Sealed> {
  const descriptor = drop instanceof Uint8Array ? drop : drop.bytes;
  const temporary: Uint8Array[] = [];
  let request: Uint8Array | undefined;
  let random: Uint8Array | undefined;
  try {
    const glue = await wasm();
    random = entropy();
    const w = new LayoutWriter();
    w.optText(options.fingerprint);
    w.optText(options.type);
    w.optText(options.profile);
    w.optText(options.suite);
    const { from } = options;
    w.optText(from === undefined || from.trim() === "" ? undefined : from);
    const { message } = options;
    if (typeof message === "string") {
      const encoded = new TextEncoder().encode(message);
      temporary.push(encoded);
      w.bytes(encoded);
    } else {
      w.optBytes(message);
    }
    const files = options.files ?? [];
    w.u32(files.length);
    for (const file of files) {
      if (isBlob(file)) {
        const bytes = new Uint8Array(await file.arrayBuffer());
        temporary.push(bytes);
        w.optText(typeof File !== "undefined" && file instanceof File ? file.name : undefined);
        w.bytes(bytes);
      } else {
        w.optText(file.name);
        w.bytes(file.bytes);
      }
    }
    request = w.finish();
    for (const t of temporary) {
      t.fill(0);
    }
    const out = glue.seal(descriptor, request, random);
    return { id: out.slice(0, 32), envelope: out.subarray(32) };
  } finally {
    for (const t of temporary) {
      t.fill(0);
    }
    request?.fill(0);
    random?.fill(0);
  }
}
