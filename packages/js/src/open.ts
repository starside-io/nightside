// SPDX-License-Identifier: Apache-2.0 OR MIT
// @starside-io/nightside/open: list, fetch and acknowledge messages on a drop, and
// open an envelope with the owner's keys, through the owner WebAssembly
// build. The module is fetched and instantiated on the first call, never at
// import. All checks and all cryptography run in WebAssembly.

import { LayoutReader, LayoutWriter } from "./internal/layout.js";
import type { OwnerKey } from "./internal/open-stream.js";
import { ownerWasm as wasm } from "./internal/owner-wasm.js";

export {
  ack,
  fetchChunk,
  fetchHead,
  fetchMessage,
  type InboxEntry,
  type InboxOptions,
  type InboxPage,
  inbox,
  type OwnerCallOptions,
  type OwnerSigningKey,
} from "./carrier/owner.js";
export type { Drop, DropCarrier, DropLimits } from "./internal/drop.js";
export { NightsideError } from "./internal/errors.js";
export { type CallOptions, CarrierError } from "./internal/http.js";
export {
  type AcceptedPart,
  type ChunkSource,
  OpenedHead,
  type OwnerKey,
  openHead,
  type PartInfo,
  PartReader,
  type Provisional,
  type ReadMessageOptions,
  readMessage,
} from "./internal/open-stream.js";

export interface OpenedPart {
  /** Manifest `kind`, by name. */
  kind: string;
  /** Manifest `name`, if the sender set one. */
  name?: string;
  /** Manifest `media`, if the sender set one. */
  media?: string;
  /** The verified plaintext. */
  bytes: Uint8Array;
}

export interface Opened {
  /** The envelope id, 32 bytes. */
  id: Uint8Array;
  /** Manifest `type`. */
  type: string;
  /** Manifest `from`: the sender details, if the sender typed them. */
  from?: string;
  /** Manifest `body`: the number of the part shown as the body, if any. */
  body?: number;
  /** Parts 1 to N, in order. */
  parts: OpenedPart[];
}

/**
 * Opens an envelope and verifies every part before returning any. Any
 * failure rejects with one error and returns no plaintext.
 */
export async function open(envelope: Uint8Array, keys: ReadonlyArray<OwnerKey>): Promise<Opened> {
  const glue = await wasm();
  const w = new LayoutWriter();
  w.u32(keys.length);
  for (const key of keys) {
    w.bytes(key.kid);
    w.text(key.suite);
    w.bytes(key.privateKey);
  }
  const layout = w.finish();
  let out: Uint8Array;
  try {
    out = glue.open(envelope, layout);
  } finally {
    layout.fill(0);
  }
  const parts: OpenedPart[] = [];
  try {
    const r = new LayoutReader(out);
    const id = r.raw(32).slice();
    const type = r.text();
    const from = r.optText();
    const body = r.u32();
    const count = r.u32();
    for (let i = 0; i < count; i++) {
      const kind = r.text();
      const name = r.optText();
      const media = r.optText();
      const part: OpenedPart = { kind, bytes: r.bytes().slice() };
      if (name !== undefined) {
        part.name = name;
      }
      if (media !== undefined) {
        part.media = media;
      }
      parts.push(part);
    }
    r.finish();
    const opened: Opened = { id, type, parts };
    if (from !== undefined) {
      opened.from = from;
    }
    if (body !== 0) {
      opened.body = body;
    }
    return opened;
  } catch (e) {
    for (const part of parts) {
      part.bytes.fill(0);
    }
    throw e;
  } finally {
    out.fill(0);
  }
}
