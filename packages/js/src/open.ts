// SPDX-License-Identifier: Apache-2.0 OR MIT
// @starside-io/nightside/open: list, fetch and acknowledge messages on a drop, and
// open an envelope with the owner's keys, through the owner WebAssembly
// build. The module is fetched and instantiated on the first call, never at
// import. All checks and all cryptography run in WebAssembly.

import type { OwnerSigningKey } from "./carrier/owner.js";
import type { Drop } from "./internal/drop.js";
import { NightsideError } from "./internal/errors.js";
import { LayoutReader, LayoutWriter } from "./internal/layout.js";
import { entropy } from "./internal/load.js";
import type { OwnerKey } from "./internal/open-stream.js";
import {
  type Opened as OpenedMessage,
  type OpenedPart,
  type ReplyTarget,
  readOpened,
  readTarget,
  wipeParts,
} from "./internal/opened.js";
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
  postReply,
} from "./carrier/owner.js";
export type { Drop, DropCarrier, DropLimits } from "./internal/drop.js";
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
export type { OpenedMessage, OpenedPart, ReplyTarget };
export { NightsideError };

export interface Opened extends OpenedMessage {
  /**
   * Whether the sender asked for a reply: the message carries a receipt
   * and a reply key, on a profile that takes replies (S18). A 0.3 message
   * never does.
   */
  canReply: boolean;
  /** What `sealReply` needs to answer it, when `canReply`. Public data, safe to keep. */
  replyTarget?: ReplyTarget;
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
  try {
    const r = new LayoutReader(out);
    const message = readOpened(r);
    try {
      const replyTarget = readTarget(r);
      r.finish();
      return replyTarget === undefined
        ? { ...message, canReply: false }
        : { ...message, canReply: true, replyTarget };
    } catch (e) {
      wipeParts(message.parts);
      throw e;
    }
  } finally {
    out.fill(0);
  }
}

/** What a reply holds (spec/sealing.md S18): text and files, as `seal` takes them. */
export interface ReplyOptions {
  /** Part 1, kind `text`, and the manifest body. A string is sealed as UTF-8. */
  message?: string | Uint8Array;
  /** Each file is the next part, kind `file`, named after `File.name` or `name`. */
  files?: ReadonlyArray<Blob | { name?: string; bytes: Uint8Array }>;
  /** The manifest `from`. Empty or whitespace only means none. */
  from?: string;
}

/** A sealed and signed reply, ready for `postReply`. Holds no plaintext. */
export interface SealedReply {
  /** The receipt id it answers, 32 bytes. */
  readonly receiptId: Uint8Array;
  /** The receipt id as 52 characters of lowercase base32. */
  readonly receiptIdText: string;
  /** The reply's compact envelope, sealed to the reply key only. */
  readonly envelope: Uint8Array;
  /** The signed `reply` object (decision 41): the body of `POST {addr}/replies/{receipt-id}`. */
  readonly body: Uint8Array;
}

const replyEncoder = new TextEncoder();

/**
 * Seals a reply to a message's reply target (spec/sealing.md S18: one
 * wrap, kid `reply`, the message's profile, type `reply/v1`) and signs it
 * with both owner keys (S19). The descriptor is verified first, and the
 * seeds must be its owner key. Only the sender, with its receipt phrase,
 * can open the reply; post it with `postReply` before the message
 * expires. A reply is compact only: `postReply` refuses one over the
 * drop's compact cap.
 */
export async function sealReply(
  drop: Drop | Uint8Array,
  owner: OwnerSigningKey,
  target: ReplyTarget,
  options: ReplyOptions,
): Promise<SealedReply> {
  const descriptor = drop instanceof Uint8Array ? drop : drop.bytes;
  if (owner.ed25519Seed.length !== 32 || owner.mlDsa87Seed.length !== 32) {
    throw new NightsideError("each owner seed is 32 bytes", "key-invalid");
  }
  const glue = await wasm();
  const temporary: Uint8Array[] = [];
  const seeds = new Uint8Array(64);
  let request: Uint8Array | undefined;
  let random: Uint8Array | undefined;
  try {
    const w = new LayoutWriter();
    w.raw(target.receiptId);
    w.text(target.profile);
    w.text(target.suite);
    w.bytes(target.replyKey);
    const { from, message } = options;
    w.optText(from === undefined || from.trim() === "" ? undefined : from);
    if (typeof message === "string") {
      const encoded = replyEncoder.encode(message);
      temporary.push(encoded);
      w.bytes(encoded);
    } else {
      w.optBytes(message);
    }
    const files = options.files ?? [];
    w.u32(files.length);
    for (const file of files) {
      if (typeof Blob !== "undefined" && file instanceof Blob) {
        const bytes = new Uint8Array(await file.arrayBuffer());
        temporary.push(bytes);
        w.optText(typeof File !== "undefined" && file instanceof File ? file.name : undefined);
        w.bytes(bytes);
      } else {
        const given = file as { name?: string; bytes: Uint8Array };
        w.optText(given.name);
        w.bytes(given.bytes);
      }
    }
    if (target.receiptId.length !== 32) {
      throw new NightsideError("a receipt id is 32 bytes", "request-invalid");
    }
    request = w.finish();
    for (const t of temporary) {
      t.fill(0);
    }
    random = entropy("nothing sealed");
    const envelope = glue.seal_reply(request, random);
    random.fill(0);
    seeds.set(owner.ed25519Seed, 0);
    seeds.set(owner.mlDsa87Seed, 32);
    random = entropy("nothing signed");
    const body = glue.sign_reply(descriptor, target.receiptId, envelope, seeds, random);
    return Object.freeze({
      receiptId: target.receiptId.slice(),
      receiptIdText: target.receiptIdText,
      envelope,
      body,
    });
  } finally {
    for (const t of temporary) {
      t.fill(0);
    }
    seeds.fill(0);
    request?.fill(0);
    random?.fill(0);
  }
}
