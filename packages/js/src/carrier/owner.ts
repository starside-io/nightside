// SPDX-License-Identifier: Apache-2.0 OR MIT
// The HTTP carrier for owners: list, fetch and acknowledge messages
// (spec/carriers/http.md H7 to H10). Each call signs one request inside the
// owner WebAssembly build, with this device's clock and fresh entropy; every
// check of a response runs there too.

import type { Drop } from "../internal/drop.js";
import { NightsideError } from "../internal/errors.js";
import {
  type CallOptions,
  checkResult,
  exchange,
  type Outgoing,
  readRequest,
} from "../internal/http.js";
import { LayoutReader, LayoutWriter } from "../internal/layout.js";
import { entropy } from "../internal/load.js";
import { ownerWasm } from "../internal/owner-wasm.js";

const CALL_INBOX = 0;
const CALL_FETCH = 1;
const CALL_ACK = 2;

const encoder = new TextEncoder();
const decoder = new TextDecoder();

/** The owner's signing key: the two 32-byte seeds the descriptor's owner key comes from. */
export interface OwnerSigningKey {
  ed25519Seed: Uint8Array;
  mlDsa87Seed: Uint8Array;
}

export interface OwnerCallOptions extends CallOptions {
  /**
   * The carrier address to call; it must be one the descriptor lists.
   * Default: the first `http` address.
   */
  address?: string;
}

export interface InboxOptions extends OwnerCallOptions {
  /** Continue from this cursor: the `next` of an earlier page. */
  after?: Uint8Array;
  /** Follow `more` until the drop has nothing more right now. */
  all?: boolean;
}

export interface InboxEntry {
  /** The envelope id, 32 bytes. */
  id: Uint8Array;
  /** The envelope id as 52 characters of lowercase base32. */
  idText: string;
  /** The envelope's length in bytes. */
  size: number;
  /** The start of the hour in which the drop committed it, Unix seconds. */
  time: number;
}

export interface InboxPage {
  /** The entries, without repeats. */
  entries: InboxEntry[];
  /** Pass as `after` on the next call. */
  next: Uint8Array;
  /** The drop has more entries right now. */
  more: boolean;
}

/** An envelope id as the layout takes it: 32 bytes, or the 52 bytes of its text. */
function idBytes(id: Uint8Array | string): Uint8Array {
  return typeof id === "string" ? encoder.encode(id) : id;
}

/** Signs one owner request inside WebAssembly, wiping every temporary copy. */
async function signed(
  drop: Drop | Uint8Array,
  owner: OwnerSigningKey,
  kind: number,
  options: OwnerCallOptions,
  write: (w: LayoutWriter) => void,
): Promise<Outgoing> {
  const descriptor = drop instanceof Uint8Array ? drop : drop.bytes;
  if (owner.ed25519Seed.length !== 32 || owner.mlDsa87Seed.length !== 32) {
    throw new NightsideError("each owner seed is 32 bytes", "key-invalid");
  }
  const glue = await ownerWasm();
  const w = new LayoutWriter();
  w.u32(kind);
  w.optText(options.address);
  w.u64(Math.floor(Date.now() / 1000));
  write(w);
  const call = w.finish();
  const seeds = new Uint8Array(64);
  let random: Uint8Array | undefined;
  try {
    seeds.set(owner.ed25519Seed, 0);
    seeds.set(owner.mlDsa87Seed, 32);
    random = entropy("nothing signed");
    const r = new LayoutReader(glue.owner_request(descriptor, call, seeds, random));
    const request = readRequest(r);
    const body = r.bytes().slice();
    r.finish();
    return body.length === 0 ? request : { ...request, body };
  } finally {
    seeds.fill(0);
    random?.fill(0);
  }
}

/**
 * Lists the messages the drop holds (`GET {addr}/inbox`), one page, or every
 * page with `all`. Entries may repeat across calls; keep the ids you have.
 */
export async function inbox(
  drop: Drop | Uint8Array,
  owner: OwnerSigningKey,
  options: InboxOptions = {},
): Promise<InboxPage> {
  const glue = await ownerWasm();
  const entries: InboxEntry[] = [];
  const seen = new Set<string>();
  let after = options.after;
  for (;;) {
    const cursor = after;
    const request = await signed(drop, owner, CALL_INBOX, options, (w) => w.optBytes(cursor));
    const response = await exchange(request, options);
    const r = checkResult(glue.read_inbox(response.status, response.body), response, "inbox");
    const count = r.u32();
    let added = 0;
    for (let i = 0; i < count; i++) {
      const id = r.raw(32).slice();
      const idText = decoder.decode(r.raw(52));
      const size = r.u64();
      const time = r.u64();
      if (!seen.has(idText)) {
        seen.add(idText);
        entries.push({ id, idText, size, time });
        added++;
      }
    }
    const next = r.bytes().slice();
    const more = r.u32() === 1;
    r.finish();
    // A page that adds nothing new ends the walk, whatever `more` says.
    if (options.all !== true || !more || added === 0) {
      return { entries, next, more };
    }
    after = next;
  }
}

/**
 * Fetches one envelope (`GET {addr}/messages/{id}`). Its computed id must
 * equal `id`, or it is refused; the result is then the envelope to `open`.
 */
export async function fetchMessage(
  drop: Drop | Uint8Array,
  owner: OwnerSigningKey,
  id: Uint8Array | string,
  options: OwnerCallOptions = {},
): Promise<Uint8Array> {
  const glue = await ownerWasm();
  const wanted = idBytes(id);
  const request = await signed(drop, owner, CALL_FETCH, options, (w) => w.bytes(wanted));
  const response = await exchange(request, options);
  checkResult(glue.read_fetch(response.status, response.body, wanted), response, "fetch").finish();
  return response.body;
}

/**
 * Acknowledges 1 to 256 messages (`POST {addr}/inbox/ack`): the drop deletes
 * each, unless its profile archives. Ids it does not hold are ignored.
 */
export async function ack(
  drop: Drop | Uint8Array,
  owner: OwnerSigningKey,
  ids: ReadonlyArray<Uint8Array | string>,
  options: OwnerCallOptions = {},
): Promise<void> {
  const glue = await ownerWasm();
  const request = await signed(drop, owner, CALL_ACK, options, (w) => {
    w.u32(ids.length);
    for (const id of ids) {
      w.bytes(idBytes(id));
    }
  });
  const response = await exchange(request, options);
  checkResult(glue.read_ack(response.status, response.body), response, "ack").finish();
}
