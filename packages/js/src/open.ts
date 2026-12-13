// SPDX-License-Identifier: Apache-2.0 OR MIT
// @starside-io/nightside/open: the owner's calls and opening, in the owner
// WebAssembly build, loaded on the first call, never at import.

import {
  ack,
  fetchMessage,
  inbox,
  type OwnerSigningKey,
  type PostReplyOptions,
} from "./carrier/owner.js";
import { type Drop, type DropLimits, dropAddresses, readDrop } from "./internal/drop.js";
import { NightsideError } from "./internal/errors.js";
import { LayoutReader, LayoutWriter } from "./internal/layout.js";
import { entropy } from "./internal/load.js";
import { type OpenedHead, type OwnerKey, readMessage } from "./internal/open-stream.js";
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
  type PostReplyOptions,
  postReply,
} from "./carrier/owner.js";
export type { Drop, DropCarrier, DropLimits } from "./internal/drop.js";
export {
  type AddressOptions,
  type AddressOutcome,
  dropAddresses,
  type Outcomes,
  SendError,
} from "./internal/drop.js";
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
  /** The header's profile, by name. */
  profile: string;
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
      const profile = r.text();
      r.finish();
      return replyTarget === undefined
        ? { ...message, profile, canReply: false }
        : { ...message, profile, canReply: true, replyTarget };
    } catch (e) {
      wipeParts(message.parts);
      throw e;
    }
  } finally {
    out.fill(0);
  }
}

// The key file, reply-to and descriptor calls of the owner build, each on
// a copy of `input` (Buffer#slice would share memory), which it wipes.
const local = async (kind: number, input: Uint8Array) =>
  (await wasm()).owner_local(kind, new Uint8Array(input));

/** A reply target as `seal_reply` takes it. */
function targetLayout(target: ReplyTarget): LayoutWriter {
  const w = new LayoutWriter();
  w.raw(target.receiptId);
  w.text(target.profile);
  w.text(target.suite);
  w.bytes(target.replyKey);
  return w;
}

/**
 * A key file of `nightside init`, decoded. Holds the owner's secrets: call
 * `wipe` as soon as the work that needed it ends.
 */
export interface KeyFile {
  /** The owner fingerprint, 52 characters of lowercase base32. Public. */
  readonly fingerprint: string;
  /** The owner seeds, for the owner calls, `collect` and `sealReply`. */
  readonly owner: OwnerSigningKey;
  /** Every device key, in file order, for `open`, `readMessage` and `collect`. */
  readonly keys: readonly OwnerKey[];
  /** Zeroes every seed and private key above. */
  wipe(): void;
}

/**
 * Decodes the bytes of a key file of `nightside init` (`key.cbor`, version
 * 1) with the CLI's own decoder. Reads no file (README). Rejects with
 * `key-invalid` for anything else.
 */
export async function readKeyFile(bytes: Uint8Array): Promise<KeyFile> {
  const out = await local(0, bytes);
  const r = new LayoutReader(out);
  const owner = { ed25519Seed: new Uint8Array(32), mlDsa87Seed: new Uint8Array(32) };
  const keys: OwnerKey[] = [];
  const wipe = () => {
    for (const b of [owner.ed25519Seed, owner.mlDsa87Seed, ...keys.map((k) => k.privateKey)]) {
      b.fill(0);
    }
  };
  try {
    const fingerprint = new TextDecoder().decode(r.raw(52));
    owner.ed25519Seed.set(r.raw(32));
    owner.mlDsa87Seed.set(r.raw(32));
    for (let n = r.u32(); n > 0; n--) {
      keys.push({ kid: r.bytes().slice(), suite: r.text(), privateKey: r.bytes().slice() });
    }
    r.finish();
    return { fingerprint, owner, keys, wipe };
  } catch (e) {
    wipe();
    throw e;
  } finally {
    out.fill(0);
  }
}

/**
 * Reads a `reply-to` file, as `nightside inbox` writes it next to a
 * message that can be answered, into the target `sealReply` takes.
 * Rejects with `request-invalid` for anything else.
 */
export async function readReplyTo(bytes: Uint8Array): Promise<ReplyTarget> {
  return readTarget(new LayoutReader(await local(1, bytes))) as ReplyTarget;
}

/** The `reply-to` file of a reply target, exactly as `nightside inbox` writes it. */
export async function replyToText(target: ReplyTarget): Promise<string> {
  return new TextDecoder().decode(await local(2, targetLayout(target).finish()));
}

/** Everything a descriptor says but its signatures and owner keys. */
export interface DropDetails {
  /** The owner fingerprint, 52 characters of lowercase base32. */
  fingerprint: string;
  /** Suite names, in the owner's order of preference. */
  suites: string[];
  /** Every carrier, in descriptor order, its addresses as written; `max` absent when none. */
  carriers: { kind: string; addresses: string[]; max?: number | undefined }[];
  /**
   * Every profile offered, in wire id order: `ttl` in seconds, the
   * profile's own or the profile table's, absent for a profile a drop
   * does not take (H11); `archive`, whether an ack leaves it in place.
   */
  profiles: { name: string; ttl?: number | undefined; archive: boolean }[];
  /** Every recipient: its kid in lowercase hex, and the suites it has keys for. */
  recipients: { kid: string; suites: string[] }[];
  /** The descriptor's `limits`. */
  limits: DropLimits;
}

/** Verifies a descriptor's owner signatures and returns all it says. */
export async function describeDrop(drop: Drop | Uint8Array): Promise<DropDetails> {
  const r = new LayoutReader(await local(3, drop instanceof Uint8Array ? drop : drop.bytes));
  const u64 = () => {
    const b = r.optBytes();
    return b && new LayoutReader(b).u64();
  };
  const each = <T>(read: () => T) => Array.from({ length: r.u32() }, read);
  const d: DropDetails = {
    fingerprint: new TextDecoder().decode(r.raw(52)),
    suites: r.list(),
    carriers: each(() => ({ kind: r.text(), addresses: r.list(), max: u64() })),
    profiles: each(() => ({ name: r.text(), ttl: u64(), archive: r.u32() === 1 })),
    recipients: each(() => ({ kid: r.text(), suites: r.list() })),
    limits: { compact: r.u64(), message: r.u64() },
  };
  r.finish();
  return d;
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
 * Seals a reply to a message's reply target (S18) and signs it with both
 * owner keys (S19), which must be the descriptor's. Only the sender's
 * phrase opens it. See the README.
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
    const w = targetLayout(target);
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

/**
 * The ids taken (H39). Keep an id at least until `hour + 3,600 + ttl +
 * 90,000`, `hour` the latest listed, `ttl` its profile's.
 */
export interface TakenIds {
  has(id: string): boolean | Promise<boolean>;
  add(id: string, hour: number): unknown;
}

const takenHere = new Set<string>();

export interface CollectOptions extends PostReplyOptions {
  /**
   * The record of ids taken. Default: one in memory, shared by every
   * `collect` of this page or process and lost with it. Give one that
   * lasts for the record to survive a restart.
   */
  taken?: TakenIds;
  /** `false`: acknowledge nothing (the CLI's `--no-ack`). Default true. */
  ack?: boolean;
  /** Acknowledge a copy that failed where it failed, when no copy opened (H40). Default false. */
  ackFailed?: boolean;
}

/** Its bytes fail the id check or do not open, keys aside. */
const badCopy = (e: unknown) =>
  e instanceof NightsideError &&
  (e.code === "response-invalid" || e.code === "open-failed") &&
  e.reason !== "NoMatchingWrap" &&
  e.reason !== "SuiteNotHeld";

export interface CollectResult {
  /** The ids stored: a copy opened and `store` resolved. */
  stored: string[];
  /** The ids whose every copy fetched failed its id check or did not open. */
  failed: string[];
  /**
   * Each address whose inbox, a fetch or an ack could not be done, with the
   * error, and the id of a fetch, an open or a `store` that failed.
   */
  errors: { address: string; error: unknown; id?: string | undefined }[];
}

/**
 * Collects from every address, one message per envelope id (H39, H40;
 * README). `store` is given the opened copy, its id, the address it came
 * from and the latest hour any address listed it.
 */
export async function collect(
  drop: Drop | Uint8Array,
  owner: OwnerSigningKey,
  keys: ReadonlyArray<OwnerKey>,
  store: (message: Opened | OpenedHead, id: string, address: string, hour: number) => unknown,
  options: CollectOptions = {},
): Promise<CollectResult> {
  const descriptor = drop instanceof Uint8Array ? drop : drop.bytes;
  const d = readDrop(new LayoutReader((await wasm()).describe(descriptor)), descriptor);
  const taken: TakenIds = options.taken ?? takenHere;
  const list = dropAddresses(d, options);
  const out: CollectResult = { stored: [], failed: [], errors: [] };
  const fail = (address: string, id?: string) => (error: unknown) => {
    out.errors.push({ address, error, id });
  };
  const ids = new Map<string, { size: number; hour: number; at: string[] }>();
  const acks = new Map<string, string[]>(list.map((a) => [a, []]));
  const pages = await Promise.all(
    list.map((address) =>
      inbox(descriptor, owner, { ...options, address, all: true }).catch(fail(address)),
    ),
  );
  pages.forEach((page, i) => {
    for (const e of page?.entries ?? []) {
      const x = ids.get(e.idText) ?? { size: e.size, hour: 0, at: [] };
      x.hour = Math.max(x.hour, e.time);
      x.at.push(list[i] as string);
      ids.set(e.idText, x);
    }
  });
  for (const [id, x] of ids) {
    let done = await taken.has(id);
    let stop = false;
    const bad: string[] = [];
    for (const address of done ? [] : x.at) {
      const call = { ...options, address };
      const max = d.carriers.find((c) => c.address === address)?.max ?? Infinity;
      let message: Opened | OpenedHead | undefined;
      try {
        message =
          x.size > Math.min(max, d.limits.compact)
            ? await readMessage(descriptor, owner, id, keys, call)
            : await open(await fetchMessage(descriptor, owner, id, call), keys);
        await store(message, id, address, x.hour);
      } catch (error) {
        if (badCopy(error)) {
          bad.push(address);
          continue;
        }
        fail(address, id)(error);
        // The caller's own error in `store` ends this id.
        if (message !== undefined) {
          stop = true;
          break;
        }
        continue;
      }
      await taken.add(id, x.hour);
      out.stored.push(id);
      done = true;
      break;
    }
    if (!done && !stop && bad.length > 0) {
      out.failed.push(id);
    }
    if (options.ack !== false && !stop) {
      for (const a of done ? x.at : options.ackFailed ? bad : []) {
        acks.get(a)?.push(id);
      }
    }
  }
  await Promise.all(
    [...acks].map(async ([address, all]) => {
      try {
        for (let i = 0; i < all.length; i += 256) {
          await ack(descriptor, owner, all.slice(i, i + 256), { ...options, address });
        }
      } catch (error) {
        fail(address)(error);
      }
    }),
  );
  return out;
}
