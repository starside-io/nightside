// SPDX-License-Identifier: Apache-2.0 OR MIT
// Opening a message by head and chunk (spec/sealing.md S8, S15;
// spec/carriers/http.md H28, H30) through the owner WebAssembly build: the
// opened head and each part opener live in the module under handles, and
// one chunk crosses the boundary per call. Every check runs there.

import {
  fetchChunk,
  fetchHead,
  type OwnerCallOptions,
  type OwnerSigningKey,
} from "../carrier/owner.js";
import type { Drop } from "./drop.js";
import { NightsideError } from "./errors.js";
import { CarrierError } from "./http.js";
import { LayoutReader, LayoutWriter } from "./layout.js";
import { type ReplyTarget, readTarget } from "./opened.js";
import { ownerWasm } from "./owner-wasm.js";
import { abortError, retryAfterMs, sleep } from "./retry.js";

/** One of the owner's recipient keys. */
export interface OwnerKey {
  /** The recipient's kid, as in the descriptor. */
  kid: Uint8Array;
  /** The suite name of this key. */
  suite: string;
  /** The 32-byte private key seed of the suite's KEM. */
  privateKey: Uint8Array;
}

/** What the verified manifest says of one part, and its chunk count. */
export interface PartInfo {
  /** The part number, from 1. */
  readonly part: number;
  /** Manifest `kind`, by name. */
  readonly kind: string;
  /** Manifest `name`, if the sender set one. */
  readonly name?: string;
  /** Manifest `media`, if the sender set one. */
  readonly media?: string;
  /** The plaintext size in bytes, the manifest's `size`. */
  readonly size: number;
  /** The sealed chunks of the part (S5). */
  readonly chunks: number;
}

/**
 * The plaintext of one chunk whose tag verified: **provisional** (S15).
 * The part as a whole is not verified until `PartReader.finish()` resolves.
 * Until then, do not act on these bytes (show them as final, run them, give
 * a file its real name); if `finish()` rejects, discard every one of them.
 * Write them to a temporary place and keep it only once the part is accepted.
 */
export interface Provisional {
  /** The chunk index, from 0. */
  readonly index: number;
  /** The provisional bytes, padding removed. Never empty but for a padding-only chunk. */
  readonly provisionalBytes: Uint8Array;
}

/** A part that passed every check of S8 step 6: what was handed out for it is now final. */
export interface AcceptedPart {
  /** The part number. */
  readonly part: number;
  /** The plaintext size in bytes. */
  readonly size: number;
  /**
   * The whole plaintext of a part of kind `secret`, which is never handed
   * out chunk by chunk and is released only now (S15). Absent for every
   * other kind.
   */
  readonly secret?: Uint8Array;
}

/** Where the sealed chunks of a part come from: chunk `index` of part `part`, as received. */
export type ChunkSource = (
  part: number,
  index: number,
  signal?: AbortSignal,
) => Promise<Uint8Array>;

type Glue = Awaited<ReturnType<typeof ownerWasm>>;

const free = (handle: number) => {
  ownerWasm()
    .then((glue) => glue.free_handle(handle))
    .catch(() => {});
};

/**
 * Reads one part 1 to N in index order. Lazy: no chunk is fetched before it
 * is read. Read it either with `chunks()` (provisional bytes, then
 * `finish()`), or with `stream()`; then the part is accepted or rejected
 * once. A part reader is single-use; to read a part again (or resume after
 * an error the source could not recover from), ask `OpenedHead.readPart`
 * for a new one.
 */
export class PartReader {
  /** The part number. */
  readonly part: number;
  /** Manifest `kind`. A `secret` part is released only whole, by `finish()`. */
  readonly kind: string;
  /** The sealed chunks of the part. */
  readonly chunkCount: number;
  /** The plaintext size in bytes, the manifest's `size`. */
  readonly size: number;
  readonly #handle: number;
  readonly #source: ChunkSource;
  readonly #signal: AbortSignal | undefined;
  #next = 0;
  #busy = false;
  #result: Promise<AcceptedPart> | undefined;

  /** @internal Use `OpenedHead.readPart`. */
  constructor(handle: number, info: PartInfo, source: ChunkSource, signal?: AbortSignal) {
    this.#handle = handle;
    this.part = info.part;
    this.kind = info.kind;
    this.chunkCount = info.chunks;
    this.size = info.size;
    this.#source = source;
    this.#signal = signal;
  }

  /** Opens the next chunk; `undefined` once every chunk is open. */
  async #open(glue: Glue): Promise<Provisional | undefined> {
    if (this.#next >= this.chunkCount) {
      return undefined;
    }
    const index = this.#next;
    const sealed = await this.#source(this.part, index, this.#signal);
    const provisionalBytes = glue.open_chunk(this.#handle, sealed);
    this.#next++;
    return { index, provisionalBytes };
  }

  /**
   * Fetches and opens the chunks not read yet, in order, and yields each
   * chunk's provisional plaintext (S15): nothing for a `secret` part.
   * Then call `finish()`; if a chunk fails, the iteration rejects and the
   * part is rejected.
   */
  async *chunks(): AsyncGenerator<Provisional, void, undefined> {
    if (this.#busy || this.#result !== undefined) {
      throw new Error("this part is already being read");
    }
    this.#busy = true;
    try {
      const glue = await ownerWasm();
      for (;;) {
        const p = await this.#open(glue);
        if (p === undefined) {
          return;
        }
        if (p.provisionalBytes.length > 0) {
          yield p;
        }
      }
    } catch (e) {
      this.#reject(e);
      throw e;
    } finally {
      this.#busy = false;
    }
  }

  #reject(e: unknown): void {
    this.#result ??= Promise.reject(e);
    this.#result.catch(() => {});
    free(this.#handle);
  }

  /**
   * Accepts or rejects the part (S8 step 6): every chunk opened (any not
   * read yet is fetched and opened now, and its plaintext not handed out),
   * padding all zeros, SHA-256 equal to the manifest's, UTF-8 for `text`.
   * Resolves with the accepted part, or rejects with `open-failed`; call it
   * after `chunks()` ends. The same promise every time.
   */
  finish(): Promise<AcceptedPart> {
    if (this.#result === undefined) {
      if (this.#busy) {
        return Promise.reject(new Error("finish() was called while chunks() is still reading"));
      }
      this.#result = this.#accept();
      this.#result.catch(() => {});
    }
    return this.#result;
  }

  async #accept(): Promise<AcceptedPart> {
    const glue = await ownerWasm();
    try {
      while ((await this.#open(glue)) !== undefined) {
        // Opened and checked; not handed out.
      }
      const whole = glue.finish_part(this.#handle);
      const accepted: { part: number; size: number; secret?: Uint8Array } = {
        part: this.part,
        size: this.size,
      };
      if (this.kind === "secret") {
        accepted.secret = whole;
      }
      return accepted;
    } catch (e) {
      free(this.#handle);
      throw e;
    }
  }

  /**
   * The part as a stream of provisional bytes that **closes only once the
   * part is accepted**, and errors if it is rejected: a consumer that pipes
   * it somewhere sees an error before the end, never a clean end of a bad
   * part. Bytes read before the close are provisional all the same (S15).
   * A `secret` part comes as one piece, at the end, once accepted.
   */
  stream(): ReadableStream<Uint8Array> {
    const chunks = this.chunks();
    return new ReadableStream<Uint8Array>({
      pull: async (controller) => {
        const { done, value } = await chunks.next();
        if (!done) {
          controller.enqueue(value.provisionalBytes);
          return;
        }
        const accepted = await this.finish();
        if (accepted.secret !== undefined && accepted.secret.length > 0) {
          controller.enqueue(accepted.secret);
        }
        controller.close();
      },
      cancel: async () => {
        await chunks.return(undefined);
        free(this.#handle);
      },
    });
  }

  /** Frees the part opener. Safe to call more than once. */
  close(): void {
    free(this.#handle);
  }
}

/**
 * A message whose head opened: header, content key and manifest verified
 * (S8 steps 1 to 5). Its parts are read one at a time with `readPart`, in
 * any order, each accepted or rejected on its own. Acknowledge the message
 * (`ack`) only once every part you want is accepted.
 */
export class OpenedHead {
  /** The envelope id, 32 bytes. */
  readonly id: Uint8Array;
  /** The envelope id as 52 characters of lowercase base32. */
  readonly idText: string;
  /** Manifest `type`. */
  readonly type: string;
  /** Manifest `from`, if the sender typed them. */
  readonly from?: string;
  /** Manifest `body`: the number of the part shown as the body, if any. */
  readonly body?: number;
  /** Parts 1 to N, in order. */
  readonly parts: readonly PartInfo[];
  /** The header's profile, by name. */
  readonly profile: string;
  /**
   * Whether the sender asked for a reply (a receipt and a reply key, on a
   * profile that takes replies, S18), as `open`'s `canReply`.
   */
  readonly canReply: boolean;
  /** What `sealReply` needs to answer it, when `canReply`. Public data, safe to keep. */
  readonly replyTarget?: ReplyTarget;
  readonly #handle: number;
  readonly #source: ChunkSource | undefined;

  /** @internal Use `openHead` or `readMessage`. */
  constructor(out: Uint8Array, source?: ChunkSource) {
    const r = new LayoutReader(out);
    this.#handle = r.u32();
    this.id = r.raw(32).slice();
    this.idText = new TextDecoder().decode(r.raw(52));
    this.type = r.text();
    const from = r.optText();
    if (from !== undefined) {
      this.from = from;
    }
    const body = r.u32();
    if (body !== 0) {
      this.body = body;
    }
    const parts: PartInfo[] = [];
    const count = r.u32();
    for (let part = 1; part <= count; part++) {
      const kind = r.text();
      const name = r.optText();
      const media = r.optText();
      const info: { -readonly [K in keyof PartInfo]: PartInfo[K] } = {
        part,
        kind,
        size: r.u64(),
        chunks: r.u64(),
      };
      if (name !== undefined) {
        info.name = name;
      }
      if (media !== undefined) {
        info.media = media;
      }
      parts.push(Object.freeze(info));
    }
    const target = readTarget(r);
    this.canReply = target !== undefined;
    if (target !== undefined) {
      this.replyTarget = target;
    }
    this.profile = r.text();
    r.finish();
    this.parts = Object.freeze(parts);
    this.#source = source;
  }

  /**
   * A reader for part `part` (1 to N). Nothing is fetched until it is read.
   * `source` gives the sealed chunks; `readMessage` sets one that fetches
   * them from the drop, which a source given here replaces.
   */
  async readPart(part: number, source?: ChunkSource, signal?: AbortSignal): Promise<PartReader> {
    const from = source ?? this.#source;
    if (from === undefined) {
      throw new TypeError("readPart needs a chunk source for a head opened from bytes");
    }
    const info = this.parts[part - 1];
    if (info === undefined || !Number.isInteger(part)) {
      throw new NightsideError(`the message has no part ${part}`, "request-invalid");
    }
    const glue = await ownerWasm();
    return new PartReader(glue.open_part(this.#handle, part), info, from, signal);
  }

  /** Frees the opened head and its keys. Part readers already made stay usable. */
  close(): void {
    free(this.#handle);
  }
}

function keysLayout(keys: ReadonlyArray<OwnerKey>): Uint8Array {
  const w = new LayoutWriter();
  w.u32(keys.length);
  for (const key of keys) {
    w.bytes(key.kid);
    w.text(key.suite);
    w.bytes(key.privateKey);
  }
  return w.finish();
}

/**
 * Opens the head of a message (`envelope-head` bytes, from `fetchHead`):
 * S8 steps 1 to 5, the manifest verified and released whole. Parts are then
 * read with `readPart` and a chunk source.
 */
export async function openHead(
  head: Uint8Array,
  keys: ReadonlyArray<OwnerKey>,
  source?: ChunkSource,
): Promise<OpenedHead> {
  const glue = await ownerWasm();
  const layout = keysLayout(keys);
  try {
    return new OpenedHead(glue.open_head(head, layout), source);
  } finally {
    layout.fill(0);
  }
}

export interface ReadMessageOptions extends OwnerCallOptions {
  /** Attempts after the first for each chunk fetch. Default 6. */
  retries?: number;
  /** First wait after a network error, a 5xx or a 429, in ms; doubled each time. Default 500. */
  delay?: number;
}

/**
 * Reads a message from the drop by pieces (H28): fetches its head (its id
 * checked), opens the manifest, and returns an `OpenedHead` whose parts
 * fetch their chunks only when read, one by one. The head and each chunk
 * are fetched again after a network error, a 5xx or a 429. Any message can be read this way; one
 * larger than the compact cap must be.
 */
export async function readMessage(
  drop: Drop | Uint8Array,
  owner: OwnerSigningKey,
  id: Uint8Array | string,
  keys: ReadonlyArray<OwnerKey>,
  options: ReadMessageOptions = {},
): Promise<OpenedHead> {
  const retries = options.retries ?? 6;
  const delay = options.delay ?? 500;
  /** Runs `f` again after a network error, a 5xx or a 429, with backoff. */
  const retrying = async <T>(f: (signal: AbortSignal) => Promise<T>, signal?: AbortSignal) => {
    const s = signal ?? options.signal ?? new AbortController().signal;
    for (let attempt = 0; ; attempt++) {
      try {
        return await f(s);
      } catch (e) {
        if (s.aborted) {
          throw abortError(s);
        }
        const transient =
          e instanceof CarrierError
            ? e.status === 429 || e.status >= 500
            : !(e instanceof NightsideError);
        if (!transient || attempt >= retries) {
          throw e;
        }
        const after = e instanceof CarrierError ? retryAfterMs(e.retryAfter) : undefined;
        await sleep(Math.min(after ?? delay * 2 ** attempt, 60_000), s);
      }
    }
  };
  const head = await retrying((signal) => fetchHead(drop, owner, id, { ...options, signal }));
  const source: ChunkSource = (part, index, signal) =>
    retrying((s) => fetchChunk(drop, owner, head, part, index, { ...options, signal: s }), signal);
  return openHead(head, keys, source);
}
