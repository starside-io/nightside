// SPDX-License-Identifier: Apache-2.0 OR MIT
// The upload client (spec/carriers/http.md H23 to H27): a message whose
// compact envelope is over the compact cap C goes up as an upload, opened
// with its header, one bare chunk per PUT with at most 4 in flight, and
// committed with part 0. Every request is idempotent, so a lost request or
// answer is sent again, and a broken upload resumes through a fresh open
// (H27) without sealing again. Which request to send and every check of an
// answer run in the sender WebAssembly build; this file moves bytes, waits
// and counts. Nothing is written to any storage: progress lives in memory.

import type { Drop } from "../internal/drop.js";
import { type AddressOptions, addressesOf, eachAddress } from "../internal/drop.js";
import { NightsideError } from "../internal/errors.js";
import {
  type CallOptions,
  CarrierError,
  checkResult,
  exchange,
  type Incoming,
  type Outgoing,
  readRequest,
} from "../internal/http.js";
import { LayoutReader, LayoutWriter } from "../internal/layout.js";
import { abortError, retryAfterMs, sleep } from "../internal/retry.js";
import { type SealedChunk, SealStream, safeU64 } from "../internal/seal-stream.js";
import { senderWasm } from "../internal/sender-wasm.js";
import {
  type EnvelopeId,
  envelopeIdOf,
  postEnvelope,
  type SendOptions,
  type SendResult,
} from "./sender.js";

const OPEN = 0;
const CHUNK = 1;
const COMMIT = 2;
/** H25: a sender SHOULD keep at most 4 PUTs of one upload in flight. */
const MAX_IN_FLIGHT = 4;
/** Answers to PUT and commit are empty or a 3-byte error: read no more. */
const SMALL_READ = 1024;

/** How far an upload has gone. Bytes count the message's compact envelope. */
export interface UploadProgress {
  /** Bytes the drop is known to hold: chunks answered 204 or present at an open, then all at commit. */
  readonly sentBytes: number;
  /** The compact envelope length of the message. */
  readonly totalBytes: number;
  /** Chunks of parts 1 to N the drop is known to hold. */
  readonly sentChunks: number;
  /** Chunks of parts 1 to N. */
  readonly totalChunks: number;
}

/** When and how often a request is sent again. */
export interface RetryOptions {
  /** Attempts after the first, per request. Default 6. */
  retries?: number;
  /** First wait after a network error or a 5xx, in ms; doubled each time. Default 500. */
  delay?: number;
  /** Longest wait between attempts, in ms. Default 30,000. */
  maxDelay?: number;
  /**
   * Longest `Retry-After` of a 429 or 503 honoured, in seconds. A drop that
   * asks for a longer wait (503 `full` sends 3,600) fails the call with its
   * `CarrierError`; the upload can be resumed later. Default 60.
   */
  maxRetryAfter?: number;
}

export interface UploadCallOptions extends CallOptions, RetryOptions {
  /** PUTs in flight at once, 1 to 4 (H25). Default 4. */
  concurrency?: number;
  /** Called after every change of progress. */
  onProgress?: (progress: UploadProgress) => void;
}

export interface UploadOptions extends UploadCallOptions, AddressOptions {}

export interface SendAnyOptions extends UploadOptions, Pick<SendOptions, "minDrops"> {
  /**
   * `"auto"` (default): compact (`POST {addr}/messages`) when the compact
   * envelope is at most the compact cap C, an upload above it (H23).
   * `"upload"`: an upload whatever the size, for example to resume over a
   * bad connection.
   */
  mode?: "auto" | "upload";
}

export interface SendAnyResult extends SendResult {
  /** `upload` when it went as an upload to any address. */
  mode: "compact" | "upload";
}

/** Where the upload's pieces come from. */
interface Pieces {
  readonly id: Uint8Array;
  readonly idText: string;
  readonly header: Uint8Array;
  readonly size: number;
  readonly totalChunks: number;
  /** Starts the chunks again from the first: only an envelope held whole can. */
  readonly restart?: () => void;
  next(): Promise<SealedChunk | undefined>;
  part0(): Promise<Uint8Array>;
  close(): void;
}

/** The pieces of a compact envelope, as views of its bytes. */
async function envelopePieces(envelope: Uint8Array): Promise<Pieces> {
  const glue = await senderWasm();
  const r = new LayoutReader(glue.envelope_pieces(envelope));
  const id = r.raw(32).slice();
  const idText = new TextDecoder().decode(r.raw(52));
  const at = r.u32();
  const header = envelope.subarray(at, at + r.u32());
  const part0 = r.bytes().slice();
  const chunks: SealedChunk[] = [];
  const parts = r.u32();
  for (let part = 1; part <= parts; part++) {
    const k = r.u32();
    for (let index = 0; index < k; index++) {
      const offset = r.u32();
      chunks.push({ part, index, bytes: envelope.subarray(offset, offset + r.u32()) });
    }
  }
  r.finish();
  let i = 0;
  return {
    id,
    idText,
    header,
    size: envelope.length,
    totalChunks: chunks.length,
    restart: () => {
      i = 0;
    },
    next: async () => chunks[i++],
    part0: async () => part0,
    close: () => {},
  };
}

function streamPieces(stream: SealStream): Pieces {
  return {
    id: stream.id,
    idText: stream.idText,
    header: stream.header,
    size: stream.size,
    totalChunks: stream.chunkCount,
    next: () => stream.next(),
    part0: () => stream.finish(),
    close: () => stream.close(),
  };
}

const key = (part: number, index: number) => `${part}/${index}`;

/**
 * Sends one request, again after a network error (including an answer cut
 * short), a 5xx, or a 429, with exponential backoff, and after the
 * `Retry-After` of a 429 or 503 when the drop sends one. Every upload
 * request is idempotent (H27), so a repeat is always safe.
 */
async function call(
  request: Outgoing,
  options: UploadCallOptions,
  signal: AbortSignal,
  limit?: number,
): Promise<Incoming> {
  const retries = options.retries ?? 6;
  const base = options.delay ?? 500;
  const maxDelay = options.maxDelay ?? 30_000;
  const maxRetryAfter = (options.maxRetryAfter ?? 60) * 1000;
  for (let attempt = 0; ; attempt++) {
    if (signal.aborted) {
      throw abortError(signal);
    }
    const backoff = Math.min(maxDelay, base * 2 ** attempt);
    let response: Incoming;
    try {
      const init: CallOptions = { signal };
      if (options.fetch !== undefined) {
        init.fetch = options.fetch;
      }
      if (options.timeout !== undefined) {
        init.timeout = options.timeout;
      }
      response = await exchange(request, init, limit);
    } catch (e) {
      if (signal.aborted) {
        throw abortError(signal);
      }
      if (attempt >= retries) {
        throw e;
      }
      await sleep(backoff, signal);
      continue;
    }
    const { status } = response;
    if ((status === 429 || status >= 500) && attempt < retries) {
      const after =
        status === 429 || status === 503 ? retryAfterMs(response.retryAfter) : undefined;
      if (after !== undefined && after > maxRetryAfter) {
        return response;
      }
      await sleep(after ?? backoff, signal);
      continue;
    }
    return response;
  }
}

/**
 * One message on its way to a drop as an upload (H24 to H27). `send()`
 * opens it, sends every chunk the drop does not hold, and commits it; if it
 * fails or is aborted, call `send()` again to resume through a fresh open,
 * with the same envelope id: nothing is sealed again. Chunks are held in
 * memory only until the drop has them (at most 4 in flight and one being
 * sealed), or all of them for an envelope given whole. Nothing is written to
 * any storage, so a resume is possible only while this object lives.
 */
export class Upload {
  /** The envelope id, 32 bytes. */
  readonly id: Uint8Array;
  /** The envelope id as 52 characters of lowercase base32. */
  readonly idText: string;
  /** The carrier address the upload goes to. */
  readonly address: string;
  /** The compact envelope length of the message, in bytes. */
  readonly size: number;
  readonly #pieces: Pieces;
  readonly #options: UploadOptions;
  /** Sealed chunks the drop has not confirmed yet, by `part/index`. */
  readonly #held = new Map<string, SealedChunk>();
  /** Chunks confirmed, by `part/index`, with their length. */
  readonly #confirmed = new Map<string, number>();
  #exhausted = false;
  #running = false;
  #fatal: unknown;
  #done: EnvelopeId | undefined;

  /** @internal Use `createUpload`. */
  constructor(pieces: Pieces, address: string, options: UploadOptions) {
    this.#pieces = pieces;
    this.id = pieces.id;
    this.idText = pieces.idText;
    this.size = pieces.size;
    this.address = address;
    this.#options = options;
  }

  /** How far the upload has gone. */
  get progress(): UploadProgress {
    if (this.#done !== undefined) {
      return {
        sentBytes: this.size,
        totalBytes: this.size,
        sentChunks: this.#pieces.totalChunks,
        totalChunks: this.#pieces.totalChunks,
      };
    }
    let sentBytes = 0;
    for (const n of this.#confirmed.values()) {
      sentBytes += n;
    }
    return {
      sentBytes,
      totalBytes: this.size,
      sentChunks: this.#confirmed.size,
      totalChunks: this.#pieces.totalChunks,
    };
  }

  /**
   * Opens the upload (again), sends what the drop is missing and commits.
   * Resolves once the drop answered the commit with a 2xx. Rejects on an
   * abort or an error; call again to resume, except after a fatal error (a
   * 409 `conflict` on a chunk, or a chunk the drop lost that is no longer
   * held), which every later call repeats: seal the message again.
   */
  async send(options: UploadCallOptions = {}): Promise<EnvelopeId> {
    if (this.#done !== undefined) {
      return this.#done;
    }
    if (this.#fatal !== undefined) {
      throw this.#fatal;
    }
    if (this.#running) {
      throw new Error("Upload.send() was called again before the last call settled");
    }
    this.#running = true;
    const merged: UploadCallOptions = { ...this.#options, ...options };
    const controller = new AbortController();
    const outer = merged.signal;
    const onAbort = () => controller.abort(outer?.reason);
    if (outer?.aborted) {
      controller.abort(outer.reason);
    } else {
      outer?.addEventListener("abort", onAbort, { once: true });
    }
    try {
      const glue = await senderWasm();
      for (let round = 0; ; round++) {
        const missing = await this.#open(glue, merged, controller.signal);
        await this.#pump(glue, missing, merged, controller);
        const part0 = await this.#pieces.part0();
        const request = this.#request(glue, COMMIT, 0, 0);
        const response = await call(
          { ...request, body: part0 },
          merged,
          controller.signal,
          SMALL_READ,
        );
        if (response.status === 409 && round < 2) {
          // `incomplete`: open again to see which chunks are missing (H26 step 7).
          continue;
        }
        checkResult(glue.read_send(response.status, response.body), response, "commit").finish();
        break;
      }
      this.#done = { id: this.id, idText: this.idText };
      this.#held.clear();
      this.#pieces.close();
      merged.onProgress?.(this.progress);
      return this.#done;
    } finally {
      outer?.removeEventListener("abort", onAbort);
      this.#running = false;
    }
  }

  /** Frees the sealer, if any, and drops every held chunk. The upload cannot go on. */
  close(): void {
    this.#held.clear();
    this.#pieces.close();
    this.#fatal ??= new NightsideError("the upload is closed", "handle-invalid");
  }

  #request(
    glue: Awaited<ReturnType<typeof senderWasm>>,
    kind: number,
    part: number,
    index: number,
  ): Outgoing {
    const w = new LayoutWriter();
    w.u32(kind);
    w.text(this.address);
    w.raw(this.id);
    w.u64(part);
    w.u64(index);
    const r = new LayoutReader(glue.upload_request(w.finish()));
    const request = readRequest(r);
    r.finish();
    return request;
  }

  /** `POST {addr}/uploads` (H24): the set of chunks the drop does not hold. */
  async #open(
    glue: Awaited<ReturnType<typeof senderWasm>>,
    options: UploadCallOptions,
    signal: AbortSignal,
  ): Promise<Set<string>> {
    const request = this.#request(glue, OPEN, 0, 0);
    const response = await call({ ...request, body: this.#pieces.header }, options, signal);
    const out = glue.read_upload_state(response.status, response.body, this.#pieces.header);
    const r = checkResult(out, response, "upload open");
    r.u64();
    const missing = new Set<string>();
    const count = r.u32();
    for (let i = 0; i < count; i++) {
      missing.add(key(safeU64(r, "a part number"), safeU64(r, "a chunk index")));
    }
    r.finish();
    // A chunk confirmed earlier and missing now was lost by the drop (or the
    // upload expired): it must be sent again.
    for (const k of missing) {
      this.#confirmed.delete(k);
    }
    for (const [k, chunk] of this.#held) {
      if (!missing.has(k)) {
        this.#confirm(chunk);
      }
    }
    return missing;
  }

  #confirm(chunk: SealedChunk): void {
    const k = key(chunk.part, chunk.index);
    this.#held.delete(k);
    this.#confirmed.set(k, chunk.bytes.length);
  }

  /** Sends every missing chunk: held ones first, then the rest of the pieces. */
  async #pump(
    glue: Awaited<ReturnType<typeof senderWasm>>,
    missing: Set<string>,
    options: UploadCallOptions,
    controller: AbortController,
  ): Promise<void> {
    const signal = controller.signal;
    const inFlight = new Set<Promise<void>>();
    let failure: { error: unknown } | undefined;
    const sendChunk = async (chunk: SealedChunk) => {
      const request = this.#request(glue, CHUNK, chunk.part, chunk.index);
      const response = await call({ ...request, body: chunk.bytes }, options, signal, SMALL_READ);
      const r = checkResult(glue.read_send(response.status, response.body), response, "chunk");
      r.finish();
      this.#confirm(chunk);
      options.onProgress?.(this.progress);
    };
    const start = (chunk: SealedChunk) => {
      const p: Promise<void> = sendChunk(chunk)
        .catch((e) => {
          if (failure === undefined) {
            failure = { error: e };
            if (e instanceof CarrierError && e.status === 409) {
              // `conflict`: the slot holds other bytes; this message can never complete (H23).
              this.#fatal = e;
            }
            controller.abort(e);
          }
        })
        .finally(() => inFlight.delete(p));
      inFlight.add(p);
    };
    const room = async () => {
      while (inFlight.size >= Math.min(MAX_IN_FLIGHT, options.concurrency ?? MAX_IN_FLIGHT)) {
        await Promise.race(inFlight);
      }
    };
    try {
      for (const chunk of [...this.#held.values()]) {
        if (failure !== undefined || signal.aborted) {
          break;
        }
        if (missing.delete(key(chunk.part, chunk.index))) {
          await room();
          start(chunk);
        }
      }
      if (this.#pieces.restart !== undefined) {
        this.#pieces.restart();
        this.#exhausted = false;
      }
      while (!this.#exhausted && failure === undefined && !signal.aborted) {
        await room();
        if (failure !== undefined || signal.aborted) {
          break;
        }
        // Sealing reads the source; once started, a chunk is sealed whole
        // and held, so an abort never loses one.
        const chunk = await this.#pieces.next();
        if (chunk === undefined) {
          this.#exhausted = true;
          break;
        }
        const k = key(chunk.part, chunk.index);
        if (!missing.has(k)) {
          this.#confirmed.set(k, chunk.bytes.length);
          continue;
        }
        this.#held.set(k, chunk);
        start(chunk);
      }
    } catch (e) {
      failure ??= { error: e };
      if (!(e instanceof DOMException && e.name === "AbortError") && !signal.aborted) {
        // The source or the sealer failed: nothing more can be sealed.
        this.#fatal = e;
      }
    }
    await Promise.all(inFlight);
    if (failure !== undefined) {
      throw failure.error;
    }
    if (signal.aborted) {
      throw abortError(signal);
    }
    options.onProgress?.(this.progress);
    // Every missing chunk was either held or sealed in this pass, unless the
    // drop lost one that is no longer held.
    for (const k of missing) {
      if (!this.#confirmed.has(k) && !this.#held.has(k)) {
        this.#fatal = new NightsideError(
          `the drop does not hold chunk ${k} and it is no longer held here (the upload expired or the drop lost it); seal the message again`,
          "part-size",
        );
        throw this.#fatal;
      }
    }
  }
}

type Message = { envelope: Uint8Array } | Uint8Array | SealStream;

const sizeOf = (m: Message) =>
  m instanceof SealStream ? m.size : (m instanceof Uint8Array ? m : m.envelope).length;

/** `n` sets of pieces; a stream's chunk is held until every open set took it. */
async function split(message: Message, n: number): Promise<Pieces[]> {
  if (!(message instanceof SealStream)) {
    const bytes = message instanceof Uint8Array ? message : message.envelope;
    return Promise.all(Array.from({ length: n }, () => envelopePieces(bytes)));
  }
  const stream = message;
  if (n === 1) {
    return [streamPieces(stream)];
  }
  const chunks: SealedChunk[] = [];
  const at: number[] = Array(n).fill(0);
  let base = 0;
  let open = n;
  let end = false;
  let queue: Promise<unknown> = Promise.resolve();
  let part0: Promise<Uint8Array> | undefined;
  const trim = () => {
    const low = Math.min(...at.filter((p) => p >= 0));
    while (base < low && chunks.length > 0) {
      chunks.shift();
      base++;
    }
  };
  return at.map((_, k) => ({
    ...streamPieces(stream),
    next: () => {
      const got = queue.then(async () => {
        const p = at[k] as number;
        if (p - base === chunks.length) {
          const chunk = end ? undefined : await stream.next();
          if (chunk === undefined) {
            end = true;
            return undefined;
          }
          chunks.push(chunk);
        }
        at[k] = p + 1;
        const chunk = chunks[p - base];
        trim();
        return chunk;
      });
      queue = got.catch(() => {});
      return got;
    },
    part0: () => {
      part0 ??= stream.finish();
      return part0;
    },
    close: () => {
      if ((at[k] as number) >= 0) {
        at[k] = -1;
        trim();
        if (--open === 0) {
          stream.close();
        }
      }
    },
  }));
}

/** The caps C and M of one address (H23). */
async function caps(descriptor: Uint8Array, address: string) {
  const glue = await senderWasm();
  const r = new LayoutReader(glue.upload_target(descriptor, address));
  r.text();
  const compact = r.u64();
  const message = r.u64();
  r.finish();
  return { compact, message };
}

function overMessageCap(size: number, cap: number): NightsideError {
  return new NightsideError(
    `the message is ${size} bytes, over the drop's message cap of ${cap} bytes; nothing sent`,
    "over-message-cap",
  );
}

const bytesOf = (drop: Drop | Uint8Array) => (drop instanceof Uint8Array ? drop : drop.bytes);

async function addresses(descriptor: Uint8Array, options: AddressOptions) {
  return addressesOf((await senderWasm()).describe, descriptor, options);
}

/**
 * Prepares an upload of a `SealStream` or a compact envelope to one
 * address, the first of `dropAddresses`. A message over its message cap M
 * is refused. Nothing is sent until `send()`.
 */
export async function createUpload(
  drop: Drop | Uint8Array,
  message: Message,
  options: UploadOptions = {},
): Promise<Upload> {
  const descriptor = bytesOf(drop);
  const address = (await addresses(descriptor, options))[0] as string;
  const { message: cap } = await caps(descriptor, address);
  const [p] = (await split(message, 1)) as [Pieces];
  if (p.size > cap) {
    throw overMessageCap(p.size, cap);
  }
  return new Upload(p, address, options);
}

/**
 * One upload of the same message per address of `dropAddresses` whose
 * message cap M takes it (H38). A stream is sealed once: close an upload
 * you give up on. Rejects with `over-message-cap` when none takes it.
 */
export async function createUploads(
  drop: Drop | Uint8Array,
  message: Message,
  options: UploadOptions = {},
): Promise<Upload[]> {
  const descriptor = bytesOf(drop);
  const size = sizeOf(message);
  const fit: string[] = [];
  let cap = 0;
  for (const address of await addresses(descriptor, options)) {
    cap = (await caps(descriptor, address)).message;
    if (size <= cap) {
      fit.push(address);
    }
  }
  if (fit.length === 0) {
    throw overMessageCap(size, cap);
  }
  const all = await split(message, fit.length);
  return fit.map((address, i) => new Upload(all[i] as Pieces, address, options));
}

/**
 * Sends a message of any size to every address at once (H38): compact up
 * to that address's C, an upload above it (or always, `mode: "upload"`),
 * nothing over its M (`over-message-cap`). Resolves and rejects as `send`.
 */
export async function sendMessage(
  drop: Drop | Uint8Array,
  message: Message,
  options: SendAnyOptions = {},
): Promise<SendAnyResult> {
  const descriptor = bytesOf(drop);
  const list = await addresses(descriptor, options);
  const size = sizeOf(message);
  const all = await Promise.all(list.map((a) => caps(descriptor, a)));
  const compact = all.map((c) => options.mode !== "upload" && size <= c.compact);
  const up = list.filter((_, i) => !compact[i] && size <= (all[i]?.message ?? 0));
  let m = message;
  if (m instanceof SealStream && compact.includes(true)) {
    m = await m.toEnvelope();
  }
  const envelope = m instanceof SealStream ? undefined : m instanceof Uint8Array ? m : m.envelope;
  const pieces = up.length > 0 ? await split(m, up.length) : [];
  const result = await eachAddress<SendAnyResult>(
    list,
    options.minDrops,
    async (address, i) => {
      if (compact[i] && envelope !== undefined) {
        await postEnvelope(descriptor, envelope, address, options);
        return "compact";
      }
      const p = pieces[up.indexOf(address)];
      if (p === undefined) {
        throw overMessageCap(size, all[i]?.message ?? 0);
      }
      const upload = new Upload(p, address, options);
      try {
        await upload.send();
      } finally {
        upload.close();
      }
      return "upload";
    },
    {
      ...(envelope === undefined
        ? { id: (m as SealStream).id, idText: (m as SealStream).idText }
        : await envelopeIdOf(envelope)),
      mode: "compact",
    },
  );
  result.mode = result.addresses.some((o) => o.mode === "upload") ? "upload" : "compact";
  return result;
}
