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
import { type SendOptions, type SendResult, send, sendAddress } from "./sender.js";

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

export interface UploadOptions extends UploadCallOptions, Pick<SendOptions, "address" | "to"> {}

export interface SendAnyOptions extends UploadOptions {
  /**
   * `"auto"` (default): compact (`POST {addr}/messages`) when the compact
   * envelope is at most the compact cap C, an upload above it (H23).
   * `"upload"`: an upload whatever the size, for example to resume over a
   * bad connection.
   */
  mode?: "auto" | "upload";
}

export interface SendAnyResult extends SendResult {
  /** How the message went. */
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
  #done: SendResult | undefined;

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
  async send(options: UploadCallOptions = {}): Promise<SendResult> {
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
        if (missing.has(key(chunk.part, chunk.index))) {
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

async function pieces(message: Message): Promise<Pieces> {
  if (message instanceof SealStream) {
    return streamPieces(message);
  }
  return envelopePieces(message instanceof Uint8Array ? message : message.envelope);
}

/** The address and the caps C and M for this descriptor and options (H23). */
async function target(
  descriptor: Uint8Array,
  options: Pick<SendOptions, "address" | "to">,
): Promise<{ address: string; compact: number; message: number }> {
  const glue = await senderWasm();
  const r = new LayoutReader(
    glue.upload_target(descriptor, sendAddress(glue.describe, descriptor, options)),
  );
  const address = r.text();
  const compact = r.u64();
  const message = r.u64();
  r.finish();
  return { address, compact, message };
}

function overMessageCap(size: number, cap: number): NightsideError {
  return new NightsideError(
    `the message is ${size} bytes, over the drop's message cap of ${cap} bytes; nothing sent`,
    "over-message-cap",
  );
}

/**
 * Prepares an upload of a message: a `SealStream` from `sealStream`, or a
 * compact envelope (`seal`'s result, or its bytes). The descriptor is
 * verified again and the address picked as `send` picks it (an onion `to`
 * uses an onion address only, spec/carriers/onion.md O4). A message over
 * the drop's message cap M is refused before anything is sent. Nothing is
 * sent until `send()`.
 */
export async function createUpload(
  drop: Drop | Uint8Array,
  message: Message,
  options: UploadOptions = {},
): Promise<Upload> {
  const descriptor = drop instanceof Uint8Array ? drop : drop.bytes;
  const { address, message: cap } = await target(descriptor, options);
  const p = await pieces(message);
  if (p.size > cap) {
    throw overMessageCap(p.size, cap);
  }
  return new Upload(p, address, options);
}

/**
 * Sends a message of any size the drop takes (H23): compactly when its
 * compact envelope is at most the compact cap C, as an upload above it (or
 * always, with `mode: "upload"`). An upload retries and resumes within the
 * call; for a resume that outlives one call, use `createUpload`. A message
 * over the message cap M is refused before anything is sent.
 */
export async function sendMessage(
  drop: Drop | Uint8Array,
  message: Message,
  options: SendAnyOptions = {},
): Promise<SendAnyResult> {
  const descriptor = drop instanceof Uint8Array ? drop : drop.bytes;
  const caps = await target(descriptor, options);
  const size =
    message instanceof SealStream
      ? message.size
      : message instanceof Uint8Array
        ? message.length
        : message.envelope.length;
  if (size > caps.message) {
    throw overMessageCap(size, caps.message);
  }
  if (options.mode !== "upload" && size <= caps.compact) {
    const envelope = message instanceof SealStream ? await message.toEnvelope() : message;
    return { ...(await send(descriptor, envelope, options)), mode: "compact" };
  }
  const upload = new Upload(await pieces(message), caps.address, options);
  try {
    return { ...(await upload.send()), mode: "upload" };
  } finally {
    upload.close();
  }
}
