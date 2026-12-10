// SPDX-License-Identifier: Apache-2.0 OR MIT
// Sealing by streaming (spec/sealing.md S7, "Streaming"; spec/carriers/http.md
// H30) through the sender WebAssembly build: the sealer lives in the module
// under a handle, and one chunk crosses the boundary per call. This file
// only reads the parts and moves bytes; every check and all cryptography
// run in WebAssembly.

import type { Drop } from "./drop.js";
import { NightsideError } from "./errors.js";
import { LayoutReader, LayoutWriter } from "./layout.js";
import { entropy } from "./load.js";
import { phraseBytes, type ReceiptPhrase } from "./phrase.js";
import { receiptFor } from "./receipt.js";
import { senderWasm } from "./sender-wasm.js";

/**
 * A part read as a stream: its exact size in bytes, known before any byte
 * is read, and its bytes. A source that ends early or goes on past `size`
 * fails the seal with `part-size`.
 */
export interface SizedStream {
  /** The manifest `name`, optional (files only). */
  name?: string;
  /** The exact number of bytes `stream` yields: a non-negative safe integer. */
  size: number;
  /** The bytes, in order, in pieces of any length. */
  stream: ReadableStream<Uint8Array> | AsyncIterable<Uint8Array>;
}

/** A file given as bytes, as `seal` takes it. */
export interface StreamSealFile {
  /** The manifest `name`, optional. */
  name?: string;
  bytes: Uint8Array;
}

export interface StreamSealOptions {
  /**
   * Part 1, kind `text`, and the manifest body: a string (sealed as UTF-8),
   * bytes, a `Blob`, or a sized stream. Checked as UTF-8 as it is sealed.
   */
  message?: string | Uint8Array | Blob | SizedStream;
  /**
   * Each file is the next part, kind `file`, named after `File.name` or
   * `name`. A `Blob` (a `File`) is read by slices of one chunk.
   */
  files?: ReadonlyArray<Blob | StreamSealFile | SizedStream>;
  /** Message type. Required unless the descriptor accepts exactly one. */
  type?: string;
  /** Profile name. Required unless the descriptor offers exactly one. */
  profile?: string;
  /** Suite name. Default: the descriptor's first. */
  suite?: string;
  /** Sender details, the manifest `from`. Empty or whitespace only means none. */
  from?: string;
  /** The owner fingerprint you expect. If it differs, nothing is sealed. */
  fingerprint?: string;
  /**
   * Seal with a receipt, as `seal`'s `receipt` option: on by default for
   * `tip` and `contact`, `false` to turn it off, `true` to ask for one on
   * another profile that takes replies. The phrase is `SealStream.receipt`.
   */
  receipt?: boolean;
}

/** One sealed chunk of part 1 to N: the body of `PUT {addr}/uploads/{id}/{part}/{index}`. */
export interface SealedChunk {
  /** The part, from 1. */
  readonly part: number;
  /** The chunk index within the part, from 0. */
  readonly index: number;
  /** The bare sealed chunk: ciphertext and tag. Holds no plaintext. */
  readonly bytes: Uint8Array;
}

/** Reads a part's bytes in exact amounts. */
interface Reader {
  /** Exactly `n` more bytes, or a `part-size` error. */
  read(n: number): Promise<Uint8Array>;
  /** Fails with `part-size` if the source holds more than its size. */
  end(): Promise<void>;
  /** Stops reading and releases the source. */
  cancel(): void;
}

const encoder = new TextEncoder();

const tooShort = (part: number, size: number) =>
  new NightsideError(
    `part ${part} ended before its ${size} bytes; nothing sealed may be sent`,
    "part-size",
  );

/** Checks a size given by the caller. */
export function safeSize(size: number, what: string): number {
  if (!Number.isSafeInteger(size) || size < 0) {
    throw new RangeError(
      `${what} must be a non-negative integer up to Number.MAX_SAFE_INTEGER (2^53 - 1), not ${size}`,
    );
  }
  return size;
}

/** A layout u64 that must be a safe integer. */
export function safeU64(r: LayoutReader, what: string): number {
  return safeSize(r.u64(), what);
}

function blobReader(blob: Blob, part: number): Reader {
  let offset = 0;
  return {
    async read(n) {
      const bytes = new Uint8Array(await blob.slice(offset, offset + n).arrayBuffer());
      if (bytes.length !== n) {
        bytes.fill(0);
        throw tooShort(part, blob.size);
      }
      offset += n;
      return bytes;
    },
    async end() {},
    cancel() {},
  };
}

function bytesReader(bytes: Uint8Array): Reader {
  let offset = 0;
  return {
    async read(n) {
      // A copy, which the sealer wipes after use; the caller keeps its own.
      const out = bytes.slice(offset, offset + n);
      offset += n;
      return out;
    },
    async end() {},
    cancel() {},
  };
}

function streamReader(source: SizedStream, part: number): Reader {
  const { stream, size } = source;
  let pull: () => Promise<IteratorResult<Uint8Array>>;
  let release: () => void;
  if (typeof (stream as ReadableStream<Uint8Array>).getReader === "function") {
    const reader = (stream as ReadableStream<Uint8Array>).getReader();
    pull = () => reader.read() as Promise<IteratorResult<Uint8Array>>;
    release = () => {
      reader.cancel().catch(() => {});
    };
  } else {
    const it = (stream as AsyncIterable<Uint8Array>)[Symbol.asyncIterator]();
    pull = () => it.next();
    release = () => {
      it.return?.().catch(() => {});
    };
  }
  let rest: Uint8Array = new Uint8Array(0);
  return {
    async read(n) {
      const out = new Uint8Array(n);
      let have = 0;
      while (have < n) {
        if (rest.length === 0) {
          const { done, value } = await pull();
          if (done) {
            out.fill(0);
            throw tooShort(part, size);
          }
          rest = value;
          continue;
        }
        const take = Math.min(rest.length, n - have);
        out.set(rest.subarray(0, take), have);
        have += take;
        rest = rest.subarray(take);
      }
      return out;
    },
    async end() {
      for (;;) {
        if (rest.length > 0) {
          release();
          throw new NightsideError(
            `part ${part} is longer than its size of ${size} bytes; nothing sealed may be sent`,
            "part-size",
          );
        }
        const { done, value } = await pull();
        if (done) {
          return;
        }
        rest = value;
      }
    },
    cancel: () => release(),
  };
}

function isBlob(x: unknown): x is Blob {
  return typeof Blob !== "undefined" && x instanceof Blob;
}

type Part = Blob | Uint8Array | SizedStream;

function partSize(p: Part): number {
  return p instanceof Uint8Array ? p.length : p.size;
}

function partReader(p: Part, part: number): Reader {
  if (p instanceof Uint8Array) {
    return bytesReader(p);
  }
  if (isBlob(p)) {
    return blobReader(p, part);
  }
  return streamReader(p, part);
}

/**
 * A message being sealed by streaming. The header and envelope id exist
 * before any part is read; each `next()` reads one chunk's share of a part,
 * seals it in WebAssembly and returns the sealed chunk; `finish()` seals the
 * manifest last and returns part 0. Memory is one chunk of plaintext at a
 * time, whatever the part sizes. Call `close()` to free the sealer early;
 * `finish()` frees it too.
 */
export class SealStream {
  /** The envelope id, 32 bytes. */
  readonly id: Uint8Array;
  /** The envelope id as 52 characters of lowercase base32. */
  readonly idText: string;
  /** The header bytes: the body of `POST {addr}/uploads` (H24). */
  readonly header: Uint8Array;
  /** The exact length of the message's compact envelope, known before any part is read. */
  readonly size: number;
  /** How many sealed chunks parts 1 to N have: the calls of `next()` that return one. */
  readonly chunkCount: number;
  /**
   * The receipt phrase, when the message carries a receipt: show its
   * `words()` once after the drop accepts the message, then `wipe()` it.
   * It prints as `[receipt phrase]` in logs and JSON; never store it.
   */
  readonly receipt: ReceiptPhrase | undefined;
  readonly #handle: number;
  readonly #parts: Part[];
  #readers: (Reader | undefined)[];
  #current = 0;
  #busy = false;
  #state: "sealing" | "sealed" | "finished" | "closed" = "sealing";
  #failure: unknown;
  #part0: Uint8Array | undefined;

  /** @internal Use `sealStream`. */
  constructor(out: Uint8Array, parts: Part[], receipt?: ReceiptPhrase) {
    this.receipt = receipt;
    const r = new LayoutReader(out);
    this.#handle = r.u32();
    this.id = r.raw(32).slice();
    this.idText = new TextDecoder().decode(r.raw(52));
    this.header = r.bytes().slice();
    this.size = safeU64(r, "the compact envelope length");
    this.chunkCount = safeU64(r, "the chunk count");
    r.finish();
    this.#parts = parts;
    this.#readers = parts.map(() => undefined);
  }

  /** The handle of the sealer in WebAssembly, for tests. */
  get handle(): number {
    return this.#handle;
  }

  /**
   * Seals the next chunk of parts 1 to N, reading exactly its share of the
   * part; resolves to `undefined` once every chunk is sealed (then call
   * `finish()`). Calls must not overlap. After a failure every later call
   * rejects with the same error, and nothing sealed may be sent.
   */
  async next(): Promise<SealedChunk | undefined> {
    if (this.#failure !== undefined) {
      throw this.#failure;
    }
    if (this.#state !== "sealing") {
      if (this.#state === "sealed") {
        return undefined;
      }
      throw new NightsideError(`the seal stream is ${this.#state}`, "handle-invalid");
    }
    if (this.#busy) {
      throw new Error("SealStream.next() was called again before the last call settled");
    }
    this.#busy = true;
    try {
      const glue = await senderWasm();
      const r = new LayoutReader(glue.stream_next(this.#handle));
      if (r.u32() === 0) {
        r.finish();
        await this.#endPart(this.#parts.length);
        this.#state = "sealed";
        return undefined;
      }
      const part = r.u64();
      const index = r.u64();
      const length = r.u32();
      r.u32();
      r.finish();
      await this.#endPart(part - 1);
      let reader = this.#readers[part - 1];
      if (reader === undefined) {
        reader = partReader(this.#parts[part - 1] as Part, part);
        this.#readers[part - 1] = reader;
      }
      const data = await reader.read(length);
      try {
        return { part, index, bytes: glue.stream_chunk(this.#handle, data) };
      } finally {
        data.fill(0);
      }
    } catch (e) {
      this.#fail(e);
      throw e;
    } finally {
      this.#busy = false;
    }
  }

  /** Checks that every part before `upTo` (0-based) ended at its size. */
  async #endPart(upTo: number): Promise<void> {
    while (this.#current < upTo) {
      const reader = this.#readers[this.#current];
      this.#readers[this.#current] = undefined;
      this.#current++;
      await reader?.end();
    }
  }

  /**
   * Seals part 0, the manifest, once `next()` has returned `undefined`, and
   * frees the sealer. Returns part 0 as `part-chunks`: the body of `POST
   * {addr}/uploads/{id}/commit` (H26). A second call returns the same bytes.
   */
  async finish(): Promise<Uint8Array> {
    if (this.#failure !== undefined) {
      throw this.#failure;
    }
    if (this.#part0 !== undefined) {
      return this.#part0;
    }
    if (this.#state !== "sealed") {
      throw new NightsideError(
        this.#state === "closed"
          ? "the seal stream is closed"
          : "every chunk must be sealed with next() before finish()",
        this.#state === "closed" ? "handle-invalid" : "part-size",
      );
    }
    const glue = await senderWasm();
    try {
      this.#part0 = glue.stream_finish(this.#handle);
    } catch (e) {
      this.#fail(e);
      throw e;
    }
    this.#state = "finished";
    return this.#part0;
  }

  /** Every sealed chunk, then nothing: `for await (const c of stream)`. */
  async *[Symbol.asyncIterator](): AsyncGenerator<SealedChunk, void, undefined> {
    for (;;) {
      const chunk = await this.next();
      if (chunk === undefined) {
        return;
      }
      yield chunk;
    }
  }

  /**
   * Seals everything and returns the compact envelope, the bytes `seal`
   * returns for the same message: for a message that fits in memory, such
   * as one at most the compact cap. Holds every sealed chunk at once.
   */
  async toEnvelope(): Promise<Uint8Array> {
    const parts: SealedChunk[][] = this.#parts.map(() => []);
    for await (const chunk of this) {
      (parts[chunk.part - 1] as SealedChunk[]).push(chunk);
    }
    const part0 = await this.finish();
    const w = new LayoutWriter();
    w.u32(parts.length);
    for (const chunks of parts) {
      w.u32(chunks.length);
      for (const c of chunks) {
        w.bytes(c.bytes);
      }
    }
    const glue = await senderWasm();
    return glue.compact_envelope(this.header, part0, w.finish());
  }

  /** Frees the sealer and its keys, and releases the sources. Safe to call more than once. */
  close(): void {
    if (this.#state === "sealing" || this.#state === "sealed") {
      this.#state = "closed";
    }
    this.#release();
  }

  #fail(e: unknown): void {
    this.#failure = e;
    this.#release();
  }

  #release(): void {
    for (const reader of this.#readers) {
      reader?.cancel();
    }
    this.#readers = this.#readers.map(() => undefined);
    // Idempotent in the module; the glue is loaded, since a handle exists.
    senderWasm()
      .then((glue) => glue.free_handle(this.#handle))
      .catch(() => {});
  }
}

/**
 * Starts sealing a message by streaming (spec/sealing.md S7, "Streaming"):
 * verifies the descriptor, applies the rules of `seal`, and builds the
 * header and envelope id from the part sizes alone. Nothing is read yet.
 * Parts may be strings, bytes, `Blob`s (a `File` is one) or sized streams.
 */
export async function sealStream(
  drop: Drop | Uint8Array,
  options: StreamSealOptions,
): Promise<SealStream> {
  const descriptor = drop instanceof Uint8Array ? drop : drop.bytes;
  const glue = await senderWasm();
  const receipt = receiptFor(glue, descriptor, options);
  const parts: Part[] = [];
  const w = new LayoutWriter();
  w.optText(options.fingerprint);
  w.optText(options.type);
  w.optText(options.profile);
  w.optText(options.suite);
  const { from, message } = options;
  w.optText(from === undefined || from.trim() === "" ? undefined : from);
  if (message === undefined) {
    w.u32(0);
    w.u64(0);
  } else {
    const p: Part = typeof message === "string" ? encoder.encode(message) : message;
    parts.push(p);
    w.u32(1);
    w.u64(safeSize(partSize(p), "the message size"));
  }
  const files = options.files ?? [];
  w.u32(files.length);
  for (const file of files) {
    let p: Part;
    let name: string | undefined;
    if (isBlob(file)) {
      p = file;
      name = typeof File !== "undefined" && file instanceof File ? file.name : undefined;
    } else if ("bytes" in file) {
      p = file.bytes;
      name = file.name;
    } else {
      p = file;
      name = file.name;
    }
    parts.push(p);
    w.optText(name);
    w.u64(safeSize(partSize(p), "a file size"));
  }
  const phrase = receipt === undefined ? undefined : phraseBytes(receipt);
  w.optBytes(phrase);
  const request = w.finish();
  phrase?.fill(0);
  const random = entropy();
  try {
    return new SealStream(glue.stream_seal(descriptor, request, random), parts, receipt);
  } catch (e) {
    receipt?.wipe();
    throw e;
  } finally {
    random.fill(0);
    request.fill(0);
  }
}
