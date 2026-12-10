// SPDX-License-Identifier: Apache-2.0 OR MIT
// @starside-io/nightside-drop: a Nightside drop (spec/carriers/http.md) as a
// web-standard request handler over a store. Every rule of the HTTP API
// runs in the drop WebAssembly build: this file reads the request, performs
// the store operations the handler asks for, and writes the response it
// produced. It logs nothing, and never reads the client's address. The
// no-script paths (H17 to H21) run there too: the raw multipart body and
// Content-Type go into the handler like any other body, so this file never
// parses a form. So do uploads and reading by pieces (H23 to H29): this file
// adds 16 random bytes to every request, the generation of an upload it may
// open, and drives the sweep of dead chunks. Receipts and replies (H32 to
// H34) run there too, on by default: the receipt, acknowledged and reply
// entries are ordinary store entries.

import { LayoutReader, LayoutWriter } from "./internal/layout.js";
import { once, type WasmSource, wasmSource } from "./internal/load.js";
import type { DropHandler } from "./wasm/drop/nightside_wasm.js";

export { type MemoryStore, memoryStore } from "./memory-store.js";

/** Outcome of a `put`. */
export type PutOutcome = "created" | "existed";

type MaybePromise<T> = T | Promise<T>;

/**
 * The storage contract of H13. An entry has a key (at most 128 bytes), a
 * value and an expiry, in Unix seconds. `now` is the drop's clock, passed
 * wherever expiry matters; a store with its own expiry may ignore it, as
 * long as an entry is absent from its expiry on.
 */
export interface Store {
  /**
   * Writes the entry atomically (a reader sees all of the value or none). If
   * an unexpired entry has the key, leaves it unchanged and reports
   * `"existed"`: create if absent.
   */
  put(key: Uint8Array, value: Uint8Array, expiry: number, now: number): MaybePromise<PutOutcome>;
  /** The value, or `undefined`. An entry whose expiry is at or before `now` is absent. */
  get(key: Uint8Array, now: number): MaybePromise<Uint8Array | undefined>;
  /**
   * Up to `limit` keys that begin with `prefix` and sort strictly after
   * `start`, in ascending bytewise order, expired entries left out.
   */
  list(
    prefix: Uint8Array,
    start: Uint8Array,
    limit: number,
    now: number,
  ): MaybePromise<Uint8Array[]>;
  /** Removes the entry. Deleting an absent key succeeds. */
  delete(key: Uint8Array): MaybePromise<void>;
  /** Whether storing `bytes` more stays within the quota (H6 step 10). Absent: always. */
  hasRoom?(bytes: number): MaybePromise<boolean>;
  /**
   * Removes the bytes of entries expired at `now`, for a store without its
   * own expiry. `Drop.sweep` calls it after removing dead chunks.
   */
  sweep?(now: number): MaybePromise<unknown>;
}

export interface DropOptions {
  /** The owner's signed descriptor. */
  descriptor: Uint8Array;
  store: Store;
  /** The drop's clock, Unix time in seconds. Default: `Date.now()`. */
  now?: () => number;
  /** `Retry-After` of a 503 `full`, in seconds. Default: the handler's, 3,600. */
  retryAfter?: number;
  /**
   * Offer the no-script paths: the page at `GET {addr}/paste`, and `POST
   * {addr}/paste` and `POST {addr}/file` for an armor block or a
   * `.nightside` file from a plain HTML form (spec/carriers/http.md H17 to
   * H20). Default: off, all three answer 404.
   */
  noScript?: boolean;
  /**
   * With `noScript`: an onion address of the descriptor, sent as
   * `Onion-Location` (with the endpoint path) on the no-script pages of a
   * request that came `via` a clearnet `http` address (spec/carriers/onion.md,
   * O7). Never on CBOR answers.
   */
  onionLocation?: string;
  /**
   * Serve the form bundle (H21) at `{addr}/nightside-form.js` and
   * `{addr}/nightside-form.wasm`. `createDrop` rejects unless the
   * descriptor's `form` is SHA-256 of `script`. Default: off, both 404.
   * `replyWasm` and `discoveryWasm`, each optional, are the modules the
   * script loads on demand, served at `{addr}/nightside-form-reply.wasm`
   * and `{addr}/nightside-form-discovery.wasm` as `wasm` is (decision 78);
   * one not given is 404. They are not checked against the descriptor: the
   * pinned script checks their SHA-256 before it uses them.
   */
  formBundle?: {
    script: Uint8Array;
    wasm: Uint8Array;
    replyWasm?: Uint8Array;
    discoveryWasm?: Uint8Array;
  };
  /**
   * The drop WebAssembly module, for hosts that cannot fetch it next to this
   * file (Cloudflare Workers: import `dist/wasm/drop/nightside_wasm_bg.wasm`
   * and pass the module). Used by the first `createDrop` only.
   */
  wasm?: WebAssembly.Module | BufferSource;
  /**
   * Take uploads (spec/carriers/http.md H23 to H27) when the descriptor's
   * `limits.message` is larger than its `limits.compact`. `false` turns them
   * off whatever the descriptor says: every upload path answers 404. Reading
   * by head and chunk (H28) stays on. Default: true.
   */
  uploads?: boolean;
  /**
   * The most uploads held at once; a new one over it gets 503 `full` (H27).
   * An upload counts until it expires, committed or not. Default: no cap.
   */
  maxOpenUploads?: number;
  /**
   * Offer receipts and replies (spec/carriers/http.md H32 to H34): file a
   * receipt for a message whose header has a 32-byte receipt id, answer
   * `GET {addr}/receipts/{token}`, and take the owner's signed reply at
   * `POST {addr}/replies/{receipt-id}`. `false` files nothing and answers
   * both paths 404, as a drop before 0.4 does. Default: true.
   */
  receipts?: boolean;
  /**
   * Sweep dead chunks (H29) a little on each upload open, at most once an
   * hour per instance and at most `LAZY_SWEEP_OPERATIONS` store operations
   * each time, for a platform with no scheduler. Default: true. A host with
   * a scheduler calls `sweep()` instead, at least once a day.
   */
  lazySweep?: boolean;
}

/** What one `sweep` did. */
export interface SweepResult {
  /** Dead chunk entries deleted. */
  removed: number;
  /** False when the sweep stopped at `maxOperations`; the next call goes on from there. */
  done: boolean;
}

/** A request as a host adapter read it, for `handle`. */
export interface RawRequest {
  method: string;
  /** The request target exactly as received: path and query. */
  target: string;
  /** Every `Authorization` field value, in order. */
  authorization: readonly string[];
  /** Every `Content-Type` field value, in order. */
  contentType: readonly string[];
  /** The `Content-Length`, if the request had one. */
  contentLength?: number | bigint;
  /** The body, read only up to the handler's limit plus one byte. */
  body: ReadableStream<Uint8Array> | AsyncIterable<Uint8Array> | null;
  /** The carrier address the request came through, when the host knows it (H6 step 3). */
  via?: string;
}

/** A response exactly as the handler produced it. */
export interface RawResponse {
  status: number;
  headers: [string, string][];
  /** Empty for none. */
  body: Uint8Array;
  /** The body was not read to its end, so the connection should close. */
  unread: boolean;
}

/** Extra facts about a request that a `Request` cannot carry. */
export interface RequestInfo {
  /** The request target exactly as received, when the host has it. Default: from `request.url`. */
  target?: string;
  /** The carrier address the request came through, when the host knows it. */
  via?: string;
}

/** What `commit` did with an envelope. */
export interface CommitResult {
  /**
   * The status `POST {addr}/messages` gives the same envelope: 2xx when it
   * is committed or already held.
   */
  status: number;
  /** The error code (H4) of the check that failed; absent on success and on a bare 500. */
  code?: string;
}

export interface Drop {
  /** Answers one request. Never rejects: a failure is a 500. */
  fetch(request: Request, info?: RequestInfo): Promise<Response>;
  /** The same, for host adapters that do not build a `Request` (see `serve.js`). */
  handle(request: RawRequest): Promise<RawResponse>;
  /**
   * Commits an envelope that came by another carrier than a request body,
   * such as one the DNS carrier joined from its frames
   * (spec/carriers/dns.md, N4): H6 steps 3 to 11 with the smaller of `cap`
   * and the descriptor's `limits.compact` as the compact cap of step 3,
   * then room and commit through the store, exactly as
   * `POST {addr}/messages` commits. The rate (step 1) is the caller's.
   * Rejects with a `RangeError` when `cap` is not a non-negative safe
   * integer; otherwise never rejects: a failure is a 500.
   */
  commit(envelope: Uint8Array, options: { cap: number }): Promise<CommitResult>;
  /**
   * Removes dead chunks (H29: of uploads that expired uncommitted, or whose
   * message expired or was acknowledged), then calls the store's own
   * `sweep(now)` if it has one. Run it from a scheduled trigger at least
   * once a day. With `maxOperations`, stops after that many store
   * operations; the next call continues where it stopped. Never rejects
   * for a store failure: the sweep ends early and is run again later.
   */
  sweep(options?: { maxOperations?: number }): Promise<SweepResult>;
  /**
   * The WebAssembly instance trapped. Every request now gets 500 and the
   * host should replace the process or isolate.
   */
  readonly broken: boolean;
}

const STEP_DONE = 0;
const STEP_SWEPT = 2;
const STEP_COMMITTED = 3;
/** Store operations of one lazy sweep (see `DropOptions.lazySweep`). */
export const LAZY_SWEEP_OPERATIONS = 256;
const SWEEP_INTERVAL = 3_600;
const OP_PUT = 0;
const OP_GET = 1;
const OP_LIST = 2;
const OP_DELETE = 3;
const OP_HAS_ROOM = 4;
const REPLY_FAILED = 5;

type Glue = typeof import("./wasm/drop/nightside_wasm.js");

let source: WasmSource | undefined;

const wasm = once(async (): Promise<Glue> => {
  const glue = await import("./wasm/drop/nightside_wasm.js");
  const given = source;
  await glue.default({
    module_or_path:
      given !== undefined
        ? Promise.resolve(given)
        : wasmSource(new URL("./wasm/drop/nightside_wasm_bg.wasm", import.meta.url)),
  });
  return glue;
});

/**
 * Set once a call into the instance traps. Every handler shares the one
 * instance's memory, so none is trusted after that.
 */
let trapped = false;

function isTrap(e: unknown): boolean {
  return typeof WebAssembly !== "undefined" && e instanceof WebAssembly.RuntimeError;
}

/**
 * The response when nothing better can be said: 500 with no body (H4 allows
 * it) and the fields every response carries (H15).
 */
function failure(now: number): RawResponse {
  return {
    status: 500,
    headers: [
      ["Date", new Date(now * 1000).toUTCString()],
      ["Cache-Control", "no-store"],
      ["Access-Control-Allow-Origin", "*"],
      ["Access-Control-Expose-Headers", "Date, Retry-After"],
      ["X-Content-Type-Options", "nosniff"],
    ],
    body: new Uint8Array(0),
    unread: false,
  };
}

function iterate(
  body: ReadableStream<Uint8Array> | AsyncIterable<Uint8Array>,
): AsyncIterator<Uint8Array> {
  if (typeof (body as ReadableStream<Uint8Array>).getReader === "function") {
    const reader = (body as ReadableStream<Uint8Array>).getReader();
    return {
      next: () => reader.read() as Promise<IteratorResult<Uint8Array>>,
      return: async () => {
        await reader.cancel().catch(() => {});
        return { done: true, value: undefined };
      },
    };
  }
  return (body as AsyncIterable<Uint8Array>)[Symbol.asyncIterator]();
}

/**
 * Reads at most `limit` bytes. `complete` is false when more remained (the
 * rest is left unread).
 */
async function readBody(
  body: RawRequest["body"],
  limit: number,
): Promise<{ bytes: Uint8Array; complete: boolean }> {
  if (body === null) {
    return { bytes: new Uint8Array(0), complete: true };
  }
  const it = iterate(body);
  const chunks: Uint8Array[] = [];
  let length = 0;
  let complete = false;
  try {
    while (length < limit) {
      const { done, value } = await it.next();
      if (done) {
        complete = true;
        break;
      }
      chunks.push(value);
      length += value.length;
    }
  } finally {
    if (!complete) {
      await it.return?.();
    }
  }
  const bytes = new Uint8Array(Math.min(length, limit));
  let offset = 0;
  for (const chunk of chunks) {
    const part = chunk.subarray(0, bytes.length - offset);
    bytes.set(part, offset);
    offset += part.length;
  }
  return { bytes, complete: complete && length <= limit };
}

function isBytes(value: unknown): value is Uint8Array {
  return value instanceof Uint8Array;
}

/** Performs one store operation and writes its reply. A store failure is a failed reply. */
async function perform(
  store: Store,
  r: LayoutReader,
  handle: number,
  now: number,
): Promise<Uint8Array> {
  const w = new LayoutWriter();
  w.u32(handle);
  try {
    const op = r.u32();
    if (op === OP_PUT) {
      const key = r.bytes().slice();
      const value = r.bytes().slice();
      const expiry = r.u64();
      r.finish();
      const outcome = await store.put(key, value, expiry, now);
      if (outcome !== "created" && outcome !== "existed") {
        throw new Error("put returned neither created nor existed");
      }
      w.u32(OP_PUT);
      w.u32(outcome === "existed" ? 1 : 0);
    } else if (op === OP_GET) {
      const key = r.bytes().slice();
      r.finish();
      const value = await store.get(key, now);
      if (value !== undefined && value !== null && !isBytes(value)) {
        throw new Error("get returned something other than bytes");
      }
      w.u32(OP_GET);
      w.optBytes(value ?? undefined);
    } else if (op === OP_LIST) {
      const prefix = r.bytes().slice();
      const start = r.bytes().slice();
      const limit = r.u32();
      r.finish();
      const keys = await store.list(prefix, start, limit, now);
      if (!Array.isArray(keys) || !keys.every(isBytes) || keys.length > limit) {
        throw new Error("list returned something other than at most limit keys");
      }
      w.u32(OP_LIST);
      w.u32(keys.length);
      for (const key of keys) {
        w.bytes(key);
      }
    } else if (op === OP_DELETE) {
      const key = r.bytes().slice();
      r.finish();
      await store.delete(key);
      w.u32(OP_DELETE);
    } else if (op === OP_HAS_ROOM) {
      const bytes = r.u64();
      r.finish();
      const room = store.hasRoom === undefined ? true : await store.hasRoom(bytes);
      if (typeof room !== "boolean") {
        throw new Error("hasRoom returned something other than a boolean");
      }
      w.u32(OP_HAS_ROOM);
      w.u32(room ? 1 : 0);
    } else {
      throw new Error("unknown store operation");
    }
    return w.finish();
  } catch {
    // Nothing about the failure reaches the client or a log: the handler
    // answers 500 with no body.
    const failed = new LayoutWriter();
    failed.u32(handle);
    failed.u32(REPLY_FAILED);
    return failed.finish();
  }
}

function readDone(r: LayoutReader, unread: boolean): RawResponse {
  const status = r.u32();
  const count = r.u32();
  const headers: [string, string][] = [];
  for (let i = 0; i < count; i++) {
    headers.push([r.text(), r.text()]);
  }
  const body = r.bytes().slice();
  r.finish();
  return { status, headers, body, unread };
}

function contentLengthOf(value: string | null): bigint | undefined {
  return value !== null && /^[0-9]+$/.test(value) ? BigInt(value) : undefined;
}

/** The request target of a `Request`: everything from the path on, as serialized. */
function targetOf(url: string): string {
  const scheme = url.indexOf("//");
  const path = url.indexOf("/", scheme + 2);
  return path === -1 ? "/" : url.slice(path).replace(/#.*$/, "");
}

/**
 * Creates a drop for the owner's signed descriptor over `store`. Rejects if
 * a drop must not start with the descriptor (H5, H11): a signature that
 * does not verify, a profile a 0.1 drop does not take, a bad address.
 */
export async function createDrop(options: DropOptions): Promise<Drop> {
  if (options.wasm !== undefined && source === undefined) {
    source = options.wasm;
  }
  const glue = await wasm();
  if (trapped) {
    throw new Error("the drop WebAssembly instance trapped earlier; start a new process");
  }
  if (options.onionLocation !== undefined && options.noScript !== true) {
    throw new Error("onionLocation needs noScript");
  }
  const cap = options.maxOpenUploads;
  if (cap !== undefined && !(Number.isInteger(cap) && cap >= 0 && cap <= 0xffff_ffff)) {
    throw new RangeError("maxOpenUploads is a whole number from 0 to 4294967295");
  }
  const handler: DropHandler = new glue.DropHandler(
    new Uint8Array(options.descriptor),
    options.retryAfter,
  );
  try {
    const bundle = options.formBundle;
    handler.configure(
      options.noScript === true,
      options.onionLocation,
      bundle === undefined ? undefined : new Uint8Array(bundle.script),
      bundle === undefined ? undefined : new Uint8Array(bundle.wasm),
    );
    if (bundle?.replyWasm !== undefined || bundle?.discoveryWasm !== undefined) {
      handler.configure_form_modules(
        bundle.replyWasm === undefined ? undefined : new Uint8Array(bundle.replyWasm),
        bundle.discoveryWasm === undefined ? undefined : new Uint8Array(bundle.discoveryWasm),
      );
    }
    handler.configure_uploads(options.uploads !== false, options.maxOpenUploads);
    handler.configure_receipts(options.receipts !== false);
  } catch (e) {
    handler.free();
    throw e;
  }
  const { store } = options;
  const clock = options.now ?? (() => Date.now() / 1000);
  const lazy = options.lazySweep !== false;
  /** Where the last sweep that stopped early was (a chunk key), and when one last ran. */
  let resumeAfter: Uint8Array = new Uint8Array(0);
  let lastSweep = Number.NEGATIVE_INFINITY;
  let sweeping: Promise<SweepResult> | undefined;

  async function runSweep(max: number): Promise<SweepResult> {
    const now = Math.max(0, Math.floor(clock()));
    let waiting: number | undefined;
    let removed = 0;
    let operations = 0;
    try {
      let step = handler.sweep(resumeAfter);
      for (;;) {
        const r = new LayoutReader(step);
        if (r.u32() === STEP_SWEPT) {
          resumeAfter = new Uint8Array(0);
          break;
        }
        waiting = r.u32();
        if (operations >= max) {
          resumeAfter = handler.sweep_position(waiting) ?? new Uint8Array(0);
          return { removed, done: false };
        }
        // Every delete of a sweep removes one dead chunk entry.
        const kind = new LayoutReader(step);
        kind.u32();
        kind.u32();
        const deletes = kind.u32() === OP_DELETE;
        const reply = await perform(store, r, waiting, now);
        operations++;
        if (deletes) {
          removed++;
        }
        if (trapped) {
          return { removed, done: false };
        }
        waiting = undefined;
        step = handler.resume(reply);
      }
    } catch (e) {
      if (isTrap(e)) {
        trapped = true;
      }
      return { removed, done: false };
    } finally {
      if (waiting !== undefined && !trapped) {
        try {
          handler.abort(waiting);
        } catch (e) {
          if (isTrap(e)) {
            trapped = true;
          }
        }
      }
    }
    lastSweep = now;
    try {
      await store.sweep?.(now);
    } catch {
      // Run again at the next sweep.
    }
    return { removed, done: true };
  }

  /** One sweep at a time per drop. */
  function sweep(max: number): Promise<SweepResult> {
    sweeping ??= runSweep(max).finally(() => {
      sweeping = undefined;
    });
    return sweeping;
  }

  /** On an upload open, a bounded sweep at most once an hour (`lazySweep`). */
  async function lazySweep(request: RawRequest, now: number): Promise<void> {
    if (
      !lazy ||
      trapped ||
      request.method !== "POST" ||
      !/\/uploads$/.test(request.target) ||
      now - lastSweep < SWEEP_INTERVAL ||
      sweeping !== undefined
    ) {
      return;
    }
    lastSweep = now;
    await sweep(LAZY_SWEEP_OPERATIONS);
  }

  async function handle(request: RawRequest): Promise<RawResponse> {
    const now = Math.max(0, Math.floor(clock()));
    if (trapped) {
      return failure(now);
    }
    await lazySweep(request, now);
    let waiting: number | undefined;
    try {
      const limit = handler.body_limit(request.method, request.target, request.via);
      const declared =
        request.contentLength === undefined ? undefined : BigInt(request.contentLength);
      let body: Uint8Array = new Uint8Array(0);
      let unread = false;
      if (declared !== undefined && declared > BigInt(limit)) {
        // 413 without reading the body (H6 step 3).
        unread = request.body !== null;
      } else {
        const read = await readBody(request.body, limit + 1);
        body = read.bytes;
        unread = !read.complete;
      }
      const w = new LayoutWriter();
      w.text(request.method);
      w.text(request.target);
      w.texts(request.authorization);
      w.texts(request.contentType);
      if (declared === undefined) {
        w.optBytes(undefined);
      } else {
        const length = new LayoutWriter();
        length.u64(declared);
        w.bytes(length.finish());
      }
      w.bytes(body);
      w.optText(request.via);
      w.u64(now);
      // The generation of an upload this request may open (H29).
      const random = new Uint8Array(16);
      crypto.getRandomValues(random);
      w.bytes(random);
      let step = handler.start(w.finish());
      for (;;) {
        const r = new LayoutReader(step);
        if (r.u32() === STEP_DONE) {
          return readDone(r, unread);
        }
        waiting = r.u32();
        const reply = await perform(store, r, waiting, now);
        if (trapped) {
          return failure(now);
        }
        // resume takes the request out of the table first, whatever happens.
        waiting = undefined;
        step = handler.resume(reply);
      }
    } catch (e) {
      if (isTrap(e)) {
        trapped = true;
      }
      return { ...failure(now), unread: true };
    } finally {
      if (waiting !== undefined && !trapped) {
        try {
          handler.abort(waiting);
        } catch (e) {
          if (isTrap(e)) {
            trapped = true;
          }
        }
      }
    }
  }

  async function commit(envelope: Uint8Array, { cap }: { cap: number }): Promise<CommitResult> {
    if (!(Number.isSafeInteger(cap) && cap >= 0)) {
      throw new RangeError("cap");
    }
    const now = Math.max(0, Math.floor(clock()));
    let waiting: number | undefined;
    try {
      if (trapped) {
        return { status: 500 };
      }
      let step = handler.commit(now, cap, envelope);
      for (;;) {
        const r = new LayoutReader(step);
        if (r.u32() === STEP_COMMITTED) {
          const status = r.u32();
          const code = r.text();
          r.finish();
          return code === "" ? { status } : { status, code };
        }
        waiting = r.u32();
        const reply = await perform(store, r, waiting, now);
        if (trapped) {
          return { status: 500 };
        }
        waiting = undefined;
        step = handler.resume(reply);
      }
    } catch (e) {
      if (isTrap(e)) {
        trapped = true;
      }
      return { status: 500 };
    } finally {
      if (waiting !== undefined && !trapped) {
        try {
          handler.abort(waiting);
        } catch (e) {
          if (isTrap(e)) {
            trapped = true;
          }
        }
      }
    }
  }

  return {
    handle,
    commit,
    sweep(sweepOptions: { maxOperations?: number } = {}): Promise<SweepResult> {
      if (trapped) {
        return Promise.resolve({ removed: 0, done: false });
      }
      return sweep(sweepOptions.maxOperations ?? Number.POSITIVE_INFINITY);
    },
    async fetch(request: Request, info: RequestInfo = {}): Promise<Response> {
      const authorization = request.headers.get("authorization");
      const contentType = request.headers.get("content-type");
      const contentLength = contentLengthOf(request.headers.get("content-length"));
      const raw: RawRequest = {
        method: request.method,
        target: info.target ?? targetOf(request.url),
        authorization: authorization === null ? [] : [authorization],
        contentType: contentType === null ? [] : [contentType],
        body: request.body,
      };
      if (contentLength !== undefined) {
        raw.contentLength = contentLength;
      }
      if (info.via !== undefined) {
        raw.via = info.via;
      }
      const out = await handle(raw);
      return new Response(out.body.length === 0 ? null : (out.body as Uint8Array<ArrayBuffer>), {
        status: out.status,
        headers: out.headers,
      });
    },
    get broken() {
      return trapped;
    },
  };
}
