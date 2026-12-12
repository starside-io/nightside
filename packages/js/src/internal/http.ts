// SPDX-License-Identifier: Apache-2.0 OR MIT
// Moving the bytes of the HTTP carrier: one fetch per call, and the result
// layout of crates/nightside-wasm. Which request to send, what a response
// means and every check stay in WebAssembly; this file only moves bytes.

import { LayoutReader } from "./layout.js";

/** Options of every call that reaches a drop. */
export interface CallOptions {
  /** The fetch to use. Default: `globalThis.fetch`. */
  fetch?: typeof fetch;
  /** Aborts the request. */
  signal?: AbortSignal;
  /** Gives up on each request after this many ms, as a network failure. Default: none. */
  timeout?: number;
}

/**
 * The drop answered with a status that is not the call's success. `status`
 * is the HTTP status; `code` the error code name of the body (H4), when it
 * is an `error`; `date` the drop's `Date` field, when the response exposes
 * it.
 */
export class CarrierError extends Error {
  readonly status: number;
  readonly code: string | undefined;
  readonly date: string | undefined;
  /** The drop's `Retry-After` field, when the response exposes it (429 and 503). */
  readonly retryAfter: string | undefined;

  constructor(message: string, status: number, code?: string, date?: string, retryAfter?: string) {
    super(message);
    this.name = "CarrierError";
    this.status = status;
    this.code = code;
    this.date = date;
    this.retryAfter = retryAfter;
  }
}

/** A request built in WebAssembly. */
export interface Outgoing {
  method: string;
  url: string;
  headers: [string, string][];
  body?: Uint8Array;
}

/** A response: its status, body, `Date` and `Retry-After`. */
export interface Incoming {
  status: number;
  body: Uint8Array;
  date: string | undefined;
  retryAfter?: string | undefined;
}

/** Reads the request layout: method, URL, header fields. */
export function readRequest(r: LayoutReader): Outgoing {
  const method = r.text();
  const url = r.text();
  const count = r.u32();
  const headers: [string, string][] = [];
  for (let i = 0; i < count; i++) {
    headers.push([r.text(), r.text()]);
  }
  return { method, url, headers };
}

/** Reads at most `limit` bytes of a body and cancels the rest. */
async function readAtMost(response: Response, limit: number): Promise<Uint8Array> {
  if (response.body === null) {
    return new Uint8Array(0);
  }
  const reader = response.body.getReader();
  const chunks: Uint8Array[] = [];
  let length = 0;
  try {
    while (length < limit) {
      const { done, value } = await reader.read();
      if (done) {
        break;
      }
      chunks.push(value);
      length += value.length;
    }
  } finally {
    await reader.cancel().catch(() => {});
  }
  const out = new Uint8Array(Math.min(length, limit));
  let offset = 0;
  for (const chunk of chunks) {
    const part = chunk.subarray(0, out.length - offset);
    out.set(part, offset);
    offset += part.length;
  }
  return out;
}

/**
 * Sends one request: no redirects, no credentials, no cache, no referrer.
 * Reads the whole body, or at most `limit` bytes when given.
 */
export async function exchange(
  request: Outgoing,
  options: CallOptions,
  limit?: number,
): Promise<Incoming> {
  const fetchImpl = options.fetch ?? globalThis.fetch;
  const init: RequestInit = {
    method: request.method,
    headers: request.headers,
    redirect: "error",
    credentials: "omit",
    cache: "no-store",
    referrerPolicy: "no-referrer",
  };
  if (request.body !== undefined) {
    init.body = request.body as Uint8Array<ArrayBuffer>;
  }
  const { signal, timeout } = options;
  if (timeout !== undefined) {
    const late = AbortSignal.timeout(timeout);
    init.signal = signal === undefined ? late : AbortSignal.any([signal, late]);
  } else if (signal !== undefined) {
    init.signal = signal;
  }
  let response: Response;
  try {
    response = await fetchImpl(request.url, init);
  } catch (e) {
    if (options.signal?.aborted) {
      throw e;
    }
    throw new Error("the drop could not be reached, or it answered with a redirect", { cause: e });
  }
  const body =
    limit === undefined
      ? new Uint8Array(await response.arrayBuffer())
      : await readAtMost(response, limit);
  return {
    status: response.status,
    body,
    date: response.headers.get("date") ?? undefined,
    retryAfter: response.headers.get("retry-after") ?? undefined,
  };
}

/**
 * Reads a result layout. On the call's success, returns the reader at its
 * payload; otherwise throws a CarrierError. A 401 on an owner call is
 * almost always clock skew, so its message says so.
 */
export function checkResult(out: Uint8Array, response: Incoming, call: string): LayoutReader {
  const r = new LayoutReader(out);
  if (r.u32() === 0) {
    return r;
  }
  const code = r.optText();
  r.finish();
  let message = `${call}: the drop answered ${response.status}${code === undefined ? "" : ` ${code}`}`;
  if (response.status === 401) {
    message +=
      "; owner authentication failed. Check this device's clock: a drop refuses a signed request whose time is minutes away from its own";
    if (response.date !== undefined) {
      message += ` (its Date is ${response.date})`;
    }
  }
  throw new CarrierError(message, response.status, code, response.date, response.retryAfter);
}
