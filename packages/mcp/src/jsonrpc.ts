// SPDX-License-Identifier: Apache-2.0 OR MIT
// JSON-RPC 2.0 over stdio, as MCP frames it (spec/plugins.md P6): one
// object per line of UTF-8, no embedded newline. Requests are read from
// lines; answers are written as one line each.

/** A request id: a string or an integer, never null. */
export type Id = string | number;

export interface Response {
  jsonrpc: "2.0";
  id: Id | null;
  result?: unknown;
  error?: { code: number; message: string; data?: unknown };
}

/** The JSON-RPC and MCP error codes the server answers with. */
export const CODES = {
  parse: -32700,
  invalidRequest: -32600,
  methodNotFound: -32601,
  invalidParams: -32602,
  unsupportedVersion: -32022,
} as const;

export const ok = (id: Id, result: unknown): Response => ({ jsonrpc: "2.0", id, result });

export function fail(id: Id | null, code: number, message: string, data?: unknown): Response {
  const error: Response["error"] = { code, message };
  if (data !== undefined) {
    error.data = data;
  }
  return { jsonrpc: "2.0", id, error };
}

/** Whether `id` is a valid request id. */
export const isId = (id: unknown): id is Id =>
  typeof id === "string" || (typeof id === "number" && Number.isSafeInteger(id));

/** One line of output: JSON never holds a raw newline, so the line is whole. */
export const line = (response: Response) => `${JSON.stringify(response)}\n`;

/** The longest line read. A longer one is answered as an invalid request and skipped. */
export const MAX_LINE = 4 << 20;

/**
 * Splits bytes into lines on LF (a CR before it is dropped). Each line is
 * given whole, decoded as UTF-8, or `undefined` for a line that is not
 * UTF-8 or is longer than MAX_LINE.
 */
export class Lines {
  #pieces: Uint8Array[] = [];
  #length = 0;
  #skipping = false;
  readonly #decoder = new TextDecoder("utf-8", { fatal: true });

  /** Feeds a chunk; returns every line it completes. */
  push(chunk: Uint8Array): (string | undefined)[] {
    const out: (string | undefined)[] = [];
    let start = 0;
    for (let i = chunk.indexOf(10); i !== -1; i = chunk.indexOf(10, start)) {
      out.push(this.#end(chunk.subarray(start, i)));
      start = i + 1;
    }
    this.#add(chunk.subarray(start));
    return out;
  }

  /** The last line, when the input ends without a newline. */
  finish(): (string | undefined)[] {
    return this.#length > 0 || this.#skipping ? [this.#end(new Uint8Array(0))] : [];
  }

  #add(piece: Uint8Array): void {
    if (this.#skipping || piece.length === 0) {
      return;
    }
    if (this.#length + piece.length > MAX_LINE) {
      this.#skipping = true;
      this.#pieces = [];
      this.#length = 0;
      return;
    }
    this.#pieces.push(piece.slice());
    this.#length += piece.length;
  }

  #end(piece: Uint8Array): string | undefined {
    this.#add(piece);
    const skipped = this.#skipping;
    const bytes = new Uint8Array(this.#length);
    let at = 0;
    for (const p of this.#pieces) {
      bytes.set(p, at);
      at += p.length;
    }
    this.#pieces = [];
    this.#length = 0;
    this.#skipping = false;
    if (skipped) {
      return undefined;
    }
    const end = bytes.at(-1) === 13 ? bytes.length - 1 : bytes.length;
    try {
      return this.#decoder.decode(bytes.subarray(0, end));
    } catch {
      return undefined;
    }
  }
}
