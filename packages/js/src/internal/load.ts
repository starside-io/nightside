// SPDX-License-Identifier: Apache-2.0 OR MIT
// Lazy WebAssembly loading and caller entropy, shared by the entry points.

/** What the generated glue's init function accepts. */
export type WasmSource = Response | BufferSource;

/** The default export of the wasm-bindgen glue (target web). */
export type GlueInit = (options: { module_or_path: Promise<WasmSource> }) => Promise<unknown>;

interface NodeFs {
  readFile(path: URL): Promise<Uint8Array<ArrayBuffer>>;
}

interface NodeProcess {
  getBuiltinModule?: (id: string) => unknown;
}

/**
 * The module bytes behind `url`: `fetch` in browsers and for http(s) URLs,
 * and a file read in Node, whose `fetch` does not take `file:` URLs.
 * `process.getBuiltinModule` needs no import, so bundlers see nothing here.
 */
export async function wasmSource(url: URL): Promise<WasmSource> {
  if (url.protocol === "file:") {
    const process = (globalThis as { process?: NodeProcess }).process;
    const fs = process?.getBuiltinModule?.("node:fs/promises") as NodeFs | undefined;
    if (fs !== undefined) {
      return fs.readFile(url);
    }
  }
  return fetch(url);
}

/**
 * Runs `start` once, on the first call, and caches its promise. A failed
 * start is forgotten, so a later call tries again.
 */
export function once<T>(start: () => Promise<T>): () => Promise<T> {
  let pending: Promise<T> | undefined;
  return () => {
    if (pending === undefined) {
      const started = start();
      pending = started;
      started.catch(() => {
        if (pending === started) {
          pending = undefined;
        }
      });
    }
    return pending;
  };
}

/**
 * 32 fresh bytes from `crypto.getRandomValues`, for one operation. Throws if
 * it is missing: there is no fallback. The caller wipes the bytes.
 */
export function entropy(nothingDone = "nothing sealed"): Uint8Array {
  const crypto = (globalThis as { crypto?: Crypto }).crypto;
  if (typeof crypto?.getRandomValues !== "function") {
    throw new Error(`crypto.getRandomValues is not available; ${nothingDone}`);
  }
  const bytes = new Uint8Array(32);
  crypto.getRandomValues(bytes);
  return bytes;
}
