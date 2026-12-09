// SPDX-License-Identifier: Apache-2.0 OR MIT
// Lazy WebAssembly loading, as in @starside-io/nightside (packages/js/src/internal/load.ts).

/** What the generated glue's init function accepts. */
export type WasmSource = Response | BufferSource | WebAssembly.Module;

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
