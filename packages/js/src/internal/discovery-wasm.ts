// SPDX-License-Identifier: Apache-2.0 OR MIT
// The discovery WebAssembly build, fetched and instantiated on the first call
// that needs it, never at import.

import { coded } from "./errors.js";
import { once, type WasmSource, wasmSource } from "./load.js";

/** Where the module bytes come from, when the caller set it. */
let source: (() => Promise<WasmSource>) | undefined;
let started = false;

export const discoveryWasm = once(async () => {
  started = true;
  const glue = await import("../wasm/discovery/nightside_wasm.js");
  const load =
    source ??
    (() => wasmSource(new URL("../wasm/discovery/nightside_wasm_bg.wasm", import.meta.url)));
  await glue.default({ module_or_path: load() });
  return coded(glue);
});

/**
 * Sets where the discovery build's module bytes come from, in place of the
 * file next to this package, as `setSenderWasm` does for the sender build.
 * Throws once the module has started loading.
 */
export function setDiscoveryWasm(load: () => Promise<WasmSource>): void {
  if (started) {
    throw new Error("the discovery WebAssembly module has already started loading");
  }
  source = load;
}
