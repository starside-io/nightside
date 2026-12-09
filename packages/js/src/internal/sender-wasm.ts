// SPDX-License-Identifier: Apache-2.0 OR MIT
// The sender WebAssembly build, fetched and instantiated on the first call.

import { coded } from "./errors.js";
import { once, type WasmSource, wasmSource } from "./load.js";

/** Where the module bytes come from, when the caller set it. */
let source: (() => Promise<WasmSource>) | undefined;
let started = false;

export const senderWasm = once(async () => {
  started = true;
  const glue = await import("../wasm/sender/nightside_wasm.js");
  const load =
    source ?? (() => wasmSource(new URL("../wasm/sender/nightside_wasm_bg.wasm", import.meta.url)));
  await glue.default({ module_or_path: load() });
  return coded(glue);
});

/**
 * Sets where the sender build's module bytes come from, in place of the
 * file next to this package. `load` runs on the first call that needs the
 * module (and again on the next call if it rejects); whatever it resolves
 * to is instantiated as is, and a rejection instantiates nothing. Throws
 * once the module has started loading.
 */
export function setSenderWasm(load: () => Promise<WasmSource>): void {
  if (started) {
    throw new Error("the sender WebAssembly module has already started loading");
  }
  source = load;
}
