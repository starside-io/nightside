// SPDX-License-Identifier: Apache-2.0 OR MIT
// The reply WebAssembly build, fetched and instantiated on the first call
// that needs it, never at import.

import { coded } from "./errors.js";
import { once, type WasmSource, wasmSource } from "./load.js";

/** Where the module bytes come from, when the caller set it. */
let source: (() => Promise<WasmSource>) | undefined;
let started = false;

export const replyWasm = once(async () => {
  started = true;
  const glue = await import("../wasm/reply/nightside_wasm.js");
  const load =
    source ?? (() => wasmSource(new URL("../wasm/reply/nightside_wasm_bg.wasm", import.meta.url)));
  await glue.default({ module_or_path: load() });
  return coded(glue);
});

/**
 * Sets where the reply build's module bytes come from, in place of the
 * file next to this package, as `setSenderWasm` does for the sender build.
 * Throws once the module has started loading.
 */
export function setReplyWasm(load: () => Promise<WasmSource>): void {
  if (started) {
    throw new Error("the reply WebAssembly module has already started loading");
  }
  source = load;
}
