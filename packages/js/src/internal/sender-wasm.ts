// SPDX-License-Identifier: Apache-2.0 OR MIT
// The sender WebAssembly build, fetched and instantiated on the first call.

import { once, wasmSource } from "./load.js";

export const senderWasm = once(async () => {
  const glue = await import("../wasm/sender/nightside_wasm.js");
  await glue.default({
    module_or_path: wasmSource(new URL("../wasm/sender/nightside_wasm_bg.wasm", import.meta.url)),
  });
  return glue;
});
