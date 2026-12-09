// SPDX-License-Identifier: Apache-2.0 OR MIT
// The owner WebAssembly build, fetched and instantiated on the first call.

import { coded } from "./errors.js";
import { once, wasmSource } from "./load.js";

export const ownerWasm = once(async () => {
  const glue = await import("../wasm/owner/nightside_wasm.js");
  await glue.default({
    module_or_path: wasmSource(new URL("../wasm/owner/nightside_wasm_bg.wasm", import.meta.url)),
  });
  return coded(glue);
});
