// SPDX-License-Identifier: Apache-2.0 OR MIT
// Types of the glue wasm-bindgen generates into dist/wasm/owner/ (the
// build runs it with --no-typescript). Layouts: crates/nightside-wasm.
// The owner build also exports describe and seal; open.ts uses open only.
import type { GlueInit } from "../../internal/load.js";

declare const init: GlueInit;
export default init;
export function open(envelope: Uint8Array, keys: Uint8Array): Uint8Array;
