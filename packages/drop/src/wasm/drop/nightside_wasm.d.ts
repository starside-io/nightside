// SPDX-License-Identifier: Apache-2.0 OR MIT
// Types of the glue wasm-bindgen generates into dist/wasm/drop/ (the build
// runs it with --no-typescript). Layouts: crates/nightside-wasm.
import type { GlueInit } from "../../internal/load.js";

declare const init: GlueInit;
export default init;
export class DropHandler {
  constructor(descriptor: Uint8Array, retryAfter?: number);
  body_limit(method: string, target: string, via?: string): number;
  start(request: Uint8Array): Uint8Array;
  resume(reply: Uint8Array): Uint8Array;
  abort(handle: number): void;
  pending(): number;
  free(): void;
}
