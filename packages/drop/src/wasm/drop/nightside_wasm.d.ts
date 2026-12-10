// SPDX-License-Identifier: Apache-2.0 OR MIT
// Types of the glue wasm-bindgen generates into dist/wasm/drop/ (the build
// runs it with --no-typescript). Layouts: crates/nightside-wasm.
import type { GlueInit } from "../../internal/load.js";

declare const init: GlueInit;
export default init;
export class DropHandler {
  constructor(descriptor: Uint8Array, retryAfter?: number);
  configure(noScript: boolean, onion?: string, script?: Uint8Array, wasm?: Uint8Array): void;
  configure_form_modules(reply?: Uint8Array, discovery?: Uint8Array): void;
  configure_uploads(uploads: boolean, maxOpen?: number): void;
  takes_uploads(): boolean;
  configure_receipts(receipts: boolean): void;
  sweep(after: Uint8Array): Uint8Array;
  sweep_position(handle: number): Uint8Array | undefined;
  body_limit(method: string, target: string, via?: string): number;
  start(request: Uint8Array): Uint8Array;
  commit(now: number, cap: number, envelope: Uint8Array): Uint8Array;
  resume(reply: Uint8Array): Uint8Array;
  abort(handle: number): void;
  pending(): number;
  free(): void;
}
export function dearmor(text: Uint8Array, compact_cap: number): Uint8Array;
export function read_nightside_file(bytes: Uint8Array, compact_cap: number): Uint8Array;
export function armor_cap(compact_cap: number): number;
