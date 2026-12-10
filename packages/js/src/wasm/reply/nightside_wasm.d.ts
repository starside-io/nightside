// SPDX-License-Identifier: Apache-2.0 OR MIT
// Types of the glue wasm-bindgen generates into dist/wasm/reply/ (the
// build runs it with --no-typescript). Layouts: crates/nightside-wasm.
import type { GlueInit } from "../../internal/load.js";

declare const init: GlueInit;
export default init;
export function verify_reply(descriptor: Uint8Array, id: Uint8Array, reply: Uint8Array): Uint8Array;
export function verify_reply_with(
  ed25519: Uint8Array,
  mlDsa87: Uint8Array,
  id: Uint8Array,
  reply: Uint8Array,
): Uint8Array;
export function open_reply(phrase: Uint8Array, envelope: Uint8Array): Uint8Array;
