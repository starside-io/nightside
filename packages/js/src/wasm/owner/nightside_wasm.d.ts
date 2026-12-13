// SPDX-License-Identifier: Apache-2.0 OR MIT
// Types of the glue wasm-bindgen generates into dist/wasm/owner/ (the
// build runs it with --no-typescript). Layouts: crates/nightside-wasm.
// The owner build also exports the sender build's functions; the owner
// entry points use only these.
import type { GlueInit } from "../../internal/load.js";

declare const init: GlueInit;
export default init;
export function describe(descriptor: Uint8Array): Uint8Array;
export function open(envelope: Uint8Array, keys: Uint8Array): Uint8Array;
export function owner_request(
  descriptor: Uint8Array,
  call: Uint8Array,
  seeds: Uint8Array,
  entropy: Uint8Array,
): Uint8Array;
export function read_inbox(status: number, body: Uint8Array): Uint8Array;
export function read_fetch(status: number, body: Uint8Array, id: Uint8Array): Uint8Array;
export function read_ack(status: number, body: Uint8Array): Uint8Array;
export function dearmor(text: Uint8Array, compactCap: number): Uint8Array;
export function read_nightside_file(bytes: Uint8Array, compactCap: number): Uint8Array;
export function read_head(status: number, body: Uint8Array, id: Uint8Array): Uint8Array;
export function read_chunk(
  status: number,
  body: Uint8Array,
  head: Uint8Array,
  part: number,
  index: number,
): Uint8Array;
export function open_head(head: Uint8Array, keys: Uint8Array): Uint8Array;
export function open_part(head: number, part: number): number;
export function open_chunk(handle: number, sealed: Uint8Array): Uint8Array;
export function finish_part(handle: number): Uint8Array;
export function free_handle(handle: number): boolean;
export function head_id(head: Uint8Array): Uint8Array;
export function seal_reply(request: Uint8Array, entropy: Uint8Array): Uint8Array;
export function sign_reply(
  descriptor: Uint8Array,
  id: Uint8Array,
  envelope: Uint8Array,
  seeds: Uint8Array,
  entropy: Uint8Array,
): Uint8Array;
export function read_reply_post(status: number, body: Uint8Array): Uint8Array;
export function owner_local(kind: number, input: Uint8Array): Uint8Array;
