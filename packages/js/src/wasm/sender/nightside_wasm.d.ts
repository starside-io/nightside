// SPDX-License-Identifier: Apache-2.0 OR MIT
// Types of the glue wasm-bindgen generates into dist/wasm/sender/ (the
// build runs it with --no-typescript). Layouts: crates/nightside-wasm.
import type { GlueInit } from "../../internal/load.js";

declare const init: GlueInit;
export default init;
export function describe(descriptor: Uint8Array): Uint8Array;
export function seal(descriptor: Uint8Array, request: Uint8Array, entropy: Uint8Array): Uint8Array;
export function descriptor_url(location: string): string;
export function read_descriptor(status: number, body: Uint8Array, pin?: string): Uint8Array;
export function send_request(
  descriptor: Uint8Array,
  envelope: Uint8Array,
  address?: string,
): Uint8Array;
export function read_send(status: number, body: Uint8Array): Uint8Array;
export function armor(envelope: Uint8Array): string;
export function armor_cap(compactCap: number): number;
export function stream_seal(
  descriptor: Uint8Array,
  request: Uint8Array,
  entropy: Uint8Array,
): Uint8Array;
export function stream_next(handle: number): Uint8Array;
export function stream_chunk(handle: number, data: Uint8Array): Uint8Array;
export function stream_finish(handle: number): Uint8Array;
export function free_handle(handle: number): boolean;
export function compact_envelope(
  header: Uint8Array,
  part0: Uint8Array,
  parts: Uint8Array,
): Uint8Array;
export function envelope_pieces(envelope: Uint8Array): Uint8Array;
export function upload_target(descriptor: Uint8Array, address?: string): Uint8Array;
export function upload_request(call: Uint8Array): Uint8Array;
export function read_upload_state(status: number, body: Uint8Array, header: Uint8Array): Uint8Array;
export function receipt_derive(phrase: Uint8Array): Uint8Array;
export function reply_public_key(phrase: Uint8Array, suite: string): Uint8Array;
export function receipt_choice(descriptor: Uint8Array, request: Uint8Array): Uint8Array;
export function receipt_request(
  descriptor: Uint8Array,
  phrase: Uint8Array,
  address?: string,
): Uint8Array;
export function read_receipt(status: number, body: Uint8Array): Uint8Array;
export function draw_phrase(suite: string, entropy: Uint8Array): Uint8Array;
export function parse_phrase(text: Uint8Array): Uint8Array;
