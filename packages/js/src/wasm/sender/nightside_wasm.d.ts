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
