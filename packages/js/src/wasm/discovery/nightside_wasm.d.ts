// SPDX-License-Identifier: Apache-2.0 OR MIT
// Types of the glue wasm-bindgen generates into dist/wasm/discovery/ (the
// build runs it with --no-typescript). Layouts: crates/nightside-wasm.
import type { GlueInit } from "../../internal/load.js";

declare const init: GlueInit;
export default init;
export function parse_address(text: string): Uint8Array;
export function dns_query(name: string): Uint8Array;
export function dns_answer(response: Uint8Array, name: string): Uint8Array;
export function select_record(records: Uint8Array): Uint8Array;
export function lookup(response: Uint8Array, name: string, route: number): Uint8Array;
export function check_fingerprint(kind: number, pinned: string, found: string): void;
