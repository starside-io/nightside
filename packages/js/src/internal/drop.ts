// SPDX-License-Identifier: Apache-2.0 OR MIT
// The Drop object: what a verified descriptor says, read from the
// `describe` layout of crates/nightside-wasm.

import type { LayoutReader } from "./layout.js";

/** A descriptor whose owner signatures verified. */
export interface Drop {
  /** The owner fingerprint, 52 characters of lowercase base32. */
  readonly fingerprint: string;
  /** Suite names, in the owner's order of preference. */
  readonly suites: readonly string[];
  /** The message types the owner accepts. */
  readonly accepts: readonly string[];
  /** Profile names. */
  readonly profiles: readonly string[];
  /**
   * The addresses of the descriptor's `http` and `onion` carriers that are
   * well formed, in descriptor order: the API bases `send`, `inbox`,
   * `fetchMessage` and `ack` can use.
   */
  readonly addresses: readonly string[];
  /** The descriptor bytes, as read. */
  readonly bytes: Uint8Array;
}

/** Reads the `describe` layout to its end; `bytes` is kept as given. */
export function readDrop(r: LayoutReader, bytes: Uint8Array): Drop {
  const fingerprint = new TextDecoder().decode(r.raw(52));
  const suites = Object.freeze(r.list());
  const accepts = Object.freeze(r.list());
  const profiles = Object.freeze(r.list());
  const addresses = Object.freeze(r.list());
  r.finish();
  return Object.freeze({ fingerprint, suites, accepts, profiles, addresses, bytes });
}
