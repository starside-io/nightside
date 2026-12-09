// SPDX-License-Identifier: Apache-2.0 OR MIT
// The Drop object: what a verified descriptor says, read from the
// `describe` layout of crates/nightside-wasm.

import { LayoutReader } from "./layout.js";

/** One carrier address of a descriptor. */
export interface DropCarrier {
  /** The address, as in `addresses`. */
  readonly address: string;
  /** The kind of the carrier that lists it. */
  readonly kind: "http" | "onion";
  /** The carrier's `max`: the largest message it takes, bytes. Absent when it has none. */
  readonly max?: number;
}

/** The descriptor's `limits`, in bytes (exact up to 2^53). */
export interface DropLimits {
  /** The largest compact envelope. */
  readonly compact: number;
  /** The largest message. Which bytes it counts is set with the upload API (0.3). */
  readonly message: number;
}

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
  /**
   * One entry per entry of `addresses`, in the same order: the address,
   * its carrier's kind and its carrier's `max`, when it has one. An
   * envelope sent through an address may be at most the smaller of
   * `limits.compact` and that `max` (the compact cap).
   */
  readonly carriers: readonly DropCarrier[];
  /** The descriptor's `limits`. */
  readonly limits: DropLimits;
  /** The descriptor bytes, as read. */
  readonly bytes: Uint8Array;
}

/** Reads the `describe` layout to its end; `bytes` is kept as given. */
export function readDrop(r: LayoutReader, bytes: Uint8Array): Drop {
  const fingerprint = new TextDecoder().decode(r.raw(52));
  const suites = Object.freeze(r.list());
  const accepts = Object.freeze(r.list());
  const profiles = Object.freeze(r.list());
  const count = r.u32();
  const carriers: DropCarrier[] = [];
  for (let i = 0; i < count; i++) {
    const address = r.text();
    const kind = r.text() as DropCarrier["kind"];
    const maxBytes = r.optBytes();
    if (maxBytes === undefined) {
      carriers.push(Object.freeze({ address, kind }));
    } else {
      const m = new LayoutReader(maxBytes);
      const max = m.u64();
      m.finish();
      carriers.push(Object.freeze({ address, kind, max }));
    }
  }
  const limits = Object.freeze({ compact: r.u64(), message: r.u64() });
  r.finish();
  return Object.freeze({
    fingerprint,
    suites,
    accepts,
    profiles,
    addresses: Object.freeze(carriers.map((c) => c.address)),
    carriers: Object.freeze(carriers),
    limits,
    bytes,
  });
}
