// SPDX-License-Identifier: Apache-2.0 OR MIT
// The Drop object: what a verified descriptor says, read from the
// `describe` layout of crates/nightside-wasm.

import { NightsideError } from "./errors.js";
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

/** Which addresses a call uses (H37): see `dropAddresses`. */
export interface AddressOptions {
  /**
   * Narrows the addresses to this one, or these, each listed by the
   * descriptor (an onion one only for a fetch that reaches it, such as
   * through Tor). Default: every address `dropAddresses` gives.
   */
  address?: string | readonly string[];
  /**
   * The `to` the user gave (spec/carriers/onion.md, O4). When its host
   * ends in `.onion`, only onion addresses are used, never an `http` one.
   */
  to?: string | URL;
}

/** What one address did. */
export interface AddressOutcome {
  address: string;
  /**
   * `committed`: a 2xx. `refused`: a 4xx other than 429, with its
   * CarrierError. `failed`: too large for this address (nothing sent), no
   * answer, a timeout, a 429 or a 5xx.
   */
  outcome: "committed" | "refused" | "failed";
  /** Why it did not commit. */
  error?: unknown;
  /** For `sendMessage`: how it went to this address. */
  mode?: "compact" | "upload";
}

/** What every address did. */
export interface Outcomes {
  /** How many addresses committed (or stored a reply). */
  committed: number;
  /** How many addresses were tried. */
  tried: number;
  /** One per address, in descriptor order. */
  addresses: AddressOutcome[];
}

/** Fewer than `minDrops` committed (`min-drops`). */
export class SendError extends NightsideError {
  readonly result: Outcomes;
  constructor(result: Outcomes) {
    super(`${result.committed} of ${result.tried} addresses committed`, "min-drops");
    this.result = result;
  }
}

/** The addresses a call uses (H37; README). */
export function dropAddresses(
  drop: { readonly carriers: readonly DropCarrier[] },
  { to, address }: AddressOptions = {},
): string[] {
  let onion: boolean;
  try {
    onion = to !== undefined && /\.onion\.?$/.test(new URL(String(to)).hostname);
  } catch {
    throw refused("`to` is not a URL");
  }
  const allowed = drop.carriers
    .filter((c) => (onion ? c.kind === "onion" : address !== undefined || c.kind === "http"))
    .map((c) => c.address);
  const out =
    address === undefined
      ? allowed
      : [...new Set(typeof address === "string" ? [address] : address)];
  if (out.length === 0 || out.some((a) => !allowed.includes(a))) {
    throw refused(
      address === undefined
        ? `the descriptor lists no ${onion ? "onion" : "http"} address`
        : `the descriptor lists no such ${onion ? "onion " : ""}address`,
    );
  }
  return out;
}

const refused = (why: string) => new NightsideError(`${why}; nothing sent`, "address-refused");

export function addressesOf(
  describe: (descriptor: Uint8Array) => Uint8Array,
  descriptor: Uint8Array,
  options: AddressOptions,
): string[] {
  return dropAddresses(readDrop(new LayoutReader(describe(descriptor)), descriptor), options);
}

/** @internal Runs `one` for every address at once (H38). */
export async function eachAddress<T extends Outcomes>(
  list: string[],
  min = 1,
  one: (address: string, i: number) => Promise<unknown>,
  extra: Omit<T, keyof Outcomes>,
): Promise<T> {
  if (!Number.isSafeInteger(min) || min < 1) {
    throw new RangeError("minDrops is a positive safe integer");
  }
  const addresses = await Promise.all(
    list.map(async (address, i): Promise<AddressOutcome> => {
      try {
        const mode = (await one(address, i)) as AddressOutcome["mode"];
        return mode ? { address, outcome: "committed", mode } : { address, outcome: "committed" };
      } catch (error) {
        const s = (error as { status?: number }).status ?? 0;
        return { address, outcome: s > 399 && s < 500 && s !== 429 ? "refused" : "failed", error };
      }
    }),
  );
  const committed = addresses.filter((o) => o.outcome === "committed").length;
  const result = { ...extra, committed, tried: list.length, addresses } as T;
  if (committed < min) {
    throw list.length === 1 && committed === 0 ? addresses[0]?.error : new SendError(result);
  }
  return result;
}
