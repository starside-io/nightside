// SPDX-License-Identifier: Apache-2.0 OR MIT
// Zones, the cap and frame names (spec/carriers/dns.md, N2, N3 and N7), the
// same arithmetic as crates/nightside-carriers/src/dns/name.rs, so the
// frames of an envelope and a zone are the same byte for byte.

import { decodeBase32, encodeBase32 } from "./base32.js";

/** The largest envelope the DNS carrier carries (N7). */
export const CAP_MAX = 4096;
/** The longest zone, in characters (N2). */
export const ZONE_MAX_LEN = 100;
const NAME_MAX = 253;
const COUNT_MAX = 99;
const LABEL_MAX = 63;
const TAG_LEN = 10;
/** `99-99` and the 16-character tag, each with its dot. */
const FIXED = 6 + 17;

/** Whether `zone` is a zone of N2: lowercase A-label labels, at most 100 characters, no trailing dot. */
export function isZone(zone: string): boolean {
  if (zone.length === 0 || zone.length > ZONE_MAX_LEN) {
    return false;
  }
  return zone.split(".").every((l) => /^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$/.test(l));
}

/**
 * The bytes one frame carries for a zone of `zoneLength` characters (N3
 * step 2): 125 for 19 characters, 75 for 100.
 */
export function frameBytes(zoneLength: number): number {
  if (zoneLength < 1 || zoneLength > ZONE_MAX_LEN) {
    throw new RangeError("a zone is 1 to 100 characters");
  }
  const room = NAME_MAX - zoneLength - 1 - FIXED;
  let chars = room - Math.ceil(room / (LABEL_MAX + 1));
  chars -= chars % 8;
  return (chars * 5) / 8;
}

/**
 * The cap `C` (N7): the smallest of 4,096, the descriptor's
 * `limits.compact` and the `dns` carrier entry's `max`, each when given.
 */
export function dnsCap(compact?: number, max?: number): number {
  return Math.min(CAP_MAX, compact ?? CAP_MAX, max ?? CAP_MAX);
}

/** SHA-256 of `bytes`, through Web Crypto. */
async function sha256(bytes: Uint8Array): Promise<Uint8Array> {
  return new Uint8Array(await crypto.subtle.digest("SHA-256", bytes as Uint8Array<ArrayBuffer>));
}

/** The tag of an envelope: the first 10 bytes of SHA-256 of it, as 16 characters of base32 (N3 step 1). */
export async function tagOf(envelope: Uint8Array): Promise<string> {
  return encodeBase32((await sha256(envelope)).subarray(0, TAG_LEN));
}

/**
 * The frame names of `envelope` for `zone` (N3), frame 1 first, with the
 * tag `tag` (default: the envelope's own). Throws a RangeError for a zone
 * N2 does not allow, an empty envelope, or more than 99 frames.
 */
export async function frameNames(
  envelope: Uint8Array,
  zone: string,
  tag?: string,
): Promise<string[]> {
  if (!isZone(zone)) {
    throw new RangeError(`not a zone of spec/carriers/dns.md N2: ${zone}`);
  }
  if (envelope.length === 0) {
    throw new RangeError("the envelope is empty");
  }
  const b = frameBytes(zone.length);
  const count = Math.ceil(envelope.length / b);
  if (count > COUNT_MAX) {
    throw new RangeError("the envelope needs more than 99 frames");
  }
  const t = tag ?? (await tagOf(envelope));
  const names: string[] = [];
  for (let i = 0; i < count; i++) {
    const data = encodeBase32(envelope.subarray(i * b, Math.min((i + 1) * b, envelope.length)));
    const labels: string[] = [];
    for (let at = 0; at < data.length; at += LABEL_MAX) {
      labels.push(data.slice(at, at + LABEL_MAX));
    }
    names.push(`${labels.join(".")}.${i + 1}-${count}.${t}.${zone}`);
  }
  return names;
}

/** One frame, read from its name. */
export interface Frame {
  readonly index: number;
  readonly count: number;
  /** The tag, 16 characters of lowercase base32. */
  readonly tag: string;
  readonly data: Uint8Array;
}

/**
 * What a query name is for the name server of a zone (N4): not under it,
 * under it but not a frame (fewer than three labels below the zone, as
 * QNAME minimisation asks), malformed (N4 step 2), or a frame.
 */
export type Classified =
  | { readonly kind: "out-of-zone" }
  | { readonly kind: "not-a-frame" }
  | { readonly kind: "malformed" }
  | { readonly kind: "frame"; readonly frame: Frame };

const NUM = /^[1-9][0-9]?$/;
const B32 = /^[a-z2-7]+$/;

/**
 * Reads a query name, given as its labels in any case, for `zone`, given
 * as its labels in lowercase (N3, N4 step 2). Every label is folded to
 * lowercase first.
 */
export function classify(labels: readonly string[], zone: readonly string[]): Classified {
  const below = labels.length - zone.length;
  if (below < 0 || !zone.every((z, i) => labels[below + i]?.toLowerCase() === z)) {
    return { kind: "out-of-zone" };
  }
  if (below < 3) {
    return { kind: "not-a-frame" };
  }
  const tag = (labels[below - 1] as string).toLowerCase();
  const indexLabel = (labels[below - 2] as string).toLowerCase();
  const tagBytes = tag.length === 16 ? decodeBase32(tag) : undefined;
  if (tagBytes === undefined || tagBytes.length !== TAG_LEN) {
    return { kind: "malformed" };
  }
  const dash = indexLabel.indexOf("-");
  const index = indexLabel.slice(0, dash);
  const count = indexLabel.slice(dash + 1);
  if (dash < 0 || !NUM.test(index) || !NUM.test(count) || Number(index) > Number(count)) {
    return { kind: "malformed" };
  }
  let text = "";
  for (const l of labels.slice(0, below - 2)) {
    const low = l.toLowerCase();
    if (low.length === 0 || low.length > LABEL_MAX || !B32.test(low)) {
      return { kind: "malformed" };
    }
    text += low;
  }
  const data = decodeBase32(text);
  if (data === undefined || data.length === 0) {
    return { kind: "malformed" };
  }
  return { kind: "frame", frame: { index: Number(index), count: Number(count), tag, data } };
}

/** `classify` for a name and a zone in presentation form. */
export function classifyName(name: string, zone: string): Classified {
  return classify(name.split("."), zone.split("."));
}
