// SPDX-License-Identifier: Apache-2.0 OR MIT
// Zones, base32, tags and reading frame names (spec/carriers/dns.md, N2,
// N3 and N4 step 2), what the sender and the name server share, the same
// rules as crates/nightside-carriers/src/dns/name.rs. Making the frame
// names of an envelope, which only the sender does, is in index.ts.

/** The largest envelope the DNS carrier carries (N7). */
export const CAP_MAX = 4096;
/** The longest zone, in characters (N2). */
export const ZONE_MAX_LEN = 100;
/** The longest label of a DNS name. */
export const LABEL_MAX = 63;
const TAG_LEN = 10;

/** Whether `zone` is a zone of N2: lowercase A-label labels, at most 100 characters, no trailing dot. */
export function isZone(zone: string): boolean {
  if (zone.length === 0 || zone.length > ZONE_MAX_LEN) {
    return false;
  }
  return zone.split(".").every((l) => /^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$/.test(l));
}

// Base32 (RFC 4648, section 6) in lower case without padding, decoded
// strictly: the text form of spec/carriers/http.md H3, which frame names
// and tags use (N3).

const ALPHABET = "abcdefghijklmnopqrstuvwxyz234567";

/** Lowercase base32 of `bytes`, without padding. */
export function encodeBase32(bytes: Uint8Array): string {
  let out = "";
  let buffer = 0;
  let bits = 0;
  for (const byte of bytes) {
    buffer = ((buffer << 8) | byte) & 0xffff;
    bits += 8;
    while (bits >= 5) {
      bits -= 5;
      out += ALPHABET[(buffer >> bits) & 0x1f];
    }
  }
  if (bits > 0) {
    out += ALPHABET[(buffer << (5 - bits)) & 0x1f];
  }
  return out;
}

/**
 * Strictly decodes lowercase unpadded base32; `undefined` for a character
 * outside the alphabet, a length no byte string encodes to (1, 3 or 6
 * past a multiple of 8), or non-zero pad bits.
 */
export function decodeBase32(text: string): Uint8Array | undefined {
  const rem = text.length % 8;
  if (rem === 1 || rem === 3 || rem === 6) {
    return undefined;
  }
  const out = new Uint8Array(Math.floor((text.length * 5) / 8));
  let buffer = 0;
  let bits = 0;
  let at = 0;
  for (let i = 0; i < text.length; i++) {
    const c = text.charCodeAt(i);
    let v: number;
    if (c >= 0x61 && c <= 0x7a) {
      v = c - 0x61;
    } else if (c >= 0x32 && c <= 0x37) {
      v = c - 0x32 + 26;
    } else {
      return undefined;
    }
    buffer = ((buffer << 5) | v) & 0xffff;
    bits += 5;
    if (bits >= 8) {
      bits -= 8;
      out[at++] = (buffer >> bits) & 0xff;
    }
    buffer &= (1 << bits) - 1;
  }
  return buffer === 0 ? out : undefined;
}

/** SHA-256 of `bytes`, through Web Crypto. */
async function sha256(bytes: Uint8Array): Promise<Uint8Array> {
  return new Uint8Array(await crypto.subtle.digest("SHA-256", bytes as Uint8Array<ArrayBuffer>));
}

/** The tag of an envelope: the first 10 bytes of SHA-256 of it, as 16 characters of base32 (N3 step 1). */
export async function tagOf(envelope: Uint8Array): Promise<string> {
  return encodeBase32((await sha256(envelope)).subarray(0, TAG_LEN));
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
