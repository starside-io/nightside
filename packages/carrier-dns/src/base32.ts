// SPDX-License-Identifier: Apache-2.0 OR MIT
// Base32 (RFC 4648, section 6) in lower case without padding, decoded
// strictly: the text form of spec/carriers/http.md H3, which frame names
// use (spec/carriers/dns.md N3).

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
