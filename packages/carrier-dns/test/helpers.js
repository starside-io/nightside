// SPDX-License-Identifier: Apache-2.0 OR MIT
// Paths and a raw query builder shared by the tests. Test code only.

import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";

export const vectors = fileURLToPath(new URL("../../../test-vectors/v1/", import.meta.url));

export function read(path) {
  return new Uint8Array(readFileSync(`${vectors}${path}`));
}

export function readJson(path) {
  return JSON.parse(readFileSync(`${vectors}${path}`, "utf8"));
}

const TYPES = { TXT: 16, A: 1, AAAA: 28, SOA: 6, NS: 2 };

/**
 * A query of type `type` for `name`, the case kept and any label length,
 * with the OPT record nightside-discovery writes.
 */
export function rawQuery(name, type, id) {
  const out = [id >> 8, id & 0xff, 1, 0, 0, 1, 0, 0, 0, 0, 0, 1];
  for (const label of name.split(".")) {
    out.push(label.length, ...Buffer.from(label, "latin1"));
  }
  const t = TYPES[type];
  out.push(0, t >> 8, t & 0xff, 0, 1);
  out.push(0, 0, 41, 0x04, 0xd0, 0, 0, 0x80, 0, 0, 0);
  return Uint8Array.from(out);
}

/** RCODE, ANCOUNT and NSCOUNT of an answer. */
export function header(reply) {
  return [reply[3] & 0x0f, (reply[6] << 8) | reply[7], (reply[8] << 8) | reply[9]];
}

/** Whether the TC flag of an answer is set. */
export function truncated(reply) {
  return (reply[2] & 0x02) !== 0;
}

/** The one TXT string of an answer to a frame (its record's owner a pointer). */
export function txt(reply) {
  let at = 12;
  while (reply[at] !== 0) {
    at += reply[at] + 1;
  }
  at += 1 + 4 + 2 + 2 + 2 + 4 + 2;
  return Buffer.from(reply.subarray(at + 1, at + 1 + reply[at])).toString("latin1");
}

/** Counts `needle` in the concatenated values of a memory store. */
export function stored(store, needle) {
  const all = Buffer.concat(store.entries().map((e) => Buffer.from(e.value)));
  let count = 0;
  for (let at = all.indexOf(needle); at >= 0; at = all.indexOf(needle, at + 1)) {
    count += 1;
  }
  return count;
}
