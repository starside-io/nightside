// SPDX-License-Identifier: Apache-2.0 OR MIT
// The sender's side of the DNS message codec (codec.ts holds the reader
// both sides share and the name server's side): a TXT query with a message
// ID and an EDNS OPT record, and its answer read strictly, the same rules
// as crates/nightside-discovery/src/dns.rs.

import {
  CLASS_IN,
  EDNS_PAYLOAD_SIZE,
  fail,
  lower,
  NAME_MAX_WIRE,
  QR,
  RD,
  type Rr,
  readName,
  readRr,
  TC,
  TYPE_OPT,
  TYPE_TXT,
  u16,
} from "./codec.js";

/** The labels of a presentation name to query: 1 to 63 bytes each, letters, digits, `-`, `_`. */
function queryLabels(name: string): string[] {
  const labels = name.split(".");
  let wire = 1;
  for (const l of labels) {
    if (l.length === 0 || l.length > 63 || !/^[A-Za-z0-9_-]+$/.test(l)) {
      fail("malformed", `not a DNS name: ${name}`);
    }
    wire += l.length + 1;
  }
  if (wire > NAME_MAX_WIRE) {
    fail("malformed", `not a DNS name: ${name}`);
  }
  return labels;
}

/**
 * The wire format of a query for `name` (in the case given): ID `id`, RD
 * set, one question of type `qtype` (TXT by default) in class IN, and an
 * OPT record (payload 1,232, DO set), as nightside-discovery writes it.
 */
export function encodeQuery(name: string, id: number, qtype = TYPE_TXT): Uint8Array {
  const labels = queryLabels(name);
  const out: number[] = [id >> 8, id & 0xff, RD >> 8, 0, 0, 1, 0, 0, 0, 0, 0, 1];
  for (const l of labels) {
    out.push(l.length);
    for (let i = 0; i < l.length; i++) {
      out.push(l.charCodeAt(i));
    }
  }
  out.push(0, qtype >> 8, qtype & 0xff, 0, CLASS_IN);
  out.push(0, 0, TYPE_OPT, EDNS_PAYLOAD_SIZE >> 8, EDNS_PAYLOAD_SIZE & 0xff, 0, 0, 0x80, 0, 0, 0);
  return Uint8Array.from(out);
}

/**
 * Reads the answer to `encodeQuery(name, id)`: QR set, opcode 0, the ID,
 * every section parsed with nothing after it, NOERROR or NXDOMAIN, and
 * the one question equal to `name` (ASCII case ignored), TXT, IN. Returns
 * the strings of each TXT record of class IN at the name. Throws a
 * DnsMessageError otherwise; `reason` is `tc` when TC is set (ask again
 * over TCP) and `mismatch` for another ID or question.
 */
export function decodeTxtResponse(msg: Uint8Array, name: string, id: number): Uint8Array[][] {
  const want = queryLabels(name).map((l) => l.toLowerCase());
  const flags = u16(msg, 2);
  if ((flags & QR) === 0 || ((flags >> 11) & 0x0f) !== 0 || u16(msg, 0) !== id) {
    fail("mismatch");
  }
  if (flags & TC) {
    fail("tc");
  }
  const counts = [u16(msg, 4), u16(msg, 6), u16(msg, 8), u16(msg, 10)] as const;
  let pos = 12;
  const questions: [string[], number, number][] = [];
  for (let i = 0; i < counts[0]; i++) {
    const [labels, next] = readName(msg, pos);
    questions.push([labels.map(lower), u16(msg, next), u16(msg, next + 2)]);
    pos = next + 4;
  }
  const answers: Rr[] = [];
  for (let i = 0; i < counts[1]; i++) {
    const rr = readRr(msg, pos);
    answers.push(rr);
    pos = rr.end;
  }
  for (let i = 0; i < counts[2]; i++) {
    pos = readRr(msg, pos).end;
  }
  let extended = 0;
  let opt = false;
  for (let i = 0; i < counts[3]; i++) {
    const rr = readRr(msg, pos);
    if (rr.type === TYPE_OPT) {
      if (opt || rr.name.length !== 0) {
        fail("malformed");
      }
      opt = true;
      extended = Math.floor(rr.ttl / 0x1000000);
    }
    pos = rr.end;
  }
  if (pos !== msg.length) {
    fail("malformed");
  }
  const rcode = (extended << 4) | (flags & 0x0f);
  if (rcode !== 0 && rcode !== 3) {
    fail("rcode", `DNS error RCODE ${rcode}`);
  }
  const q = questions[0];
  const same = (a: string[]) => a.length === want.length && a.every((l, i) => l === want[i]);
  if (
    questions.length !== 1 ||
    q === undefined ||
    !same(q[0]) ||
    q[1] !== TYPE_TXT ||
    q[2] !== CLASS_IN
  ) {
    fail("mismatch");
  }
  const records: Uint8Array[][] = [];
  for (const rr of answers) {
    if (rr.type !== TYPE_TXT || rr.klass !== CLASS_IN || !same(rr.name.map(lower))) {
      continue;
    }
    if (rr.rdata.length === 0) {
      fail("malformed");
    }
    const strings: Uint8Array[] = [];
    let at = 0;
    while (at < rr.rdata.length) {
      const len = rr.rdata[at] as number;
      if (at + 1 + len > rr.rdata.length) {
        fail("malformed");
      }
      strings.push(rr.rdata.subarray(at + 1, at + 1 + len));
      at += 1 + len;
    }
    records.push(strings);
  }
  return records;
}
