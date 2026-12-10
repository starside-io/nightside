// SPDX-License-Identifier: Apache-2.0 OR MIT
// The DNS messages of the DNS carrier (RFC 1035, RFC 6891, RFC 7766), the
// same rules as crates/nightside-discovery/src/dns.rs: a TXT query with a
// message ID and an EDNS OPT record, its answer read strictly, and for a
// name server, a query read strictly and an answer written with TXT, NS
// and SOA records. Every read is bounds-checked; a compression pointer
// must point strictly before every label read so far for its name, so a
// loop or a forward pointer is refused; names are at most 255 bytes.
//
// @starside-io/nightside/discovery reads and writes DNS messages inside its
// WebAssembly build, for the `_nightside` record only, and exports no
// codec, so this package has its own.

export const TYPE_A = 1;
export const TYPE_NS = 2;
export const TYPE_SOA = 6;
export const TYPE_TXT = 16;
export const TYPE_OPT = 41;
export const CLASS_IN = 1;
export const RCODE_NOERROR = 0;
export const RCODE_FORMERR = 1;
export const RCODE_NOTIMP = 4;
export const RCODE_REFUSED = 5;
/** The UDP payload size a query advertises, and the most an answer over UDP is made. */
export const EDNS_PAYLOAD_SIZE = 1232;
/** The largest DNS message over UDP without EDNS. */
export const UDP_PLAIN_MAX = 512;
/** The largest DNS message. */
export const MESSAGE_MAX = 65535;
const NAME_MAX_WIRE = 255;
const QUERY_ADDITIONAL_MAX = 4;

const QR = 0x8000;
const AA = 0x0400;
const TC = 0x0200;
const RD = 0x0100;

/** A DNS message that cannot be read. */
export class DnsMessageError extends Error {
  constructor(
    message: string,
    /** `truncated`, `malformed`, `pointer`, `tc`, `mismatch` or `rcode`. */
    readonly reason: string,
  ) {
    super(message);
    this.name = "DnsMessageError";
  }
}

const fail = (reason: string, message = `DNS message ${reason}`): never => {
  throw new DnsMessageError(message, reason);
};

function u16(msg: Uint8Array, pos: number): number {
  if (pos + 2 > msg.length) {
    fail("truncated");
  }
  return ((msg[pos] as number) << 8) | (msg[pos + 1] as number);
}

function u32(msg: Uint8Array, pos: number): number {
  return u16(msg, pos) * 0x10000 + u16(msg, pos + 2);
}

/** Reads a possibly compressed name; its labels as sent and the position after it. */
function readName(msg: Uint8Array, start: number): [Uint8Array[], number] {
  const labels: Uint8Array[] = [];
  let pos = start;
  let lowest = start;
  let after: number | undefined;
  let wire = 1;
  for (;;) {
    if (pos >= msg.length) {
      fail("truncated");
    }
    const len = msg[pos] as number;
    const kind = len & 0xc0;
    if (kind === 0) {
      if (len === 0) {
        return [labels, after ?? pos + 1];
      }
      if (pos + 1 + len > msg.length) {
        fail("truncated");
      }
      wire += len + 1;
      if (wire > NAME_MAX_WIRE) {
        fail("malformed");
      }
      labels.push(msg.subarray(pos + 1, pos + 1 + len));
      pos += 1 + len;
    } else if (kind === 0xc0) {
      if (pos + 1 >= msg.length) {
        fail("truncated");
      }
      const target = ((len & 0x3f) << 8) | (msg[pos + 1] as number);
      if (target >= lowest) {
        fail("pointer");
      }
      after ??= pos + 2;
      lowest = target;
      pos = target;
    } else {
      fail("malformed");
    }
  }
}

const ascii = new TextDecoder("latin1");
const lower = (b: Uint8Array): string => ascii.decode(b).toLowerCase();

interface Rr {
  name: Uint8Array[];
  type: number;
  klass: number;
  ttl: number;
  rdata: Uint8Array;
  end: number;
}

function readRr(msg: Uint8Array, start: number): Rr {
  const [name, pos] = readName(msg, start);
  const type = u16(msg, pos);
  const klass = u16(msg, pos + 2);
  const ttl = u32(msg, pos + 4);
  const rdlen = u16(msg, pos + 8);
  const end = pos + 10 + rdlen;
  if (end > msg.length) {
    fail("truncated");
  }
  return { name, type, klass, ttl, rdata: msg.subarray(pos + 10, end), end };
}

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

/** A query as a name server reads it. */
export interface Query {
  readonly id: number;
  readonly rd: boolean;
  /** The question name's labels, as sent (DNS 0x20). */
  readonly labels: Uint8Array[];
  readonly qtype: number;
  readonly qclass: number;
  /** The UDP payload size of the query's OPT record, when it has one. Its options are not kept. */
  readonly edns?: number;
}

/** What `parseQuery` makes of a message: a query, nothing to answer, or a header-only error answer. */
export type Parsed =
  | { readonly query: Query }
  | { readonly ignored: true }
  | { readonly reply: Uint8Array };

/** The largest answer over UDP for `query`. */
export function udpMax(query: Query): number {
  return query.edns === undefined
    ? UDP_PLAIN_MAX
    : Math.min(Math.max(query.edns, UDP_PLAIN_MAX), EDNS_PAYLOAD_SIZE);
}

/**
 * Reads a query strictly: a header with QR clear and opcode QUERY (else
 * NOTIMP), one question, no answer or authority record, at most four
 * additional records with at most one OPT (else FORMERR). A message under
 * 12 bytes or over 65,535, or a response, is ignored.
 */
export function parseQuery(msg: Uint8Array): Parsed {
  if (msg.length < 12 || msg.length > MESSAGE_MAX) {
    return { ignored: true };
  }
  const id = u16(msg, 0);
  const flags = u16(msg, 2);
  if (flags & QR) {
    return { ignored: true };
  }
  const opcode = (flags >> 11) & 0x0f;
  const rd = (flags & RD) !== 0;
  const refuse = (rcode: number): Parsed => {
    const f = QR | (opcode << 11) | (rd ? RD : 0) | rcode;
    return {
      reply: Uint8Array.from([id >> 8, id & 0xff, f >> 8, f & 0xff, 0, 0, 0, 0, 0, 0, 0, 0]),
    };
  };
  if (opcode !== 0) {
    return refuse(RCODE_NOTIMP);
  }
  try {
    const qd = u16(msg, 4);
    const an = u16(msg, 6);
    const ns = u16(msg, 8);
    const ar = u16(msg, 10);
    if (qd !== 1 || an !== 0 || ns !== 0 || ar > QUERY_ADDITIONAL_MAX) {
      return refuse(RCODE_FORMERR);
    }
    const [labels, next] = readName(msg, 12);
    const qtype = u16(msg, next);
    const qclass = u16(msg, next + 2);
    let pos = next + 4;
    let edns: number | undefined;
    for (let i = 0; i < ar; i++) {
      const rr = readRr(msg, pos);
      if (rr.type === TYPE_OPT) {
        if (edns !== undefined || rr.name.length !== 0) {
          return refuse(RCODE_FORMERR);
        }
        edns = rr.klass;
      }
      pos = rr.end;
    }
    if (pos !== msg.length) {
      return refuse(RCODE_FORMERR);
    }
    const query: Query =
      edns === undefined
        ? { id, rd, labels, qtype, qclass }
        : { id, rd, labels, qtype, qclass, edns };
    return { query };
  } catch {
    return refuse(RCODE_FORMERR);
  }
}

/** A name in an answer: the question's (a pointer to it), or a presentation name. */
export type Name = { readonly question: true } | { readonly text: string };

/** A record of class IN in an answer. */
export type ResourceRecord =
  | { readonly owner: Name; readonly ttl: number; readonly txt: readonly string[] }
  | { readonly owner: Name; readonly ttl: number; readonly ns: string }
  | {
      readonly owner: Name;
      readonly ttl: number;
      readonly soa: {
        readonly mname: string;
        readonly rname: string;
        readonly serial: number;
        readonly refresh: number;
        readonly retry: number;
        readonly expire: number;
        readonly minimum: number;
      };
    };

const ANSWER_OPT = [
  0,
  0,
  TYPE_OPT,
  EDNS_PAYLOAD_SIZE >> 8,
  EDNS_PAYLOAD_SIZE & 0xff,
  0,
  0,
  0,
  0,
  0,
  0,
];

/**
 * Writes the authoritative answer to `query` (ID and RD echoed, QR and AA
 * set), the question exactly as sent, the records (names compressed only
 * against the question), and an OPT record with no option when the query
 * had one (no Client Subnet echoed). Over `maxLen`, it is cut to the
 * header and question with TC set.
 */
export function encodeResponse(
  query: Query,
  rcode: number,
  answers: readonly ResourceRecord[],
  authority: readonly ResourceRecord[],
  maxLen: number,
): Uint8Array {
  const flags = QR | AA | (query.rd ? RD : 0) | (rcode & 0x0f);
  const ar = query.edns === undefined ? 0 : 1;
  const out: number[] = [
    query.id >> 8,
    query.id & 0xff,
    flags >> 8,
    flags & 0xff,
    0,
    1,
    answers.length >> 8,
    answers.length & 0xff,
    authority.length >> 8,
    authority.length & 0xff,
    0,
    ar,
  ];
  const qlabels = query.labels.map(lower);
  const offsets: number[] = [];
  for (const l of query.labels) {
    offsets.push(out.length);
    out.push(l.length, ...l);
  }
  out.push(0, query.qtype >> 8, query.qtype & 0xff, query.qclass >> 8, query.qclass & 0xff);
  const questionEnd = out.length;
  const writeName = (name: Name) => {
    if ("question" in name) {
      const at = offsets[0];
      if (at === undefined) {
        out.push(0);
      } else {
        out.push(0xc0 | (at >> 8), at & 0xff);
      }
      return;
    }
    const labels = name.text === "" ? [] : name.text.split(".");
    for (let i = 0; i < labels.length; i++) {
      const suffix = labels.slice(i).map((l) => l.toLowerCase());
      const start = qlabels.length - suffix.length;
      if (start >= 0 && suffix.every((l, j) => l === qlabels[start + j])) {
        const at = offsets[start] as number;
        out.push(0xc0 | (at >> 8), at & 0xff);
        return;
      }
      const l = labels[i] as string;
      out.push(l.length);
      for (let j = 0; j < l.length; j++) {
        out.push(l.charCodeAt(j));
      }
    }
    out.push(0);
  };
  for (const rr of [...answers, ...authority]) {
    writeName(rr.owner);
    const type = "txt" in rr ? TYPE_TXT : "ns" in rr ? TYPE_NS : TYPE_SOA;
    out.push(type >> 8, type & 0xff, 0, CLASS_IN);
    out.push((rr.ttl >>> 24) & 0xff, (rr.ttl >>> 16) & 0xff, (rr.ttl >>> 8) & 0xff, rr.ttl & 0xff);
    const lenAt = out.length;
    out.push(0, 0);
    if ("txt" in rr) {
      for (const s of rr.txt) {
        out.push(s.length);
        for (let j = 0; j < s.length; j++) {
          out.push(s.charCodeAt(j));
        }
      }
    } else if ("ns" in rr) {
      writeName({ text: rr.ns });
    } else {
      writeName({ text: rr.soa.mname });
      writeName({ text: rr.soa.rname });
      for (const v of [
        rr.soa.serial,
        rr.soa.refresh,
        rr.soa.retry,
        rr.soa.expire,
        rr.soa.minimum,
      ]) {
        out.push((v >>> 24) & 0xff, (v >>> 16) & 0xff, (v >>> 8) & 0xff, v & 0xff);
      }
    }
    const rdlen = out.length - lenAt - 2;
    out[lenAt] = rdlen >> 8;
    out[lenAt + 1] = rdlen & 0xff;
  }
  if (ar) {
    out.push(...ANSWER_OPT);
  }
  if (out.length > Math.min(maxLen, MESSAGE_MAX)) {
    out.length = questionEnd;
    out[2] = (flags | TC) >> 8;
    out.fill(0, 6, 10);
    if (ar) {
      out.push(...ANSWER_OPT);
    }
  }
  return Uint8Array.from(out);
}

/** `msg` with the two-byte length prefix of DNS over TCP. */
export function tcpFrame(msg: Uint8Array): Uint8Array {
  const out = new Uint8Array(msg.length + 2);
  out[0] = msg.length >> 8;
  out[1] = msg.length & 0xff;
  out.set(msg, 2);
  return out;
}
