// SPDX-License-Identifier: Apache-2.0 OR MIT
// @starside-io/nightside-carrier-dns/server: the DNS carrier's name server
// (spec/carriers/dns.md, N4 and N5), the same rules as
// crates/nightside-carriers/src/dns/{assembly,server}.rs: the assembler,
// the answers to every query, and a node:dgram and node:net listener that
// hands each complete envelope to a drop's commit function (`commit` of
// @starside-io/nightside-drop, which runs H6 steps 3 to 11 and stores it).
//
// The abuse limits of N12 (limit.ts) sit in NameServer and Assembler,
// given the source key and the time by the listener.
//
// Assemblies live in memory only, 600 seconds from their first frame, and
// source keys at most 600 seconds after their last query. The listener
// keeps a client's address only to answer it and to cut it to its source
// key, and its optional log gets the hour and the answer text of each
// frame, nothing else (N6, N12, H14).

import { createSocket, type Socket as UdpSocket } from "node:dgram";
import { createServer, isIPv6, type Server, type Socket } from "node:net";
import { type Answer, answerOfCommit } from "./answer.js";
import {
  ascii,
  CLASS_IN,
  EDNS_PAYLOAD_SIZE,
  lower,
  QR,
  RD,
  readName,
  readRr,
  TC,
  TYPE_OPT,
  TYPE_TXT,
  u16,
} from "./codec.js";
import { CAP_MAX, type Classified, classify, type Frame, isZone, tagOf } from "./frames.js";
import { ANSWER_FACTOR, DEFAULT_MAX_OPEN_PER_SOURCE, Sources, sourceKey } from "./limit.js";

export { sourceKey } from "./limit.js";

// The DNS messages a name server reads and writes (codec.ts holds the
// reader it shares with the sender): a query read strictly, and an answer
// written with TXT, NS and SOA records, cut to the question with TC set
// when it is over the transport's limit.

const TYPE_NS = 2;
const TYPE_SOA = 6;
const RCODE_NOERROR = 0;
const RCODE_FORMERR = 1;
const RCODE_NOTIMP = 4;
const RCODE_REFUSED = 5;
const QUERY_ADDITIONAL_MAX = 4;
const AA = 0x0400;
/** The largest DNS message over UDP without EDNS. */
const UDP_PLAIN_MAX = 512;
/** The largest DNS message. */
const MESSAGE_MAX = 65535;

/** A query as a name server reads it. */
interface Query {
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
type Parsed =
  | { readonly query: Query }
  | { readonly ignored: true }
  | { readonly reply: Uint8Array };

/** The largest answer over UDP for `query`. */
function udpMax(query: Query): number {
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
function parseQuery(msg: Uint8Array): Parsed {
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
type Name = { readonly question: true } | { readonly text: string };

/** A record of class IN in an answer. */
type ResourceRecord =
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
function encodeResponse(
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
function tcpFrame(msg: Uint8Array): Uint8Array {
  const out = new Uint8Array(msg.length + 2);
  out[0] = msg.length >> 8;
  out[1] = msg.length & 0xff;
  out.set(msg, 2);
  return out;
}

/** How long an assembly lives from its first frame, seconds (N4). */
const LIFETIME = 600;

/** What commits a joined envelope: `Drop.commit` of @starside-io/nightside-drop. */
export interface Committer {
  commit(
    envelope: Uint8Array,
    options: { cap: number },
  ): Promise<{ status: number; code?: string }>;
}

interface Open {
  started: number;
  count: number;
  slots: (Uint8Array | undefined)[];
  stored: number;
  filled: number;
  source: string | undefined;
}

const equal = (a: Uint8Array, b: Uint8Array) =>
  a.length === b.length && a.every((x, i) => x === b[i]);

/**
 * The assemblies of one zone (N4 steps 3 to 7): at most `maxOpen` open,
 * each at most `cap` bytes of data, and at most `maxDone` done ones kept
 * (the oldest forgotten first). With a source key, at most
 * `maxOpenPerSource` open ones per key (N12 rule 4; 0 turns it off): an
 * assembly counts for the key of its first frame until done or dropped.
 */
export class Assembler {
  readonly #open = new Map<string, Open>();
  readonly #done = new Map<string, { started: number; answer: Promise<Answer> }>();
  /** How many open assemblies each source key holds (`undefined`: frames given no key). */
  readonly #bySource = new Map<string | undefined, number>();

  constructor(
    readonly cap: number,
    readonly maxOpen = 64,
    readonly maxDone = 4096,
    readonly maxOpenPerSource = DEFAULT_MAX_OPEN_PER_SOURCE,
  ) {}

  /** Forgets an open assembly, which no longer counts for its source key. */
  #drop(tag: string, open: Open): void {
    this.#open.delete(tag);
    const held = (this.#bySource.get(open.source) ?? 1) - 1;
    if (held > 0) {
      this.#bySource.set(open.source, held);
    } else {
      this.#bySource.delete(open.source);
    }
  }

  /** Drops every assembly whose lifetime is over at `now` (seconds). */
  expire(now: number): void {
    for (const [tag, a] of this.#open) {
      if (now >= a.started + LIFETIME) {
        this.#drop(tag, a);
      }
    }
    for (const [tag, d] of this.#done) {
      if (now >= d.started + LIFETIME) {
        this.#done.delete(tag);
      }
    }
  }

  /**
   * The answer `frame`, received at `now` (seconds) from the source key
   * `source` (or none, for no per-source limit), gets. `commit` gets the
   * joined envelope once complete and matching its tag.
   */
  async frame(
    now: number,
    frame: Frame,
    commit: (envelope: Uint8Array) => Promise<Answer>,
    source?: string,
  ): Promise<Answer> {
    this.expire(now);
    const done = this.#done.get(frame.tag);
    if (done !== undefined) {
      return done.answer;
    }
    let open = this.#open.get(frame.tag);
    if (open === undefined) {
      // A first frame: N4 step 1, where N12 rule 4 lets a source key hold
      // at most `maxOpenPerSource` open assemblies, then the bound of step 4.
      const held = this.#bySource.get(source) ?? 0;
      const overSource =
        source !== undefined && this.maxOpenPerSource > 0 && held >= this.maxOpenPerSource;
      if (overSource || this.#open.size >= this.maxOpen) {
        return "busy";
      }
      open = { started: now, count: frame.count, slots: [], stored: 0, filled: 0, source };
      this.#open.set(frame.tag, open);
      this.#bySource.set(source, held + 1);
    } else if (open.count !== frame.count) {
      this.#drop(frame.tag, open);
      return "malformed";
    }
    const held = open.slots[frame.index - 1];
    if (held !== undefined) {
      return equal(held, frame.data) ? "more" : "conflict";
    }
    open.slots[frame.index - 1] = frame.data;
    open.stored += frame.data.length;
    open.filled += 1;
    if (open.stored > this.cap) {
      this.#drop(frame.tag, open);
      return "too-large";
    }
    if (open.filled < open.count) {
      return "more";
    }
    this.#drop(frame.tag, open);
    const joined = new Uint8Array(open.stored);
    let at = 0;
    for (const s of open.slots) {
      joined.set(s as Uint8Array, at);
      at += (s as Uint8Array).length;
    }
    const tag = frame.tag;
    const answer = tagOf(joined).then((t) => (t === tag ? commit(joined) : "malformed"));
    if (this.#done.size >= this.maxDone) {
      let oldest: string | undefined;
      let when = Number.POSITIVE_INFINITY;
      for (const [t, d] of this.#done) {
        if (d.started < when) {
          when = d.started;
          oldest = t;
        }
      }
      if (oldest !== undefined) {
        this.#done.delete(oldest);
      }
    }
    if (this.maxDone > 0) {
      this.#done.set(tag, { started: open.started, answer });
    }
    return answer;
  }
}

/** One zone served. */
export interface ZoneOptions {
  /** The zone, as in the descriptor's `dns` carrier (N2). */
  zone: string;
  /** The cap `C`: at most 4,096, `limits.compact` and the entry's `max`. Default 4,096. */
  cap?: number;
}

interface Zone {
  text: string;
  labels: string[];
  assembler: Assembler;
}

/** What one DNS message got. */
export interface Exchange {
  /** The message to send back, if any. */
  readonly reply?: Uint8Array;
  /** The answer of a frame, for a log that keeps this and the hour only. */
  readonly frame?: Answer;
}

/** The bounds of a name server; each left out takes its default. */
export interface Limits {
  /** Open assemblies per zone. Default 64. */
  maxOpen?: number;
  /** Done assemblies kept per zone. Default 4,096. */
  maxDone?: number;
  /** Answers per second per source key over UDP (N12 rule 3). Default 50; 0 turns the rate off. */
  rate?: number;
  /** The largest burst of answers per source key over UDP. Default 200; 0 turns the rate off. */
  burst?: number;
  /** Open assemblies per source key per zone (N12 rule 4). Default 8; 0 turns it off. */
  maxOpenPerSource?: number;
}

/**
 * The name server of a DNS drop, without I/O: a DNS message in, the answer
 * out (N4, N5). REFUSED outside its zones; the zone's SOA (MINIMUM 0) and
 * NS; NOERROR with no answer for any other name or type under a zone,
 * never NXDOMAIN; one TXT record of TTL 0 for a frame. Given a source key,
 * it applies the limits of N12.
 */
export class NameServer {
  readonly #zones: Zone[];
  readonly #sources: Sources;

  constructor(zones: readonly ZoneOptions[], options: Limits = {}) {
    this.#sources = new Sources(options.rate, options.burst);
    if (zones.length === 0) {
      throw new RangeError("a DNS drop needs a zone: the descriptor lists no dns carrier");
    }
    this.#zones = zones.map((z) => {
      if (!isZone(z.zone)) {
        throw new RangeError(`not a zone of spec/carriers/dns.md N2: ${z.zone}`);
      }
      const cap = Math.min(z.cap ?? CAP_MAX, CAP_MAX);
      return {
        text: z.zone,
        labels: z.zone.split("."),
        assembler: new Assembler(cap, options.maxOpen, options.maxDone, options.maxOpenPerSource),
      };
    });
  }

  /**
   * Forgets every assembly whose time is over at `now` (seconds), and
   * every source key idle for 600 seconds at `nowMs`, the clock of the
   * response rate (default: `now` in milliseconds).
   */
  expire(now: number, nowMs = now * 1000): void {
    for (const zone of this.#zones) {
      zone.assembler.expire(now);
    }
    this.#sources.expire(nowMs);
  }

  /**
   * Answers `msg`, received at `now` (Unix seconds) from `source`, the
   * source key of the sender's address (`sourceKey`), or from no source
   * for no per-source limit. `maxLen` is the transport's limit (TCP); over
   * UDP, leave it out. `commit` gets each envelope an assembly completes,
   * with its zone's cap. `nowMs` is the time of the response rate, in
   * milliseconds of a clock that does not go back (default: `now` in
   * milliseconds).
   */
  async answer(
    msg: Uint8Array,
    now: number,
    maxLen: number | undefined,
    commit: (envelope: Uint8Array, cap: number) => Promise<Answer>,
    source?: string,
    nowMs = now * 1000,
  ): Promise<Exchange> {
    const parsed = parseQuery(msg);
    if (maxLen === undefined && source !== undefined) {
      // N12 rule 3: every datagram counts. Over the rate it is not
      // processed: the question alone with TC, or nothing, in turn; a
      // message that cannot be read as a query gets nothing in either turn.
      const turn = this.#sources.take(source, Math.floor(nowMs));
      if (turn !== "answer") {
        return turn === "truncate" && "query" in parsed
          ? { reply: encodeResponse(parsed.query, RCODE_NOERROR, [], [], 0) }
          : {};
      }
    }
    if ("ignored" in parsed) {
      return {};
    }
    if ("reply" in parsed) {
      return { reply: parsed.reply };
    }
    const q = parsed.query;
    // N12 rule 2: over UDP, at most the query's own limit and 4 times the query.
    const limit = maxLen ?? Math.min(udpMax(q), ANSWER_FACTOR * msg.length);
    const labels = q.labels.map((l) => ascii.decode(l));
    let zone: Zone | undefined;
    let c: Classified = { kind: "out-of-zone" };
    for (const z of this.#zones) {
      c = classify(labels, z.labels);
      if (c.kind !== "out-of-zone") {
        zone = z;
        break;
      }
    }
    if (zone === undefined || q.qclass !== CLASS_IN) {
      return { reply: encodeResponse(q, RCODE_REFUSED, [], [], limit) };
    }
    let frame: Answer | undefined;
    if (q.qtype === TYPE_TXT && c.kind === "frame") {
      const cap = zone.assembler.cap;
      frame = await zone.assembler.frame(now, c.frame, (env) => commit(env, cap), source);
    } else if (q.qtype === TYPE_TXT && c.kind === "malformed") {
      frame = "malformed";
    }
    const soa: ResourceRecord = {
      owner: { text: zone.text },
      ttl: 0,
      soa: {
        mname: zone.text,
        rname: `hostmaster.${zone.text}`,
        serial: 1,
        refresh: 3600,
        retry: 600,
        expire: 86400,
        minimum: 0,
      },
    };
    const apex = labels.length === zone.labels.length;
    let answers: ResourceRecord[] = [];
    let authority: ResourceRecord[] = [];
    if (frame !== undefined) {
      answers = [{ owner: { question: true }, ttl: 0, txt: [frame] }];
    } else if (apex && q.qtype === TYPE_SOA) {
      answers = [soa];
    } else if (apex && q.qtype === TYPE_NS) {
      answers = [{ owner: { text: zone.text }, ttl: 3600, ns: zone.text }];
    } else {
      authority = [soa];
    }
    const reply = encodeResponse(q, RCODE_NOERROR, answers, authority, limit);
    return frame === undefined ? { reply } : { reply, frame };
  }
}

export interface ServeDnsOptions extends Limits {
  /** The drop: `commit(envelope, { cap })` of @starside-io/nightside-drop. */
  drop: Committer;
  /** The zones of the descriptor's `dns` carriers, each with its cap. */
  zones: readonly ZoneOptions[];
  /** The address to listen on. Default `127.0.0.1`; `0.0.0.0` or `::` for every interface. */
  host?: string;
  /** The port, UDP and TCP. Default 53; 0 for one the system picks (the same for both). */
  port?: number;
  /** The clock, Unix seconds. Default: `Date.now()`. */
  now?: () => number;
  /** Per-frame log lines (`2026-12-07T10:00:00Z dns more`): the hour and the answer only. */
  log?: (line: string) => void;
}

/** A running name server. */
export interface DnsServer {
  readonly host: string;
  readonly port: number;
  close(): Promise<void>;
}

/** The most TCP connections at once. */
const MAX_CONNECTIONS = 16;
/** The most queries one TCP connection carries. */
const MAX_QUERIES = 64;
/** The most UDP queries being answered at once (N12, decision 23). */
const MAX_UDP_IN_FLIGHT = 64;
/** The longest query read, bytes. */
const QUERY_MAX = 4096;
/** Idle timeout of a TCP connection, and its whole life, milliseconds. */
const IO_TIMEOUT_MS = 10_000;
const CONNECTION_DEADLINE_MS = 30_000;

function hour(now: number): string {
  return `${new Date((now - (now % 3600)) * 1000).toISOString().slice(0, 19)}Z`;
}

/**
 * Starts the name server on UDP and TCP. Nothing a query carries can make
 * it throw: a message that cannot be read gets FORMERR or nothing, and a
 * failing commit is answered as the drop's error.
 */
export async function serveDns(options: ServeDnsOptions): Promise<DnsServer> {
  const server = new NameServer(options.zones, options);
  const host = options.host ?? "127.0.0.1";
  const clock = options.now ?? (() => Math.floor(Date.now() / 1000));
  const commit = async (envelope: Uint8Array, cap: number): Promise<Answer> => {
    try {
      return answerOfCommit(await options.drop.commit(envelope, { cap }));
    } catch {
      return "full";
    }
  };
  // The response rate has a clock of its own that never goes back, as the
  // drop's clock may be fixed (tests) or step (a system clock).
  const started = performance.now();
  const clockMs = () => Math.floor(performance.now() - started);
  const answer = async (msg: Uint8Array, maxLen: number | undefined, source: string) => {
    const now = clock();
    try {
      const ex = await server.answer(msg, now, maxLen, commit, source, clockMs());
      if (ex.frame !== undefined && options.log !== undefined) {
        options.log(`${hour(now)} dns ${ex.frame}`);
      }
      return ex.reply;
    } catch {
      return undefined;
    }
  };

  let connections = 0;
  const sockets = new Set<Socket>();
  const onConnection = (socket: Socket) => {
    if (connections >= MAX_CONNECTIONS) {
      socket.destroy();
      return;
    }
    connections += 1;
    sockets.add(socket);
    const source = sourceKey((socket as { remoteAddress?: string }).remoteAddress ?? "");
    let buffered = new Uint8Array(0);
    let queries = 0;
    let busy = Promise.resolve();
    const deadline = setTimeout(() => socket.destroy(), CONNECTION_DEADLINE_MS);
    socket.setTimeout(IO_TIMEOUT_MS);
    socket.on("timeout", () => socket.destroy());
    socket.on("error", () => socket.destroy());
    socket.on("close", () => {
      clearTimeout(deadline);
      connections -= 1;
      sockets.delete(socket);
    });
    socket.on("data", (chunk) => {
      const next = new Uint8Array(buffered.length + chunk.length);
      next.set(buffered);
      next.set(chunk, buffered.length);
      buffered = next;
      while (buffered.length >= 2) {
        const len = ((buffered[0] as number) << 8) | (buffered[1] as number);
        if (len < 12 || len > QUERY_MAX || queries >= MAX_QUERIES) {
          socket.destroy();
          return;
        }
        if (buffered.length < 2 + len) {
          return;
        }
        const msg = buffered.slice(2, 2 + len);
        buffered = buffered.slice(2 + len);
        queries += 1;
        // Answers go back in the order the queries came.
        busy = busy.then(async () => {
          const reply = await answer(msg, MESSAGE_MAX, source);
          if (reply === undefined) {
            socket.destroy();
          } else {
            socket.write(tcpFrame(reply));
          }
        });
      }
    });
  };

  // With port 0 the system picks a free UDP port, which TCP may hold
  // already: then close and pick again, up to 16 times. A named port
  // fails at once.
  let udp: UdpSocket;
  let tcp: Server;
  for (let tries = 1; ; tries += 1) {
    const u = createSocket(isIPv6(host) ? "udp6" : "udp4");
    await new Promise<void>((resolve, reject) => {
      u.once("error", reject);
      u.once("listening", resolve);
      u.bind(options.port ?? 53, host);
    });
    const t = createServer(onConnection);
    try {
      await new Promise<void>((resolve, reject) => {
        t.once("error", reject);
        t.listen(u.address().port, host, resolve);
      });
      udp = u;
      tcp = t;
      break;
    } catch (e) {
      u.close();
      if (options.port !== 0 || tries >= 16) {
        throw e;
      }
    }
  }
  const port = udp.address().port;
  udp.on("error", () => {});
  // A datagram beyond the answers in flight is dropped unprocessed, as one
  // over the response rate is.
  let inFlight = 0;
  udp.on("message", (msg, rinfo) => {
    if (msg.length > QUERY_MAX || inFlight >= MAX_UDP_IN_FLIGHT) {
      return;
    }
    inFlight += 1;
    void (async () => {
      try {
        const reply = await answer(msg, undefined, sourceKey(rinfo.address));
        if (reply !== undefined) {
          udp.send(reply, rinfo.port, rinfo.address);
        }
      } catch {
        // A clock that throws, or a send on a closed socket: no answer.
      } finally {
        inFlight -= 1;
      }
    })();
  });
  tcp.on("error", () => {});
  // Source keys and assemblies go on time even when no query comes (N12 rule 1).
  const sweep = setInterval(() => server.expire(clock(), clockMs()), 1000);
  (sweep as unknown as { unref(): void }).unref();

  return {
    host,
    port,
    close: () =>
      new Promise<void>((resolve) => {
        clearInterval(sweep);
        for (const s of sockets) {
          s.destroy();
        }
        udp.close(() => tcp.close(() => resolve()));
      }),
  };
}
