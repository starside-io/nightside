// SPDX-License-Identifier: Apache-2.0 OR MIT
// @starside-io/nightside-carrier-dns/server: the DNS carrier's name server
// (spec/carriers/dns.md, N4 and N5), the same rules as
// crates/nightside-carriers/src/dns/{assembly,server}.rs: the assembler,
// the answers to every query, and a node:dgram and node:net listener that
// hands each complete envelope to a drop's commit function (`commit` of
// @starside-io/nightside-drop, which runs H6 steps 3 to 11 and stores it).
//
// The limits of N12 (limit.ts) apply to the source key the listener gives.
// Assemblies live in memory only, 600 seconds from their first frame, and
// source keys 600 seconds from their last query. The listener keeps an
// address only to answer it and cut it to its key, and its optional log
// gets the hour and the answer text of each frame, nothing else (N6, H14).

import { createSocket, type Socket as UdpSocket } from "node:dgram";
import { createServer, isIPv6, type Server, type Socket } from "node:net";
import { type Answer, answerOfCommit } from "./answer.js";
import {
  CLASS_IN,
  encodeResponse,
  MESSAGE_MAX,
  parseQuery,
  type Query,
  RCODE_NOERROR,
  RCODE_REFUSED,
  type ResourceRecord,
  TYPE_NS,
  TYPE_SOA,
  TYPE_TXT,
  tcpFrame,
  udpMax,
} from "./codec.js";
import { CAP_MAX, classify, type Frame, isZone, tagOf } from "./frames.js";
import {
  ANSWER_FACTOR,
  DEFAULT_BURST,
  DEFAULT_MAX_OPEN_PER_SOURCE,
  DEFAULT_RATE,
  Sources,
  sourceKey,
} from "./limit.js";

export {
  ANSWER_FACTOR,
  DEFAULT_BURST,
  DEFAULT_MAX_OPEN_PER_SOURCE,
  DEFAULT_RATE,
  MAX_SOURCES,
  SOURCE_IDLE,
  sourceKey,
} from "./limit.js";

/** How long an assembly lives from its first frame, seconds (N4). */
export const LIFETIME = 600;
/** The most open assemblies per zone unless told otherwise. */
export const DEFAULT_MAX_OPEN = 64;
/** The most done assemblies kept per zone unless told otherwise. */
export const DEFAULT_MAX_DONE = 4096;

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
  readonly #bySource = new Map<string, number>();

  constructor(
    readonly cap: number,
    readonly maxOpen = DEFAULT_MAX_OPEN,
    readonly maxDone = DEFAULT_MAX_DONE,
    readonly maxOpenPerSource = DEFAULT_MAX_OPEN_PER_SOURCE,
  ) {}

  get openCount(): number {
    return this.#open.size;
  }

  get doneCount(): number {
    return this.#done.size;
  }

  /** How many open assemblies the source key `source` holds. */
  openBy(source: string): number {
    return this.#bySource.get(source) ?? 0;
  }

  #drop(tag: string, open: Open): void {
    this.#open.delete(tag);
    if (open.source !== undefined) {
      const n = this.openBy(open.source) - 1;
      if (n > 0) {
        this.#bySource.set(open.source, n);
      } else {
        this.#bySource.delete(open.source);
      }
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
  frame(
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
    if (open !== undefined && open.count !== frame.count) {
      this.#drop(frame.tag, open);
      return Promise.resolve("malformed");
    }
    if (open === undefined) {
      // N4 step 1 under N12 rule 4, then step 4.
      if (
        source !== undefined &&
        this.maxOpenPerSource > 0 &&
        this.openBy(source) >= this.maxOpenPerSource
      ) {
        return Promise.resolve("busy");
      }
      if (this.#open.size >= this.maxOpen) {
        return Promise.resolve("busy");
      }
      open = {
        started: now,
        count: frame.count,
        slots: Array(frame.count),
        stored: 0,
        filled: 0,
        source,
      };
      this.#open.set(frame.tag, open);
      if (source !== undefined) {
        this.#bySource.set(source, this.openBy(source) + 1);
      }
    }
    const held = open.slots[frame.index - 1];
    if (held !== undefined) {
      return Promise.resolve(equal(held, frame.data) ? "more" : "conflict");
    }
    open.slots[frame.index - 1] = frame.data;
    open.stored += frame.data.length;
    open.filled += 1;
    if (open.stored > this.cap) {
      this.#drop(frame.tag, open);
      return Promise.resolve("too-large");
    }
    if (open.filled < open.count) {
      return Promise.resolve("more");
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

const ascii = new TextDecoder("latin1");

/** A name server's bounds: N12's three take 0 to turn them off. */
export interface Limits {
  /** Open assemblies per zone. Default 64. */
  maxOpen?: number;
  /** Done assemblies kept per zone. Default 4,096. */
  maxDone?: number;
  /** Answers per second per source key over UDP. Default 50. */
  rate?: number;
  /** The burst of those answers. Default 200. */
  burst?: number;
  /** Open assemblies per source key per zone. Default 8. */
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
    this.#sources = new Sources(options.rate ?? DEFAULT_RATE, options.burst ?? DEFAULT_BURST);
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
    const q: Query = parsed.query;
    // N12 rule 2: over UDP, at most ANSWER_FACTOR times the query.
    const limit = Math.min(maxLen ?? Math.min(udpMax(q), ANSWER_FACTOR * msg.length), MESSAGE_MAX);
    const labels = q.labels.map((l) => ascii.decode(l));
    let found: [Zone, ReturnType<typeof classify>] | undefined;
    if (q.qclass === CLASS_IN) {
      for (const zone of this.#zones) {
        const c = classify(labels, zone.labels);
        if (c.kind !== "out-of-zone") {
          found = [zone, c];
          break;
        }
      }
    }
    if (found === undefined) {
      return { reply: encodeResponse(q, RCODE_REFUSED, [], [], limit) };
    }
    const [zone, c] = found;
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
export const MAX_CONNECTIONS = 16;
/** The most queries one TCP connection carries. */
export const MAX_QUERIES = 64;
/** The longest query read, bytes. */
export const QUERY_MAX = 4096;
/** Idle timeout of a TCP connection, and its whole life, milliseconds. */
export const IO_TIMEOUT_MS = 10_000;
export const CONNECTION_DEADLINE_MS = 30_000;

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
  udp.on("message", (msg, rinfo) => {
    if (msg.length > QUERY_MAX) {
      return;
    }
    void answer(msg, undefined, sourceKey(rinfo.address)).then((reply) => {
      if (reply !== undefined) {
        udp.send(reply, rinfo.port, rinfo.address);
      }
    });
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
