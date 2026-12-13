// SPDX-License-Identifier: Apache-2.0 OR MIT
// The abuse limits of the DNS drop (spec/carriers/dns.md, N12), without
// I/O and without a clock of their own: the source key of an address
// (rule 1) and the response rate per source key over UDP (rule 3). The
// opening limit (rule 4) is kept by the Assembler of server.ts, which
// knows when an assembly is done or dropped. Source keys live in memory
// only; nothing here logs or stores one.

/** Answers per second per source key over UDP, on average (N12 rule 3). */
export const DEFAULT_RATE = 50;
/** The largest burst of answers per source key over UDP (N12 rule 3). */
export const DEFAULT_BURST = 200;
/** Open assemblies one source key may hold per zone (N12 rule 4). */
export const DEFAULT_MAX_OPEN_PER_SOURCE = 8;
/** Seconds a source key is kept after its last query (N12 rule 1). */
export const SOURCE_IDLE = 600;
/** The most source keys kept; past it the key idle longest goes first (N12 rule 1). */
export const MAX_SOURCES = 4096;
/** An answer over UDP is at most this many times its query (N12 rule 2). */
export const ANSWER_FACTOR = 4;

/** The four bytes of a dotted IPv4 address, or `undefined`. */
function ipv4(text: string): number[] | undefined {
  const parts = text.split(".");
  if (parts.length !== 4 || !parts.every((p) => /^\d{1,3}$/.test(p) && Number(p) <= 255)) {
    return undefined;
  }
  return parts.map(Number);
}

/** The bytes of colon-separated IPv6 groups, the last one maybe dotted IPv4; `undefined` if any is not. */
function groups(text: string): number[] | undefined {
  const out: number[] = [];
  for (const part of text === "" ? [] : text.split(":")) {
    const bytes = part.includes(".")
      ? ipv4(part)
      : /^[0-9a-f]{1,4}$/i.test(part)
        ? [Number.parseInt(part, 16) >> 8, Number.parseInt(part, 16) & 0xff]
        : undefined;
    if (bytes === undefined) {
      return undefined;
    }
    out.push(...bytes);
  }
  return out;
}

/** The sixteen bytes of an IPv6 address (its zone, `%lo0`, left out), or `undefined`. */
function ipv6(text: string): number[] | undefined {
  const halves = text.replace(/%.*$/, "").split("::");
  const head = groups(halves[0] as string);
  const tail = halves.length === 2 ? groups(halves[1] as string) : [];
  if (halves.length > 2 || head === undefined || tail === undefined) {
    return undefined;
  }
  // `::` stands for at least one group of zeros; without it there are eight groups.
  const zeros = 16 - head.length - tail.length;
  if (halves.length === 2 ? zeros < 2 : zeros !== 0) {
    return undefined;
  }
  return [...head, ...Array<number>(zeros).fill(0), ...tail];
}

const MAPPED_PREFIX = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff];

/**
 * The source key of an address as a socket reports it (N12 rule 1): an
 * IPv4 address cut to its first 24 bits, an IPv6 address to its first 56.
 * An IPv4-mapped IPv6 address (`::ffff:a.b.c.d`, from a dual-stack
 * socket) is the IPv4 address it maps. Any text that is not an address
 * gets one key shared by all such text.
 */
export function sourceKey(address: string): string {
  let v4 = ipv4(address);
  const v6 = v4 === undefined ? ipv6(address) : undefined;
  if (v6 !== undefined && MAPPED_PREFIX.every((b, i) => v6[i] === b)) {
    v4 = v6.slice(12);
  }
  if (v4 !== undefined) {
    return `4:${v4.slice(0, 3).join(".")}`;
  }
  if (v6 === undefined) {
    return "?";
  }
  return `6:${v6
    .slice(0, 7)
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("")}`;
}

/**
 * What one UDP query from a source key gets (N12 rule 3): `answer` within
 * the rate; over it, not processed. Such queries in a row go in pairs:
 * the first gets `truncate` (the question alone, TC set) and the second
 * `drop` (nothing); a query within the rate ends a pair, so the next one
 * over it is again a first.
 */
export type Turn = "answer" | "truncate" | "drop";

/** One token, in thousandths: a millisecond refills exactly `rate` thousandths. */
const TOKEN = 1000;

interface Bucket {
  /** Tokens left, in thousandths. */
  tokens: number;
  /** The time of its last query, and of its last refill, in milliseconds. */
  last: number;
  /** Whether the last query over the rate got `truncate`. */
  truncated: boolean;
}

/**
 * The response rate per source key over UDP (N12 rules 1 and 3), the time
 * in milliseconds of a clock that does not go back: a token bucket of
 * `burst` tokens refilled at `rate` per second, at most `max` keys, each
 * forgotten SOURCE_IDLE seconds after its last query. A `rate` or `burst`
 * of 0 turns the limit off, and then no key is kept.
 */
export class Sources {
  // In the order of last query, the key idle longest first.
  readonly #keys = new Map<string, Bucket>();

  constructor(
    readonly rate = DEFAULT_RATE,
    readonly burst = DEFAULT_BURST,
    readonly max = MAX_SOURCES,
  ) {}

  /** How many source keys are kept. */
  get size(): number {
    return this.#keys.size;
  }

  /** Forgets every key whose last query is SOURCE_IDLE seconds or more before `nowMs`. */
  expire(nowMs: number): void {
    for (const [key, bucket] of this.#keys) {
      if (nowMs - bucket.last < SOURCE_IDLE * 1000) {
        return;
      }
      this.#keys.delete(key);
    }
  }

  /** Counts one UDP query from `key` at `nowMs` (milliseconds) and says what it gets. */
  take(key: string, nowMs: number): Turn {
    if (this.rate <= 0 || this.burst <= 0) {
      return "answer";
    }
    this.expire(nowMs);
    const full = this.burst * TOKEN;
    const bucket = this.#keys.get(key) ?? { tokens: full, last: nowMs, truncated: false };
    // Moved to the end of the map, as the key queried last; a new key
    // past MAX_SOURCES makes room by forgetting the key idle longest.
    this.#keys.delete(key);
    if (this.#keys.size >= this.max) {
      this.#keys.delete(this.#keys.keys().next().value as string);
    }
    this.#keys.set(key, bucket);
    bucket.tokens = Math.min(full, bucket.tokens + Math.max(0, nowMs - bucket.last) * this.rate);
    bucket.last = Math.max(bucket.last, nowMs);
    if (bucket.tokens >= TOKEN) {
      bucket.tokens -= TOKEN;
      bucket.truncated = false;
      return "answer";
    }
    bucket.truncated = !bucket.truncated;
    return bucket.truncated ? "truncate" : "drop";
  }
}
