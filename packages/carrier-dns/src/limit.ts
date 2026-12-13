// SPDX-License-Identifier: Apache-2.0 OR MIT
// N12 of spec/carriers/dns.md, no I/O, the time given: source keys (rule
// 1) and the UDP response rate (rule 3). Memory only, never logged.

/** N12 rule 3: answers per second, and burst, per source key over UDP. */
export const DEFAULT_RATE = 50;
export const DEFAULT_BURST = 200;
/** N12 rule 4: open assemblies per source key per zone. */
export const DEFAULT_MAX_OPEN_PER_SOURCE = 8;
/** N12 rule 1: seconds a key is kept after its last query, and the most keys. */
export const SOURCE_IDLE = 600;
export const MAX_SOURCES = 4096;
/** N12 rule 2: a UDP answer is at most this many times its query. */
export const ANSWER_FACTOR = 4;

const ipv4 = (text: string): number[] | undefined => {
  const p = text.split(".");
  return p.length === 4 && p.every((x) => /^\d{1,3}$/.test(x) && +x < 256)
    ? p.map(Number)
    : undefined;
};

const groups = (text = ""): number[] =>
  text === ""
    ? []
    : text.split(":").flatMap((p) => {
        const v = Number.parseInt(p, 16);
        return p.includes(".")
          ? (ipv4(p) ?? [Number.NaN])
          : /^[\da-f]{1,4}$/i.test(p)
            ? [v >> 8, v & 255]
            : [Number.NaN];
      });

/**
 * The source key of an address: IPv4 cut to 24 bits, IPv6 to 56; an
 * IPv4-mapped IPv6 address is its IPv4 address. Text that is not an
 * address shares the key `?`.
 */
export function sourceKey(address: string): string {
  const [head, tail, extra] = address.replace(/%.*/, "").split("::");
  const h = groups(head);
  const t = groups(tail);
  const fill = 16 - h.length - t.length;
  let b = ipv4(address);
  if (b === undefined && extra === undefined && (tail === undefined ? !fill : fill > 1)) {
    b = [...h, ...Array<number>(fill).fill(0), ...t];
    if (b.some(Number.isNaN)) {
      return "?";
    }
    if (b.slice(0, 12).join() === "0,0,0,0,0,0,0,0,0,0,255,255") {
      b = b.slice(12);
    } else {
      return `6:${b
        .slice(0, 7)
        .map((x) => x.toString(16).padStart(2, "0"))
        .join("")}`;
    }
  }
  return b === undefined ? "?" : `4:${b.slice(0, 3).join(".")}`;
}

/** What a UDP query gets: within the rate, or over it the question with TC, or nothing, in turn. */
export type Turn = "answer" | "truncate" | "drop";

/** One token, in thousandths: a millisecond refills exactly `rate` thousandths. */
const TOKEN = 1000;

/**
 * Token buckets per source key, the time in milliseconds of a clock that
 * does not go back: `burst` tokens refilled at `rate` per second; at most
 * `max` keys, the one idle longest forgotten first; a key forgotten
 * SOURCE_IDLE seconds after its last query. Over the rate, queries in a
 * row go in pairs, `truncate` then `drop`; one within the rate ends a
 * pair. A `rate` or `burst` of 0 turns it off.
 */
export class Sources {
  // Idle longest first.
  readonly #keys = new Map<string, { tokens: number; last: number; truncated: boolean }>();

  constructor(
    readonly rate = DEFAULT_RATE,
    readonly burst = DEFAULT_BURST,
    readonly max = MAX_SOURCES,
  ) {}

  get size(): number {
    return this.#keys.size;
  }

  /** Forgets every key whose last query is SOURCE_IDLE seconds or more before `nowMs`. */
  expire(nowMs: number): void {
    for (const [key, b] of this.#keys) {
      if (nowMs - b.last < SOURCE_IDLE * 1000) {
        return;
      }
      this.#keys.delete(key);
    }
  }

  /** Counts one UDP query from `key` at `nowMs` (milliseconds). */
  take(key: string, nowMs: number): Turn {
    if (this.rate <= 0 || this.burst <= 0) {
      return "answer";
    }
    this.expire(nowMs);
    const full = this.burst * TOKEN;
    const b = this.#keys.get(key) ?? { tokens: full, last: nowMs, truncated: false };
    this.#keys.delete(key);
    if (this.#keys.size >= this.max) {
      this.#keys.delete(this.#keys.keys().next().value as string);
    }
    this.#keys.set(key, b);
    b.tokens = Math.min(full, b.tokens + Math.max(0, nowMs - b.last) * this.rate);
    b.last = Math.max(b.last, nowMs);
    if (b.tokens >= TOKEN) {
      b.tokens -= TOKEN;
      b.truncated = false;
      return "answer";
    }
    b.truncated = !b.truncated;
    return b.truncated ? "truncate" : "drop";
  }
}
