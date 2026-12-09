// SPDX-License-Identifier: Apache-2.0 OR MIT
// An in-memory store for tests and demos. Everything is lost when the
// process ends.

import type { PutOutcome, Store } from "./index.js";

export interface MemoryStore extends Store {
  put(key: Uint8Array, value: Uint8Array, expiry: number, now: number): PutOutcome;
  get(key: Uint8Array, now: number): Uint8Array | undefined;
  list(prefix: Uint8Array, start: Uint8Array, limit: number, now: number): Uint8Array[];
  delete(key: Uint8Array): void;
  hasRoom(bytes: number): boolean;
  /** Every entry, expired or not, in key order. */
  entries(): { key: Uint8Array; value: Uint8Array; expiry: number }[];
  /** Removes every entry whose expiry is at or before `now`. */
  sweep(now: number): void;
}

/** Bytewise order of two keys. */
export function compareBytes(a: Uint8Array, b: Uint8Array): number {
  const n = Math.min(a.length, b.length);
  for (let i = 0; i < n; i++) {
    const d = (a[i] as number) - (b[i] as number);
    if (d !== 0) {
      return d;
    }
  }
  return a.length - b.length;
}

function id(key: Uint8Array): string {
  let out = "";
  for (const b of key) {
    out += b.toString(16).padStart(2, "0");
  }
  return out;
}

/** The first index of `order` above `target` (`strict`) or at least `target`. */
function bound(order: string[], target: string, strict: boolean): number {
  let lo = 0;
  let hi = order.length;
  while (lo < hi) {
    const mid = (lo + hi) >>> 1;
    const at = order[mid] as string;
    if (at < target || (strict && at === target)) {
      lo = mid + 1;
    } else {
      hi = mid;
    }
  }
  return lo;
}

/**
 * A store in a `Map`. With `quota`, `hasRoom` is false once the values it
 * holds and the new bytes would exceed that many bytes. The keys are also
 * kept in order (lowercase hex sorts as the bytes do), so a `list` costs the
 * keys it returns and the expired ones among them, whatever else the store
 * holds: a listing of one upload's chunks stays bounded (H29).
 */
export function memoryStore(options: { quota?: number } = {}): MemoryStore {
  const map = new Map<string, { key: Uint8Array; value: Uint8Array; expiry: number }>();
  const order: string[] = [];
  let held = 0;
  const live = (key: Uint8Array, now: number) => {
    const entry = map.get(id(key));
    return entry !== undefined && entry.expiry > now ? entry : undefined;
  };
  const remove = (k: string) => {
    const entry = map.get(k);
    if (entry === undefined) {
      return;
    }
    held -= entry.value.length;
    map.delete(k);
    const at = bound(order, k, false);
    if (order[at] === k) {
      order.splice(at, 1);
    }
  };
  return {
    put(key, value, expiry, now) {
      if (live(key, now) !== undefined) {
        return "existed";
      }
      const k = id(key);
      remove(k);
      map.set(k, { key: key.slice(), value: value.slice(), expiry });
      held += value.length;
      order.splice(bound(order, k, false), 0, k);
      return "created";
    },
    get(key, now) {
      return live(key, now)?.value.slice();
    },
    list(prefix, start, limit, now) {
      const p = id(prefix);
      const s = id(start);
      const out: Uint8Array[] = [];
      for (let i = s < p ? bound(order, p, false) : bound(order, s, true); i < order.length; i++) {
        const k = order[i] as string;
        if (!k.startsWith(p) || out.length >= limit) {
          break;
        }
        const entry = map.get(k);
        if (entry !== undefined && entry.expiry > now) {
          out.push(entry.key.slice());
        }
      }
      return out;
    },
    delete(key) {
      remove(id(key));
    },
    hasRoom(bytes) {
      return options.quota === undefined || held + bytes <= options.quota;
    },
    entries() {
      return order.flatMap((k) => {
        const e = map.get(k);
        return e === undefined
          ? []
          : [{ key: e.key.slice(), value: e.value.slice(), expiry: e.expiry }];
      });
    },
    sweep(now) {
      for (const [k, e] of [...map]) {
        if (e.expiry <= now) {
          remove(k);
        }
      }
    },
  };
}
