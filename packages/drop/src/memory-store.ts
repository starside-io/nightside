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

function startsWith(key: Uint8Array, prefix: Uint8Array): boolean {
  return key.length >= prefix.length && prefix.every((b, i) => key[i] === b);
}

function id(key: Uint8Array): string {
  let out = "";
  for (const b of key) {
    out += b.toString(16).padStart(2, "0");
  }
  return out;
}

/**
 * A store in a `Map`. With `quota`, `hasRoom` is false once the values it
 * holds and the new bytes would exceed that many bytes.
 */
export function memoryStore(options: { quota?: number } = {}): MemoryStore {
  const map = new Map<string, { key: Uint8Array; value: Uint8Array; expiry: number }>();
  const live = (key: Uint8Array, now: number) => {
    const entry = map.get(id(key));
    return entry !== undefined && entry.expiry > now ? entry : undefined;
  };
  return {
    put(key, value, expiry, now) {
      if (live(key, now) !== undefined) {
        return "existed";
      }
      map.set(id(key), { key: key.slice(), value: value.slice(), expiry });
      return "created";
    },
    get(key, now) {
      return live(key, now)?.value.slice();
    },
    list(prefix, start, limit, now) {
      return [...map.values()]
        .filter(
          (e) => e.expiry > now && startsWith(e.key, prefix) && compareBytes(e.key, start) > 0,
        )
        .sort((a, b) => compareBytes(a.key, b.key))
        .slice(0, limit)
        .map((e) => e.key.slice());
    },
    delete(key) {
      map.delete(id(key));
    },
    hasRoom(bytes) {
      if (options.quota === undefined) {
        return true;
      }
      let held = 0;
      for (const e of map.values()) {
        held += e.value.length;
      }
      return held + bytes <= options.quota;
    },
    entries() {
      return [...map.values()]
        .sort((a, b) => compareBytes(a.key, b.key))
        .map((e) => ({ key: e.key.slice(), value: e.value.slice(), expiry: e.expiry }));
    },
    sweep(now) {
      for (const [k, e] of map) {
        if (e.expiry <= now) {
          map.delete(k);
        }
      }
    },
  };
}
