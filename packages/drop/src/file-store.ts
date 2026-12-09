// SPDX-License-Identifier: Apache-2.0 OR MIT
// @starside-io/nightside-drop/file-store: a store in one directory, for Node. One file
// per entry; see the README ("fileStore") for how it meets H13 and what it
// cannot guarantee.
//
// Layout, private to this store:
//   DIR/NAME       one entry: its expiry as 8 bytes big-endian, then its value.
//                  NAME is the key in base32hex (RFC 4648 section 7) in lower
//                  case without padding: it keeps bytewise order, and is safe
//                  on case-insensitive file systems.
//   DIR/.tmp/...   files being written, and entries being removed.

import { link, mkdir, open, readdir, readFile, rename, stat, unlink } from "node:fs/promises";
import { join } from "node:path";
import type { PutOutcome, Store } from "./index.js";
import { compareBytes } from "./memory-store.js";

const ALPHABET = "0123456789abcdefghijklmnopqrstuv";
const KEY_MAX = 128;
const TMP = ".tmp";
/** A file left in .tmp by a crash is removed by `sweep` once this old. */
const STALE_TMP_MS = 3_600_000;

export interface FileStore extends Store {
  put(key: Uint8Array, value: Uint8Array, expiry: number, now: number): Promise<PutOutcome>;
  get(key: Uint8Array, now: number): Promise<Uint8Array | undefined>;
  list(prefix: Uint8Array, start: Uint8Array, limit: number, now: number): Promise<Uint8Array[]>;
  delete(key: Uint8Array): Promise<void>;
  /**
   * Removes every entry whose expiry is at or before `now`, and files a
   * crash left half written. Returns how many entries it removed. Run it at
   * least once a day (H13: bytes go within 86,400 seconds of expiry);
   * `serve.js` runs it every hour.
   */
  sweep(now: number): Promise<number>;
}

function encodeKey(key: Uint8Array): string {
  if (key.length === 0 || key.length > KEY_MAX) {
    throw new RangeError("a key is 1 to 128 bytes");
  }
  let out = "";
  let bits = 0;
  let value = 0;
  for (const byte of key) {
    value = (value << 8) | byte;
    bits += 8;
    while (bits >= 5) {
      out += ALPHABET[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
    value &= (1 << bits) - 1;
  }
  if (bits > 0) {
    out += ALPHABET[(value << (5 - bits)) & 31];
  }
  return out;
}

/** The key of a file name, or undefined if it is not one this store wrote. */
function decodeKey(name: string): Uint8Array | undefined {
  const out: number[] = [];
  let bits = 0;
  let value = 0;
  for (const c of name) {
    const digit = ALPHABET.indexOf(c);
    if (digit === -1) {
      return undefined;
    }
    value = ((value << 5) | digit) & 0xfff;
    bits += 5;
    if (bits >= 8) {
      out.push((value >>> (bits - 8)) & 255);
      bits -= 8;
    }
  }
  const key = new Uint8Array(out);
  return key.length > 0 && encodeKey(key) === name ? key : undefined;
}

function code(e: unknown): string | undefined {
  return (e as { code?: string } | null)?.code;
}

function random(): string {
  const bytes = new Uint8Array(16);
  crypto.getRandomValues(bytes);
  return encodeKey(bytes);
}

function expiryOf(header: Uint8Array): number {
  return Number(new DataView(header.buffer, header.byteOffset, 8).getBigUint64(0, false));
}

/**
 * A store in `dir` (created if missing, mode 0700). Every put writes a new
 * file and links it into place, so a reader never sees half a value, and
 * the link fails if the name exists: create if absent, also between
 * processes.
 */
export function fileStore(dir: string): FileStore {
  const tmpDir = join(dir, TMP);
  let ready: Promise<unknown> | undefined;
  const prepare = () => {
    ready ??= mkdir(tmpDir, { recursive: true, mode: 0o700 }).catch((e) => {
      ready = undefined;
      throw e;
    });
    return ready;
  };

  /** Makes a directory entry durable, where the platform allows it. */
  async function syncDir(): Promise<void> {
    try {
      const handle = await open(dir, "r");
      try {
        await handle.sync();
      } finally {
        await handle.close();
      }
    } catch {
      // Some platforms cannot fsync a directory; the file itself is synced.
    }
  }

  /** The expiry of an entry file, or undefined if it is gone. */
  async function readExpiry(path: string): Promise<number | undefined> {
    let handle: Awaited<ReturnType<typeof open>>;
    try {
      handle = await open(path, "r");
    } catch (e) {
      if (code(e) === "ENOENT") {
        return undefined;
      }
      throw e;
    }
    try {
      const header = new Uint8Array(8);
      const { bytesRead } = await handle.read(header, 0, 8, 0);
      if (bytesRead !== 8) {
        throw new Error("a store file is shorter than its header");
      }
      return expiryOf(header);
    } finally {
      await handle.close();
    }
  }

  /**
   * Removes the entry at `path` if it is expired at `now`. It is first
   * renamed away, so a fresh entry another writer linked in meanwhile is
   * seen and put back rather than lost.
   */
  async function removeIfExpired(path: string, now: number): Promise<boolean> {
    const aside = join(tmpDir, `x${random()}`);
    try {
      await rename(path, aside);
    } catch (e) {
      if (code(e) === "ENOENT") {
        return false;
      }
      throw e;
    }
    try {
      const expiry = await readExpiry(aside);
      if (expiry !== undefined && expiry > now) {
        await link(aside, path).catch((e) => {
          if (code(e) !== "EEXIST") {
            throw e;
          }
        });
        return false;
      }
      return true;
    } finally {
      await unlink(aside).catch(() => {});
    }
  }

  return {
    async put(key, value, expiry, now) {
      const path = join(dir, encodeKey(key));
      await prepare();
      const tmp = join(tmpDir, `w${random()}`);
      const handle = await open(tmp, "wx", 0o600);
      try {
        const header = new Uint8Array(8);
        new DataView(header.buffer).setBigUint64(0, BigInt(expiry), false);
        await handle.write(header);
        await handle.write(value);
        await handle.sync();
      } finally {
        await handle.close();
      }
      try {
        for (let attempt = 0; attempt < 3; attempt++) {
          try {
            await link(tmp, path);
            await syncDir();
            return "created";
          } catch (e) {
            if (code(e) !== "EEXIST") {
              throw e;
            }
          }
          const existing = await readExpiry(path);
          if (existing !== undefined && existing > now) {
            return "existed";
          }
          if (existing !== undefined) {
            await removeIfExpired(path, now);
          }
        }
        throw new Error("the entry kept changing under a put");
      } finally {
        await unlink(tmp).catch(() => {});
      }
    },

    async get(key, now) {
      let bytes: Uint8Array;
      try {
        bytes = await readFile(join(dir, encodeKey(key)));
      } catch (e) {
        if (code(e) === "ENOENT") {
          return undefined;
        }
        throw e;
      }
      if (bytes.length < 8) {
        throw new Error("a store file is shorter than its header");
      }
      return expiryOf(bytes) > now ? new Uint8Array(bytes.subarray(8)) : undefined;
    },

    async list(prefix, start, limit, now) {
      let names: string[];
      try {
        names = await readdir(dir);
      } catch (e) {
        if (code(e) === "ENOENT") {
          return [];
        }
        throw e;
      }
      const keys = names
        .map((name) => ({ name, key: decodeKey(name) }))
        .filter(
          (e): e is { name: string; key: Uint8Array } =>
            e.key !== undefined &&
            e.key.length >= prefix.length &&
            prefix.every((b, i) => e.key?.[i] === b) &&
            compareBytes(e.key, start) > 0,
        )
        .sort((a, b) => compareBytes(a.key, b.key));
      const out: Uint8Array[] = [];
      for (const { name, key } of keys) {
        if (out.length >= limit) {
          break;
        }
        const expiry = await readExpiry(join(dir, name));
        if (expiry !== undefined && expiry > now) {
          out.push(key);
        }
      }
      return out;
    },

    async delete(key) {
      try {
        await unlink(join(dir, encodeKey(key)));
      } catch (e) {
        if (code(e) !== "ENOENT") {
          throw e;
        }
      }
    },

    async sweep(now) {
      let removed = 0;
      let names: string[] = [];
      try {
        names = await readdir(dir);
      } catch (e) {
        if (code(e) === "ENOENT") {
          return 0;
        }
        throw e;
      }
      for (const name of names) {
        if (decodeKey(name) === undefined) {
          continue;
        }
        const path = join(dir, name);
        const expiry = await readExpiry(path);
        if (expiry !== undefined && expiry <= now && (await removeIfExpired(path, now))) {
          removed++;
        }
      }
      let leftovers: string[] = [];
      try {
        leftovers = await readdir(tmpDir);
      } catch {
        return removed;
      }
      const cutoff = Date.now() - STALE_TMP_MS;
      for (const name of leftovers) {
        const path = join(tmpDir, name);
        try {
          if ((await stat(path)).mtimeMs < cutoff) {
            await unlink(path);
          }
        } catch {
          // Gone already, or in use by a put that is finishing.
        }
      }
      return removed;
    },
  };
}
