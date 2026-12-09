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
//   DIR/c/GROUP/SLOT
//                  a chunk entry of an upload (spec/carriers/http.md H29): a
//                  key of 66 bytes starting `c/`, its first 50 bytes (`c/`,
//                  the envelope id and the upload's generation) as GROUP and
//                  the last 16 (the part and index) as SLOT, both base32hex.
//                  A listing of one upload's chunks reads its own directory
//                  only, whatever else the store holds.
//   DIR/.tmp/...   files being written, and entries being removed.

import {
  link,
  mkdir,
  open,
  readdir,
  readFile,
  rename,
  rmdir,
  stat,
  unlink,
} from "node:fs/promises";
import { join } from "node:path";
import type { PutOutcome, Store } from "./index.js";
import { compareBytes } from "./memory-store.js";

const ALPHABET = "0123456789abcdefghijklmnopqrstuv";
const KEY_MAX = 128;
const TMP = ".tmp";
const CHUNKS = "c";
/** A chunk key: `c/`, 48 bytes of group, 16 of slot. */
const CHUNK_KEY = 66;
const GROUP = 50;
/** A file left in .tmp by a crash is removed by `sweep` once this old. */
const STALE_TMP_MS = 3_600_000;

export interface FileStore extends Store {
  put(key: Uint8Array, value: Uint8Array, expiry: number, now: number): Promise<PutOutcome>;
  get(key: Uint8Array, now: number): Promise<Uint8Array | undefined>;
  list(prefix: Uint8Array, start: Uint8Array, limit: number, now: number): Promise<Uint8Array[]>;
  delete(key: Uint8Array): Promise<void>;
  /** Whether storing `bytes` more stays within the quota; always true without one. */
  hasRoom(bytes: number): Promise<boolean>;
  /**
   * Removes every entry whose expiry is at or before `now`, and files a
   * crash left half written. Returns how many entries it removed. Run it at
   * least once a day (H13: bytes go within 86,400 seconds of expiry);
   * `serve.js` runs it every hour, through the drop's `sweep`.
   */
  sweep(now: number): Promise<number>;
}

/** Whether a key is a chunk key, kept in a directory per upload. */
function isChunk(key: Uint8Array): boolean {
  return key.length === CHUNK_KEY && key[0] === 0x63 && key[1] === 0x2f;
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

/** The names in a directory; none when it does not exist. */
async function names(at: string): Promise<string[]> {
  try {
    return await readdir(at);
  } catch (e) {
    if (code(e) === "ENOENT") {
      return [];
    }
    throw e;
  }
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
 *
 * With `quota`, `hasRoom` is false once the files it holds and the new bytes
 * would exceed that many bytes. The count starts from the files on disk and
 * follows this process's writes; several processes on one directory each
 * keep their own count.
 */
export function fileStore(dir: string, options: { quota?: number } = {}): FileStore {
  const tmpDir = join(dir, TMP);
  const chunkDir = join(dir, CHUNKS);
  let used: Promise<number> | undefined;
  let delta = 0;
  /** The bytes of every entry file, counted once. */
  const count = async (): Promise<number> => {
    let total = 0;
    const add = async (path: string) => {
      for (const name of await names(path)) {
        if (decodeKey(name) !== undefined) {
          total += await stat(join(path, name)).then(
            (s) => s.size,
            () => 0,
          );
        }
      }
    };
    await add(dir);
    for (const group of await names(chunkDir)) {
      if (decodeKey(group) !== undefined) {
        await add(join(chunkDir, group));
      }
    }
    return total;
  };
  const track = (bytes: number) => {
    delta += bytes;
  };
  let ready: Promise<unknown> | undefined;
  const prepare = () => {
    ready ??= mkdir(tmpDir, { recursive: true, mode: 0o700 }).catch((e) => {
      ready = undefined;
      throw e;
    });
    return ready;
  };

  /** The path of an entry, and its directory. */
  function pathOf(key: Uint8Array): { path: string; parent: string } {
    if (isChunk(key)) {
      const parent = join(chunkDir, encodeKey(key.subarray(0, GROUP)));
      return { path: join(parent, encodeKey(key.subarray(GROUP))), parent };
    }
    return { path: join(dir, encodeKey(key)), parent: dir };
  }

  /** Makes a directory entry durable, where the platform allows it. */
  async function syncDir(at: string = dir): Promise<void> {
    try {
      const handle = await open(at, "r");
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
      track(
        -(await stat(aside).then(
          (s) => s.size,
          () => 0,
        )),
      );
      return true;
    } finally {
      await unlink(aside).catch(() => {});
    }
  }

  return {
    async put(key, value, expiry, now) {
      const { path, parent } = pathOf(key);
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
            await syncDir(parent);
            track(8 + value.length);
            return "created";
          } catch (e) {
            if (code(e) === "ENOENT" && parent !== dir) {
              // An upload's first chunk, or its directory just swept away
              // while empty: make it and try again.
              await mkdir(parent, { recursive: true, mode: 0o700 });
              continue;
            }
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
        bytes = await readFile(pathOf(key).path);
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
      const out: Uint8Array[] = [];
      const starts = (key: Uint8Array, head: Uint8Array) =>
        key.length >= head.length && head.every((b, i) => key[i] === b);
      /** Adds the live keys of one directory, `head` before each decoded name. */
      const take = async (at: string, head: Uint8Array) => {
        const keys: { name: string; key: Uint8Array }[] = [];
        for (const name of await names(at)) {
          const rest = decodeKey(name);
          if (rest === undefined) {
            continue;
          }
          const key = new Uint8Array(head.length + rest.length);
          key.set(head);
          key.set(rest, head.length);
          if (starts(key, prefix) && compareBytes(key, start) > 0) {
            keys.push({ name, key });
          }
        }
        keys.sort((a, b) => compareBytes(a.key, b.key));
        for (const { name, key } of keys) {
          if (out.length >= limit) {
            break;
          }
          const expiry = await readExpiry(join(at, name));
          if (expiry !== undefined && expiry > now) {
            out.push(key);
          }
        }
      };
      const chunks = prefix.length >= 2 && prefix[0] === 0x63 && prefix[1] === 0x2f;
      if (!chunks) {
        await take(dir, new Uint8Array(0));
        return out;
      }
      if (prefix.length >= GROUP) {
        const group = prefix.subarray(0, GROUP);
        await take(join(chunkDir, encodeKey(group)), group);
        return out;
      }
      // Every upload, in order, until the page is full.
      const floor = start.subarray(0, GROUP);
      const groups: { name: string; group: Uint8Array }[] = [];
      for (const name of await names(chunkDir)) {
        const group = decodeKey(name);
        if (
          group !== undefined &&
          group.length === GROUP &&
          starts(group, prefix) &&
          compareBytes(group, floor) >= 0
        ) {
          groups.push({ name, group });
        }
      }
      groups.sort((a, b) => compareBytes(a.group, b.group));
      for (const { name, group } of groups) {
        if (out.length >= limit) {
          break;
        }
        await take(join(chunkDir, name), group);
      }
      return out;
    },

    async delete(key) {
      const { path } = pathOf(key);
      try {
        const size = await stat(path).then((s) => s.size);
        await unlink(path);
        track(-size);
      } catch (e) {
        if (code(e) !== "ENOENT") {
          throw e;
        }
      }
    },

    async hasRoom(bytes) {
      if (options.quota === undefined) {
        return true;
      }
      used ??= count().catch((e) => {
        used = undefined;
        throw e;
      });
      return (await used) + delta + bytes <= options.quota;
    },

    async sweep(now) {
      let removed = 0;
      const sweepDir = async (at: string) => {
        for (const name of await names(at)) {
          if (decodeKey(name) === undefined) {
            continue;
          }
          const path = join(at, name);
          const expiry = await readExpiry(path).catch(() => undefined);
          if (expiry !== undefined && expiry <= now && (await removeIfExpired(path, now))) {
            removed++;
          }
        }
      };
      await sweepDir(dir);
      for (const group of await names(chunkDir)) {
        if (decodeKey(group) === undefined) {
          continue;
        }
        await sweepDir(join(chunkDir, group));
        // An upload's directory left empty goes too; a put that loses this
        // race makes it again.
        await rmdir(join(chunkDir, group)).catch(() => {});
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
