// SPDX-License-Identifier: Apache-2.0 OR MIT
// The messages folder (spec/plugins.md P10): the CLI's `--out-dir` layout
// (`{id}/part-{n}`, `{id}/reply-to`), plus `message.json` and
// `results.json` the server writes. A directory `{id}` that holds files is
// a message taken (H39). Every name is built from a checked id; no symbolic
// link inside the folder is followed (P15, rule 8); files are created with
// mode 0600 and directories with 0700.

import { constants } from "node:fs";
import { lstat, mkdir, open, readdir, rename, rm, rmdir } from "node:fs/promises";
import { join } from "node:path";
import { ID_PATTERN, isObject, LABEL } from "./schema.js";

declare module "node:fs/promises" {
  interface Stats {
    readonly mtimeMs: number;
  }
}

/** The kinds of a part (spec/schema.md). */
export type Kind = "text" | "json" | "file" | "secret" | "ref";

/** `message.json`: the checked facts and the manifest's sender data. */
export interface MessageFile {
  v: 1;
  id: string;
  profile: string;
  hour: number;
  canReply: boolean;
  type: string;
  from?: string;
  body?: number;
  parts: { part: number; kind: string; size: number; name?: string; media?: string }[];
}

/** One entry of `results.json`: a processor's run, or the agent's labels. */
export interface StoredResult {
  name: string;
  failed?: true;
  labels?: string[];
  note?: string;
  advice?: "keep" | "discard";
}

/** What the folder holds for one message. */
export interface Stored {
  id: string;
  /** `message.json`, when the server stored it and it reads; absent for a message the CLI stored. */
  meta: MessageFile | undefined;
  /** Each `part-{n}` file, n from 1 with no gap, and its size. */
  parts: { part: number; size: number }[];
  /** Whether a `reply-to` file is there. */
  canReply: boolean;
  results: StoredResult[];
}

const ID = new RegExp(ID_PATTERN);
const WORK = /^[a-z2-7]{52}\.collect-[\da-f]{16}$/;
export const REPLY_FILE = "reply-to";
const MESSAGE_FILE = "message.json";
const RESULTS_FILE = "results.json";
/** The largest `message.json`, `results.json` or `reply-to` read. */
const SMALL_FILE = 1 << 20;
/** Parts read in pieces of this size. */
const PIECE = 1 << 20;

/** The reference of a message (P14). */
export const refOf = (id: string) => `module://nightside/message/${id}`;

/** Whether `id` is an envelope id in text form. */
export const isId = (id: unknown): id is string => typeof id === "string" && ID.test(id);

const notFound = (e: unknown) => (e as { code?: unknown } | null)?.code === "ENOENT";

const isCount = (v: unknown): v is number =>
  typeof v === "number" && Number.isSafeInteger(v) && v >= 0;
const optString = (v: unknown) => v === undefined || typeof v === "string";

function readMessageFile(id: string, v: unknown): MessageFile | undefined {
  if (
    !isObject(v) ||
    v.v !== 1 ||
    v.id !== id ||
    typeof v.profile !== "string" ||
    !isCount(v.hour) ||
    typeof v.canReply !== "boolean" ||
    typeof v.type !== "string" ||
    !optString(v.from) ||
    !(v.body === undefined || isCount(v.body)) ||
    !Array.isArray(v.parts)
  ) {
    return undefined;
  }
  const parts = v.parts as unknown[];
  const ok = parts.every(
    (p, i) =>
      isObject(p) &&
      p.part === i + 1 &&
      typeof p.kind === "string" &&
      isCount(p.size) &&
      optString(p.name) &&
      optString(p.media),
  );
  return ok ? (v as unknown as MessageFile) : undefined;
}

function readResults(v: unknown): StoredResult[] {
  if (!isObject(v) || v.v !== 1 || !Array.isArray(v.results)) {
    return [];
  }
  const out: StoredResult[] = [];
  for (const r of v.results as unknown[]) {
    if (!isObject(r) || typeof r.name !== "string") {
      continue;
    }
    const entry: StoredResult = { name: r.name };
    if (r.failed === true) {
      entry.failed = true;
    }
    if (Array.isArray(r.labels)) {
      entry.labels = (r.labels as unknown[]).filter(
        (l): l is string => typeof l === "string" && LABEL.test(l),
      );
    }
    if (typeof r.note === "string") {
      entry.note = r.note;
    }
    if (r.advice === "keep" || r.advice === "discard") {
      entry.advice = r.advice;
    }
    out.push(entry);
  }
  return out;
}

/** One holder at a time, in the order asked (P15, rule 10). */
export class Lock {
  #tail: Promise<void> = Promise.resolve();

  /** Runs `work` once every earlier holder is done. */
  run<T>(work: () => Promise<T>): Promise<T> {
    const result = this.#tail.then(work);
    this.#tail = result.then(
      () => undefined,
      () => undefined,
    );
    return result;
  }
}

/** The messages folder at `root`. */
export class Folder {
  readonly root: string;
  readonly #writes = new Lock();

  constructor(root: string) {
    this.root = root;
  }

  /** The directory of a message. Throws for anything but an id. */
  dirOf(id: string): string {
    if (!isId(id)) {
      throw new TypeError("not an envelope id");
    }
    return join(this.root, id);
  }

  /** The absolute path of a stored part file. */
  partPath(id: string, part: number): string {
    return join(this.dirOf(id), `part-${part}`);
  }

  /** Whether `path` is a directory itself, not a link to one. */
  async #isDir(path: string): Promise<boolean> {
    try {
      return (await lstat(path)).isDirectory();
    } catch (e) {
      if (notFound(e)) {
        return false;
      }
      throw e;
    }
  }

  /** Whether the folder holds message `id`: a directory `{id}` with files (H39). */
  async isStored(id: string): Promise<boolean> {
    const dir = this.dirOf(id);
    return (await this.#isDir(dir)) && (await readdir(dir)).length > 0;
  }

  /** Every stored message id, in no order. A missing folder holds none. */
  async ids(): Promise<string[]> {
    let names: string[];
    try {
      names = await readdir(this.root);
    } catch (e) {
      if (notFound(e)) {
        return [];
      }
      throw e;
    }
    const out: string[] = [];
    for (const name of names.filter((n) => ID.test(n))) {
      if (await this.isStored(name)) {
        out.push(name);
      }
    }
    return out;
  }

  /** A regular file in a message's directory, not followed if it is a link; undefined if absent. */
  async #fileSize(id: string, name: string): Promise<number | undefined> {
    try {
      const s = await lstat(join(this.dirOf(id), name));
      return s.isFile() ? s.size : undefined;
    } catch (e) {
      if (notFound(e)) {
        return undefined;
      }
      throw e;
    }
  }

  /** Reads `length` bytes from `offset` of a file of message `id`, never through a link. */
  async read(id: string, name: string, offset = 0, length?: number): Promise<Uint8Array> {
    const file = await open(join(this.dirOf(id), name), constants.O_RDONLY | constants.O_NOFOLLOW);
    try {
      const stat = await file.stat();
      if (!stat.isFile()) {
        throw new Error("not a regular file");
      }
      const size = Math.max(0, Math.min(stat.size - offset, length ?? stat.size));
      const bytes = new Uint8Array(size);
      let at = 0;
      while (at < size) {
        const { bytesRead } = await file.read(bytes, at, size - at, offset + at);
        if (bytesRead === 0) {
          break;
        }
        at += bytesRead;
      }
      return bytes.subarray(0, at);
    } finally {
      await file.close();
    }
  }

  async #readJson(id: string, name: string): Promise<unknown> {
    const size = await this.#fileSize(id, name);
    if (size === undefined || size > SMALL_FILE) {
      return undefined;
    }
    try {
      return JSON.parse(
        new TextDecoder("utf-8", { fatal: true }).decode(await this.read(id, name)),
      );
    } catch {
      return undefined;
    }
  }

  /** The `reply-to` file's bytes, or undefined. */
  async replyTo(id: string): Promise<Uint8Array | undefined> {
    const size = await this.#fileSize(id, REPLY_FILE);
    return size === undefined || size > SMALL_FILE ? undefined : this.read(id, REPLY_FILE);
  }

  /** What the folder holds for message `id`, or undefined when it is not stored. */
  async stored(id: string): Promise<Stored | undefined> {
    if (!isId(id) || !(await this.isStored(id))) {
      return undefined;
    }
    const meta = readMessageFile(id, await this.#readJson(id, MESSAGE_FILE));
    const parts: { part: number; size: number }[] = [];
    for (let part = 1; ; part++) {
      const size = await this.#fileSize(id, `part-${part}`);
      if (size === undefined) {
        break;
      }
      parts.push({ part, size });
    }
    return {
      id,
      meta,
      parts,
      canReply: (await this.#fileSize(id, REPLY_FILE)) !== undefined,
      results: readResults(await this.#readJson(id, RESULTS_FILE)),
    };
  }

  /** Whether a part's bytes are all valid UTF-8, read in pieces. */
  async utf8(id: string, part: number): Promise<boolean> {
    const decoder = new TextDecoder("utf-8", { fatal: true });
    try {
      for (let offset = 0; ; offset += PIECE) {
        const piece = await this.read(id, `part-${part}`, offset, PIECE);
        if (piece.length === 0) {
          decoder.decode();
          return true;
        }
        decoder.decode(piece, { stream: true });
      }
    } catch {
      return false;
    }
  }

  /** Creates the folder, mode 0700, when it is missing. */
  async ensure(): Promise<void> {
    await mkdir(this.root, { recursive: true, mode: 0o700 });
  }

  /** Removes `path` whether it is a directory, a file or a link, never following a link. */
  async #remove(path: string): Promise<void> {
    await rm(path, { recursive: true, force: true });
  }

  /**
   * Writes message `id` with `write` into `{id}.collect-{r}`, then renames
   * it to `{id}` (P10, rules 1 to 3); never touches `{id}.partial`.
   * Returns false, keeping nothing, when another writer stored `{id}` first.
   */
  async store(id: string, write: (dir: string) => Promise<void>): Promise<boolean> {
    const dir = this.dirOf(id);
    const work = `${dir}.collect-${crypto.randomUUID().replace(/-/g, "").slice(-16)}`;
    await this.ensure();
    await mkdir(work, { mode: 0o700 });
    try {
      await write(work);
      // An empty directory, as a failed write leaves.
      await rmdir(dir).catch(() => undefined);
      await rename(work, dir);
      return true;
    } catch (e) {
      await this.#remove(work);
      if (await this.isStored(id)) {
        return false;
      }
      throw e;
    }
  }

  /** P10, rule 4: removes each `{id}.collect-{r}` older than a day. */
  async sweep(): Promise<void> {
    for (const name of (await readdir(this.root)).filter((n) => WORK.test(n))) {
      const path = join(this.root, name);
      if (Date.now() - (await lstat(path)).mtimeMs > 864e5) {
        await this.#remove(path);
      }
    }
  }

  /** Writes `results.json` of message `id` after `change` on its current results, one writer at a time. */
  updateResults(id: string, change: (results: StoredResult[]) => StoredResult[]): Promise<void> {
    return this.#writes.run(async () => {
      const dir = this.dirOf(id);
      if (!(await this.#isDir(dir))) {
        throw new Error("not stored");
      }
      const results = change(readResults(await this.#readJson(id, RESULTS_FILE)));
      const tmp = join(dir, `${RESULTS_FILE}.tmp`);
      await this.#remove(tmp);
      await writeNew(tmp, new TextEncoder().encode(`${JSON.stringify({ v: 1, results })}\n`));
      await rename(tmp, join(dir, RESULTS_FILE));
    });
  }
}

/**
 * Creates `path` (never over anything, never through a link), mode 0600,
 * and writes each piece `pieces` gives, in order.
 */
export async function writePieces(path: string, pieces: AsyncIterable<Uint8Array>): Promise<void> {
  const file = await open(
    path,
    constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL | constants.O_NOFOLLOW,
    0o600,
  );
  try {
    for await (const bytes of pieces) {
      let at = 0;
      while (at < bytes.length) {
        const { bytesWritten } = await file.write(bytes.subarray(at));
        at += bytesWritten;
      }
    }
    await file.sync();
  } finally {
    await file.close();
  }
}

/** Creates `path` (never over anything, never through a link), mode 0600, and writes `bytes`. */
export function writeNew(path: string, bytes: Uint8Array): Promise<void> {
  return writePieces(
    path,
    (async function* () {
      yield bytes;
    })(),
  );
}

/** `message.json`'s bytes. */
export function messageFile(meta: MessageFile): Uint8Array {
  return new TextEncoder().encode(`${JSON.stringify(meta)}\n`);
}

export { MESSAGE_FILE };
