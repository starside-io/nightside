// SPDX-License-Identifier: Apache-2.0 OR MIT
// The folder carrier's file system side, for Node (spec/carriers/folder.md):
// write a message under a temporary name and give it its name without ever
// replacing a file (F3), list the folder (F4 step 1), read a message with
// the id check (F4 steps 2 to 4), and remove it (F4 step 6).

import { link, lstat, open, readdir, readFile, rename, unlink, utimes } from "node:fs/promises";
import { join } from "node:path";
import { envelopeId } from "./envelope-id.js";
import {
  classify,
  type Decision,
  decide,
  type EntryKind,
  firstByteOk,
  messageName,
  randomChars,
  startOfHour,
  tempName,
} from "./names.js";

/** What `writeMessage` did. */
export interface WriteResult {
  /** The envelope id, 52 characters. */
  id: string;
  /** `{id}.nightside`. */
  name: string;
  /**
   * `false` when `{id}.nightside` was already in the folder, before or
   * during the write: the message is there, and nothing was written.
   */
  written: boolean;
}

function errno(e: unknown): string | undefined {
  const code = (e as { code?: unknown } | null)?.code;
  return typeof code === "string" ? code : undefined;
}

async function exists(path: string): Promise<boolean> {
  try {
    await lstat(path);
    return true;
  } catch (e) {
    if (errno(e) === "ENOENT") {
      return false;
    }
    throw e;
  }
}

async function unlinkQuietly(path: string): Promise<void> {
  try {
    await unlink(path);
  } catch {
    // Already gone, or the folder refuses: the owner removes a temporary
    // file older than a day (F4 step 6).
  }
}

/**
 * Writes a compact envelope into `dir` as `{id}.nightside` (F3): stops if
 * that name exists; else writes `.{id}.{r}.tmp` with a fresh `{r}`, flushes
 * it, sets its modification time to the start of the hour, and links it to
 * its name with `link`, which fails when the target exists, then unlinks
 * the temporary name. Where links are not supported, the existence check
 * again and a plain `rename`. Nothing else in the folder is touched.
 *
 * `envelope` must decode strictly as one compact envelope (binary, never
 * armor text, decision 3), or this rejects with a `RangeError` and writes
 * nothing. It does not check the envelope against a descriptor (F5) or the
 * descriptor's `limits.message`: seal with `@starside-io/nightside`, which
 * does.
 */
export async function writeMessage(dir: string, envelope: Uint8Array): Promise<WriteResult> {
  const id = await envelopeId(envelope);
  if (id === undefined) {
    throw new RangeError("not a compact envelope: nothing written");
  }
  const name = messageName(id);
  const target = join(dir, name);
  if (await exists(target)) {
    return { id, name, written: false };
  }
  const tmp = join(dir, tempName(id, randomChars()));
  try {
    const handle = await open(tmp, "wx", 0o644);
    try {
      await handle.writeFile(envelope);
      await handle.sync();
    } finally {
      await handle.close();
    }
    const now = Date.now() / 1000;
    try {
      await utimes(tmp, now, startOfHour(Math.floor(now)));
    } catch {
      // A SHOULD (F3 step 5): a file system that refuses keeps the time.
    }
  } catch (e) {
    await unlinkQuietly(tmp);
    throw e;
  }
  try {
    await link(tmp, target);
  } catch (e) {
    if (errno(e) === "EEXIST" || (await exists(target))) {
      await unlinkQuietly(tmp);
      return { id, name, written: false };
    }
    try {
      await rename(tmp, target);
    } catch (renameError) {
      await unlinkQuietly(tmp);
      throw renameError;
    }
    return { id, name, written: true };
  }
  await unlinkQuietly(tmp);
  return { id, name, written: true };
}

/** A message or temporary file in a listing. */
export interface ListedFile {
  name: string;
  /** The `{id}` of the name, not checked against the bytes. */
  id: string;
  /** Bytes, for display only. */
  size: number;
  /** Modification time, Unix seconds: for display and the stale rule only. */
  modified: number;
}

/** The top level of a folder, by class (F2, F4 step 1), each list in name order. */
export interface FolderListing {
  /** `{id}.nightside` files. */
  messages: ListedFile[];
  /** `.{id}.{r}.tmp` files. */
  temporaries: ListedFile[];
  /** Whether `nightside-descriptor.cbor` is there. */
  descriptor: boolean;
  /** Every other name, which a reader ignores but may show. */
  ignored: string[];
}

/** Lists the top level of `dir`, without following links (F4 step 1). */
export async function listMessages(dir: string): Promise<FolderListing> {
  const listing: FolderListing = { messages: [], temporaries: [], descriptor: false, ignored: [] };
  const entries = await readdir(dir, { withFileTypes: true });
  entries.sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0));
  for (const entry of entries) {
    const kind: EntryKind = entry.isFile() ? "file" : entry.isDirectory() ? "directory" : "other";
    const found = classify(entry.name, kind);
    if (found.class === "message" || found.class === "temporary") {
      let stats: { size: number; mtimeMs: number };
      try {
        stats = await lstat(join(dir, entry.name));
      } catch (e) {
        if (errno(e) === "ENOENT") {
          continue;
        }
        throw e;
      }
      const file = {
        name: entry.name,
        id: found.id,
        size: stats.size,
        modified: Math.floor(stats.mtimeMs / 1000),
      };
      (found.class === "message" ? listing.messages : listing.temporaries).push(file);
    } else if (found.class === "descriptor") {
      listing.descriptor = true;
    } else {
      listing.ignored.push(entry.name);
    }
  }
  return listing;
}

/** What `readMessage` found: the F4 decision, and the envelope when it is `open`. */
export type ReadResult =
  | { decision: "open"; id: string; envelope: Uint8Array }
  | { decision: "skip" | "leave"; id: string }
  | { decision: "report"; id: string; found: string };

export interface ReadOptions {
  /** Whether the owner already holds this id: the file is then not read (`skip`). */
  held?: boolean;
}

/**
 * Reads the message file `name` in `dir` and decides on it (F4 steps 2 to
 * 4): `skip` when `held`; `leave` when its bytes do not decode strictly as
 * an envelope (it may still be arriving); `report` when they decode to
 * another envelope id than the name's, so it must not be opened; `open`
 * with the envelope otherwise. Store it and open it (`open` or `openHead`
 * of `@starside-io/nightside/open`), then `removeMessage`. `name` must be a
 * message name, `{id}.nightside`, or this throws a `RangeError`.
 */
export async function readMessage(
  dir: string,
  name: string,
  options: ReadOptions = {},
): Promise<ReadResult> {
  const found = classify(name, "file");
  if (found.class !== "message") {
    throw new RangeError(`${name} is not a message name, {id}.nightside`);
  }
  const { id } = found;
  if (options.held === true) {
    return { decision: "skip", id };
  }
  const bytes = await readFile(join(dir, name));
  const computed = firstByteOk(bytes) ? await envelopeId(bytes) : undefined;
  const decision: Decision = decide(id, false, computed);
  if (decision === "open") {
    return { decision, id, envelope: bytes };
  }
  if (decision === "report" && computed !== undefined) {
    return { decision, id, found: computed };
  }
  return { decision: "leave", id };
}

/**
 * Removes `{id}.nightside` from `dir`, the folder's only acknowledgement
 * (F4 step 6): call it once the envelope is stored locally. Resolves
 * `false` if it was not there.
 */
export async function removeMessage(dir: string, id: string): Promise<boolean> {
  try {
    await unlink(join(dir, messageName(id)));
    return true;
  } catch (e) {
    if (errno(e) === "ENOENT") {
      return false;
    }
    throw e;
  }
}
