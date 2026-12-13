// SPDX-License-Identifier: Apache-2.0 OR MIT
// nightside.collect (spec/plugins.md P9, P10, P3): fetches, opens and
// stores every listed message the folder does not hold, as `collect` of
// @starside-io/nightside/open with `ack: false` (H39), then runs the
// owner's processors on each message stored. Acknowledges nothing.

import { rename } from "node:fs/promises";
import { join } from "node:path";
import {
  collect as collectAll,
  NightsideError,
  type Opened,
  type OpenedHead,
  type PartReader,
  replyToText,
} from "@starside-io/nightside/open";
import { addressErrors, callOptions, codeOf, needDrop, ownDrop } from "../drop.js";
import { MESSAGES, NightsideToolError } from "../errors.js";
import {
  type Folder,
  MESSAGE_FILE,
  type MessageFile,
  messageFile,
  REPLY_FILE,
  refOf,
  type StoredResult,
  writeNew,
  writePieces,
} from "../folder.js";
import { needKey, withKey } from "../keyfile.js";
import { runProcessors } from "../processors.js";
import { SCHEMAS } from "../schema.js";
import { BOUND, type Context, emit, needFolder, type ToolDef } from "./common.js";

/** A failure of this machine's folder, not of a copy. */
class LocalError extends Error {}

/** The store callback's own stop: at most BOUND messages stored per call (P11). */
const FULL = new Error("full");

const isLocal = (e: unknown) =>
  e instanceof LocalError || typeof (e as { syscall?: unknown } | null)?.syscall === "string";

/** Only that the key file holds no key for the message (H39): not a failed copy. */
const notForKey = (e: unknown) =>
  e instanceof NightsideError && (e.reason === "NoMatchingWrap" || e.reason === "SuiteNotHeld");

const isHead = (m: Opened | OpenedHead): m is OpenedHead => "readPart" in m;

async function* provisional(reader: PartReader): AsyncGenerator<Uint8Array> {
  for await (const piece of reader.chunks()) {
    yield piece.provisionalBytes;
    piece.provisionalBytes.fill(0);
  }
}

/** Writes part `n` of a message read in pieces: provisional bytes to a temporary name, renamed once accepted. */
async function writeLargePart(dir: string, head: OpenedHead, n: number): Promise<void> {
  const reader = await head.readPart(n);
  try {
    const final = join(dir, `part-${n}`);
    if (reader.kind === "secret") {
      const accepted = await reader.finish();
      const secret = accepted.secret ?? new Uint8Array(0);
      try {
        await writeNew(final, secret);
      } finally {
        secret.fill(0);
      }
      return;
    }
    const tmp = join(dir, `part-${n}.tmp`);
    await writePieces(tmp, provisional(reader));
    await reader.finish();
    await rename(tmp, final);
  } finally {
    reader.close();
  }
}

/** Stores one opened copy in the folder (P10). Undefined when another writer stored it first. */
async function store(
  folder: Folder,
  message: Opened | OpenedHead,
  id: string,
  hour: number,
): Promise<MessageFile | undefined> {
  const parts = isHead(message)
    ? message.parts.map((p) => ({ kind: p.kind, size: p.size, name: p.name, media: p.media }))
    : message.parts.map((p) => ({
        kind: p.kind,
        size: p.bytes.length,
        name: p.name,
        media: p.media,
      }));
  const meta: MessageFile = {
    v: 1,
    id,
    profile: message.profile,
    hour,
    canReply: message.canReply,
    type: message.type,
    parts: [],
  };
  if (message.from !== undefined) {
    meta.from = message.from;
  }
  if (message.body !== undefined) {
    meta.body = message.body;
  }
  meta.parts = parts.map((p, i) => {
    const part: MessageFile["parts"][number] = { part: i + 1, kind: p.kind, size: p.size };
    if (p.name !== undefined) {
      part.name = p.name;
    }
    if (p.media !== undefined) {
      part.media = p.media;
    }
    return part;
  });
  try {
    const kept = await folder.store(id, async (dir) => {
      for (let n = 1; n <= parts.length; n++) {
        if (isHead(message)) {
          await writeLargePart(dir, message, n);
        } else {
          await writeNew(
            join(dir, `part-${n}`),
            (message.parts[n - 1] as Opened["parts"][number]).bytes,
          );
        }
      }
      if (message.canReply && message.replyTarget !== undefined) {
        const text = await replyToText(message.replyTarget);
        await writeNew(join(dir, REPLY_FILE), new TextEncoder().encode(text));
      }
      await writeNew(join(dir, MESSAGE_FILE), messageFile(meta));
    });
    return kept ? meta : undefined;
  } finally {
    if (isHead(message)) {
      message.close();
    } else {
      for (const p of message.parts) {
        p.bytes.fill(0);
      }
    }
  }
}

interface Taken {
  id: string;
  address: string;
  hour: number;
  meta: MessageFile;
}

/** Runs the processors on one stored message and keeps their results (P3). */
async function runOn(ctx: Context, folder: Folder, t: Taken): Promise<StoredResult[]> {
  const { meta } = t;
  const parts = meta.parts.map((p) => ({ ...p, path: folder.partPath(t.id, p.part) }));
  const input = {
    id: t.id,
    ref: refOf(t.id),
    profile: meta.profile,
    hour: t.hour,
    address: t.address,
    canReply: meta.canReply,
    parts,
    type: meta.type,
    ...(meta.from === undefined ? {} : { from: meta.from }),
    ...(meta.body === undefined ? {} : { body: meta.body }),
  };
  const results = await runProcessors(ctx.s.processors, input, ctx.s.processorTimeout);
  const names = new Set(results.map((r) => r.name));
  await folder.updateResults(t.id, (current) => [
    ...current.filter((r) => !names.has(r.name)),
    ...results,
  ]);
  return results;
}

export const collect: ToolDef = {
  verb: "collect",
  title: "Collect Nightside messages",
  kind: "write",
  summary:
    "Fetches every message the owner's drops list that the messages folder does not hold yet, one copy per envelope id, checks and opens it with the owner's key file, and stores it in the messages folder on this computer; then runs the owner's processors on each message stored. Acknowledges nothing: every copy stays on its drops. Stores at most 256 messages per call; call again for more.",
  inputSchema: SCHEMAS.collect,
  annotations: {
    readOnlyHint: false,
    destructiveHint: false,
    idempotentHint: true,
    openWorldHint: true,
  },
  async run(ctx, _input, call) {
    needKey(ctx.s);
    needDrop(ctx.s);
    const folder = needFolder(ctx);
    const taken: Taken[] = [];
    let already = 0;
    let local = false;
    const outcome = await ctx.network.run(() =>
      withKey(ctx.s, async (key) => {
        const drop = await ownDrop(ctx.s, key.fingerprint);
        ctx.lastAddresses = drop.http.length;
        try {
          await folder.ensure();
          await folder.sweep();
        } catch {
          throw new NightsideToolError("unavailable", MESSAGES.dirUnwritable);
        }
        const record = {
          has: async (id: string) => {
            const yes = await folder.isStored(id);
            if (yes) {
              already++;
            }
            return yes;
          },
          add: () => undefined,
        };
        return collectAll(
          drop.bytes,
          key.owner,
          key.keys,
          async (message, id, address, hour) => {
            if (taken.length >= BOUND) {
              throw FULL;
            }
            let meta: MessageFile | undefined;
            try {
              meta = await store(folder, message, id, hour);
            } catch (e) {
              if (isLocal(e)) {
                local = true;
                throw new LocalError();
              }
              throw e;
            }
            if (meta === undefined) {
              already++;
            } else {
              taken.push({ id, address, hour, meta });
            }
          },
          { ...callOptions(ctx.s), ack: false, taken: record },
        );
      }),
    );
    const notForThisKey = new Set<string>();
    const errors: { address: string; code: string }[] = [];
    for (const e of outcome.errors) {
      if (e.error === FULL || e.error instanceof LocalError) {
        continue;
      }
      if (notForKey(e.error) && e.id !== undefined) {
        notForThisKey.add(e.id);
        continue;
      }
      errors.push({ address: e.address, code: codeOf(e.error) });
    }
    let runs = 0;
    let failedRuns = 0;
    if (ctx.s.processors.length > 0) {
      for (const t of taken) {
        try {
          const results = await runOn(ctx, folder, t);
          runs += results.length;
          failedRuns += results.filter((r) => r.failed === true).length;
        } catch {
          local = true;
        }
      }
    }
    for (const t of taken) {
      emit(call, "nightside.message.stored", { id: t.id });
    }
    if (local) {
      throw new NightsideToolError("unavailable", MESSAGES.dirUnwritable, {
        stored: taken.length,
      });
    }
    return {
      stored: taken.map((t) => ({ id: t.id, ref: refOf(t.id) })),
      already,
      failed: outcome.failed.slice(0, BOUND),
      notForThisKey: [...notForThisKey].slice(0, BOUND),
      errors: addressErrors(errors),
      processors: { runs, failed: failedRuns },
    };
  },
};
