// SPDX-License-Identifier: Apache-2.0 OR MIT
// Processors (spec/plugins.md P2 to P4): functions the owner's own program
// passes in, run after a message is stored, in the order given, each on its
// own, each within its time limit. A failed run is recorded with no reason.
// A processor never decides what is kept or acknowledged.

import type { StoredResult } from "./folder.js";

/** One part of a stored message, as a processor sees it (P2). */
export interface ProcessorPart {
  /** 1 to N. Checked fact. */
  readonly part: number;
  /** `text`, `json`, `file`, `secret` or `ref`. Checked fact. */
  readonly kind: string;
  /** Plaintext bytes. Checked fact. */
  readonly size: number;
  /** The absolute path of the stored part file (P10). Read it; never change or delete it. */
  readonly path: string;
  /** Sender data. */
  readonly name?: string;
  /** Sender data. */
  readonly media?: string;
}

/** What a processor is given, once per stored message (P2). No key, no receipt phrase. */
export interface ProcessorInput {
  readonly id: string;
  /** `module://nightside/message/{id}` (P14). */
  readonly ref: string;
  /** The header's profile, by name. */
  readonly profile: string;
  /** The latest commit hour any address listed for it (H8 `time`). */
  readonly hour: number;
  /** The drop address whose copy opened, as the descriptor lists it. */
  readonly address: string;
  /** The message carries a receipt and a reply key (S18). */
  readonly canReply: boolean;
  readonly parts: ReadonlyArray<ProcessorPart>;
  /** Sender data: the manifest's `type`. */
  readonly type: string;
  /** Sender data: the manifest's `from`. */
  readonly from?: string;
  /** Sender data: the manifest's `body`. */
  readonly body?: number;
}

/** A processor's result (P2). Anything else is a failed run. */
export interface ProcessorResult {
  /** At most 16, each matching `^[a-z0-9][a-z0-9._-]{0,63}$`. */
  labels?: string[];
  /** At most 1,024 UTF-16 code units. */
  note?: string;
  advice?: "keep" | "discard";
}

/** A processor (P2): a name and a function, given by the owner's own program. */
export interface Processor {
  /** 1 to 64 characters of a-z, 0-9, '.', '_' and '-'. Unique among the processors given. */
  name: string;
  run(input: ProcessorInput, signal: AbortSignal): ProcessorResult | Promise<ProcessorResult>;
}

const LABEL = /^[a-z0-9][a-z0-9._-]{0,63}$/;
const MEMBERS = new Set(["labels", "note", "advice"]);

/** The stored form of a well-formed result, or undefined for a malformed one. */
function checked(name: string, value: unknown): StoredResult | undefined {
  if (typeof value !== "object" || value === null || Array.isArray(value)) {
    return undefined;
  }
  const proto = Object.getPrototypeOf(value);
  if (proto !== Object.prototype && proto !== null) {
    return undefined;
  }
  const v = value as Record<string, unknown>;
  if (!Object.keys(v).every((k) => MEMBERS.has(k))) {
    return undefined;
  }
  const out: StoredResult = { name };
  if (v.labels !== undefined) {
    const labels = v.labels;
    if (
      !Array.isArray(labels) ||
      labels.length > 16 ||
      !labels.every((l) => typeof l === "string" && LABEL.test(l))
    ) {
      return undefined;
    }
    out.labels = [...(labels as string[])];
  }
  if (v.note !== undefined) {
    if (typeof v.note !== "string" || v.note.length > 1024) {
      return undefined;
    }
    out.note = v.note;
  }
  if (v.advice !== undefined) {
    if (v.advice !== "keep" && v.advice !== "discard") {
      return undefined;
    }
    out.advice = v.advice;
  }
  return out;
}

/** Runs one processor within `limit` milliseconds: its stored result, failed or not. */
async function runOne(
  processor: Processor,
  input: ProcessorInput,
  limit: number,
): Promise<StoredResult> {
  const controller = new AbortController();
  let timer: ReturnType<typeof setTimeout> | undefined;
  const late = new Promise<"late">((resolve) => {
    timer = setTimeout(() => resolve("late"), limit);
  });
  try {
    const running = Promise.resolve().then(() => processor.run(input, controller.signal));
    // A run that settles after its limit is ignored, rejection included.
    running.catch(() => {});
    const result = await Promise.race([running, late]);
    if (result === "late") {
      controller.abort();
      return { name: processor.name, failed: true };
    }
    return checked(processor.name, result) ?? { name: processor.name, failed: true };
  } catch {
    return { name: processor.name, failed: true };
  } finally {
    clearTimeout(timer);
  }
}

/** Runs every processor in order on one stored message (P3). */
export async function runProcessors(
  processors: readonly Processor[],
  input: ProcessorInput,
  limit: number,
): Promise<StoredResult[]> {
  const frozen = Object.freeze({
    ...input,
    parts: Object.freeze(input.parts.map((p) => Object.freeze({ ...p }))),
  });
  const out: StoredResult[] = [];
  for (const processor of processors) {
    out.push(await runOne(processor, frozen, limit));
  }
  return out;
}
