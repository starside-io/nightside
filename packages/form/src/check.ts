// SPDX-License-Identifier: Apache-2.0 OR MIT
// Everything <nightside-receipt> does that is not DOM: check a receipt with
// the ten words a sender wrote down (spec/carriers/http.md H32, H35), and
// turn the owner's verified reply into text to show and files to offer.
// No DOM access here, so all of it runs under `node --test`.

import type { checkReceipt, OpenedReply, ReceiptCheck } from "@starside-io/nightside/carrier";
import { CarrierError, type Drop, getDescriptor } from "@starside-io/nightside/seal";
import {
  allowedOrigins,
  type Calls,
  codeOf,
  FormFailure,
  guardedFetch,
  requestTimeout,
  resolveTarget,
  type Target,
} from "./logic.js";
import { IntegrityError, loadCarrier, loadDiscovery, type ReceiptClient } from "./wasm.js";

/** The calls the checker makes. Tests pass fakes; a call left out is the real one. */
export interface CheckCalls extends Pick<Calls, "getDescriptor" | "loadDiscovery"> {
  /** The receipt check of @starside-io/nightside/carrier: `parsePhrase` and `checkReceipt`. */
  loadCarrier(): Promise<ReceiptClient>;
}

const realCalls: CheckCalls = { getDescriptor, loadDiscovery, loadCarrier };

/**
 * Maps an error of the receipt check to a failure. Each cause keeps its own
 * text: words that are not ten listed words, a drop that cannot be reached,
 * a reply that does not verify, a module that fails its integrity check.
 */
export function classifyCheck(e: unknown, networkFailed: boolean): FormFailure {
  if (e instanceof IntegrityError || (e instanceof FormFailure && e.reason === "integrity")) {
    return new FormFailure("checkIntegrity", undefined, { cause: e });
  }
  if (e instanceof FormFailure) {
    return e;
  }
  const code = codeOf(e);
  if (code === "phrase-invalid") {
    return new FormFailure("wordsInvalid", undefined, { cause: e });
  }
  if (code === "reply-invalid") {
    return new FormFailure("replyInvalid", undefined, { cause: e });
  }
  if (networkFailed) {
    return new FormFailure("unreachable", undefined, { cause: e });
  }
  if (e instanceof CarrierError) {
    if (e.status === 429) {
      return new FormFailure("busy", e.code, { cause: e });
    }
    return new FormFailure("refused", e.code ?? String(e.status), { cause: e });
  }
  return new FormFailure("failed", undefined, { cause: e });
}

/**
 * Checks receipts at every address of one drop address's descriptor (H41).
 * Keeps nothing between checks: the
 * descriptor is fetched and verified for every check, and the phrase is
 * wiped as soon as the check is done, whatever its outcome.
 */
export class Checker {
  readonly target: Target;
  readonly #calls: CheckCalls;
  readonly #fetch: () => typeof fetch;

  constructor(target: Target, calls: Partial<CheckCalls> = realCalls, fetchImpl?: typeof fetch) {
    this.target = target;
    this.#calls = { ...realCalls, ...calls };
    this.#fetch = () => fetchImpl ?? globalThis.fetch;
  }

  /**
   * Reads `words` as a person typed them (any case, any whitespace), then
   * asks every address (`GET {addr}/receipts/{token}`, H41): words that
   * are not ten listed words are refused before anything is fetched. A
   * reply in the answers was verified against the owner keys of the
   * verified descriptor, then opened, by the library; one that does not
   * verify is discarded (with one address, it rejects with `replyInvalid`),
   * and nothing of it is returned. Rejects with a FormFailure.
   */
  async check(words: string, signal?: AbortSignal): Promise<ReceiptCheck> {
    if (words.trim() === "") {
      throw new FormFailure("wordsMissing");
    }
    let carrier: ReceiptClient;
    let phrase: Awaited<ReturnType<ReceiptClient["parsePhrase"]>>;
    try {
      carrier = await this.#calls.loadCarrier();
      phrase = await carrier.parsePhrase(words);
    } catch (e) {
      throw classifyCheck(e, false);
    }
    try {
      let resolved: Awaited<ReturnType<typeof resolveTarget>>;
      try {
        resolved = await resolveTarget(this.target, this.#calls, this.#fetch);
      } catch (e) {
        // Already a failure of the descriptor step; only integrity is renamed.
        throw classifyCheck(e, false);
      }
      const { fetch, track } = guardedFetch(this.#fetch, allowedOrigins(resolved));
      const options: NonNullable<Parameters<typeof checkReceipt>[2]> = {
        fetch,
        to: resolved.to,
        timeout: requestTimeout(resolved.to),
      };
      if (signal !== undefined) {
        options.signal = signal;
      }
      try {
        return await carrier.checkReceipt(resolved.drop, phrase, options);
      } catch (e) {
        throw classifyCheck(e, track.threw);
      }
    } finally {
      phrase.wipe();
    }
  }

  /** The descriptor this checker would ask, verified; for tests. */
  async descriptor(): Promise<Drop> {
    return (await resolveTarget(this.target, this.#calls, this.#fetch)).drop;
  }
}

/**
 * Media types a reply's file may keep when it is offered as a download.
 * Every other type, and a file with none, is offered as
 * `application/octet-stream`, so the browser never renders it: a reply is
 * untrusted input even after its signature verifies.
 */
export const DOWNLOAD_TYPES: readonly string[] = [
  "text/plain",
  "application/pdf",
  "image/png",
  "image/jpeg",
];

/** The type a reply part is offered with: its own when on the allow list, else generic. */
export function downloadType(media: string | undefined): string {
  const type = media?.split(";")[0]?.trim().toLowerCase() ?? "";
  return DOWNLOAD_TYPES.includes(type) ? type : "application/octet-stream";
}

/**
 * The file name a reply part is offered under: the part's name without
 * path separators or control characters, at most 100 characters, or
 * `reply-part-{n}` when nothing is left.
 */
export function downloadName(name: string | undefined, n: number): string {
  // biome-ignore lint/suspicious/noControlCharactersInRegex: control characters are what is removed
  const clean = (name ?? "").replace(/[\u0000-\u001f\u007f/\\]/g, "").trim();
  const safe = clean.replace(/^\.+/, "").slice(0, 100);
  return safe === "" ? `reply-part-${n}` : safe;
}

/** A reply as the element shows it: text to show as text, files to offer. */
export interface ReplyView {
  /** The sender details the owner gave, if any: text. */
  from?: string;
  /** Each text part, decoded as UTF-8 (a bad sequence shown as U+FFFD), in order. */
  texts: string[];
  /** Each other part, copied out of the reply: offer as a download. */
  files: { name: string; type: string; bytes: Uint8Array<ArrayBuffer> }[];
}

const decoder = new TextDecoder();

/**
 * Splits a verified reply into its text and its files, and wipes the
 * reply's own part bytes: what is left is in the view only.
 */
export function replyView(reply: OpenedReply): ReplyView {
  const view: ReplyView = { texts: [], files: [] };
  if (reply.from !== undefined) {
    view.from = reply.from;
  }
  reply.parts.forEach((part, i) => {
    if (part.kind === "text") {
      view.texts.push(decoder.decode(part.bytes));
    } else {
      view.files.push({
        name: downloadName(part.name, i + 1),
        type: downloadType(part.media),
        bytes: new Uint8Array(part.bytes),
      });
    }
    part.bytes.fill(0);
  });
  return view;
}
