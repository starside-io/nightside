// SPDX-License-Identifier: Apache-2.0 OR MIT
// @starside-io/nightside-carrier-dns: the DNS carrier
// (spec/carriers/dns.md). A sealed envelope of at most 4,096 bytes is sent
// as DNS queries for names under a zone delegated to the drop (N3), each
// answered with one TXT string (N5): in Node through the system resolver
// (node:dns, its Resolver), or a resolver or name server given in
// `servers`; elsewhere, or when `doh` is given, as DNS over HTTPS with
// fetch. Only when the person asks for it: every resolver on the way sees
// the whole sealed message (N10, N11).

import { type Answer, parseAnswer } from "./answer.js";
import { decodeTxtResponse, encodeQuery } from "./codec.js";
import { CAP_MAX, dnsCap, frameNames, isZone } from "./frames.js";
import { RESEND_AFTER_MS, Sender, WINDOW_MAX } from "./sender.js";

export { type Answer, ERROR_CODES, type ErrorCode, parseAnswer } from "./answer.js";
export { decodeBase32, encodeBase32 } from "./base32.js";
export { DnsMessageError, decodeTxtResponse, encodeQuery } from "./codec.js";
export {
  CAP_MAX,
  type Classified,
  classify,
  classifyName,
  dnsCap,
  type Frame,
  frameBytes,
  frameNames,
  isZone,
  tagOf,
  ZONE_MAX_LEN,
} from "./frames.js";
export {
  BUSY_WAIT_MS,
  MAX_RESENDS,
  type Outcome,
  RESEND_AFTER_MS,
  Sender,
  type Step,
  WINDOW_MAX,
} from "./sender.js";

/** A failed DNS send. */
export class DnsSendError extends Error {
  constructor(
    message: string,
    /**
     * `too-large` (over the cap, nothing sent), `zone` (not a zone of N2),
     * `refused` (the drop answered the H4 code in `answer`), `no-answer`
     * (a frame got none after 5 resends) or `lost` (every frame answered
     * twice over and none `done`).
     */
    readonly code: "too-large" | "zone" | "refused" | "no-answer" | "lost",
    readonly answer?: Answer,
  ) {
    super(message);
    this.name = "DnsSendError";
  }
}

export interface SendOptions {
  /** The zone: the first address of the descriptor's first `dns` carrier (N10). */
  zone: string;
  /** The descriptor's `limits.compact`; the cap is at most 4,096 whatever it says. */
  compact?: number;
  /** The `max` of the `dns` carrier entry, when it has one. */
  max?: number;
  /**
   * A DNS over HTTPS server (RFC 8484) to send the frames to, as `POST`s
   * through `fetch`. Required outside Node. That server sees every frame.
   */
  doh?: string | URL;
  /**
   * In Node without `doh`: the resolvers or name server to ask, as
   * `node:dns` takes them (`"192.0.2.53"`, `"127.0.0.1:5353"`,
   * `"[::1]:53"`). Default: the system resolver.
   */
  servers?: string[];
  /** Frames in flight at once, 1 to 4. Default 4. */
  window?: number;
  /** The fetch to use for `doh`. Default: the global fetch. */
  fetch?: typeof fetch;
  /** Aborts the loop; the promise rejects with the signal's reason. */
  signal?: AbortSignal;
}

/** One frame's answer, or `undefined` for none usable. */
type Exchange = (name: string) => Promise<Answer | undefined>;

function exactlyOne(records: readonly (readonly string[])[]): Answer | undefined {
  const only = records.length === 1 ? records[0] : undefined;
  return only !== undefined && only.length === 1 ? parseAnswer(only[0] as string) : undefined;
}

function dohExchange(url: string, doFetch: typeof fetch, signal?: AbortSignal): Exchange {
  return async (name) => {
    const init: RequestInit = {
      method: "POST",
      headers: { "Content-Type": "application/dns-message", Accept: "application/dns-message" },
      body: encodeQuery(name, 0) as Uint8Array<ArrayBuffer>,
    };
    if (signal !== undefined) {
      init.signal = signal;
    }
    try {
      const response = await doFetch(url, init);
      if (response.status !== 200) {
        return undefined;
      }
      const body = new Uint8Array(await response.arrayBuffer());
      const records = decodeTxtResponse(body, name, 0);
      return exactlyOne(records.map((r) => r.map((s) => new TextDecoder().decode(s))));
    } catch (e) {
      if (signal?.aborted) {
        throw e;
      }
      return undefined;
    }
  };
}

async function nodeExchange(servers?: string[]): Promise<[Exchange, () => void]> {
  const { Resolver } = await import("node:dns/promises");
  const resolver = new Resolver({ timeout: RESEND_AFTER_MS, tries: 1 });
  if (servers !== undefined) {
    resolver.setServers(servers);
  }
  const exchange: Exchange = async (name) => {
    try {
      return exactlyOne(await resolver.resolveTxt(name));
    } catch {
      return undefined;
    }
  };
  return [exchange, () => resolver.cancel()];
}

/** Waits `ms`, or until one of `pending` settles; the timer never outlives the wait. */
async function waitFor(ms: number, pending: Iterable<Promise<void>>): Promise<void> {
  let timer: ReturnType<typeof setTimeout> | undefined;
  const sleep = new Promise<void>((resolve) => {
    timer = setTimeout(resolve, ms);
  });
  try {
    await Promise.race([sleep, ...pending]);
  } finally {
    clearTimeout(timer);
  }
}

/**
 * Sends `envelope` as frames under `options.zone` and resolves once a
 * frame is answered `done` (the drop committed it, or already held it).
 * Rejects with a DnsSendError before sending anything for an envelope over
 * the cap (N7) or a zone that is not one (N2), and after sending for a
 * refusal, a frame that got no answer, or a message the drop never
 * completed (N5). Never use it through Tor: send by onion or http there.
 */
export async function send(
  envelope: Uint8Array,
  options: SendOptions,
): Promise<{ frames: number }> {
  if (!isZone(options.zone)) {
    throw new DnsSendError(`not a zone of spec/carriers/dns.md N2: ${options.zone}`, "zone");
  }
  const cap = dnsCap(options.compact, options.max);
  if (envelope.length > cap) {
    throw new DnsSendError(
      `the envelope is ${envelope.length} bytes, over the DNS carrier's cap of ${cap} bytes (at most ${CAP_MAX}); nothing was sent`,
      "too-large",
    );
  }
  const names = await frameNames(envelope, options.zone);
  const node = typeof process !== "undefined";
  if (options.doh === undefined && !node) {
    throw new TypeError("outside Node, send needs the doh option: a DNS over HTTPS server");
  }
  const [exchange, close] =
    options.doh !== undefined
      ? [dohExchange(String(options.doh), options.fetch ?? fetch, options.signal), () => {}]
      : await nodeExchange(options.servers);
  try {
    return await loop(names, exchange, options);
  } finally {
    close();
  }
}

/** The sender loop of N5 over `exchange`. */
async function loop(
  names: readonly string[],
  exchange: Exchange,
  options: SendOptions,
): Promise<{ frames: number }> {
  const sender = new Sender(names.length, options.window ?? WINDOW_MAX);
  const start = performance.now();
  const now = () => Math.floor(performance.now() - start);
  const pending = new Set<Promise<void>>();
  for (;;) {
    options.signal?.throwIfAborted();
    const step = sender.next(now());
    if (step.kind === "send") {
      const index = step.index;
      const p: Promise<void> = exchange(names[index - 1] as string)
        .then((answer) => {
          if (answer !== undefined) {
            sender.answered(index, answer, now());
          }
        })
        .finally(() => pending.delete(p));
      pending.add(p);
      continue;
    }
    if (step.kind === "wait") {
      await waitFor(Math.max(step.until - now(), 0), pending);
      continue;
    }
    const o = step.outcome;
    if (o.kind === "sent") {
      return { frames: names.length };
    }
    if (o.kind === "refused") {
      throw new DnsSendError(`the drop refused the message by DNS: ${o.code}`, "refused", o.code);
    }
    if (o.kind === "no-answer") {
      throw new DnsSendError(
        `frame ${o.index} of ${names.length} got no answer; the message was not sent`,
        "no-answer",
      );
    }
    throw new DnsSendError("the drop never said done; the message was not sent", "lost");
  }
}

declare const process: unknown;
