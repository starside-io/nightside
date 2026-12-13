// SPDX-License-Identifier: Apache-2.0 OR MIT
// The drop, as the tools reach it (spec/plugins.md P7 "Reach", P9): the
// descriptor of --at, fetched and verified as `nightside inbox` does, its
// `http` addresses (route 3 of spec/carriers/onion.md O4: no Tor client, so
// onion addresses are skipped), and the error codes of an address.

import { type ResolveOptions, resolve } from "@starside-io/nightside/discovery";
import {
  CarrierError,
  type DropDetails,
  describeDrop,
  type InboxEntry,
  inbox,
  type KeyFile,
  NightsideError,
} from "@starside-io/nightside/open";
import { MESSAGES, NightsideToolError } from "./errors.js";
import { withKey } from "./keyfile.js";
import type { Settings } from "./settings.js";
import type { Context } from "./tools/common.js";

/** Each request's own limit, in milliseconds. */
export const REQUEST_TIMEOUT = 60_000;

/** A verified descriptor and the addresses the tools use. */
export interface OwnDrop {
  /** The descriptor's bytes, as fetched or read. */
  bytes: Uint8Array;
  details: DropDetails;
  /** Every `http` address, in descriptor order. */
  http: string[];
  /** Every `onion` address, skipped and reported. */
  onion: string[];
}

const LOOPBACK = /^(127\.\d{1,3}\.\d{1,3}\.\d{1,3}|\[::1\]|localhost)$/;

/**
 * The fetch every request goes through. With the test-only switch, an
 * `https` URL on a loopback host is sent as plain `http`, as the CLI's
 * --insecure-plain-http-loopback does; every other URL is left alone.
 */
export function fetchFor(s: Settings): typeof fetch {
  if (!s.plain) {
    return (input, init) => fetch(input, init);
  }
  return (input, init) => {
    const url = new URL(String(input instanceof Request ? input.url : input));
    if (url.protocol === "https:" && LOOPBACK.test(url.hostname)) {
      url.protocol = "http:";
    }
    return fetch(url.href, init);
  };
}

/** The options of every call of @starside-io/nightside. */
export function callOptions(s: Settings): { fetch: typeof fetch; timeout: number } {
  return { fetch: fetchFor(s), timeout: REQUEST_TIMEOUT };
}

const unavailable = (message: string) => new NightsideToolError("unavailable", message);
const refused = (message: string) => new NightsideToolError("refused", message);

/** Throws `unavailable` unless --at names something this server can reach. Reads nothing. */
export function needDrop(s: Settings): void {
  const at = s.at;
  if (at === undefined) {
    throw unavailable(MESSAGES.noAt);
  }
  if (at.kind === "file") {
    if (at.bytes === undefined) {
      throw unavailable(MESSAGES.descriptorFile);
    }
    return;
  }
  if (at.onion) {
    throw unavailable(MESSAGES.atOnion);
  }
  if (at.kind === "name" && s.doh === undefined) {
    throw unavailable(MESSAGES.noDoh);
  }
}

/** The descriptor's bytes: from the file of --at, or fetched from where --at leads (D1 to D6). */
async function descriptorBytes(s: Settings): Promise<Uint8Array> {
  needDrop(s);
  const at = s.at as NonNullable<Settings["at"]>;
  if (at.kind === "file") {
    return at.bytes as Uint8Array;
  }
  try {
    const options: ResolveOptions = callOptions(s);
    if (s.doh !== undefined) {
      options.doh = s.doh;
    }
    return (await resolve(at.text, options)).drop.bytes;
  } catch (e) {
    if (e instanceof NightsideError) {
      if (e.code === "descriptor-invalid" || e.code === "fingerprint-mismatch") {
        throw refused(MESSAGES.descriptorInvalid);
      }
      if (e.code === "address-invalid" || e.code === "record-invalid") {
        throw unavailable(MESSAGES.atUnusable);
      }
    }
    throw unavailable(MESSAGES.unreachable);
  }
}

/**
 * Fetches and verifies the descriptor of --at, and checks that its owner
 * is the key file's (`fingerprint`). Throws `unavailable` or `refused`.
 */
export async function ownDrop(s: Settings, fingerprint: string): Promise<OwnDrop> {
  const bytes = await descriptorBytes(s);
  let details: DropDetails;
  try {
    details = await describeDrop(bytes);
  } catch {
    throw refused(MESSAGES.descriptorInvalid);
  }
  if (details.fingerprint !== fingerprint) {
    throw refused(MESSAGES.wrongOwner);
  }
  const of = (kind: string) =>
    details.carriers.filter((c) => c.kind === kind).flatMap((c) => c.addresses);
  const drop = { bytes, details, http: of("http"), onion: of("onion") };
  if (drop.http.length === 0) {
    throw unavailable(MESSAGES.noHttp);
  }
  return drop;
}

/**
 * Runs `work` with the key file and the verified drop of --at, one tool
 * on the network at a time (P15, rule 10), and keeps the drop's count of
 * `http` addresses for `would`.
 */
export function withDrop<T>(
  ctx: Context,
  work: (key: KeyFile, drop: OwnDrop) => Promise<T>,
): Promise<T> {
  return ctx.network.run(() =>
    withKey(ctx.s, async (key) => {
      const drop = await ownDrop(ctx.s, key.fingerprint);
      ctx.lastAddresses = drop.http.length;
      return work(key, drop);
    }),
  );
}

/** An address that failed, and its code (P9). */
export interface AddressError {
  address: string;
  code: string;
}

/**
 * The inbox of every `http` address of `drop`, listed at once with the
 * owner keys (H8, H39): each address's entries, in address order, or
 * undefined for an address that failed, whose code goes to `errors`.
 */
export function listEvery(
  s: Settings,
  key: KeyFile,
  drop: OwnDrop,
  errors: AddressError[],
): Promise<(InboxEntry[] | undefined)[]> {
  return Promise.all(
    drop.http.map((address) =>
      inbox(drop.bytes, key.owner, { ...callOptions(s), address, all: true }).then(
        (page) => page.entries,
        (e: unknown) => {
          errors.push({ address, code: codeOf(e) });
          return undefined;
        },
      ),
    ),
  );
}

/** Whether `e`, or an error it was caused by, is a timeout. */
function timedOut(e: unknown): boolean {
  for (let x = e, depth = 0; x instanceof Error && depth < 8; x = x.cause, depth++) {
    if (x.name === "TimeoutError") {
      return true;
    }
  }
  return false;
}

/** An address's error as a code: the H4 code, or `unreachable`, `timeout`, `unauthorized`. */
export function codeOf(e: unknown): string {
  if (e instanceof CarrierError) {
    return e.status === 401 ? "unauthorized" : (e.code ?? "unreachable");
  }
  return timedOut(e) ? "timeout" : "unreachable";
}

/** `{address, code}` entries without repeats, at most 256. */
export function addressErrors(list: readonly AddressError[]): AddressError[] {
  const seen = new Set<string>();
  const out: AddressError[] = [];
  for (const { address, code } of list) {
    const key = `${address}\n${code}`;
    if (!seen.has(key) && out.length < 256) {
      seen.add(key);
      out.push({ address, code });
    }
  }
  return out;
}
