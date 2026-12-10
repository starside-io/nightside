// SPDX-License-Identifier: Apache-2.0 OR MIT
// The WebAssembly modules of the one-file form script, each checked against
// the SHA-256 the script carries before anything instantiates it
// (spec/carriers/http.md H16, "Form hash", decision 31): the sender module,
// and from 0.4 the reply module (opening an owner's reply) and the
// discovery module (key and name addresses), each loaded only when needed.
// No DOM access.

import { checkReceipt, parsePhrase, setReplyWasm } from "@starside-io/nightside/carrier";
import type * as Discovery from "@starside-io/nightside/discovery";
import { setSenderWasm } from "@starside-io/nightside/seal";

/** The module the one-file script loads, and the SHA-256 of its bytes in hex. */
export interface WasmPin {
  url: URL;
  sha256: string;
}

/** The fetched module's bytes are not the ones the script pins. */
export class IntegrityError extends Error {
  constructor() {
    super(
      "the WebAssembly module does not match the SHA-256 in the form script; nothing instantiated",
    );
    this.name = "IntegrityError";
  }
}

function hex(bytes: Uint8Array): string {
  let out = "";
  for (const b of bytes) {
    out += b.toString(16).padStart(2, "0");
  }
  return out;
}

/**
 * SHA-256 of `bytes`, in lowercase hex. This is the one place Nightside
 * uses the platform's cryptography: the digest has to run before the
 * WebAssembly module is trusted, so it cannot come from the module. All
 * other cryptography runs in WebAssembly.
 */
export async function sha256Hex(bytes: Uint8Array<ArrayBuffer>): Promise<string> {
  return hex(new Uint8Array(await globalThis.crypto.subtle.digest("SHA-256", bytes)));
}

/**
 * Fetches the module and returns its bytes only if their SHA-256 is
 * `pin.sha256`; otherwise rejects with an IntegrityError. No credentials,
 * no referrer, no redirect.
 */
export async function fetchVerified(
  pin: WasmPin,
  fetchImpl: typeof fetch = globalThis.fetch,
): Promise<Uint8Array<ArrayBuffer>> {
  const response = await fetchImpl(pin.url, {
    credentials: "omit",
    redirect: "error",
    referrerPolicy: "no-referrer",
  });
  if (!response.ok) {
    throw new Error(`the WebAssembly module could not be fetched (${response.status})`);
  }
  const bytes = new Uint8Array(await response.arrayBuffer());
  if ((await sha256Hex(bytes)) !== pin.sha256) {
    bytes.fill(0);
    throw new IntegrityError();
  }
  return bytes;
}

/**
 * The module URL for an element: its `wasm` attribute resolved against
 * `base` (the document's base URL) when present, else the URL of `pin`. The
 * attribute must stay on the origin the form script was loaded from (H16:
 * no other origin is contacted); `undefined` when it does not.
 */
export function wasmUrl(attribute: string | null, base: string, pin: WasmPin): URL | undefined {
  if (attribute === null || attribute.trim() === "") {
    return pin.url;
  }
  let url: URL;
  try {
    url = new URL(attribute.trim(), base);
  } catch {
    return undefined;
  }
  return url.origin === pin.url.origin ? url : undefined;
}

/**
 * Where the reply or discovery module is for an element: next to the
 * sender module the element uses (`sender`, as `wasmUrl` gave it), under
 * the file name of `pin`. A `wasm` attribute that moves the sender module
 * moves the other two with it, on the same origin.
 */
export function siblingUrl(sender: URL, pin: WasmPin): URL {
  const name = pin.url.pathname.slice(pin.url.pathname.lastIndexOf("/") + 1);
  return new URL(name, sender);
}

/** The modules the one-file script pins: the sender always, the other two from 0.4. */
export interface WasmPins {
  sender?: WasmPin;
  reply?: WasmPin;
  discovery?: WasmPin;
}

/** The pins `define()` was given; empty for the library entry used by a bundler. */
export const pins: WasmPins = {};

let senderSet = false;

/**
 * Makes @starside-io/nightside load the sender module from `url`, checked against
 * `sha256`. The first call wins: one page has one sender module.
 */
export function pinSenderWasm(url: URL, sha256: string, fetchImpl?: typeof fetch): void {
  if (senderSet) {
    return;
  }
  senderSet = true;
  setSenderWasm(() => fetchVerified({ url, sha256 }, fetchImpl));
}

interface Pinned {
  pin: WasmPin;
  fetchImpl: typeof fetch | undefined;
}

let replyPin: Pinned | undefined;
let discoveryPin: Pinned | undefined;

/**
 * Makes the reply module load from `url`, checked against `sha256`, when a
 * receipt check first meets a reply. The first call wins.
 */
export function pinReplyWasm(url: URL, sha256: string, fetchImpl?: typeof fetch): void {
  replyPin ??= { pin: { url, sha256 }, fetchImpl };
}

/**
 * Makes the discovery module load from `url`, checked against `sha256`,
 * when a key or name address is first resolved. The first call wins.
 */
export function pinDiscoveryWasm(url: URL, sha256: string, fetchImpl?: typeof fetch): void {
  discoveryPin ??= { pin: { url, sha256 }, fetchImpl };
}

let replySet = false;
let discovery: Promise<typeof Discovery> | undefined;

/** The two calls of @starside-io/nightside/carrier the receipt check uses. */
export interface ReceiptClient {
  parsePhrase: typeof parsePhrase;
  checkReceipt: typeof checkReceipt;
}

/**
 * The receipt check of @starside-io/nightside/carrier, with the reply
 * module pinned when a pin was set. Imported by name, not as the whole
 * entry point, so that a bundle leaves out the owner calls it never makes.
 * The reply module itself is fetched only when a drop returns a reply.
 */
export async function loadCarrier(): Promise<ReceiptClient> {
  const pinned = replyPin;
  if (pinned !== undefined && !replySet) {
    replySet = true;
    setReplyWasm(() => fetchVerified(pinned.pin, pinned.fetchImpl));
  }
  return { parsePhrase, checkReceipt };
}

/**
 * Loads @starside-io/nightside/discovery on first use, with the discovery
 * module pinned when a pin was set. Only key and name addresses need it.
 */
export function loadDiscovery(): Promise<typeof Discovery> {
  discovery ??= import("@starside-io/nightside/discovery").then((m) => {
    const pinned = discoveryPin;
    if (pinned !== undefined) {
      m.setDiscoveryWasm(() => fetchVerified(pinned.pin, pinned.fetchImpl));
    }
    return m;
  });
  return discovery;
}

/**
 * Pins every module `define()` was given for an element: the sender module
 * at its `wasm` attribute (or next to the script), the reply and discovery
 * modules next to it. False when the attribute leaves the script's origin;
 * then nothing is pinned. Without pins (the library entry), the
 * @starside-io/nightside defaults apply.
 */
export function pinModules(attribute: string | null, base: string): boolean {
  const sender = pins.sender;
  if (sender === undefined) {
    return true;
  }
  const url = wasmUrl(attribute, base, sender);
  if (url === undefined) {
    return false;
  }
  pinSenderWasm(url, sender.sha256);
  if (pins.reply !== undefined) {
    pinReplyWasm(siblingUrl(url, pins.reply), pins.reply.sha256);
  }
  if (pins.discovery !== undefined) {
    pinDiscoveryWasm(siblingUrl(url, pins.discovery), pins.discovery.sha256);
  }
  return true;
}
