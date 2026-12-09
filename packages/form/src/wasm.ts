// SPDX-License-Identifier: Apache-2.0 OR MIT
// The sender WebAssembly module of the one-file form script, checked
// against the SHA-256 the script carries before anything instantiates it
// (spec/carriers/http.md H16, "Form hash", decision 31). No DOM access.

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

let sourceSet = false;

/**
 * Makes @starside-io/nightside load the sender module from `url`, checked against
 * `sha256`. The first call wins: one page has one sender module.
 */
export function pinSenderWasm(url: URL, sha256: string, fetchImpl?: typeof fetch): void {
  if (sourceSet) {
    return;
  }
  sourceSet = true;
  setSenderWasm(() => fetchVerified({ url, sha256 }, fetchImpl));
}
