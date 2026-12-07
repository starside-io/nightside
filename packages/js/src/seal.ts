// SPDX-License-Identifier: Apache-2.0 OR MIT
// @nightside/js/seal: read a descriptor and seal to it, through the sender
// WebAssembly build. The module is fetched and instantiated on the first
// call, never at import. All checks and all cryptography run in WebAssembly.

import { LayoutReader, LayoutWriter } from "./internal/layout.js";
import { entropy, once, wasmSource } from "./internal/load.js";

/** A descriptor whose owner signatures verified. */
export interface Drop {
  /** The owner fingerprint, 52 characters of lowercase base32. */
  readonly fingerprint: string;
  /** Suite names, in the owner's order of preference. */
  readonly suites: readonly string[];
  /** The message types the owner accepts. */
  readonly accepts: readonly string[];
  /** Profile names. */
  readonly profiles: readonly string[];
  /** The descriptor bytes, as read. */
  readonly bytes: Uint8Array;
}

/** A file to seal, when it is not a `Blob`. */
export interface SealFile {
  /** The manifest `name`, optional. */
  name?: string;
  bytes: Uint8Array;
}

export interface SealOptions {
  /** Part 1, kind `text`, and the manifest body. A string is sealed as UTF-8. */
  message?: string | Uint8Array;
  /** Each file is the next part, kind `file`, named after `File.name` or `name`. */
  files?: ReadonlyArray<Blob | SealFile>;
  /** Message type. Required unless the descriptor accepts exactly one. */
  type?: string;
  /** Profile name. Required unless the descriptor offers exactly one. */
  profile?: string;
  /** Suite name. Default: the descriptor's first. */
  suite?: string;
  /** The owner fingerprint you expect. If it differs, nothing is sealed. */
  fingerprint?: string;
}

export interface Sealed {
  /** The compact envelope. */
  envelope: Uint8Array;
  /** The envelope id, 32 bytes. */
  id: Uint8Array;
}

const wasm = once(async () => {
  const glue = await import("./wasm/sender/nightside_wasm.js");
  await glue.default({
    module_or_path: wasmSource(new URL("./wasm/sender/nightside_wasm_bg.wasm", import.meta.url)),
  });
  return glue;
});

function isBlob(file: Blob | SealFile): file is Blob {
  return typeof Blob !== "undefined" && file instanceof Blob;
}

/**
 * Decodes a descriptor and verifies both owner signatures. Rejects if
 * either fails.
 */
export async function readDescriptor(bytes: Uint8Array): Promise<Drop> {
  const glue = await wasm();
  // A copy (Buffer#slice would share memory), so later changes to `bytes` do not show.
  const own = new Uint8Array(bytes);
  const r = new LayoutReader(glue.describe(own));
  const fingerprint = new TextDecoder().decode(r.raw(52));
  const suites = Object.freeze(r.list());
  const accepts = Object.freeze(r.list());
  const profiles = Object.freeze(r.list());
  r.finish();
  return Object.freeze({ fingerprint, suites, accepts, profiles, bytes: own });
}

/**
 * Seals a message and files to every recipient in the descriptor with a
 * key for the chosen suite. The descriptor's signatures are verified again
 * first, whatever `drop` is. Everything is read into memory: there is no
 * streaming yet.
 */
export async function seal(drop: Drop | Uint8Array, options: SealOptions): Promise<Sealed> {
  const descriptor = drop instanceof Uint8Array ? drop : drop.bytes;
  const temporary: Uint8Array[] = [];
  let request: Uint8Array | undefined;
  let random: Uint8Array | undefined;
  try {
    const glue = await wasm();
    random = entropy();
    const w = new LayoutWriter();
    w.optText(options.fingerprint);
    w.optText(options.type);
    w.optText(options.profile);
    w.optText(options.suite);
    const { message } = options;
    if (typeof message === "string") {
      const encoded = new TextEncoder().encode(message);
      temporary.push(encoded);
      w.bytes(encoded);
    } else {
      w.optBytes(message);
    }
    const files = options.files ?? [];
    w.u32(files.length);
    for (const file of files) {
      if (isBlob(file)) {
        const bytes = new Uint8Array(await file.arrayBuffer());
        temporary.push(bytes);
        w.optText(typeof File !== "undefined" && file instanceof File ? file.name : undefined);
        w.bytes(bytes);
      } else {
        w.optText(file.name);
        w.bytes(file.bytes);
      }
    }
    request = w.finish();
    for (const t of temporary) {
      t.fill(0);
    }
    const out = glue.seal(descriptor, request, random);
    return { id: out.slice(0, 32), envelope: out.subarray(32) };
  } finally {
    for (const t of temporary) {
      t.fill(0);
    }
    request?.fill(0);
    random?.fill(0);
  }
}
