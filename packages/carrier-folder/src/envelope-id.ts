// SPDX-License-Identifier: Apache-2.0 OR MIT
// The envelope id of a compact envelope's bytes, decoded strictly, computed
// in the sender WebAssembly build of @starside-io/nightside (nightside-core:
// strict decode, SHA-256 of the exact header bytes, spec/sealing.md S3).
// Nothing is hashed or decoded in JavaScript.
//
// @starside-io/nightside has no public entry point for this yet, so the
// build's own loader is imported from the package's dist by file URL, next
// to its `./seal` entry. Replace with the public function once it exists.

interface SenderGlue {
  envelope_pieces(envelope: Uint8Array): Uint8Array;
}

interface SenderModule {
  senderWasm(): Promise<SenderGlue>;
}

let loading: Promise<SenderGlue> | undefined;

function sender(): Promise<SenderGlue> {
  if (loading === undefined) {
    const started = (async () => {
      const seal = import.meta.resolve("@starside-io/nightside/seal");
      const url = new URL("./internal/sender-wasm.js", seal).href;
      const module = (await import(url)) as SenderModule;
      return module.senderWasm();
    })();
    loading = started;
    started.catch(() => {
      if (loading === started) {
        loading = undefined;
      }
    });
  }
  return loading;
}

/**
 * The envelope id text (52 characters) of `envelope`, or `undefined` if the
 * bytes do not decode strictly as one compact envelope (spec/schema.md).
 * Rejects only if the WebAssembly module cannot be loaded.
 */
export async function envelopeId(envelope: Uint8Array): Promise<string | undefined> {
  const glue = await sender();
  let out: Uint8Array;
  try {
    out = glue.envelope_pieces(envelope);
  } catch (e) {
    if ((e as { code?: unknown } | null)?.code === "internal") {
      throw e;
    }
    return undefined;
  }
  return new TextDecoder().decode(out.subarray(32, 84));
}
