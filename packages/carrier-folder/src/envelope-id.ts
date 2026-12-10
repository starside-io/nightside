// SPDX-License-Identifier: Apache-2.0 OR MIT
// The envelope id of a compact envelope's bytes, decoded strictly, computed
// by the public `envelopeId` of @starside-io/nightside/armor, which runs in
// the sender WebAssembly build (nightside-core: strict decode, SHA-256 of
// the exact header bytes, spec/sealing.md S3). Nothing is hashed or decoded
// in JavaScript; only the 32 bytes are put in their text form here.

import { envelopeId as envelopeIdBytes, NightsideError } from "@starside-io/nightside/armor";
import { idText } from "./names.js";

/**
 * The envelope id text (52 characters) of `envelope`, or `undefined` if the
 * bytes do not decode strictly as one compact envelope (spec/schema.md).
 * Rejects only if the WebAssembly module cannot be loaded.
 */
export async function envelopeId(envelope: Uint8Array): Promise<string | undefined> {
  let id: Uint8Array;
  try {
    id = await envelopeIdBytes(envelope);
  } catch (e) {
    if (e instanceof NightsideError && e.code !== "internal") {
      return undefined;
    }
    throw e;
  }
  return idText(id);
}
