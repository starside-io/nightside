// SPDX-License-Identifier: Apache-2.0 OR MIT
// WebAssembly linear memory while a large part is sealed and opened by
// streaming, in a process of its own so earlier tests do not raise it.
// A module's memory only grows, so its size after the work is its peak.

import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { test } from "node:test";
import { readMessage } from "@starside-io/nightside/open";
import { sealStream, sendMessage } from "@starside-io/nightside/upload";
import { createDrop, memoryStore } from "../../drop/dist/index.js";
import { read, readJson, signedKeys, vectors } from "./helpers.js";

const ORIGIN = "https://drop.example.com";
const minimal = read(`${vectors}/signed/minimal.cbor`);
const sidecar = readJson(`${vectors}/signed/minimal.json`);
const owner = {
  ed25519Seed: new Uint8Array(Buffer.from(sidecar.owner_ed25519_seed, "hex")),
  mlDsa87Seed: new Uint8Array(Buffer.from(sidecar.owner_ml_dsa_87_seed, "hex")),
};
const keys = signedKeys("minimal");
const MiB = 1_048_576;

/** A sized stream that generates `size` bytes in pieces of 65,537 bytes. */
function generated(size, seed, name) {
  async function* pieces() {
    for (let at = 0; at < size; at += 65_537) {
      const n = Math.min(65_537, size - at);
      const out = new Uint8Array(n);
      for (let i = 0; i < n; i++) {
        out[i] = ((at + i) * 7 + seed) & 0xff;
      }
      yield out;
    }
  }
  return { size, stream: pieces(), name };
}

async function fresh() {
  const drop = await createDrop({ descriptor: minimal, store: memoryStore() });
  const fetch = async (url, init) => drop.fetch(new Request(String(url), init));
  return { fetch, origin: ORIGIN };
}

/** The linear memory of a glue's module, in bytes. */
async function memoryOf(path) {
  const glue = await import(path);
  const exports = await glue.default();
  return () => exports.memory.buffer.byteLength;
}

test("a 40 MiB part seals and opens with WebAssembly memory under 8 MiB", async () => {
  const BOUND = 8 * MiB;
  const SIZE = 40 * MiB + 3;
  const { fetch } = await fresh();
  const s = await sealStream(minimal, { files: [generated(SIZE, 11, "big")] });
  const senderMemory = await memoryOf("../dist/wasm/sender/nightside_wasm.js");
  let peak = 0;
  const sent = await sendMessage(minimal, s, {
    fetch,
    delay: 1,
    onProgress: () => {
      peak = Math.max(peak, senderMemory());
    },
  });
  peak = Math.max(peak, senderMemory());
  assert.ok(peak < BOUND, `sender memory ${peak}`);

  const m = await readMessage(minimal, owner, sent.id, keys, { fetch });
  const ownerMemory = await memoryOf("../dist/wasm/owner/nightside_wasm.js");
  const reader = (await m.readPart(1)).stream().getReader();
  const hash = createHash("sha256");
  let length = 0;
  let ownerPeak = 0;
  for (;;) {
    const { done, value } = await reader.read();
    ownerPeak = Math.max(ownerPeak, ownerMemory());
    if (done) {
      break;
    }
    hash.update(value);
    length += value.length;
  }
  assert.equal(length, SIZE);
  const expected = createHash("sha256");
  for await (const piece of generated(SIZE, 11).stream) {
    expected.update(piece);
  }
  assert.equal(hash.digest("hex"), expected.digest("hex"));
  assert.ok(ownerPeak < BOUND, `owner memory ${ownerPeak}`);
  console.log(`wasm linear memory: sender ${peak} bytes, owner ${ownerPeak} bytes`);
});
