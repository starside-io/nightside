// SPDX-License-Identifier: Apache-2.0 OR MIT
// The bodies of the upload vectors (test-vectors/v1/http/uploads/), as
// test code: a step's body or expected answer is bytes in hex, a chunk of
// the scenario's message, a run of one byte, or the message's compact
// envelope (test-vectors/README.md, "Uploads"). A message is a sealed vector
// file, or `xwing-three-chunk-part`, which sealed/index.json defines by rule:
// its chunks are sealed here again with ChaCha20-Poly1305 from its part key
// and plaintext rule (spec/sealing.md S5) and checked against their listed
// SHA-256. Built-in Node modules only.

import { createCipheriv, createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { decode } from "./cbor.mjs";

const CHUNK = 1_048_576;
const STREAMED = "streamed:";

const sha256 = (bytes) => createHash("sha256").update(bytes).digest("hex");
const fromHex = (text) => new Uint8Array(Buffer.from(text, "hex"));

/** The CBOR head of major type `major` with argument `n`, shortest form. */
function head(major, n) {
  const m = major << 5;
  if (n < 24) {
    return Uint8Array.of(m | n);
  }
  const sizes = [
    [0xff, 24, 1],
    [0xffff, 25, 2],
    [0xffff_ffff, 26, 4],
  ];
  for (const [max, info, size] of sizes) {
    if (n <= max) {
      const out = new Uint8Array(1 + size);
      out[0] = m | info;
      let v = n;
      for (let i = size; i >= 1; i--) {
        out[i] = v & 0xff;
        v = Math.floor(v / 256);
      }
      return out;
    }
  }
  throw new Error("cbor: argument too large for this helper");
}

const concat = (parts) => new Uint8Array(Buffer.concat(parts.map((p) => Buffer.from(p))));

/** `xwing-three-chunk-part`: header, part 0, chunks sealed again and checked. */
function streamed(root, name) {
  const index = JSON.parse(readFileSync(join(root, "sealed/index.json"), "utf8"));
  const v = index.streamed.find((s) => s.name === name);
  if (v === undefined) {
    throw new Error(`no streamed vector ${name}`);
  }
  const header = fromHex(v.header);
  const part0 = v.part0.map(fromHex);
  const parts = v.parts.map((p, i) => {
    const key = fromHex(v.part_keys[i + 1]);
    const plain = new Uint8Array(p.padded);
    for (let j = 0; j < p.size; j++) {
      plain[j] = j % 251;
    }
    return p.chunks.map((c) => {
      const last = c.index === p.chunks.length - 1;
      const nonce = new Uint8Array(12);
      new DataView(nonce.buffer).setBigUint64(3, BigInt(c.index), false);
      nonce[11] = last ? 1 : 0;
      const cipher = createCipheriv("chacha20-poly1305", key, nonce, { authTagLength: 16 });
      const slice = plain.subarray(c.index * CHUNK, Math.min((c.index + 1) * CHUNK, p.padded));
      const sealed = concat([cipher.update(slice), cipher.final(), cipher.getAuthTag()]);
      if (sealed.length !== c.length || sha256(sealed) !== c.sha256) {
        throw new Error(`${name}: chunk ${c.index} of part ${i + 1} does not match its SHA-256`);
      }
      return sealed;
    });
  });
  const envelope = concat([
    head(4, 2 + parts.length),
    header,
    head(4, part0.length),
    ...part0.flatMap((c) => [head(2, c.length), c]),
    ...parts.flatMap((chunks) => [
      head(4, chunks.length),
      ...chunks.flatMap((c) => [head(2, c.length), c]),
    ]),
  ]);
  if (envelope.length !== v.envelope.length || sha256(envelope) !== v.envelope.sha256) {
    throw new Error(`${name}: the envelope does not match its SHA-256`);
  }
  return { header, parts, envelope };
}

const cache = new Map();

/**
 * The message of a scenario, `message` as the scenario's JSON names it:
 * `{ envelope, chunk(part, index) }`.
 */
export function loadMessage(root, message) {
  const key = `${root}\n${message}`;
  if (!cache.has(key)) {
    let envelope;
    let parts;
    if (message.startsWith(STREAMED)) {
      ({ envelope, parts } = streamed(root, message.slice(STREAMED.length)));
    } else {
      envelope = new Uint8Array(readFileSync(join(root, message)));
      parts = decode(envelope).slice(2);
    }
    cache.set(key, {
      envelope,
      chunk(part, index) {
        const chunk = parts[part - 1]?.[index];
        if (chunk === undefined) {
          throw new Error(`no chunk ${part}/${index} in ${message}`);
        }
        return chunk;
      },
    });
  }
  return cache.get(key);
}

/** The bytes of a body or expected answer of a step, or null for none. */
export function bodyOf(body, message) {
  if (body === null) {
    return null;
  }
  if (body.hex !== undefined) {
    return fromHex(body.hex);
  }
  if (body.chunk !== undefined) {
    return message.chunk(body.chunk[0], body.chunk[1]);
  }
  if (body.fill !== undefined) {
    return new Uint8Array(body.fill[1]).fill(body.fill[0]);
  }
  if (body.envelope === true) {
    return message.envelope;
  }
  throw new Error(`unknown body rule ${JSON.stringify(body)}`);
}

/** The upload scenarios of http/index.json, each with its JSON read. */
export function loadUploads(root) {
  const index = JSON.parse(readFileSync(join(root, "http/index.json"), "utf8"));
  return (index.uploads ?? []).map((u) => ({
    ...u,
    ...JSON.parse(readFileSync(join(root, "http", u.file), "utf8")),
  }));
}

/**
 * The receipt scenarios of http/index.json (test-vectors/README.md,
 * "Receipts"), each with its JSON read. Their steps have the form of the
 * upload steps; their bodies are hex, a run of one byte, or the message's
 * envelope or chunks.
 */
export function loadReceipts(root) {
  const index = JSON.parse(readFileSync(join(root, "http/index.json"), "utf8"));
  return (index.receipts ?? []).map((r) => ({
    ...r,
    ...JSON.parse(readFileSync(join(root, "http", r.file), "utf8")),
  }));
}
