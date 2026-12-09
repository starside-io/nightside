// SPDX-License-Identifier: Apache-2.0 OR MIT
// Uploads and reading by pieces (spec/carriers/http.md H23 to H29) through
// the JS drop: every scenario of test-vectors/v1/http/uploads/ with the
// memory store and with the file store, the sweep, the lazy sweep on open,
// the bounded listing of both stores, and dist/serve.js taking chunks of
// 1,048,592 bytes on a real socket, four at a time, and refusing a larger
// body before reading it. Bodies defined by rule come from
// conformance/lib/uploads.mjs, the same code the conformance suite uses.

import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { createHash } from "node:crypto";
import { mkdtempSync, readdirSync, rmSync } from "node:fs";
import { request } from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { after, test } from "node:test";
import { createDrop, memoryStore } from "@starside-io/nightside-drop";
import { fileStore } from "@starside-io/nightside-drop/file-store";
import { bodyOf, loadMessage, loadUploads } from "../../../conformance/lib/uploads.mjs";
import { ORIGIN, read, serveJs, toHex, vectors } from "./helpers.js";

const base = mkdtempSync(join(tmpdir(), "nightside-uploads-"));
after(() => rmSync(base, { recursive: true, force: true }));
let dirs = 0;
const freshDir = () => join(base, `store-${dirs++}`);

const scenarios = loadUploads(vectors);
const isChunk = (key) => key[0] === 0x63 && key[1] === 0x2f;

/** Chunk files of a fileStore directory: DIR/c/GROUP/SLOT. */
function chunkFiles(dir) {
  let n = 0;
  let groups = [];
  try {
    groups = readdirSync(join(dir, "c"));
  } catch {
    return 0;
  }
  for (const g of groups) {
    n += readdirSync(join(dir, "c", g)).length;
  }
  return n;
}

/** Runs one scenario against a drop on `store`; `chunks()` counts chunk entries. */
async function run(s, store, chunks) {
  let now = 0;
  const options = {
    descriptor: read(s.descriptor),
    store,
    now: () => now,
    uploads: s.uploads,
    lazySweep: false,
  };
  if (s.max_open_uploads !== null) {
    options.maxOpenUploads = s.max_open_uploads;
  }
  const drop = await createDrop(options);
  const message = loadMessage(vectors, s.message);
  for (const [i, step] of s.steps.entries()) {
    const at = `${s.name} step ${i}`;
    now = step.now;
    if (step.sweep) {
      const result = await drop.sweep();
      assert.equal(result.done, true, at);
      assert.equal(await chunks(), step.chunks_left, at);
      continue;
    }
    const headers = {};
    for (const [name, value] of [
      ["content-type", step.content_type],
      ["authorization", step.authorization],
      ["range", step.range],
    ]) {
      if (value !== null) {
        headers[name] = value;
      }
    }
    const body = bodyOf(step.body, message);
    const init = { method: step.method, headers };
    if (body !== null) {
      init.body = body;
    } else if (step.method === "PUT" || step.method === "POST") {
      init.body = new Uint8Array(0);
    }
    const response = await drop.fetch(new Request(`${ORIGIN}${step.target}`, init));
    assert.equal(response.status, step.status, at);
    const got = new Uint8Array(await response.arrayBuffer());
    const want = bodyOf(step.response, message) ?? new Uint8Array(0);
    assert.ok(got.length === want.length && toHex(got) === toHex(want), `${at}: body differs`);
    assert.equal(response.headers.get("allow"), step.allow, at);
    if (step.methods !== null) {
      assert.equal(response.headers.get("access-control-allow-methods"), step.methods, at);
    }
    if (step.code === "full") {
      assert.equal(response.headers.get("retry-after"), "3600", at);
    }
  }
}

for (const s of scenarios) {
  test(`upload vector ${s.name}, memory store`, async () => {
    const store = memoryStore(s.quota === null ? {} : { quota: s.quota });
    await run(s, store, () => store.entries().filter((e) => isChunk(e.key)).length);
  });
}

test("every upload vector, file store", async () => {
  assert.ok(scenarios.length >= 30);
  for (const s of scenarios) {
    const dir = freshDir();
    const store = fileStore(dir, s.quota === null ? {} : { quota: s.quota });
    await run(s, store, () => chunkFiles(dir));
  }
});

const x = loadMessage(vectors, "sealed/xwing-one-recipient.cbor");
const xHeader = read("sealed/xwing-one-recipient.cbor").subarray(1, 1 + 1_195);
const xId = "frqlngvmqrkidulnlg7tvcvykyvbr6de2ginyhssmjzxj4doxosq";

async function openX(drop) {
  return drop.fetch(
    new Request(`${ORIGIN}/v1/uploads`, {
      method: "POST",
      headers: { "content-type": "application/cbor" },
      body: xHeader,
    }),
  );
}

async function putX(drop) {
  return drop.fetch(
    new Request(`${ORIGIN}/v1/uploads/${xId}/1/0`, {
      method: "PUT",
      headers: { "content-type": "application/octet-stream" },
      body: x.chunk(1, 0),
    }),
  );
}

test("the lazy sweep on open removes an abandoned upload's chunk, at most once an hour", async () => {
  const t0 = 1_796_896_842;
  let now = t0;
  const store = memoryStore();
  const drop = await createDrop({
    descriptor: read("http/descriptors/drop.cbor"),
    store,
    now: () => now,
  });
  // The first open sweeps (nothing yet), then opens.
  assert.equal((await openX(drop)).status, 200);
  assert.equal((await putX(drop)).status, 204);
  assert.equal(store.entries().filter((e) => isChunk(e.key)).length, 1);
  // The upload expires; the next open, more than an hour after the last
  // sweep, sweeps first: the dead chunk goes.
  now = t0 - (t0 % 3_600) + 90_000;
  assert.equal((await openX(drop)).status, 200);
  assert.equal(store.entries().filter((e) => isChunk(e.key)).length, 0);
  assert.equal((await putX(drop)).status, 204);
  // Within the hour, an open does not sweep again.
  now += 10;
  assert.equal((await openX(drop)).status, 200);
  assert.equal(store.entries().filter((e) => isChunk(e.key)).length, 1);
});

test("a sweep bounded by maxOperations goes on where it stopped", async () => {
  const store = memoryStore();
  for (let g = 0; g < 3; g++) {
    for (let n = 0; n < 5; n++) {
      const key = new Uint8Array(66);
      key[0] = 0x63;
      key[1] = 0x2f;
      key.fill(g + 1, 2, 50);
      key[65] = n;
      store.put(key, new Uint8Array(1), 2 ** 40, 0);
    }
  }
  const drop = await createDrop({ descriptor: read("http/descriptors/drop.cbor"), store });
  let removed = 0;
  let calls = 0;
  for (;;) {
    calls++;
    const r = await drop.sweep({ maxOperations: 4 });
    removed += r.removed;
    if (r.done) {
      break;
    }
    assert.ok(calls < 50);
  }
  assert.ok(calls > 1);
  assert.equal(removed, 15);
  assert.equal(store.entries().length, 0);
  assert.equal((await drop.sweep()).done, true);
});

test("uploads off by option, and a bad cap is refused", async () => {
  const drop = await createDrop({
    descriptor: read("http/descriptors/drop.cbor"),
    store: memoryStore(),
    uploads: false,
  });
  assert.equal((await openX(drop)).status, 404);
  for (const bad of [-1, 1.5, 2 ** 32, Number.NaN]) {
    await assert.rejects(
      createDrop({
        descriptor: read("http/descriptors/drop.cbor"),
        store: memoryStore(),
        maxOpenUploads: bad,
      }),
      RangeError,
    );
  }
});

test("both stores list one upload's chunks without reading the others", async () => {
  const keyOf = (group, n) => {
    const key = new Uint8Array(66);
    key[0] = 0x63;
    key[1] = 0x2f;
    key.fill(group, 2, 50);
    new DataView(key.buffer).setBigUint64(58, BigInt(n), false);
    return key;
  };
  const dir = freshDir();
  for (const store of [memoryStore(), fileStore(dir)]) {
    for (const g of [1, 2, 3]) {
      for (let n = 0; n < 4; n++) {
        await store.put(keyOf(g, n), Uint8Array.of(g, n), 1_000, 0);
      }
    }
    const group = keyOf(2, 0).subarray(0, 50);
    const page = await store.list(group, group, 3, 0);
    assert.deepEqual(
      page.map((k) => k[65]),
      [0, 1, 2],
    );
    const next = await store.list(group, page[2], 3, 0);
    assert.deepEqual(
      next.map((k) => [k[2], k[65]]),
      [[2, 3]],
    );
    const across = await store.list(Uint8Array.of(0x63, 0x2f), keyOf(1, 3), 2, 0);
    assert.deepEqual(
      across.map((k) => [k[2], k[65]]),
      [
        [2, 0],
        [2, 1],
      ],
    );
    assert.deepEqual(await store.get(keyOf(3, 3), 0), Uint8Array.of(3, 3));
    await store.delete(keyOf(3, 3));
    assert.equal(await store.get(keyOf(3, 3), 0), undefined);
  }
  // The file store keeps each upload in its own directory and removes an
  // emptied one at the sweep.
  assert.equal(readdirSync(join(dir, "c")).length, 3);
  const files = fileStore(dir);
  assert.equal(await files.sweep(1_000), 11);
  assert.equal(readdirSync(join(dir, "c")).length, 0);
});

test("the file store's quota counts what it holds", async () => {
  const dir = freshDir();
  const store = fileStore(dir, { quota: 100 });
  assert.equal(await store.hasRoom(100), true);
  await store.put(Uint8Array.of(0x6d, 0x2f, 1), new Uint8Array(42), 1_000, 0);
  assert.equal(await store.hasRoom(50), true);
  assert.equal(await store.hasRoom(51), false);
  // A second instance counts the files on disk.
  assert.equal(await fileStore(dir, { quota: 100 }).hasRoom(51), false);
  await store.delete(Uint8Array.of(0x6d, 0x2f, 1));
  assert.equal(await store.hasRoom(100), true);
  assert.equal(await fileStore(dir).hasRoom(2 ** 50), true);
});

// ---- dist/serve.js ----

/** Lowercase base32 without padding (RFC 4648, section 6): an id's text form. */
function base32(bytes) {
  const alphabet = "abcdefghijklmnopqrstuvwxyz234567";
  let out = "";
  let bits = 0;
  let value = 0;
  for (const b of bytes) {
    value = (value << 8) | b;
    bits += 8;
    while (bits >= 5) {
      out += alphabet[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
    value &= (1 << bits) - 1;
  }
  return bits > 0 ? out + alphabet[(value << (5 - bits)) & 31] : out;
}

/** Starts serve.js on a free port; resolves { port, stop }. */
async function serve(args) {
  const child = spawn(process.execPath, [serveJs, ...args, "--listen", "127.0.0.1:0"], {
    stdio: ["ignore", "pipe", "pipe"],
  });
  let output = "";
  child.stderr.on("data", (c) => {
    output += c;
  });
  const port = await new Promise((resolve, reject) => {
    child.stdout.on("data", (c) => {
      output += c;
      const m = output.match(/listening on http:\/\/127\.0\.0\.1:(\d+)\n/);
      if (m) {
        resolve(Number(m[1]));
      }
    });
    child.on("exit", (code) => reject(new Error(`serve.js exited with ${code}: ${output}`)));
  });
  return {
    port,
    stop: () =>
      new Promise((resolve) => {
        child.on("exit", resolve);
        child.kill("SIGTERM");
      }),
  };
}

function send(port, method, path, headers, body) {
  return new Promise((resolve, reject) => {
    const req = request({ host: "127.0.0.1", port, method, path, headers, agent: false }, (res) => {
      const chunks = [];
      res.on("data", (c) => chunks.push(c));
      res.on("end", () => resolve({ status: res.statusCode, body: Buffer.concat(chunks) }));
      res.on("error", reject);
    });
    req.on("error", reject);
    req.end(body);
  });
}

test("serve.js takes 1,048,592-byte chunks four at a time and refuses a larger body unread", async () => {
  const t = loadMessage(vectors, "streamed:xwing-three-chunk-part");
  const header = t.envelope.subarray(1, 1 + 1_198);
  const id = base32(createHash("sha256").update(header).digest());
  const server = await serve([
    "--descriptor",
    `${vectors}/http/descriptors/drop.cbor`,
    "--store",
    freshDir(),
    "--insecure-test-clock",
    "1796896842",
  ]);
  try {
    const opened = await send(
      server.port,
      "POST",
      "/v1/uploads",
      { "Content-Type": "application/cbor", "Content-Length": header.length },
      header,
    );
    assert.equal(opened.status, 200);
    const put = (n) =>
      send(
        server.port,
        "PUT",
        `/v1/uploads/${id}/1/${n}`,
        { "Content-Type": "application/octet-stream", "Content-Length": t.chunk(1, n).length },
        t.chunk(1, n),
      );
    const answers = await Promise.all([put(0), put(1), put(2), put(0)]);
    assert.deepEqual(
      answers.map((a) => a.status),
      [204, 204, 204, 204],
    );
    const over = await send(
      server.port,
      "PUT",
      `/v1/uploads/${id}/1/0`,
      { "Content-Type": "application/octet-stream", "Content-Length": 1_048_593 },
      new Uint8Array(1_048_593),
    );
    assert.equal(over.status, 413);
    assert.equal(toHex(over.body), "a10102");
    const state = await send(
      server.port,
      "POST",
      "/v1/uploads",
      { "Content-Type": "application/cbor", "Content-Length": header.length },
      header,
    );
    assert.equal(toHex(state.body).slice(0, 10), "a2018141e0");
  } finally {
    await server.stop();
  }
});
