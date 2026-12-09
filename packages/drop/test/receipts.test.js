// SPDX-License-Identifier: Apache-2.0 OR MIT
// Receipts and replies (spec/carriers/http.md H32 to H34) through the JS
// drop: every scenario of test-vectors/v1/http/receipts/ with the memory
// store and with the file store, what the store holds once an ack deleted
// the message (H34), and dist/serve.js with --no-receipts. Bodies defined
// by rule come from conformance/lib/uploads.mjs, the same code the
// conformance suite uses.

import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { mkdtempSync, readdirSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { after, test } from "node:test";
import { createDrop, memoryStore } from "@starside-io/nightside-drop";
import { fileStore } from "@starside-io/nightside-drop/file-store";
import { bodyOf, loadMessage, loadReceipts } from "../../../conformance/lib/uploads.mjs";
import { ORIGIN, read, serveJs, toHex, vectors } from "./helpers.js";

const base = mkdtempSync(join(tmpdir(), "nightside-receipts-"));
after(() => rmSync(base, { recursive: true, force: true }));
let dirs = 0;
const freshDir = () => join(base, `store-${dirs++}`);

const scenarios = loadReceipts(vectors);

/** Runs one scenario against a drop on `store`. */
async function run(s, store) {
  let now = 0;
  const drop = await createDrop({
    descriptor: read(s.descriptor),
    store,
    now: () => now,
    receipts: s.receipts,
    noScript: s.no_script,
    lazySweep: false,
  });
  const message = loadMessage(vectors, s.message);
  for (const [i, step] of s.steps.entries()) {
    const at = `${s.name} step ${i}`;
    now = step.now;
    const headers = {};
    for (const [name, value] of [
      ["content-type", step.content_type],
      ["authorization", step.authorization],
    ]) {
      if (value !== null) {
        headers[name] = value;
      }
    }
    const body = bodyOf(step.body, message);
    const init = { method: step.method, headers };
    if (body !== null) {
      init.body = body;
    } else if (step.method === "POST") {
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
    assert.equal(response.headers.get("cache-control"), "no-store", at);
  }
  return drop;
}

for (const s of scenarios) {
  test(`receipt vector ${s.name}, memory store`, async () => {
    await run(s, memoryStore());
  });
}

test("every receipt vector, file store", async () => {
  assert.ok(scenarios.length >= 15);
  for (const s of scenarios) {
    await run(s, fileStore(freshDir()));
  }
});

const found = (hay, needle) => Buffer.from(hay).includes(Buffer.from(needle));

test("after an ack the store ties no receipt id to the message (H34)", async () => {
  // The "reply-after-ack" scenario: a contact message, acknowledged and so
  // deleted, then answered.
  const s = scenarios.find((v) => v.name === "reply-after-ack");
  const store = memoryStore();
  await run(s, store);
  const contact = bodyOf(s.steps[0].body, null);
  // The header of the contact message: everything after the array head up
  // to part 0, which starts with the same bytes as in the message file.
  const message = read(s.message);
  const tail = message.subarray(1 + 1_230);
  const header = contact.subarray(1, contact.length - tail.length);
  const { createHash } = await import("node:crypto");
  const id = createHash("sha256").update(header).digest();
  const receipt = Buffer.from(s.receipt_id, "hex");
  const prefixes = new Map();
  for (const { key, value } of store.entries()) {
    const prefix = Buffer.from(key.subarray(0, 2)).toString();
    prefixes.set(prefix, (prefixes.get(prefix) ?? 0) + 1);
    assert.ok(!found(key, id) && !found(value, id), `${prefix} holds the envelope id`);
    assert.ok(!found(value, header), `${prefix} holds the header`);
    if (["t/", "a/", "p/"].includes(prefix)) {
      assert.deepEqual(Buffer.from(key.subarray(2)), receipt);
    }
  }
  assert.deepEqual(Object.fromEntries(prefixes), { "t/": 1, "a/": 1, "p/": 1, "r/": 2 });
});

/** The base32hex file name prefix of a two-byte key prefix (fileStore's layout). */
function namePrefix(text) {
  const [a, b] = Buffer.from(text);
  const alphabet = "0123456789abcdefghijklmnopqrstuv";
  const v = (a << 8) | b;
  return alphabet[v >> 11] + alphabet[(v >> 6) & 31] + alphabet[(v >> 1) & 31];
}

test("the file store keeps receipt entries as ordinary files", async () => {
  const dir = freshDir();
  const s = scenarios.find((v) => v.name === "acknowledged");
  await run(s, fileStore(dir));
  const names = readdirSync(dir).filter((n) => !n.startsWith(".") && n !== "c");
  const count = (prefix) => names.filter((n) => n.startsWith(namePrefix(prefix))).length;
  // The contact message is gone; its receipt and its ack stay.
  assert.deepEqual(["m/", "i/", "t/", "a/", "p/"].map(count), [0, 0, 1, 1, 0]);
  for (const n of names.filter((n) => n.startsWith(namePrefix("t/")))) {
    // be(expiry, 8), then the value: the same 8 bytes.
    const bytes = readFileSync(join(dir, n));
    assert.equal(bytes.length, 16);
    assert.deepEqual(bytes.subarray(0, 8), bytes.subarray(8));
  }
});

/** Starts dist/serve.js with `extra` on a fresh store; resolves `{ port, stop }`. */
async function serve(extra) {
  const child = spawn(
    process.execPath,
    [
      serveJs,
      "--descriptor",
      `${vectors}/http/descriptors/drop.cbor`,
      "--store",
      freshDir(),
      "--listen",
      "127.0.0.1:0",
      ...extra,
    ],
    { stdio: ["ignore", "pipe", "pipe"] },
  );
  let output = "";
  const port = await new Promise((resolve, reject) => {
    child.stdout.on("data", (chunk) => {
      output += chunk;
      const m = output.match(/listening on http:\/\/127\.0\.0\.1:(\d+)\n/);
      if (m) {
        resolve(Number(m[1]));
      }
    });
    child.on("exit", (code) => reject(new Error(`serve.js exited with ${code}: ${output}`)));
  });
  return {
    port,
    stop: () => {
      const gone = new Promise((resolve) => child.on("exit", resolve));
      child.kill("SIGTERM");
      return gone;
    },
  };
}

test("serve.js files a receipt by default and none with --no-receipts", async () => {
  const s = scenarios.find((v) => v.name === "held");
  const token = `/v1/receipts/${s.token}`;
  const message = read(s.message);
  for (const [extra, want] of [
    [[], 200],
    [["--no-receipts"], 404],
  ]) {
    const server = await serve(extra);
    try {
      const url = (path) => `http://127.0.0.1:${server.port}${path}`;
      const posted = await fetch(url("/v1/messages"), {
        method: "POST",
        headers: { "content-type": "application/cbor" },
        body: message,
      });
      assert.equal(posted.status, 204);
      const asked = await fetch(url(token));
      assert.equal(asked.status, want, extra.join(" "));
      await asked.arrayBuffer();
    } finally {
      await server.stop();
    }
  }
});
