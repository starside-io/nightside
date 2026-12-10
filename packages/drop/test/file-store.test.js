// SPDX-License-Identifier: Apache-2.0 OR MIT
// fileStore against the H13 contract, and what it leaves on disk after a
// whole cycle (H14).

import assert from "node:assert/strict";
import { mkdtempSync, readdirSync, readFileSync, rmSync, statSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { after, test } from "node:test";
import { ack, fetchMessage, inbox, open, readDescriptor, seal, send } from "@starside-io/nightside";
import { createDrop } from "@starside-io/nightside-drop";
import { fileStore } from "@starside-io/nightside-drop/file-store";
import { decode } from "../../../conformance/lib/cbor.mjs";
import { minimalKeys, ORIGIN, ownerKey, read, routeTo, toHex } from "./helpers.js";

const dirs = [];
after(() => {
  for (const dir of dirs) {
    rmSync(dir, { recursive: true, force: true });
  }
});

function tempDir() {
  const dir = mkdtempSync(join(tmpdir(), "nightside-filestore-"));
  dirs.push(dir);
  return join(dir, "store");
}

const bytes = (text) => new TextEncoder().encode(text);

test("put is create if absent under a race: exactly one creates", async () => {
  const store = fileStore(tempDir());
  const outcomes = await Promise.all(
    Array.from({ length: 64 }, (_, i) =>
      store.put(bytes("m/race"), bytes(`value ${i}`), 2_000, 1_000),
    ),
  );
  assert.equal(outcomes.filter((o) => o === "created").length, 1);
  assert.equal(outcomes.filter((o) => o === "existed").length, 63);
  const value = new TextDecoder().decode(await store.get(bytes("m/race"), 1_000));
  assert.match(value, /^value \d+$/);
  // Two stores on the same directory (as two processes would be) race too.
  const dir = tempDir();
  const a = fileStore(dir);
  const b = fileStore(dir);
  const both = await Promise.all(
    Array.from({ length: 32 }, (_, i) =>
      (i % 2 ? a : b).put(bytes("i/x"), bytes("v"), 2_000, 1_000),
    ),
  );
  assert.equal(both.filter((o) => o === "created").length, 1);
});

test("put leaves an unexpired entry unchanged and replaces an expired one", async () => {
  const store = fileStore(tempDir());
  assert.equal(await store.put(bytes("k"), bytes("one"), 100, 10), "created");
  assert.equal(await store.put(bytes("k"), bytes("two"), 200, 10), "existed");
  assert.deepEqual(await store.get(bytes("k"), 10), bytes("one"));
  assert.equal(await store.get(bytes("k"), 100), undefined, "absent at its expiry");
  assert.equal(await store.put(bytes("k"), bytes("three"), 300, 100), "created");
  assert.deepEqual(await store.get(bytes("k"), 100), bytes("three"));
});

test("list is ascending bytewise, strictly after start, without expired entries", async () => {
  const store = fileStore(tempDir());
  const keys = [
    [0x69, 0x2f, 0x00],
    [0x69, 0x2f, 0xff, 0x00],
    [0x69, 0x2f, 0x7f],
    [0x69, 0x2f, 0x80],
    [0x69, 0x2f],
    [0x6d, 0x2f, 0x01],
    [0x69, 0x2e, 0xff],
  ].map((k) => new Uint8Array(k));
  for (const key of keys) {
    await store.put(key, bytes("v"), 500, 0);
  }
  await store.put(new Uint8Array([0x69, 0x2f, 0x50]), bytes("old"), 50, 0);
  const prefix = bytes("i/");
  const listed = await store.list(prefix, prefix, 10, 60);
  assert.deepEqual(
    listed.map(toHex),
    ["692f00", "692f7f", "692f80", "692fff00"],
    "the prefix itself is not after start, the expired 692f50 is left out",
  );
  assert.deepEqual(
    (await store.list(prefix, new Uint8Array([0x69, 0x2f, 0x7f]), 2, 60)).map(toHex),
    ["692f80", "692fff00"],
  );
  assert.deepEqual((await store.list(prefix, prefix, 10, 40)).length, 5);
});

test("delete is idempotent, and sweep removes expired entries", async () => {
  const dir = tempDir();
  const store = fileStore(dir);
  await store.delete(bytes("never"));
  await store.put(bytes("a"), bytes("1"), 100, 0);
  await store.put(bytes("b"), bytes("2"), 200, 0);
  await store.delete(bytes("a"));
  await store.delete(bytes("a"));
  assert.equal(await store.get(bytes("a"), 0), undefined);
  assert.equal(await store.sweep(150), 0);
  assert.equal(await store.sweep(200), 1);
  assert.deepEqual(
    readdirSync(dir).filter((n) => n !== ".tmp"),
    [],
  );
  assert.deepEqual(readdirSync(join(dir, ".tmp")), [], "no temporary file is left behind");
});

test("after a whole cycle, the store holds no address, header value, seed or key", async () => {
  const dir = tempDir();
  const minimal = read("signed/minimal.cbor");
  const drop = await createDrop({ descriptor: minimal, store: fileStore(dir) });
  const seen = [];
  const route = routeTo(drop, ORIGIN, seen);
  // Headers a client or a proxy might add: none may reach the store.
  const fetch = (url, init) =>
    route(url, {
      ...init,
      headers: [
        ...init.headers,
        ["User-Agent", "nightside-test-agent-7f3c"],
        ["X-Forwarded-For", "203.0.113.77"],
      ],
    });
  const owner = ownerKey();
  const d = await readDescriptor(minimal);
  // Plain messages: the receipt entries are the next test's.
  const kept = await seal(d, { message: "kept", receipt: false });
  const acked = await seal(d, { message: "acked", receipt: false });
  await send(d, kept, { fetch });
  await send(d, acked, { fetch });
  const page = await inbox(d, owner, { fetch });
  assert.equal(page.entries.length, 2);
  for (const e of page.entries) {
    await open(await fetchMessage(d, owner, e.id, { fetch }), minimalKeys());
  }
  await ack(d, owner, [acked.id], { fetch });

  const authorizations = seen.map((r) => r.headers.get("authorization")).filter((a) => a !== null);
  assert.equal(authorizations.length, 4);
  const forbidden = [
    "drop.example.com",
    "203.0.113.77",
    "nightside-test-agent-7f3c",
    "127.0.0.1",
    ...authorizations.map((a) => a.slice(10, 74)),
    toHex(owner.ed25519Seed),
    toHex(owner.mlDsa87Seed),
    ...minimalKeys().map((k) => toHex(k.privateKey)),
  ];
  const forbiddenBytes = [
    owner.ed25519Seed,
    owner.mlDsa87Seed,
    ...minimalKeys().map((k) => k.privateKey),
    // From each owner-auth: the Ed25519 signature (64 bytes before the
    // 5-byte head of the ML-DSA-87 entry) and the start of the ML-DSA-87
    // signature (the last 4,627 bytes).
    ...authorizations.flatMap((a) => {
      const auth = new Uint8Array(Buffer.from(a.slice(10), "base64url"));
      return [auth.subarray(-4_627 - 5 - 64, -4_627 - 5), auth.subarray(-4_627, -4_627 + 64)];
    }),
  ];
  const files = [];
  const walk = (path) => {
    for (const name of readdirSync(path)) {
      const full = join(path, name);
      if (statSync(full).isDirectory()) {
        walk(full);
      } else {
        files.push(full);
      }
    }
  };
  walk(dir);
  // Two message entries are gone with the ack; the kept message's entry
  // and index, and four replay cache hashes, remain.
  assert.equal(files.length, 2 + 4);
  for (const file of files) {
    const content = readFileSync(file);
    const text = `${file}\n${content.toString("latin1")}\n${content.toString("hex")}`;
    for (const needle of forbidden) {
      assert.ok(!text.includes(needle), `${needle} found in ${file}`);
    }
    for (const needle of forbiddenBytes) {
      assert.equal(content.indexOf(Buffer.from(needle)), -1, `secret bytes found in ${file}`);
    }
  }
  // The acknowledged message left nothing: no file holds its id.
  for (const file of files) {
    assert.ok(!readFileSync(file).includes(Buffer.from(acked.id)), file);
  }
});

/** The base32hex file name of a store key (fileStore's layout). */
function fileName(key) {
  const alphabet = "0123456789abcdefghijklmnopqrstuv";
  let out = "";
  let bits = 0;
  let value = 0;
  for (const b of key) {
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

test("with the default receipt, the store holds exactly the receipt entries of H34", async () => {
  const dir = tempDir();
  const minimal = read("signed/minimal.cbor");
  const drop = await createDrop({ descriptor: minimal, store: fileStore(dir) });
  const fetch = routeTo(drop, ORIGIN, []);
  const owner = ownerKey();
  const d = await readDescriptor(minimal);
  // signed/minimal offers tip: seal() files a receipt by default (decision 77).
  const kept = await seal(d, { message: "kept" });
  const acked = await seal(d, { message: "acked" });
  await send(d, kept, { fetch });
  await send(d, acked, { fetch });
  assert.equal((await inbox(d, owner, { fetch })).entries.length, 2);
  await ack(d, owner, [acked.id], { fetch });
  // The receipt id of each message: the header's 32-byte receipt (key 3).
  const receiptOf = (sealed) => decode(sealed.envelope)[0].get(3);
  const keptId = receiptOf(kept);
  const ackedId = receiptOf(acked);
  assert.equal(keptId.length, 32);
  assert.equal(ackedId.length, 32);
  const key = (prefix, id) => fileName(new Uint8Array([...Buffer.from(prefix), ...id]));
  const names = readdirSync(dir).filter((n) => n !== ".tmp");
  // Without receipts: the kept message's entry and index, and two replay
  // cache hashes (inbox, ack). With them, three more (H34): a receipt for
  // each message, filed at commit, and the acknowledged entry of the
  // message acknowledged. No reply was posted, so no p/ entry.
  const extra = [key("t/", keptId), key("t/", ackedId), key("a/", ackedId)].sort();
  assert.deepEqual(names.filter((n) => extra.includes(n)).sort(), extra);
  assert.equal(names.length, 2 + 2 + extra.length);
  // The receipt entries hold nothing of the messages (H34): an expiry, or
  // nothing.
  for (const name of extra) {
    const content = readFileSync(join(dir, name));
    assert.equal(content.length, name === key("a/", ackedId) ? 8 : 16, name);
    assert.equal(content.indexOf(Buffer.from(acked.id)), -1, name);
  }
});
