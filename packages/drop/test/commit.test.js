// SPDX-License-Identifier: Apache-2.0 OR MIT
// `commit`: an envelope that came by another carrier than a request body
// (the DNS carrier, spec/carriers/dns.md N4) goes through the H6 checks
// with the caller's compact cap and is stored as POST /v1/messages stores
// it, as crates/nightside-carriers/tests/commit.rs checks for the Rust
// handler.

import assert from "node:assert/strict";
import { test } from "node:test";
import { createDrop, memoryStore } from "@starside-io/nightside-drop";
import { NOW, read } from "./helpers.js";

const descriptor = read("http/descriptors/drop.cbor");
const envelope = read("sealed/xwing-one-recipient.cbor");

test("commit stores an envelope once and takes a repeat", async () => {
  const store = memoryStore();
  const drop = await createDrop({ descriptor, store, now: () => NOW });
  assert.deepEqual(await drop.commit(envelope, { cap: 4096 }), { status: 204 });
  const stored = store.entries().length;
  assert.ok(stored > 0);
  assert.deepEqual(await drop.commit(envelope, { cap: 4096 }), { status: 204 });
  assert.equal(store.entries().length, stored);
});

test("the cap is the caller's", async () => {
  const store = memoryStore();
  const drop = await createDrop({ descriptor, store, now: () => NOW });
  assert.deepEqual(await drop.commit(envelope, { cap: envelope.length - 1 }), {
    status: 413,
    code: "too-large",
  });
  assert.equal(store.entries().length, 0);
  assert.deepEqual(await drop.commit(envelope, { cap: envelope.length }), { status: 204 });
  await assert.rejects(drop.commit(envelope, { cap: -1 }), RangeError);
  await assert.rejects(drop.commit(envelope, { cap: 1.5 }), RangeError);
});

test("a failed H6 check names its code", async () => {
  const store = memoryStore();
  const drop = await createDrop({ descriptor, store, now: () => NOW });
  for (const [file, status, code] of [
    ["http/envelopes/trailing-byte.cbor", 400, "malformed"],
    ["http/envelopes/sealed-marker.cbor", 422, "sealed"],
    ["http/envelopes/enc-wrong-length.cbor", 422, "recipient"],
  ]) {
    assert.deepEqual(await drop.commit(read(file), { cap: 4096 }), { status, code }, file);
  }
  assert.equal(store.entries().length, 0);
});

test("no room is full", async () => {
  const drop = await createDrop({ descriptor, store: memoryStore({ quota: 0 }), now: () => NOW });
  assert.deepEqual(await drop.commit(envelope, { cap: 4096 }), { status: 503, code: "full" });
});
