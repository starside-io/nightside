// SPDX-License-Identifier: Apache-2.0 OR MIT
// A WebAssembly trap leaves the instance untrusted: the drop fails closed.
// A real trap (a Rust panic or an allocation failure, under panic = "abort")
// cannot be caused from outside, so this test makes the handler's start
// throw the error a trap throws.

import assert from "node:assert/strict";
import { test } from "node:test";
import { createDrop, memoryStore } from "@starside-io/nightside-drop";
import { read } from "./helpers.js";

test("after a trap every request gets 500, and createDrop refuses", async () => {
  const glue = await import("../dist/wasm/drop/nightside_wasm.js");
  const minimal = read("signed/minimal.cbor");
  const drop = await createDrop({ descriptor: minimal, store: memoryStore() });
  const descriptor = () =>
    drop.fetch(new Request("https://drop.example.com/.well-known/nightside"));
  assert.equal((await descriptor()).status, 200);
  assert.equal(drop.broken, false);

  const start = glue.DropHandler.prototype.start;
  glue.DropHandler.prototype.start = () => {
    throw new WebAssembly.RuntimeError("unreachable");
  };
  try {
    const failed = await descriptor();
    assert.equal(failed.status, 500);
    assert.equal((await failed.arrayBuffer()).byteLength, 0);
    assert.equal(failed.headers.get("cache-control"), "no-store");
  } finally {
    glue.DropHandler.prototype.start = start;
  }
  // The real start is back, and still nothing is served from the instance.
  assert.equal(drop.broken, true);
  assert.equal((await descriptor()).status, 500);
  await assert.rejects(createDrop({ descriptor: minimal, store: memoryStore() }), /trapped/);
});
