// SPDX-License-Identifier: Apache-2.0 OR MIT
// Every exchange of test-vectors/v1/http/index.json through the JS drop:
// the POST /v1/messages checks and the owner requests, with the vectors'
// clock through the `now` option. Status, body and headers are compared
// with what crates/nightside-carriers/tests/http_vectors.rs and handler.rs
// expect.

import assert from "node:assert/strict";
import { test } from "node:test";
import { createDrop, memoryStore } from "@starside-io/nightside-drop";
import { checkFixedHeaders, NOW, read, readJson, toHex } from "./helpers.js";

const index = readJson("http/index.json");
const errorBody = (code) => toHex(read(`http/examples/error-${code}.cbor`));

test("descriptors start or are refused as listed", async () => {
  for (const d of index.descriptors) {
    const start = createDrop({ descriptor: read(`http/${d.file.slice(0)}`), store: memoryStore() });
    if (d.drop === "start") {
      await start;
    } else {
      await assert.rejects(start, /secret/, d.name);
    }
  }
  const tampered = read("signed/minimal.cbor");
  tampered[tampered.length - 1] ^= 1;
  await assert.rejects(createDrop({ descriptor: tampered, store: memoryStore() }));
  await assert.rejects(createDrop({ descriptor: new Uint8Array([0xa0]), store: memoryStore() }));
});

for (const v of index.messages) {
  test(`message vector ${v.name}`, async () => {
    const descriptor = read(v.descriptor);
    const body = read(v.body);
    const store = memoryStore(v.room ? {} : { quota: 0 });
    let drop;
    try {
      drop = await createDrop({ descriptor, store, now: () => NOW });
    } catch (e) {
      // drop-offers-secret: a drop refuses to start, so its vectors give
      // the H6 result alone, which only the Rust check exposes.
      assert.match(String(e), /secret/);
      assert.equal(v.descriptor, "http/descriptors/drop-offers-secret.cbor");
      return;
    }
    const headers = v.content_type === null ? {} : { "Content-Type": v.content_type };
    const request = new Request("https://drop.example.com/v1/messages", {
      method: "POST",
      headers,
      body,
    });
    const info = v.via === null ? {} : { via: v.via };
    const response = await drop.fetch(request, info);
    assert.equal(response.status, v.status, v.name);
    const got = new Uint8Array(await response.arrayBuffer());
    if (v.code === null) {
      assert.equal(got.length, 0);
      assert.equal(response.headers.get("cache-control"), "no-store");
      const entries = store.entries();
      assert.equal(entries.length, 2, v.name);
      const hour = NOW - (NOW % 3_600);
      assert.equal(entries[0].expiry, hour + 3_600 + v.ttl);
      assert.equal(toHex(entries[1].value.subarray(9)), toHex(body));
    } else {
      assert.equal(toHex(got), errorBody(v.code), v.name);
      assert.equal(response.headers.get("content-type"), "application/cbor");
      assert.equal(store.entries().length, 0);
      if (v.code === "full") {
        assert.equal(response.headers.get("retry-after"), "3600");
      }
    }
    checkFixedHeaders(assert, response);

    // The same request through `handle`, as a host adapter passes it, with
    // its Content-Length: the same answer.
    const again = await (
      await createDrop({
        descriptor,
        store: memoryStore(v.room ? {} : { quota: 0 }),
        now: () => NOW,
      })
    ).handle({
      method: "POST",
      target: "/v1/messages",
      authorization: [],
      contentType: v.content_type === null ? [] : [v.content_type],
      contentLength: body.length,
      body: new Blob([body]).stream(),
      ...(v.via === null ? {} : { via: v.via }),
    });
    assert.equal(again.status, v.status);
    assert.equal(toHex(again.body), toHex(got));
  });
}

for (const v of index.owner_requests) {
  test(`owner request vector ${v.name}`, async () => {
    const r = readJson(`http/${v.file}`);
    const drop = await createDrop({
      descriptor: read(r.descriptor),
      store: memoryStore(),
      now: () => r.now,
    });
    const out = await drop.handle({
      method: r.method,
      target: r.target,
      authorization: r.authorization,
      contentType: r.method === "POST" ? ["application/cbor"] : [],
      body: r.body === "" ? null : new Blob([Buffer.from(r.body, "hex")]).stream(),
    });
    const header = (name) => out.headers.find(([n]) => n === name)?.[1];
    if (v.expect === "valid") {
      const expected = { ack: 204, fetch: 404 }[v.name] ?? 200;
      assert.equal(out.status, expected, v.name);
      if (expected === 200) {
        assert.equal(header("Content-Type"), "application/cbor");
        assert.equal(header("Cache-Control"), "no-store");
      }
      // The same request again is a replay, the one signed exactly 300
      // seconds before now included: its replay entry expires at time + 301.
      const replay = await drop.handle({
        method: r.method,
        target: r.target,
        authorization: r.authorization,
        contentType: r.method === "POST" ? ["application/cbor"] : [],
        body: r.body === "" ? null : new Blob([Buffer.from(r.body, "hex")]).stream(),
      });
      assert.equal(replay.status, 401);
    } else {
      assert.equal(out.status, 401, v.name);
      assert.equal(toHex(out.body), "a10109");
      assert.equal(header("WWW-Authenticate"), "Nightside");
    }
    assert.ok(header("Date")?.endsWith(" GMT"));
  });
}

test("the inbox vector lists the H8 empty inbox at its hour", async () => {
  const r = readJson("http/requests/inbox.json");
  const drop = await createDrop({
    descriptor: read(r.descriptor),
    store: memoryStore(),
    now: () => r.now,
  });
  const response = await drop.fetch(
    new Request(`https://drop.example.com${r.target}`, {
      headers: { Authorization: r.authorization[0] },
    }),
  );
  assert.equal(response.status, 200);
  assert.equal(
    toHex(new Uint8Array(await response.arrayBuffer())),
    toHex(read("http/examples/inbox-empty.cbor")),
  );
  checkFixedHeaders(assert, response);
});
