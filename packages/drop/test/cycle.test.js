// SPDX-License-Identifier: Apache-2.0 OR MIT
// Whole cycles in JavaScript only: createDrop, getDescriptor, seal, send,
// inbox, fetchMessage, open, ack. The client's fetch hands each request to
// drop.fetch with no socket: signed/minimal.cbor lists the https address
// https://drop.example.com/v1, which no test server can serve, and the
// address check is not weakened for tests.

import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { after, test } from "node:test";
import {
  ack,
  CarrierError,
  fetchMessage,
  getDescriptor,
  inbox,
  open,
  readDescriptor,
  seal,
  send,
} from "@starside-io/nightside";
import { createDrop, memoryStore } from "@starside-io/nightside-drop";
import { fileStore } from "@starside-io/nightside-drop/file-store";
import {
  ADDR,
  checkFixedHeaders,
  HOUR,
  minimalKeys,
  ORIGIN,
  ownerKey,
  read,
  routeTo,
  toHex,
} from "./helpers.js";

const minimal = read("signed/minimal.cbor");
const fingerprint = "rr6gbckj44s6mx7eo5bwzfzaeykj4q43q2xi5fsqnzlib3wadfhq";
const owner = ownerKey();
const dirs = [];
after(() => {
  for (const dir of dirs) {
    rmSync(dir, { recursive: true, force: true });
  }
});

function tempDir() {
  const dir = mkdtempSync(join(tmpdir(), "nightside-drop-"));
  dirs.push(dir);
  return dir;
}

/** Runs `body` with Date.now at `seconds`, so owner requests are signed then. */
async function at(clock, seconds, body) {
  const real = Date.now;
  clock.now = seconds;
  Date.now = () => seconds * 1000;
  try {
    return await body();
  } finally {
    Date.now = real;
  }
}

for (const [name, makeStore] of [
  ["memoryStore", () => memoryStore()],
  ["fileStore", () => fileStore(join(tempDir(), "store"))],
]) {
  test(`full cycle over ${name}`, async () => {
    const drop = await createDrop({ descriptor: minimal, store: makeStore() });
    const fetch = routeTo(drop);

    const d = await getDescriptor(ADDR, { fetch, fingerprint });
    assert.deepEqual(d.addresses, [ADDR]);
    assert.equal(d.fingerprint, fingerprint);

    // The layout document's flow, in two lines.
    const sealed = await seal(d, { message: "Meet at the north gate at nine." });
    const sent = await send(d, sealed, { fetch });
    assert.deepEqual(sent.id, sealed.id);
    assert.equal(sent.idText.length, 52);

    const page = await inbox(d, owner, { fetch });
    assert.equal(page.entries.length, 1);
    assert.equal(page.more, false);
    const [entry] = page.entries;
    assert.deepEqual(entry.id, sealed.id);
    assert.equal(entry.idText, sent.idText);
    assert.equal(entry.size, sealed.envelope.length);
    assert.equal(entry.time % HOUR, 0);

    const envelope = await fetchMessage(d, owner, entry.idText, { fetch });
    assert.deepEqual(envelope, sealed.envelope);
    const opened = await open(envelope, minimalKeys());
    assert.equal(
      new TextDecoder().decode(opened.parts[0].bytes),
      "Meet at the north gate at nine.",
    );

    await ack(d, owner, [entry.id], { fetch });
    const empty = await inbox(d, owner, { fetch, after: page.next });
    assert.equal(empty.entries.length, 0);
    assert.equal((await inbox(d, owner, { fetch })).entries.length, 0);
    await assert.rejects(
      fetchMessage(d, owner, entry.id, { fetch }),
      (e) => e instanceof CarrierError && e.status === 404 && e.code === "not-found",
    );
  });
}

test("interleaved requests over a slow store keep their own state", async () => {
  const inner = memoryStore();
  let calls = 0;
  const slow =
    (f) =>
    async (...args) => {
      calls++;
      // A different delay each call, so steps of different requests interleave.
      await new Promise((resolve) => setTimeout(resolve, (calls * 7) % 13));
      return f(...args);
    };
  const store = {
    put: slow(inner.put),
    get: slow(inner.get),
    list: slow(inner.list),
    delete: slow(inner.delete),
  };
  const drop = await createDrop({ descriptor: minimal, store });
  const fetch = routeTo(drop);
  const d = await readDescriptor(minimal);
  const sealed = await Promise.all(
    Array.from({ length: 8 }, (_, i) => seal(d, { message: `message ${i}` })),
  );
  // Sends, listings and a descriptor fetch, all at once.
  const results = await Promise.all([
    ...sealed.map((s) => send(d, s, { fetch })),
    inbox(d, owner, { fetch }),
    getDescriptor(ORIGIN, { fetch }),
    inbox(d, owner, { fetch }),
  ]);
  for (let i = 0; i < sealed.length; i++) {
    assert.deepEqual(results[i].id, sealed[i].id);
  }
  const page = await inbox(d, owner, { fetch });
  assert.deepEqual(
    page.entries.map((e) => e.idText).sort(),
    results
      .slice(0, sealed.length)
      .map((r) => r.idText)
      .sort(),
  );
  // Fetch every message at once: each gets its own envelope.
  const fetched = await Promise.all(
    page.entries.map((e) => fetchMessage(d, owner, e.id, { fetch })),
  );
  for (let i = 0; i < fetched.length; i++) {
    const want = sealed.find((s) => toHex(s.id) === toHex(page.entries[i].id));
    assert.deepEqual(fetched[i], want.envelope);
  }
});

test("a replayed owner request gets 401", async () => {
  const drop = await createDrop({ descriptor: minimal, store: memoryStore() });
  const seen = [];
  const fetch = routeTo(drop, ORIGIN, seen);
  await inbox(minimal, owner, { fetch });
  const replay = await drop.fetch(seen[0]);
  assert.equal(replay.status, 401);
  assert.equal(replay.headers.get("www-authenticate"), "Nightside");
  assert.equal(toHex(new Uint8Array(await replay.arrayBuffer())), "a10109");
  // Through the client, the error carries the status, the code and the Date.
  const replaying = async () => drop.fetch(seen[0].clone());
  await assert.rejects(inbox(minimal, owner, { fetch: replaying }), (e) => {
    assert.ok(e instanceof CarrierError);
    assert.equal(e.status, 401);
    assert.equal(e.code, "auth");
    assert.match(e.date, / GMT$/);
    assert.match(e.message, /clock/);
    return true;
  });
});

test("a duplicate POST gets exactly the same answer", async () => {
  const store = memoryStore();
  const drop = await createDrop({ descriptor: minimal, store, now: () => 1_796_637_642 });
  const envelope = read("sealed/xwing-one-recipient.cbor");
  const post = () =>
    drop.fetch(
      new Request(`${ADDR}/messages`, {
        method: "POST",
        headers: { "Content-Type": "application/cbor" },
        body: envelope,
      }),
    );
  const first = await post();
  const stored = store.entries();
  const again = await post();
  assert.equal(first.status, 204);
  assert.equal(again.status, first.status);
  assert.deepEqual([...again.headers], [...first.headers]);
  assert.deepEqual(await again.arrayBuffer(), await first.arrayBuffer());
  assert.deepEqual(store.entries(), stored, "no second copy, expiry unchanged");
});

test("an unauthenticated fetch of a held id and of a missing id look the same", async () => {
  const drop = await createDrop({
    descriptor: minimal,
    store: memoryStore(),
    now: () => 1_796_637_642,
  });
  const envelope = read("sealed/xwing-one-recipient.cbor");
  const sent = await drop.fetch(
    new Request(`${ADDR}/messages`, {
      method: "POST",
      headers: { "Content-Type": "application/cbor" },
      body: envelope,
    }),
  );
  assert.equal(sent.status, 204);
  const held = "frqlngvmqrkidulnlg7tvcvykyvbr6de2ginyhssmjzxj4doxosq";
  const missing = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
  const a = await drop.fetch(new Request(`${ADDR}/messages/${held}`));
  const b = await drop.fetch(new Request(`${ADDR}/messages/${missing}`));
  assert.equal(a.status, 401);
  assert.deepEqual([...a.headers], [...b.headers]);
  assert.deepEqual(await a.arrayBuffer(), await b.arrayBuffer());
  checkFixedHeaders(assert, a);
});

test("a message expires at the exact second", async () => {
  // drop.cbor: contact has a ttl of 86,400 seconds.
  const descriptor = read("http/descriptors/drop.cbor");
  const clock = { now: 0 };
  const drop = await createDrop({ descriptor, store: memoryStore(), now: () => clock.now });
  const fetch = routeTo(drop);
  const H = 1_796_637_600;
  const contact = read("sealed/xwing-three-recipients.cbor");
  const sent = await at(clock, H + 59, () => send(descriptor, contact, { fetch }));
  const expiry = H + HOUR + 86_400;
  await at(clock, expiry - 1, async () => {
    assert.equal((await inbox(descriptor, owner, { fetch })).entries.length, 1);
    assert.deepEqual(await fetchMessage(descriptor, owner, sent.id, { fetch }), contact);
  });
  await at(clock, expiry, async () => {
    assert.equal((await inbox(descriptor, owner, { fetch })).entries.length, 0);
    await assert.rejects(fetchMessage(descriptor, owner, sent.id, { fetch }), { status: 404 });
    // Gone means gone: the same envelope commits again as new.
    await send(descriptor, contact, { fetch });
    assert.equal((await inbox(descriptor, owner, { fetch })).entries.length, 1);
  });
});

test("more than 256 messages page with `more` and never skip", async () => {
  const clock = { now: 0 };
  const drop = await createDrop({
    descriptor: minimal,
    store: memoryStore(),
    now: () => clock.now,
  });
  const fetch = routeTo(drop);
  const H = 1_796_637_600;
  const d = await readDescriptor(minimal);
  const committed = new Set();
  const commit = async (count) => {
    for (let i = 0; i < count; i++) {
      const sealed = await seal(d, { message: "x" });
      committed.add((await send(d, sealed, { fetch })).idText);
    }
  };
  await at(clock, H + 5, () => commit(300));
  const seen = new Set();
  await at(clock, H + 100, async () => {
    const first = await inbox(d, owner, { fetch });
    assert.equal(first.entries.length, 256);
    assert.equal(first.more, true);
    for (const e of first.entries) {
      seen.add(e.idText);
    }
    // Commits during paging, in the current hour: whatever their ids, they
    // must turn up.
    await commit(20);
    const rest = await inbox(d, owner, { fetch, after: first.next, all: true });
    assert.equal(rest.more, false);
    for (const e of rest.entries) {
      seen.add(e.idText);
    }
    // The listing came back to the start of the open hour: polling again
    // from `next` finds later commits too.
    await commit(5);
    const poll = await inbox(d, owner, { fetch, after: rest.next, all: true });
    for (const e of poll.entries) {
      seen.add(e.idText);
    }
  });
  assert.equal(committed.size, 325);
  assert.deepEqual([...seen].sort(), [...committed].sort());
});
