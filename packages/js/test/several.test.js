// SPDX-License-Identifier: Apache-2.0 OR MIT
// Several drops, one inbox (spec/carriers/http.md H36 to H42), against
// three JS drops in process, each reached by its own host through a fetch
// that routes by host and never leaves the process. The cases follow the
// conformance list of H43.

import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { test } from "node:test";
import {
  CarrierError,
  checkReceipt,
  collect,
  createUpload,
  createUploads,
  dropAddresses,
  inbox,
  NightsideError,
  postReply,
  readDescriptor,
  SendError,
  seal,
  sealReply,
  sealStream,
  send,
  sendMessage,
} from "@starside-io/nightside";
import { createDrop, memoryStore } from "../../drop/dist/index.js";
import { hex, read, readJson } from "./helpers.js";

const dir = new URL("./fixtures/several-drops/", import.meta.url);
const three = read(new URL("three.cbor", dir));
const small = read(new URL("small.cbor", dir));
const skip = read(new URL("skip.cbor", dir));
const fixture = readJson(new URL("keys.json", dir));
const owner = {
  ed25519Seed: hex(fixture.owner_ed25519_seed),
  mlDsa87Seed: hex(fixture.owner_ml_dsa_87_seed),
};
const keys = fixture.keys.map((k) => ({
  kid: hex(k.kid),
  suite: k.suite,
  privateKey: hex(k.private_key),
}));
const A = "https://a.drop.test/v1";
const B = "https://b.drop.test/v1";
const C = "https://c.drop.test/v1";
const ONION_A = `http://${"a".repeat(56)}.onion/v1`;
const ONION_B = `http://${"b".repeat(56)}.onion/v1`;
const kind = { type: "contact/v1", profile: "contact" };
const sha = (bytes) => createHash("sha256").update(bytes).digest("hex");

/**
 * A fetch that routes each request by host: to a drop's handler, or
 * `"dead"` (nothing listening), `"slow"` (never answers until aborted) or
 * a function. `log` records `METHOD host path` of every request.
 */
function net(hosts) {
  const log = [];
  const f = async (url, init = {}) => {
    const u = new URL(String(url));
    log.push(`${init.method ?? "GET"} ${u.host}${u.pathname}`);
    const t = hosts[u.host];
    if (t === undefined || t === "dead") {
      throw new TypeError("fetch failed");
    }
    if (t === "slow") {
      return new Promise((_, reject) => {
        init.signal?.addEventListener("abort", () => reject(init.signal.reason));
      });
    }
    if (typeof t === "function") {
      return t(String(url), init);
    }
    return t.fetch(new Request(String(url), init));
  };
  f.log = log;
  f.hosts = hosts;
  return f;
}

async function drops(descriptors = [three, three, three], options = {}) {
  return Promise.all(
    descriptors.map((d) => createDrop({ descriptor: d, store: memoryStore(), ...options })),
  );
}

const host = (address) => new URL(address).host;

/** The ids each drop lists, as the owner sees them. */
async function listed(fetch, addresses = [A, B, C]) {
  const out = [];
  for (const address of addresses) {
    out.push(
      (await inbox(three, owner, { fetch, address, all: true })).entries.map((e) => e.idText),
    );
  }
  return out;
}

/** A collect that keeps what it opened, by id. */
function keeper() {
  const kept = [];
  const store = (message, id, address, hour) => {
    kept.push({ id, message, address, hour });
  };
  return { kept, store };
}

/** Posts `envelope` straight to one drop, as a sender would. */
async function commit(drop, address, envelope) {
  const response = await drop.fetch(
    new Request(`${address}/messages`, {
      method: "POST",
      headers: { "Content-Type": "application/cbor" },
      body: envelope,
    }),
  );
  assert.equal(response.status, 204);
}

/** The same envelope with its last byte changed: the same header, so the same id; a chunk that does not open. */
function changedChunks(envelope) {
  const out = new Uint8Array(envelope);
  out[out.length - 1] ^= 1;
  return out;
}

function takenRecord() {
  const ids = new Map();
  return { ids, has: (id) => ids.has(id), add: (id, hour) => ids.set(id, hour) };
}

// ---------------------------------------------------------------- addresses (H37)

test("dropAddresses: every http address, every onion one for an onion to, narrowed only within them", async () => {
  const drop = await readDescriptor(three);
  assert.deepEqual(dropAddresses(drop), [A, B, C]);
  assert.deepEqual(dropAddresses(drop, { to: A }), [A, B, C]);
  assert.deepEqual(dropAddresses(drop, { to: `${ONION_B}/` }), [ONION_A, ONION_B]);
  assert.deepEqual(dropAddresses(drop, { address: B }), [B]);
  assert.deepEqual(dropAddresses(drop, { address: [C, A, C] }), [C, A]);
  // A fetch that reaches onion addresses (through Tor) may name one.
  assert.deepEqual(dropAddresses(drop, { address: ONION_A }), [ONION_A]);
  assert.deepEqual(dropAddresses(drop, { to: ONION_A, address: ONION_B }), [ONION_B]);
  const refused = (e) => e instanceof NightsideError && e.code === "address-refused";
  assert.throws(() => dropAddresses(drop, { to: ONION_A, address: A }), refused);
  assert.throws(() => dropAddresses(drop, { address: "https://d.drop.test/v1" }), refused);
  assert.throws(() => dropAddresses(drop, { address: [] }), refused);
  assert.throws(() => dropAddresses(drop, { to: "not a url" }), refused);
  const onlyHttp = await readDescriptor(skip);
  assert.throws(() => dropAddresses(onlyHttp, { to: ONION_A }), refused);
});

// ---------------------------------------------------------------- sending (H38)

test("all commit: one envelope id at every address, reported 3 of 3", async () => {
  const [a, b, c] = await drops();
  const fetch = net({ [host(A)]: a, [host(B)]: b, [host(C)]: c });
  const sealed = await seal(three, { message: "to all three", ...kind });
  const result = await send(three, sealed, { fetch });
  assert.deepEqual(result.id, sealed.id);
  assert.equal(result.committed, 3);
  assert.equal(result.tried, 3);
  assert.deepEqual(
    result.addresses.map((o) => [o.address, o.outcome]),
    [
      [A, "committed"],
      [B, "committed"],
      [C, "committed"],
    ],
  );
  assert.deepEqual(await listed(fetch), [[result.idText], [result.idText], [result.idText]]);
  // sendMessage does the same, compactly.
  const again = await seal(three, { message: "again", ...kind });
  const any = await sendMessage(three, again, { fetch });
  assert.equal(any.mode, "compact");
  assert.equal(any.committed, 3);
  assert.ok(any.addresses.every((o) => o.mode === "compact"));
});

// The slow address never answers until its signal aborts, so the send
// returning at all shows the timeout ended it; the test's own timeout turns
// a send that never returns into a failure, not a hang. What ended it is
// checked on the request itself, not on the wall clock.
test("one dead and one slow address do not stop the third, and the send succeeds with 1 of 3", {
  timeout: 60_000,
}, async () => {
  const [a] = await drops([three]);
  const fetch = net({ [host(A)]: a, [host(B)]: "dead", [host(C)]: "slow" });
  const sealed = await seal(three, { message: "one of three", ...kind });
  const result = await send(three, sealed, { fetch, timeout: 300 });
  assert.equal(result.committed, 1);
  assert.equal(result.tried, 3);
  const [ok, dead, slow] = result.addresses;
  assert.equal(ok.outcome, "committed");
  assert.equal(dead.outcome, "failed");
  assert.equal(slow.outcome, "failed");
  assert.ok(dead.error instanceof Error && slow.error instanceof Error);
  assert.equal(
    slow.error.cause?.name,
    "TimeoutError",
    "the slow address was ended by its timeout, not by anything else",
  );
  // The same through sendMessage.
  const any = await sendMessage(three, sealed, { fetch, timeout: 300 });
  assert.equal(any.committed, 1);
});

test("minDrops: fewer committed fails and names the addresses that did; the bad values are refused first", async () => {
  const [a] = await drops([three]);
  const fetch = net({ [host(A)]: a, [host(B)]: "dead", [host(C)]: "dead" });
  const sealed = await seal(three, { message: "needs two", ...kind });
  const e = await send(three, sealed, { fetch, minDrops: 2 }).then(
    () => assert.fail("resolved"),
    (x) => x,
  );
  assert.ok(e instanceof SendError && e instanceof NightsideError);
  assert.equal(e.code, "min-drops");
  assert.equal(e.result.committed, 1);
  assert.equal(e.result.tried, 3);
  assert.deepEqual(e.result.id, sealed.id);
  assert.deepEqual(
    e.result.addresses.filter((o) => o.outcome === "committed").map((o) => o.address),
    [A],
  );
  // At least one committed, so the phrase is for the sender to show.
  assert.ok(sealed.receipt !== undefined);
  assert.deepEqual(await listed(fetch, [A]), [[e.result.idText]]);
  fetch.log.length = 0;
  for (const minDrops of [0, -1, 1.5, Number.NaN, 2 ** 53]) {
    await assert.rejects(send(three, sealed, { fetch, minDrops }), RangeError, String(minDrops));
    await assert.rejects(sendMessage(three, sealed, { fetch, minDrops }), RangeError);
  }
  assert.deepEqual(fetch.log, [], "nothing sent for a bad minDrops");
  // Every address committed: minDrops 3 passes.
  const [x, y, z] = await drops();
  const all = net({ [host(A)]: x, [host(B)]: y, [host(C)]: z });
  assert.equal((await send(three, sealed, { fetch: all, minDrops: 3 })).committed, 3);
});

test("one drop with a smaller max answers 413, the others commit; an address whose caps the message exceeds is not sent to", async () => {
  // Drop b holds small.cbor (max 3,000); the sender has three.cbor.
  const [a, b, c] = await drops([three, small, three]);
  const fetch = net({ [host(A)]: a, [host(B)]: b, [host(C)]: c });
  const sealed = await seal(three, { message: "x".repeat(3_000), ...kind });
  assert.ok(sealed.envelope.length > 3_000 && sealed.envelope.length <= 8_192);
  const result = await send(three, sealed, { fetch });
  assert.equal(result.committed, 2);
  const refused = result.addresses[1];
  assert.equal(refused.outcome, "refused");
  assert.ok(refused.error instanceof CarrierError);
  assert.equal(refused.error.status, 413);
  assert.equal(refused.error.code, "too-large");
  // The sender's descriptor gives b a max of 3,000: b is not sent to at all.
  const [a2, b2, c2] = await drops();
  const f2 = net({ [host(A)]: a2, [host(B)]: b2, [host(C)]: c2 });
  const capped = await seal(skip, { message: "x".repeat(3_000), ...kind });
  const viaSend = await send(skip, capped, { fetch: f2 });
  assert.equal(viaSend.committed, 2);
  assert.equal(viaSend.addresses[1].outcome, "failed");
  assert.equal(viaSend.addresses[1].error.code, "over-compact-cap");
  const viaAny = await sendMessage(skip, capped, { fetch: f2 });
  assert.equal(viaAny.committed, 2);
  assert.equal(viaAny.addresses[1].error.code, "over-message-cap");
  assert.ok(!f2.log.some((l) => l.includes(host(B))), "nothing went to b");
  // With one address, its own error, as before.
  await assert.rejects(
    send(skip, capped, { fetch: f2, address: B }),
    (e) => e instanceof NightsideError && e.code === "over-compact-cap",
  );
});

test("uploads: a large message goes to each address, and an interrupted upload resumes alone", async () => {
  const [a, b, c] = await drops();
  let bDown = false;
  let bPuts = 0;
  const fetch = net({
    [host(A)]: a,
    [host(B)]: async (url, init) => {
      if (init.method === "PUT" && ++bPuts > 1 && bDown) {
        throw new TypeError("fetch failed");
      }
      return b.fetch(new Request(url, init));
    },
    [host(C)]: c,
  });
  const file = new Uint8Array(300_000).map((_, i) => i % 251);
  // sendMessage, one call: an upload to each address.
  const s1 = await sealStream(three, { message: "m", files: [{ bytes: file }], ...kind });
  const all = await sendMessage(three, s1, { fetch });
  assert.equal(all.mode, "upload");
  assert.equal(all.committed, 3);
  assert.ok(all.addresses.every((o) => o.mode === "upload"));
  // createUploads: b breaks after its first chunk; a and c complete.
  const s2 = await sealStream(three, { message: "n", files: [{ bytes: file }], ...kind });
  const uploads = await createUploads(three, s2, { fetch, retries: 0 });
  assert.deepEqual(
    uploads.map((u) => u.address),
    [A, B, C],
  );
  bDown = true;
  bPuts = 0;
  const first = await Promise.allSettled(uploads.map((u) => u.send()));
  assert.deepEqual(
    first.map((r) => r.status),
    ["fulfilled", "rejected", "fulfilled"],
  );
  bDown = false;
  fetch.log.length = 0;
  const resumed = await uploads[1].send();
  assert.deepEqual(resumed.id, s2.id);
  assert.ok(
    fetch.log.length > 0 && fetch.log.every((l) => l.includes(host(B))),
    "only b was sent to",
  );
  for (const u of uploads) {
    u.close();
  }
  // The owner reads each message once, whole and intact: its parts are
  // read in `store`, before anything is acknowledged.
  const hashes = [];
  const store = async (message) => {
    const chunks = [];
    for await (const piece of (await message.readPart(2)).stream()) {
      chunks.push(piece);
    }
    hashes.push(sha(Buffer.concat(chunks)));
  };
  const out = await collect(three, owner, keys, store, { fetch, taken: takenRecord() });
  assert.deepEqual(out.stored.sort(), [all.idText, s2.idText].sort());
  assert.deepEqual(hashes, [sha(file), sha(file)]);
  assert.deepEqual(await listed(fetch), [[], [], []]);
});

test("a resumed upload sends each missing chunk once, from an envelope or a stream, to one address or several", async () => {
  const file = new Uint8Array(3 * 1024 * 1024).map((_, i) => i % 249);
  const sources = {
    envelope: async () =>
      (await seal(three, { message: "m", files: [{ bytes: file }], ...kind })).envelope,
    stream: () => sealStream(three, { message: "m", files: [{ bytes: file }], ...kind }),
  };
  for (const [name, make] of Object.entries(sources)) {
    for (const several of [false, true]) {
      const [a, b, c] = await drops();
      let down = false;
      let ok = 0;
      const puts = [];
      const fetch = net({
        [host(A)]: a,
        [host(B)]: b,
        [host(C)]: c,
      });
      const gate = async (url, init = {}) => {
        if (init.method === "PUT") {
          const u = new URL(String(url));
          const at = `${u.host} ${u.pathname.split("/").slice(-2).join("/")}`;
          // Before the interruption each address takes one chunk, then fails.
          if (down && puts.filter((p) => p.at.startsWith(u.host) && p.ok).length >= 1) {
            puts.push({ at, ok: false, down });
            throw new TypeError("fetch failed");
          }
          puts.push({ at, ok: true, down });
          ok++;
        }
        return fetch(url, init);
      };
      const message = await make();
      const options = { fetch: gate, retries: 0, concurrency: 4 };
      const uploads = several
        ? await createUploads(three, message, options)
        : [await createUpload(three, message, options)];
      down = true;
      const first = await Promise.allSettled(uploads.map((u) => u.send()));
      assert.ok(
        first.every((r) => r.status === "rejected"),
        `${name}: interrupted`,
      );
      down = false;
      const before = puts.length;
      await Promise.all(uploads.map((u) => u.send()));
      const resumed = puts.slice(before).map((p) => p.at);
      assert.equal(
        new Set(resumed).size,
        resumed.length,
        `${name}, several ${several}: ${resumed}`,
      );
      // Each address got every chunk exactly once that it did not already hold.
      for (const u of uploads) {
        const h = new URL(u.address).host;
        const held = puts
          .slice(0, before)
          .filter((p) => p.ok && p.at.startsWith(h))
          .map((p) => p.at);
        const now = resumed.filter((p) => p.startsWith(h));
        assert.equal(held.length + now.length, 4, `${name}: ${h} ${held} + ${now}`);
        assert.ok(!now.some((p) => held.includes(p)), `${name}: ${h} resent a held chunk`);
        u.close();
      }
      assert.ok(ok > 0);
    }
  }
});

test("two addresses of one drop: it stores one copy, and two addresses are reported", async () => {
  const [one, two] = await drops([three, three]);
  const fetch = net({ [host(A)]: one, [host(B)]: one, [host(C)]: two });
  const sealed = await seal(three, { message: "twice to one drop", ...kind });
  const result = await send(three, sealed, { fetch });
  assert.equal(result.committed, 3);
  const page = await inbox(three, owner, { fetch, address: A, all: true });
  assert.deepEqual(
    page.entries.map((e) => e.idText),
    [result.idText],
  );
});

// ---------------------------------------------------------------- collecting (H39, H40)

test("collect: one message from three copies, acknowledged at all three; drops missing, then back", async () => {
  const [a, b, c] = await drops();
  const fetch = net({ [host(A)]: a, [host(B)]: b, [host(C)]: c });
  const sealed = await seal(three, { message: "kept once", ...kind });
  const { idText } = await send(three, sealed, { fetch });
  const taken = takenRecord();
  // Run 1: b and c are down; a's copy is read and acknowledged there.
  fetch.hosts[host(B)] = "dead";
  fetch.hosts[host(C)] = "dead";
  const [listed1] = (await inbox(three, owner, { fetch, address: A, all: true })).entries;
  const run1 = keeper();
  const out1 = await collect(three, owner, keys, run1.store, { fetch, taken });
  assert.deepEqual(out1.stored, [idText]);
  assert.deepEqual(out1.failed, []);
  assert.deepEqual(
    out1.errors.map((x) => x.address),
    [B, C],
  );
  assert.equal(run1.kept.length, 1);
  assert.equal(run1.kept[0].message.body, 1);
  // `store` is told the address the copy came from, the latest hour it was
  // listed, and the message's profile.
  assert.equal(run1.kept[0].address, A);
  assert.equal(run1.kept[0].hour, listed1.time);
  assert.equal(run1.kept[0].message.profile, "contact");
  // An inbox that could not be listed names no id.
  assert.deepEqual(
    out1.errors.map((x) => x.id),
    [undefined, undefined],
  );
  assert.equal(new TextDecoder().decode(run1.kept[0].message.parts[0].bytes), "kept once");
  assert.ok(taken.ids.has(idText) && taken.ids.get(idText) > 0);
  // Run 2: b and c are back; their copies are recognised and acknowledged.
  fetch.hosts[host(B)] = b;
  fetch.hosts[host(C)] = c;
  assert.deepEqual(await listed(fetch), [[], [idText], [idText]]);
  const run2 = keeper();
  const out2 = await collect(three, owner, keys, run2.store, { fetch, taken });
  assert.deepEqual(out2, { stored: [], failed: [], errors: [] });
  assert.equal(run2.kept.length, 0);
  assert.deepEqual(await listed(fetch), [[], [], []]);
});

test("collect: changed chunks on one drop; another drop's copy is stored and every copy acknowledged", async () => {
  const [a, b, c] = await drops();
  const fetch = net({ [host(A)]: a, [host(B)]: b, [host(C)]: c });
  const sealed = await seal(three, { message: "the true one", ...kind });
  await commit(a, A, changedChunks(sealed.envelope));
  const id = (await send(three, sealed, { fetch, address: [B, C] })).idText;
  assert.deepEqual(await listed(fetch), [[id], [id], [id]]);
  const { kept, store } = keeper();
  const out = await collect(three, owner, keys, store, { fetch, taken: takenRecord() });
  assert.deepEqual(out.stored, [id]);
  assert.deepEqual(out.failed, []);
  assert.equal(kept.length, 1);
  assert.equal(new TextDecoder().decode(kept[0].message.parts[0].bytes), "the true one");
  assert.deepEqual(await listed(fetch), [[], [], []]);
});

test("collect: the lying drop alone fails and nothing else is acknowledged; an honest drop later delivers once", async () => {
  const [a, b] = await drops([three, three]);
  const fetch = net({ [host(A)]: a, [host(B)]: "dead", [host(C)]: "dead" });
  const sealed = await seal(three, { message: "survives a liar", ...kind });
  await commit(a, A, changedChunks(sealed.envelope));
  await commit(b, B, sealed.envelope);
  const [[id]] = await listed(fetch, [A]);
  const taken = takenRecord();
  // Run 1: only the liar answers. The message fails and nothing is
  // delivered. By default nothing is acknowledged; with ackFailed, only the
  // liar's copy is.
  const run0 = keeper();
  const out0 = await collect(three, owner, keys, run0.store, { fetch, taken });
  assert.deepEqual(out0.failed, [id]);
  assert.deepEqual(await listed(fetch, [A]), [[id]], "not acknowledged by default");
  const run1 = keeper();
  const out1 = await collect(three, owner, keys, run1.store, { fetch, taken, ackFailed: true });
  assert.deepEqual(out1.stored, []);
  assert.deepEqual(out1.failed, [id]);
  assert.equal(run0.kept.length + run1.kept.length, 0);
  assert.equal(taken.ids.size, 0, "a failed id is not taken");
  assert.deepEqual(await listed(fetch, [A]), [[]], "the liar's copy is acknowledged");
  fetch.hosts[host(B)] = b;
  assert.deepEqual(await listed(fetch, [A, B]), [[], [id]], "b's copy was not acknowledged unread");
  // Run 2: the honest drop answers; delivered once, then acknowledged.
  const run2 = keeper();
  const out2 = await collect(three, owner, keys, run2.store, { fetch, taken, ackFailed: true });
  assert.deepEqual(out2.stored, [id]);
  assert.equal(run2.kept.length, 1);
  assert.deepEqual(await listed(fetch, [A, B]), [[], []]);
  const run3 = keeper();
  await collect(three, owner, keys, run3.store, { fetch, taken });
  assert.equal(run3.kept.length, 0);
});

test("collect: a store that fails is not acknowledged, and the message comes again", async () => {
  const [a, b, c] = await drops();
  const fetch = net({ [host(A)]: a, [host(B)]: b, [host(C)]: c });
  const sealed = await seal(three, { message: "disk full", ...kind });
  const { idText } = await send(three, sealed, { fetch });
  const taken = takenRecord();
  const out = await collect(
    three,
    owner,
    keys,
    () => {
      throw new Error("disk full");
    },
    { fetch, taken },
  );
  assert.deepEqual(out.stored, []);
  assert.deepEqual(out.failed, []);
  // The caller's own error ends the id at once: reported once, nothing
  // recorded, nothing acknowledged anywhere.
  assert.deepEqual(
    out.errors.map((e) => [e.address, e.error.message, e.id]),
    [[A, "disk full", idText]],
  );
  assert.equal(taken.ids.size, 0);
  assert.deepEqual(await listed(fetch), [[idText], [idText], [idText]]);
  const again = keeper();
  assert.deepEqual((await collect(three, owner, keys, again.store, { fetch, taken })).stored, [
    idText,
  ]);
});

test("collect: a 503 on fetch is not a failed copy and is never acknowledged for itself", async () => {
  const [a, b, c] = await drops();
  const busy = (drop) => async (url, init) =>
    (init.method ?? "GET") === "GET" && /\/messages\//.test(url)
      ? new Response(new Uint8Array([0xa1, 0x01, 0x0a]), { status: 503 })
      : drop.fetch(new Request(url, init));
  // Another copy opens: stored, not failed, the 503 reported.
  const fetch = net({ [host(A)]: busy(a), [host(B)]: b, [host(C)]: c });
  const sealed = await seal(three, { message: "one busy", ...kind });
  const { idText } = await send(three, sealed, { fetch });
  const out = await collect(three, owner, keys, keeper().store, {
    fetch,
    taken: takenRecord(),
    ackFailed: true,
  });
  assert.deepEqual(out.stored, [idText]);
  assert.deepEqual(out.failed, []);
  assert.deepEqual(
    out.errors.map((e) => [e.address, e.error.status]),
    [[A, 503]],
  );
  // The only copy is on the busy drop: neither stored nor failed, not acknowledged.
  const [d] = await drops([three]);
  const alone = net({ [host(A)]: busy(d) });
  const other = await seal(three, { message: "only busy", ...kind });
  const sent = await send(three, other, { fetch: alone, address: A });
  const taken = takenRecord();
  const out2 = await collect(three, owner, keys, keeper().store, {
    fetch: alone,
    taken,
    ackFailed: true,
  });
  assert.deepEqual([out2.stored, out2.failed], [[], []]);
  assert.equal(out2.errors.filter((e) => e.error.status === 503).length, 1);
  alone.hosts[host(A)] = d;
  assert.deepEqual(await listed(alone, [A]), [[sent.idText]]);
  // Once it answers, the copy is delivered.
  const late = keeper();
  assert.deepEqual(
    (await collect(three, owner, keys, late.store, { fetch: alone, taken })).stored,
    [sent.idText],
  );
});

test("collect: wrong keys are the caller's error, never a failed copy, never acknowledged", async () => {
  const [a, b] = await drops([three, three]);
  const fetch = net({ [host(A)]: a, [host(B)]: b });
  const sealed = await seal(three, { message: "for the right keys", ...kind });
  const { idText } = await send(three, sealed, { fetch, address: [A, B] });
  const wrong = keys.map((k) => ({ ...k, kid: new Uint8Array([1, 2, 3]) }));
  const taken = takenRecord();
  const out = await collect(three, owner, wrong, keeper().store, {
    fetch,
    taken,
    ackFailed: true,
    address: [A, B],
  });
  assert.deepEqual([out.stored, out.failed], [[], []]);
  assert.equal(out.errors.length, 2);
  for (const { error, id } of out.errors) {
    assert.ok(error instanceof NightsideError);
    assert.equal(error.reason, "NoMatchingWrap");
    // The id is named, so a caller can tell a message that is not for its keys.
    assert.equal(id, idText);
  }
  // A wrong key under the right kid cannot be told from a tampered copy
  // (one OpenFailed for both): it is failed, and acknowledged only when
  // asked for with ackFailed, which is off by default.
  const badKey = keys.map((k) => ({ ...k, privateKey: new Uint8Array(32).fill(9) }));
  const out2 = await collect(three, owner, badKey, keeper().store, {
    fetch,
    taken,
    address: [A, B],
  });
  assert.deepEqual(out2.failed, [idText]);
  assert.deepEqual(await listed(fetch, [A, B]), [[idText], [idText]], "nothing acknowledged");
  assert.equal(taken.ids.size, 0);
});

test("collect with ack false stores and records, and acknowledges nothing", async () => {
  const [a, b] = await drops([three, three]);
  const fetch = net({ [host(A)]: a, [host(B)]: b });
  const sealed = await seal(three, { message: "keep it there", ...kind });
  const { idText } = await send(three, sealed, { fetch, address: [A, B] });
  const taken = takenRecord();
  const first = keeper();
  const out = await collect(three, owner, keys, first.store, { fetch, taken, ack: false });
  assert.deepEqual(out.stored, [idText]);
  assert.ok(taken.ids.has(idText));
  assert.deepEqual(await listed(fetch, [A, B]), [[idText], [idText]]);
  // Taken: not delivered again, and still not acknowledged.
  const second = keeper();
  await collect(three, owner, keys, second.store, { fetch, taken, ack: false });
  assert.equal(second.kept.length, 0);
  assert.deepEqual(await listed(fetch, [A, B]), [[idText], [idText]]);
});

// ---------------------------------------------------------------- receipts and replies (H41)

test("receipts: held until an ack at any drop, then acknowledged; one reply posted everywhere, read from any", async () => {
  const [a, b] = await drops([three, three]);
  const [c] = await drops([three], { receipts: false });
  const fetch = net({ [host(A)]: a, [host(B)]: b, [host(C)]: c });
  const sealed = await seal(three, { message: "did it arrive?", ...kind });
  await send(three, sealed, { fetch });
  assert.deepEqual(await checkReceipt(three, sealed.receipt, { fetch }), { status: "held" });
  // The owner reaches a only, and acknowledges there.
  const { kept, store } = keeper();
  await collect(three, owner, keys, store, { fetch, address: A, taken: takenRecord() });
  assert.deepEqual(await checkReceipt(three, sealed.receipt, { fetch }), {
    status: "acknowledged",
  });
  // One reply, the same bytes to every address; c keeps no receipts (404).
  const reply = await sealReply(three, owner, kept[0].message.replyTarget, { message: "Got it." });
  const posted = await postReply(three, owner, reply, { fetch });
  assert.equal(posted.committed, 2);
  assert.equal(posted.tried, 3);
  assert.equal(posted.addresses[2].outcome, "refused");
  assert.equal(posted.addresses[2].error.status, 404);
  // The reply reads back from either drop that has it, alone.
  for (const only of [A, B]) {
    const one = net({ [host(only)]: only === A ? a : b, [host(C)]: c });
    const check = await checkReceipt(three, sealed.receipt, { fetch: one });
    assert.equal(new TextDecoder().decode(check.reply.parts[0].bytes), "Got it.");
  }
  // A drop without receipts alone: no receipt.
  const onlyC = net({ [host(C)]: c });
  assert.deepEqual(await checkReceipt(three, sealed.receipt, { fetch: onlyC }), {
    status: "unknown",
  });
  // Every address down: the error of the first.
  await assert.rejects(
    checkReceipt(three, sealed.receipt, { fetch: net({}) }),
    /could not be reached/,
  );
  // Another reply where one is filed: 409 at those addresses, and none stored.
  const other = await sealReply(three, owner, kept[0].message.replyTarget, { message: "Other." });
  const e = await postReply(three, owner, other, { fetch }).then(
    () => assert.fail("resolved"),
    (x) => x,
  );
  assert.ok(e instanceof SendError);
  assert.deepEqual(
    e.result.addresses.map((o) => o.error?.status),
    [409, 409, 404],
  );
});

test("a reply that does not verify at one address is discarded; the other answers still count", async () => {
  const [a, b] = await drops([three, three]);
  const sealed = await seal(three, { message: "m", ...kind });
  const fetch = net({ [host(A)]: a, [host(B)]: b });
  await send(three, sealed, { fetch, address: [A, B] });
  const { kept, store } = keeper();
  await collect(three, owner, keys, store, { fetch, address: B, taken: takenRecord() });
  const reply = await sealReply(three, owner, kept[0].message.replyTarget, { message: "real" });
  await postReply(three, owner, reply, { fetch, address: [A, B] });
  // a returns its reply with one byte changed.
  const lying = net({
    [host(A)]: async (url, init) => {
      const r = await a.fetch(new Request(url, init));
      const body = new Uint8Array(await r.arrayBuffer());
      body[body.length - 1] ^= 1;
      return new Response(body, { status: r.status, headers: r.headers });
    },
    [host(B)]: b,
  });
  const check = await checkReceipt(three, sealed.receipt, { fetch: lying });
  assert.equal(check.status, "acknowledged");
  assert.equal(new TextDecoder().decode(check.reply.parts[0].bytes), "real");
  // With a alone, as with one drop before: the call rejects.
  await assert.rejects(
    checkReceipt(three, sealed.receipt, { fetch: lying, address: A }),
    (e) => e.code === "reply-invalid",
  );
});

// ---------------------------------------------------------------- route rules (H37)

test("an onion to uses every onion address and never an http one", async () => {
  const [a, b] = await drops([three, three]);
  const fetch = net({ [host(ONION_A)]: a, [host(ONION_B)]: b, [host(A)]: "dead" });
  const sealed = await seal(three, { message: "over tor", ...kind });
  const result = await send(three, sealed, { fetch, to: ONION_A });
  assert.equal(result.committed, 2);
  assert.deepEqual(
    result.addresses.map((o) => o.address),
    [ONION_A, ONION_B],
  );
  const { kept, store } = keeper();
  const out = await collect(three, owner, keys, store, {
    fetch,
    to: ONION_A,
    taken: takenRecord(),
  });
  assert.deepEqual(out.stored, [result.idText]);
  await checkReceipt(three, sealed.receipt, { fetch, to: ONION_A });
  await postReply(
    three,
    owner,
    await sealReply(three, owner, kept[0].message.replyTarget, { message: "r" }),
    {
      fetch,
      to: ONION_A,
    },
  );
  assert.ok(
    fetch.log.every((l) => l.includes(".onion/")),
    "no http address was contacted",
  );
  // A descriptor with no onion address: refused before any request.
  const none = net({});
  await assert.rejects(send(skip, sealed, { fetch: none, to: ONION_A }), {
    code: "address-refused",
  });
  assert.deepEqual(none.log, []);
});
