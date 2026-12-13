// SPDX-License-Identifier: Apache-2.0 OR MIT
// The abuse limits of spec/carriers/dns.md, N12, without sockets and with
// the clock given: source keys (rule 1), answer size (rule 2), the
// response rate (rule 3) and the opening limit (rule 4).

import assert from "node:assert/strict";
import { test } from "node:test";
import { frameNames } from "@starside-io/nightside-carrier-dns";
import {
  DEFAULT_BURST,
  DEFAULT_MAX_OPEN_PER_SOURCE,
  DEFAULT_RATE,
  MAX_SOURCES,
  NameServer,
  SOURCE_IDLE,
  sourceKey,
} from "@starside-io/nightside-carrier-dns/server";
import { Sources } from "../dist/limit.js";
import { header, rawQuery, truncated, txt } from "./helpers.js";

const ZONE = "in.drop.example.com";
const NOW = 1_796_637_642;
const MESSAGE_MAX = 65535;

/** The turns of `n` queries from `key` at `now`. */
function turns(sources, key, now, n) {
  return Array.from({ length: n }, () => sources.take(key, now));
}

/** The frame names of an envelope of 200 bytes, filled with `seed`: two frames. */
function frames(seed) {
  return frameNames(new Uint8Array(200).fill(seed), ZONE);
}

const commit = async () => "done";

test("the defaults are the owner's numbers", () => {
  assert.equal(DEFAULT_RATE, 50);
  assert.equal(DEFAULT_BURST, 200);
  assert.equal(DEFAULT_MAX_OPEN_PER_SOURCE, 8);
  assert.equal(SOURCE_IDLE, 600);
  assert.equal(MAX_SOURCES, 4096);
});

test("source keys: IPv4 /24, IPv6 /56, IPv4-mapped as IPv4", () => {
  assert.equal(sourceKey("192.0.2.1"), sourceKey("192.0.2.254"));
  assert.notEqual(sourceKey("192.0.2.1"), sourceKey("192.0.3.1"));
  assert.equal(sourceKey("127.0.0.1"), "4:127.0.0");
  assert.notEqual(sourceKey("127.0.0.1"), sourceKey("127.0.1.1"));
  // The first 56 bits: 2001:0db8:0000:ab, whatever the eighth byte.
  assert.equal(sourceKey("2001:db8:0:ab00::1"), sourceKey("2001:db8:0:abff:ffff::2"));
  assert.equal(sourceKey("2001:db8:0:ab00::1"), "6:20010db80000ab");
  assert.notEqual(sourceKey("2001:db8:0:ab00::1"), sourceKey("2001:db8:0:ac00::1"));
  assert.notEqual(sourceKey("::1"), sourceKey("fe80::1"));
  assert.equal(sourceKey("fe80::1%lo0"), sourceKey("fe80::2"));
  assert.equal(sourceKey("2001:DB8:0:AB12:0:0:0:1"), sourceKey("2001:db8:0:ab00::"));
  // A dual-stack socket reports an IPv4 client as ::ffff:a.b.c.d.
  assert.equal(sourceKey("::ffff:192.0.2.7"), sourceKey("192.0.2.1"));
  assert.equal(sourceKey("::ffff:c000:207"), sourceKey("192.0.2.1"));
  assert.equal(sourceKey("0:0:0:0:0:ffff:127.0.0.1"), "4:127.0.0");
  assert.notEqual(sourceKey("::ffff:127.0.0.1"), sourceKey("::ffff:127.0.1.1"));
  // IPv4 and IPv6 keys never meet.
  assert.notEqual(sourceKey("0.0.0.1"), sourceKey("::"));
  // Text that is not an address: one shared key.
  for (const bad of ["", "localhost", "1.2.3", "1.2.3.256", "1:2:3", "1::2::3", "::g"]) {
    assert.equal(sourceKey(bad), "?", bad);
  }
});

test("rate: a burst of 200, then every other query truncated and the rest dropped", () => {
  const sources = new Sources();
  const got = turns(sources, "a", NOW, 260);
  assert.deepEqual(got.slice(0, 200), Array(200).fill("answer"));
  for (let i = 200; i < 260; i++) {
    assert.equal(got[i], (i - 200) % 2 === 0 ? "truncate" : "drop", `query ${i + 1}`);
  }
  // Another key has its own bucket.
  assert.deepEqual(turns(sources, "b", NOW, 200), Array(200).fill("answer"));
  assert.equal(sources.take("b", NOW), "truncate");
});

test("rate: refills at 50 per second, never past the burst", () => {
  const sources = new Sources();
  turns(sources, "a", NOW, 200);
  assert.equal(sources.take("a", NOW), "truncate");
  // One second: 50 more answers, then over again, the alternation going on.
  assert.deepEqual(turns(sources, "a", NOW + 1, 50), Array(50).fill("answer"));
  assert.equal(sources.take("a", NOW + 1), "drop");
  assert.equal(sources.take("a", NOW + 1), "truncate");
  // Half a second: 25.
  assert.deepEqual(turns(sources, "a", NOW + 1.5, 25), Array(25).fill("answer"));
  assert.equal(sources.take("a", NOW + 1.5), "drop");
  // A long idle time still gives at most the burst.
  const later = NOW + 100;
  assert.deepEqual(turns(sources, "a", later, 200), Array(200).fill("answer"));
  assert.notEqual(sources.take("a", later), "answer");
  // A clock that goes back refills nothing.
  assert.notEqual(sources.take("a", later - 50), "answer");
});

test("rate: a source key is forgotten 600 seconds after its last query", () => {
  const sources = new Sources();
  turns(sources, "a", NOW, 201);
  sources.expire(NOW + SOURCE_IDLE - 1);
  assert.equal(sources.size, 1);
  sources.expire(NOW + SOURCE_IDLE);
  assert.equal(sources.size, 0);
  // Each query restarts the 600 seconds.
  sources.take("b", NOW);
  sources.take("b", NOW + 500);
  sources.expire(NOW + 700);
  assert.equal(sources.size, 1);
  sources.expire(NOW + 1100);
  assert.equal(sources.size, 0);
});

test("rate: a full table forgets the key idle longest", () => {
  const sources = new Sources();
  turns(sources, "first", NOW, 201);
  for (let i = 1; i < MAX_SOURCES; i++) {
    sources.take(`k${i}`, NOW);
  }
  assert.equal(sources.size, MAX_SOURCES);
  // Within the table, `first` is still over its rate.
  assert.notEqual(sources.take("first", NOW), "answer");
  // `first` was just asked again: `k1` is now idle longest and goes.
  sources.take("new", NOW);
  assert.equal(sources.size, MAX_SOURCES);
  assert.notEqual(sources.take("first", NOW), "answer");
  // A small table shows the order plainly.
  const small = new Sources(DEFAULT_RATE, DEFAULT_BURST, 2);
  turns(small, "x", NOW, 201);
  small.take("y", NOW);
  small.take("z", NOW);
  assert.equal(small.size, 2);
  assert.equal(small.take("x", NOW), "answer");
});

test("rate: 0 turns it off and keeps no key", () => {
  for (const sources of [new Sources(0), new Sources(DEFAULT_RATE, 0)]) {
    assert.deepEqual(turns(sources, "a", NOW, 1000), Array(1000).fill("answer"));
    assert.equal(sources.size, 0);
  }
});

test("name server: a query over the rate is not processed, TC or nothing", async () => {
  const server = new NameServer([{ zone: ZONE }]);
  const soa = rawQuery(ZONE, "SOA", 1);
  for (let i = 0; i < 200; i++) {
    const { reply } = await server.answer(soa, NOW, undefined, commit, "a");
    assert.equal(truncated(reply), false);
  }
  const [f1, f2] = await frames(1);
  const q1 = rawQuery(f1, "TXT", 2);
  // Frame 1 over the rate: the question alone with TC, no records, not stored.
  const over = await server.answer(q1, NOW, undefined, commit, "a");
  assert.equal(over.frame, undefined);
  assert.equal(truncated(over.reply), true);
  assert.deepEqual(header(over.reply), [0, 0, 0]);
  assert.equal(over.reply.length, q1.length);
  assert.deepEqual(over.reply.subarray(12, q1.length - 11), q1.subarray(12, q1.length - 11));
  // The next one gets nothing.
  assert.deepEqual(await server.answer(q1, NOW, undefined, commit, "a"), {});
  // An out-of-zone query over the rate gets the same TC answer, not REFUSED.
  const out = await server.answer(rawQuery("example.org", "TXT", 3), NOW, undefined, commit, "a");
  assert.deepEqual(header(out.reply), [0, 0, 0]);
  assert.equal(truncated(out.reply), true);
  assert.deepEqual(await server.answer(q1, NOW, undefined, commit, "a"), {});
  // A message with no question to send back gets nothing, even on a TC turn.
  assert.deepEqual(await server.answer(q1.slice(0, 20), NOW, undefined, commit, "a"), {});
  // Over TCP the rate does not apply.
  const tcp = await server.answer(q1, NOW, MESSAGE_MAX, commit, "a");
  assert.equal(tcp.frame, "more");
  // A second later: frame 2 completes the message, so frame 1 was stored once, over TCP.
  const done = await server.answer(rawQuery(f2, "TXT", 4), NOW + 1, undefined, commit, "a");
  assert.equal(done.frame, "done");
  assert.equal(txt(done.reply), "done");
});

test("name server: over the rate, frame 1 is not stored", async () => {
  const server = new NameServer([{ zone: ZONE }], { burst: 1, rate: 1 });
  const [f1, f2] = await frames(2);
  assert.equal(
    (await server.answer(rawQuery(f2, "TXT", 1), NOW, undefined, commit, "a")).frame,
    "more",
  );
  // Over the rate: TC, nothing opened or filled.
  const over = await server.answer(rawQuery(f1, "TXT", 2), NOW, undefined, commit, "a");
  assert.equal(over.frame, undefined);
  assert.equal(truncated(over.reply), true);
  // A second later frame 2 is still alone: `more`, then frame 1 completes it.
  assert.equal(
    (await server.answer(rawQuery(f2, "TXT", 3), NOW + 1, undefined, commit, "a")).frame,
    "more",
  );
  assert.equal(
    (await server.answer(rawQuery(f1, "TXT", 4), NOW + 2, undefined, commit, "a")).frame,
    "done",
  );
});

test("name server: the 9th opening of one source gets busy, other sources open", async () => {
  const server = new NameServer([{ zone: ZONE }]);
  const sets = await Promise.all(Array.from({ length: 12 }, (_, i) => frames(i + 10)));
  const ask = async (name, source, now = NOW, maxLen = undefined) =>
    (await server.answer(rawQuery(name, "TXT", 1), now, maxLen, commit, source)).frame;
  const got = [];
  for (let i = 0; i < 10; i++) {
    // Openings 1 to 8 over UDP, 9 over TCP, 10 over UDP: one count for both.
    got.push(await ask(sets[i][0], "a", NOW, i === 8 ? MESSAGE_MAX : undefined));
  }
  assert.deepEqual(got, [...Array(8).fill("more"), "busy", "busy"]);
  // Another source key opens in the same zone.
  assert.equal(await ask(sets[10][0], "b"), "more");
  // Frames of an assembly the source holds are not limited.
  assert.equal(await ask(sets[0][0], "a"), "more");
  assert.equal(await ask(sets[0][1], "a"), "done");
  // Done: it no longer counts, so one more opening goes through, and no second.
  assert.equal(await ask(sets[8][0], "a"), "more");
  assert.equal(await ask(sets[9][0], "a"), "busy");
  // A done assembly answers every frame, whoever asks.
  assert.equal(await ask(sets[0][0], "c"), "done");
  // 600 seconds after their first frames, the assemblies are dropped and a opens again.
  assert.equal(await ask(sets[11][0], "a", NOW + 600), "more");
  // Without a source key there is no per-source limit.
  const plain = new NameServer([{ zone: ZONE }]);
  for (let i = 0; i < 10; i++) {
    const { frame } = await plain.answer(rawQuery(sets[i][0], "TXT", 1), NOW, undefined, commit);
    assert.equal(frame, "more");
  }
  // 0 turns it off.
  const off = new NameServer([{ zone: ZONE }], { maxOpenPerSource: 0 });
  for (let i = 0; i < 10; i++) {
    const { frame } = await off.answer(rawQuery(sets[i][0], "TXT", 1), NOW, undefined, commit, "a");
    assert.equal(frame, "more");
  }
});

test("name server: a dropped assembly no longer counts for its source", async () => {
  const server = new NameServer([{ zone: ZONE }], { maxOpenPerSource: 1 });
  const [a1] = await frames(30);
  const [b1] = await frames(31);
  const ask = async (name, source) =>
    (await server.answer(rawQuery(name, "TXT", 1), NOW, undefined, commit, source)).frame;
  assert.equal(await ask(a1, "a"), "more");
  assert.equal(await ask(b1, "a"), "busy");
  // The same tag with another count: malformed, and the assembly is dropped.
  const other = a1.replace(/\.1-2\./, ".1-3.");
  assert.equal(await ask(other, "a"), "malformed");
  assert.equal(await ask(b1, "a"), "more");
});

test("name server: every UDP answer is at most 4 times its query", async () => {
  const server = new NameServer([{ zone: ZONE }]);
  const [f1] = await frames(40);
  const queries = [
    rawQuery(f1, "TXT", 1),
    rawQuery(`x.${ZONE}`, "TXT", 2),
    rawQuery(ZONE, "TXT", 3),
    rawQuery(ZONE, "SOA", 4),
    rawQuery(ZONE, "NS", 5),
    rawQuery(f1, "A", 6),
    rawQuery("example.org", "TXT", 7),
  ];
  for (const q of queries) {
    for (const plain of [q, q.slice(0, q.length - 11).map((b, i) => (i === 11 ? 0 : b))]) {
      const { reply } = await server.answer(plain, NOW, undefined, commit, "a");
      assert.ok(reply.length <= 4 * plain.length, `${reply.length} > 4 x ${plain.length}`);
    }
  }
});
