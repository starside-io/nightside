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
  // The cases of crates/nightside-carriers/src/dns/limit.rs.
  assert.equal(sourceKey("2001:db8:0:ff00::1"), sourceKey("2001:db8:0:ffff:1:2:3:4"));
  assert.notEqual(sourceKey("2001:db8:0:ff00::1"), sourceKey("2001:db8:0:fe00::1"));
  assert.notEqual(sourceKey("2001:db8::1"), sourceKey("2001:db9::1"));
  assert.equal(sourceKey("::ffff:192.0.2.7"), sourceKey("192.0.2.9"));
  assert.notEqual(sourceKey("c000:200::"), sourceKey("192.0.2.0"));
  assert.notEqual(sourceKey("::1"), sourceKey("127.0.0.1"));
  // Text that is not an address: one shared key.
  for (const bad of ["", "localhost", "1.2.3", "1.2.3.256", "1:2:3", "1::2::3", "::g"]) {
    assert.equal(sourceKey(bad), "?", bad);
  }
});

// The rate tests below are the cases of
// crates/nightside-carriers/src/dns/limit.rs, with the same numbers, so
// both bindings are pinned to one table. Times are milliseconds.

test("rate: queries 1 to 260 at one instant, 200 answers then TC and nothing in turn", () => {
  const sources = new Sources(50, 200);
  const got = turns(sources, "a", 1_000, 260);
  assert.deepEqual(got.slice(0, 200), Array(200).fill("answer"));
  for (let k = 0; k < 60; k++) {
    assert.equal(got[200 + k], k % 2 === 0 ? "truncate" : "drop", `query ${201 + k}`);
  }
  // Another source key is not affected.
  assert.deepEqual(turns(sources, "b", 1_000, 200), Array(200).fill("answer"));
  assert.equal(sources.take("b", 1_000), "truncate");
});

test("rate: one token per 20 ms, a query within the rate starts the pairs again", () => {
  const sources = new Sources(50, 200);
  turns(sources, "a", 0, 200);
  assert.equal(sources.take("a", 0), "truncate");
  // 20 ms is one token.
  assert.equal(sources.take("a", 19), "drop");
  assert.equal(sources.take("a", 20), "answer");
  // A query within the rate between two refused ones: TC again after it.
  assert.equal(sources.take("a", 20), "truncate");
  assert.equal(sources.take("a", 20), "drop");
  // One second later: 50 tokens, no more.
  const second = turns(sources, "a", 1_020, 51);
  assert.deepEqual(second.slice(0, 50), Array(50).fill("answer"));
  assert.equal(second[50], "truncate");
  // Never more than the burst, however long the wait.
  const later = turns(sources, "a", 500_000, 201);
  assert.deepEqual(later.slice(0, 200), Array(200).fill("answer"));
  assert.equal(later[200], "truncate");
  // A clock that goes back refills nothing and breaks nothing.
  assert.equal(sources.take("a", 400_000), "drop");
  assert.equal(sources.take("a", 400_000), "truncate");
});

test("rate: one query per millisecond over 0 to 999 ms gives 249 full answers", () => {
  const sources = new Sources(50, 200);
  const counts = { answer: 0, truncate: 0, drop: 0 };
  for (let at = 0; at < 1_000; at++) {
    counts[sources.take("a", at)] += 1;
  }
  assert.equal(counts.answer, 249);
  assert.equal(counts.answer + counts.truncate + counts.drop, 1_000);
});

test("rate: a flood over 2 seconds gets at most the burst plus the rate", () => {
  // 1,000 queries, one every 2 ms: at most 200 + 50 * 2 answered, half of
  // the rest truncated, half dropped.
  const sources = new Sources(50, 200);
  const counts = { answer: 0, truncate: 0, drop: 0 };
  for (let i = 0; i < 1_000; i++) {
    counts[sources.take("a", i * 2)] += 1;
  }
  assert.ok(counts.answer <= 200 + 50 * 2, JSON.stringify(counts));
  assert.ok(counts.answer >= 200 + 50 * 2 - 2, JSON.stringify(counts));
  assert.ok(Math.abs(counts.truncate - counts.drop) <= counts.answer, JSON.stringify(counts));
  assert.equal(counts.answer + counts.truncate + counts.drop, 1_000);
});

test("rate: a source key is forgotten 600 seconds after its last query", () => {
  const IDLE = SOURCE_IDLE * 1000;
  const sources = new Sources(50, 200);
  turns(sources, "a", 0, 201);
  assert.equal(sources.size, 1);
  // A query at 599,999 keeps the key alive from then on.
  sources.take("a", IDLE - 1);
  sources.expire(IDLE + 10);
  assert.equal(sources.size, 1);
  sources.expire(2 * IDLE - 2);
  assert.equal(sources.size, 1);
  sources.expire(2 * IDLE - 1);
  assert.equal(sources.size, 0);
  // A key seen again after it was forgotten starts with a full bucket.
  turns(sources, "a", 3 * IDLE, 1);
  assert.equal(sources.size, 1);
  // take expires the others too.
  sources.take("b", 4 * IDLE);
  assert.equal(sources.size, 1);
});

test("rate: a full table forgets the key idle longest", () => {
  const sources = new Sources(50, 200);
  const key = (i) => `k${i}`;
  // Key 0 is drained at 0; key 1 is seen at 1; key 2 is drained at 2;
  // every other key is seen once at 2.
  turns(sources, key(0), 0, 200);
  assert.equal(sources.take(key(0), 0), "truncate");
  sources.take(key(1), 1);
  turns(sources, key(2), 2, 200);
  for (let i = 3; i < MAX_SOURCES; i++) {
    sources.take(key(i), 2);
  }
  assert.equal(sources.size, MAX_SOURCES);
  // A new key forgets key 0, the one idle longest.
  sources.take(key(MAX_SOURCES), 2);
  assert.equal(sources.size, MAX_SOURCES);
  // Key 0 comes back with a full bucket, and forgets key 1.
  assert.deepEqual(turns(sources, key(0), 2, 200), Array(200).fill("answer"));
  assert.equal(sources.size, MAX_SOURCES);
  // Key 2 was kept: its bucket is the one it had, empty.
  assert.equal(sources.take(key(2), 2), "truncate");
  // Key 1 was forgotten: it comes back full, and forgets another.
  assert.equal(sources.take(key(1), 2), "answer");
  assert.equal(sources.size, MAX_SOURCES);
});

test("rate: 0 turns it off and keeps no key", () => {
  for (const sources of [new Sources(0, 200), new Sources(DEFAULT_RATE, 0)]) {
    assert.deepEqual(turns(sources, "a", 0, 1000), Array(1000).fill("answer"));
    assert.equal(sources.size, 0);
  }
});

test("name server: every UDP datagram counts, one that cannot be read included", async () => {
  const server = new NameServer([{ zone: ZONE }], { burst: 1 });
  const soa = rawQuery(ZONE, "SOA", 1);
  // A datagram too short to be a query takes the one token, and gets nothing.
  assert.deepEqual(await server.answer(soa.slice(0, 5), NOW, undefined, commit, "a"), {});
  // So the next query is over the rate: TC.
  assert.equal(truncated((await server.answer(soa, NOW, undefined, commit, "a")).reply), true);
  // A response over the rate takes its turn (nothing), then TC again.
  const response = soa.slice();
  response[2] |= 0x80;
  assert.deepEqual(await server.answer(response, NOW, undefined, commit, "a"), {});
  assert.equal(truncated((await server.answer(soa, NOW, undefined, commit, "a")).reply), true);
  // Unreadable on a TC turn: still nothing, and the turn is spent.
  assert.deepEqual(await server.answer(soa, NOW, undefined, commit, "a"), {});
  assert.deepEqual(await server.answer(soa.slice(0, 5), NOW, undefined, commit, "a"), {});
  assert.deepEqual(await server.answer(soa, NOW, undefined, commit, "a"), {});
  // The rate's own clock in milliseconds: 20 ms later, one token.
  const later = await server.answer(soa, NOW, undefined, commit, "a", NOW * 1000 + 20);
  assert.equal(truncated(later.reply), false);
  assert.deepEqual(header(later.reply), [0, 1, 0]);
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
