// SPDX-License-Identifier: Apache-2.0 OR MIT
// The sender and the name server over real sockets on loopback (an
// unprivileged port the system picks): a send through node:dns to
// serveDns, committed once by @starside-io/nightside-drop, under the
// limits of N12; a repeat is done with one stored copy; the zone's records
// and other names; random, truncated and mutated packets that never stop
// the server; a flood from one source and the opening limit, with a second
// source on another loopback address; the bound of 64 UDP answers in
// flight, with commits the test holds open.
//
// Where a test claims that the server answers, a UDP query is sent again
// until it is answered, within a deadline; nothing waits on a sleep.

import assert from "node:assert/strict";
import { createSocket, Socket } from "node:dgram";
import { connect, createServer, isIPv6 } from "node:net";
import { test } from "node:test";
import { frameNames, send } from "@starside-io/nightside-carrier-dns";
import { serveDns } from "@starside-io/nightside-carrier-dns/server";
import { createDrop, memoryStore } from "@starside-io/nightside-drop";
import { header, rawQuery, read, stored, truncated, txt } from "./helpers.js";

const ZONE = "in.drop.example.com";
const NOW = 1_796_637_642;

async function start({ lines = [], host = "127.0.0.1", ...limits } = {}) {
  const store = memoryStore();
  const drop = await createDrop({
    descriptor: read("http/descriptors/drop.cbor"),
    store,
    now: () => NOW,
  });
  const server = await serveDns({
    drop,
    zones: [{ zone: ZONE, cap: 4096 }],
    host,
    port: 0,
    now: () => NOW,
    log: (line) => lines.push(line),
    ...limits,
  });
  return { store, server, servers: [`127.0.0.1:${server.port}`] };
}

const idOf = (msg) => (msg[0] << 8) | msg[1];

/** A UDP socket bound to `address` (port 0), for the family of `host`. */
async function bound(host, address) {
  const socket = createSocket(isIPv6(host) ? "udp6" : "udp4");
  await new Promise((resolve, reject) => {
    socket.once("error", reject);
    socket.bind(0, address ?? (isIPv6(host) ? "::1" : "127.0.0.1"), resolve);
  });
  return socket;
}

/** Resolves once `ready()` holds, checked now and on each datagram `socket` gets; rejects after `ms`. */
function until(socket, ready, ms = 5000) {
  return new Promise((resolve, reject) => {
    if (ready()) {
      resolve();
      return;
    }
    const check = () => {
      if (ready()) {
        clearTimeout(timer);
        socket.off("message", check);
        resolve();
      }
    };
    const timer = setTimeout(() => {
      socket.off("message", check);
      reject(new Error(`no answer within ${ms} ms`));
    }, ms);
    socket.on("message", check);
  });
}

/**
 * Asks `msg` over UDP, from `from` when given, and resolves with the
 * first reply of its ID. Sent again every `wait` ms, at most `tries`
 * times; `undefined` when none is answered.
 */
async function ask(port, msg, { host = "127.0.0.1", from, tries = 5, wait = 1000 } = {}) {
  const socket = await bound(host, from);
  let reply;
  socket.on("message", (m) => {
    if (idOf(m) === idOf(msg)) {
      reply ??= new Uint8Array(m);
    }
  });
  try {
    for (let i = 0; i < tries && reply === undefined; i++) {
      socket.send(msg, port, host);
      await until(socket, () => reply !== undefined, wait).catch(() => {});
    }
    return reply;
  } finally {
    socket.close();
  }
}

/** Asks `msg` over TCP, from `from` when given, and resolves with the answer. */
function askTcp(port, msg, { host = "127.0.0.1", from } = {}) {
  return new Promise((resolve, reject) => {
    const s = connect({ port, host, ...(from === undefined ? {} : { localAddress: from }) }, () =>
      s.write(Uint8Array.from([msg.length >> 8, msg.length & 0xff, ...msg])),
    );
    let got = Buffer.alloc(0);
    s.on("data", (d) => {
      got = Buffer.concat([got, d]);
      if (got.length >= 2 && got.length >= 2 + got.readUInt16BE(0)) {
        s.destroy();
        resolve(new Uint8Array(got.subarray(2, 2 + got.readUInt16BE(0))));
      }
    });
    s.on("error", reject);
  });
}

async function canBind(address) {
  try {
    (await bound(address, address)).close();
    return true;
  } catch {
    return false;
  }
}

/**
 * The server's address and two source addresses on loopback with other
 * source keys: 127.0.0.1 and 127.0.1.1 where the system binds the second
 * (Linux), else ::1 and fe80::1%lo0 (macOS); else nothing.
 */
async function twoSources() {
  if (await canBind("127.0.1.1")) {
    return { host: "127.0.0.1", a: "127.0.0.1", b: "127.0.1.1" };
  }
  if ((await canBind("::1")) && (await canBind("fe80::1%lo0"))) {
    return { host: "::1", a: "::1", b: "fe80::1%lo0" };
  }
  return undefined;
}

const NO_SECOND_SOURCE =
  "no second loopback source address binds here; shown at the unit level in limit.test.js";

test("send through node:dns to serveDns, then a repeat", async () => {
  const lines = [];
  // The limits of N12 are on: this is a real send under them.
  const { store, server, servers } = await start({ lines });
  try {
    const envelope = read("sealed/xwing-one-recipient.cbor");
    const { frames } = await send(envelope, { zone: ZONE, servers });
    assert.equal(frames, 11);
    assert.equal(stored(store, envelope), 1);
    // Sent again: the done assembly answers, still one copy.
    await send(envelope, { zone: ZONE, servers, window: 1 });
    assert.equal(stored(store, envelope), 1);
    assert.ok(lines.length >= 12);
    assert.ok(
      lines.every((l) => /^2026-12-07T10:00:00Z dns (more|done)$/.test(l)),
      lines.join("\n"),
    );
    // An mlkem envelope with frames one at a time.
    const mlkem = read("sealed/mlkem1024-p384-one-recipient.cbor");
    await send(mlkem, { zone: ZONE, servers, window: 1 });
    assert.equal(stored(store, mlkem), 1);
  } finally {
    await server.close();
  }
});

test("a refusal stops the sender", async () => {
  const { server, servers } = await start();
  try {
    await assert.rejects(
      send(read("http/envelopes/sealed-marker.cbor"), { zone: ZONE, servers }),
      (e) => e.code === "refused" && e.answer === "sealed",
    );
  } finally {
    await server.close();
  }
});

test("zone records, other names and hostile packets", async () => {
  // The response rate is off here: this test is about parsing, and the
  // 2,000 packets below come from one source. The rate has its own test.
  const { server } = await start({ rate: 0 });
  const port = server.port;
  try {
    assert.deepEqual(header(await ask(port, rawQuery(ZONE, "SOA", 1))), [0, 1, 0]);
    assert.deepEqual(header(await ask(port, rawQuery(ZONE, "NS", 2))), [0, 1, 0]);
    assert.deepEqual(header(await ask(port, rawQuery(ZONE, "TXT", 3))), [0, 0, 1]);
    assert.equal(header(await ask(port, rawQuery("example.org", "TXT", 4)))[0], 5);
    const names = await frameNames(read("sealed/xwing-one-recipient.cbor"), ZONE);
    assert.deepEqual(header(await ask(port, rawQuery(names[0], "A", 5))), [0, 0, 1]);
    // Random bytes, cut and mutated queries, planted pointers.
    const base = rawQuery(names[0], "TXT", 6);
    let seed = 0x1234_5678;
    const rand = () => {
      seed = (seed * 1_103_515_245 + 12_345) >>> 0;
      return seed >>> 8;
    };
    const socket = createSocket("udp4");
    socket.on("message", () => {});
    for (let round = 0; round < 2000; round++) {
      let msg;
      if (round % 3 === 0) {
        msg = Uint8Array.from({ length: rand() % 400 }, () => rand() & 0xff);
      } else if (round % 3 === 1) {
        msg = base.slice(0, rand() % (base.length + 1));
      } else {
        msg = base.slice();
        const at = 12 + (rand() % (msg.length - 13));
        msg[at] = 0xc0 | (rand() & 0x3f);
        msg[at + 1] = rand() & 0xff;
      }
      socket.send(msg, port, "127.0.0.1");
    }
    socket.close();
    // A cut question: FORMERR.
    assert.equal(header(await ask(port, base.slice(0, 20)))[0], 1);
    // A response gets no answer: a query sent after it from the same
    // socket is answered, and nothing came for the response before.
    const response = base.slice();
    response[2] |= 0x80;
    const probe = await bound("127.0.0.1");
    const ids = [];
    probe.on("message", (m) => ids.push(idOf(m)));
    try {
      probe.send(response, port, "127.0.0.1");
      const query = rawQuery(ZONE, "SOA", 7);
      for (let i = 0; i < 5 && !ids.includes(7); i++) {
        probe.send(query, port, "127.0.0.1");
        await until(probe, () => ids.includes(7), 1000).catch(() => {});
      }
      assert.ok(ids.includes(7));
      assert.equal(ids.includes(6), false);
    } finally {
      probe.close();
    }
    // TCP garbage and a length past the limit close the connection.
    for (const bytes of [Uint8Array.from([0xff, 0xff, 1]), Uint8Array.from([0, 3, 1, 2, 3])]) {
      await new Promise((resolve) => {
        const s = connect(port, "127.0.0.1", () => s.end(bytes));
        s.on("data", () => {});
        s.on("close", resolve);
        s.on("error", resolve);
      });
    }
    // Still answering, over UDP and TCP.
    assert.equal(header(await ask(port, rawQuery(ZONE, "SOA", 8)))[0], 0);
    assert.deepEqual(header(await askTcp(port, rawQuery(ZONE, "SOA", 9))), [0, 1, 0]);
  } finally {
    await server.close();
  }
});

test("a flood from one source: at most the burst plus the rate answered, then TC and nothing in turn; another source gets every answer", async (t) => {
  const two = await twoSources();
  if (two === undefined) {
    t.skip(NO_SECOND_SOURCE);
    return;
  }
  // The response rate runs on the server's own clock in milliseconds, so
  // over loopback the bound is the burst plus the rate times the time the
  // flood took (spec/carriers/dns.md, N12, "How it is shown", a).
  const { server } = await start({ host: two.host });
  const port = server.port;
  const a = await bound(two.host, two.a);
  const replies = new Map();
  a.on("message", (m) => replies.set(idOf(m), new Uint8Array(m)));
  try {
    const N = 1000;
    const BATCH = 50;
    const began = performance.now();
    for (let first = 1; first <= N; first += BATCH) {
      for (let i = first; i < first + BATCH; i++) {
        a.send(rawQuery(ZONE, "SOA", i), port, two.host);
      }
      // The other source, during the flood: a full answer. It is answered
      // after this batch, so the batch's answers are on their way: one
      // turn of the event loop takes them in, and no datagram is lost to
      // a full socket buffer.
      const other = await ask(port, rawQuery(ZONE, "SOA", 60_000 + first), {
        host: two.host,
        from: two.b,
      });
      assert.deepEqual(header(other), [0, 1, 0]);
      assert.equal(truncated(other), false);
      await new Promise((resolve) => setImmediate(resolve));
    }
    const seconds = (performance.now() - began) / 1000;
    const kinds = [];
    for (let i = 1; i <= N; i++) {
      const r = replies.get(i);
      const kind = r === undefined ? "none" : truncated(r) ? "tc" : "full";
      kinds.push(kind);
      if (kind === "tc") {
        assert.deepEqual(header(r), [0, 0, 0]);
      }
      if (r !== undefined) {
        assert.ok(r.length <= 4 * rawQuery(ZONE, "SOA", i).length);
      }
    }
    const counts = { full: 0, tc: 0, none: 0 };
    for (const k of kinds) {
      counts[k] += 1;
    }
    const detail = `${JSON.stringify(counts)} in ${seconds.toFixed(3)} s`;
    // The burst first, all answered.
    assert.deepEqual(kinds.slice(0, 200), Array(200).fill("full"), detail);
    assert.ok(counts.full <= 200 + Math.ceil(50 * seconds) + 1, detail);
    // Over the rate, pairs in a row: TC then nothing; an answer within the
    // rate ends a pair, so the next refused query gets TC again.
    for (let i = 200; i < N; i++) {
      if (kinds[i] === "tc") {
        assert.notEqual(kinds[i - 1], "tc", `query ${i + 1}: ${detail}`);
      } else if (kinds[i] === "none") {
        assert.equal(kinds[i - 1], "tc", `query ${i + 1}: ${detail}`);
      }
    }
    assert.equal(counts.full + counts.tc + counts.none, N);
    assert.ok(counts.tc >= counts.none, detail);
    assert.ok(counts.tc - counts.none <= counts.full - 200 + 1, detail);
  } finally {
    a.close();
    await server.close();
  }
});

test("the 9th opening from one source gets busy, another source opens", async (t) => {
  const two = await twoSources();
  if (two === undefined) {
    t.skip(NO_SECOND_SOURCE);
    return;
  }
  const { server } = await start({ host: two.host });
  const port = server.port;
  try {
    const sets = await Promise.all(
      Array.from({ length: 11 }, (_, i) => frameNames(new Uint8Array(200).fill(i + 1), ZONE)),
    );
    const udpFrame = async (name, from, id) =>
      txt(await ask(port, rawQuery(name, "TXT", id), { host: two.host, from }));
    const got = [];
    for (let i = 0; i < 8; i++) {
      got.push(await udpFrame(sets[i][0], two.a, i + 1));
    }
    // The 9th over TCP, the 10th over UDP: one count for both.
    got.push(
      txt(await askTcp(port, rawQuery(sets[8][0], "TXT", 9), { host: two.host, from: two.a })),
    );
    got.push(await udpFrame(sets[9][0], two.a, 10));
    assert.deepEqual(got, [...Array(8).fill("more"), "busy", "busy"]);
    // Another source key opens.
    assert.equal(await udpFrame(sets[10][0], two.b, 11), "more");
    // Frames of an assembly the source holds are not limited.
    assert.equal(await udpFrame(sets[0][0], two.a, 12), "more");
  } finally {
    await server.close();
  }
});

/**
 * Holds 64 UDP answers in flight and checks the 65th datagram gets
 * nothing and a query after them is answered. With `throwOnce`, a first
 * query meets a clock that throws, which must not keep a slot taken.
 */
async function inFlight({ throwOnce = false } = {}) {
  // Each query is the one frame of its own envelope, so each waits on a
  // commit of its own, which the test holds open until it releases them.
  const calls = [];
  let release;
  const held = new Promise((resolve) => {
    release = resolve;
  });
  let reached;
  const all = new Promise((resolve) => {
    reached = resolve;
  });
  // The server's UDP socket, the first one bound: a listener added to it
  // after the server's own runs after it, for each datagram.
  const bind = Socket.prototype.bind;
  let serverUdp;
  Socket.prototype.bind = function (...args) {
    serverUdp ??= this;
    return bind.apply(this, args);
  };
  let server;
  let throwing = false;
  try {
    server = await serveDns({
      drop: {
        commit: (envelope) => {
          calls.push(envelope[0]);
          if (calls.length === 64) {
            reached();
          }
          return held.then(() => ({ status: 201 }));
        },
      },
      zones: [{ zone: ZONE, cap: 4096 }],
      port: 0,
      // The sweep's clock (from a timer) never throws, only an answer's.
      now: () => {
        if (throwing && !new Error().stack.includes("listOnTimeout")) {
          throwing = false;
          throw new Error("the clock failed");
        }
        return NOW;
      },
    });
  } finally {
    Socket.prototype.bind = bind;
  }
  const emitted = new Set();
  serverUdp.on("message", (m) => emitted.add(idOf(m)));
  const socket = await bound("127.0.0.1");
  const replies = new Map();
  socket.on("message", (m) => replies.set(idOf(m), new Uint8Array(m)));
  const sent = (msg) =>
    new Promise((resolve, reject) =>
      socket.send(msg, server.port, "127.0.0.1", (e) => (e ? reject(e) : resolve())),
    );
  try {
    const names = await Promise.all(
      Array.from({ length: 65 }, (_, i) => frameNames(new Uint8Array(16).fill(i + 1), ZONE)),
    );
    for (const n of names) {
      assert.equal(n.length, 1);
    }
    if (throwOnce) {
      throwing = true;
      await sent(rawQuery(ZONE, "SOA", 100));
      await until(serverUdp, () => emitted.has(100));
      assert.equal(throwing, false);
    }
    for (let i = 1; i <= 64; i++) {
      await sent(rawQuery(names[i - 1][0], "TXT", i));
    }
    // 64 commits called and none answered: 64 answers in flight. A slot
    // kept by the throw would drop the 64th, and this would never hold.
    await Promise.race([
      all,
      new Promise((_, reject) => {
        const timer = setTimeout(
          () => reject(new Error(`${calls.length} commits in flight`)),
          5000,
        );
        all.then(() => clearTimeout(timer));
      }),
    ]);
    // The 65th datagram, while they are held: once the server's socket
    // has emitted it, the server's handler has run on it.
    await sent(rawQuery(names[64][0], "TXT", 65));
    await until(serverUdp, () => emitted.has(65));
    assert.equal(calls.length, 64);
    assert.equal(replies.size, 0);
    release();
    await until(socket, () => replies.size >= 64);
    for (let i = 1; i <= 64; i++) {
      assert.equal(txt(replies.get(i)), "done", `query ${i}`);
    }
    // After release a new query is answered: the 65th envelope's frame
    // again, committed now for the first time, so the 65th datagram was
    // never processed. Had it been, its answer would have come first.
    await sent(rawQuery(names[64][0], "TXT", 66));
    await until(socket, () => replies.has(66));
    assert.equal(txt(replies.get(66)), "done");
    assert.equal(replies.has(65), false);
    assert.equal(replies.has(100), false);
    assert.deepEqual(calls.slice(64), [65]);
  } finally {
    socket.close();
    await server.close();
  }
}

test("at most 64 udp answers in flight: the 65th datagram gets nothing, a query after them is answered", () =>
  inFlight());

test("a clock that throws once leaves every udp slot free", () => inFlight({ throwOnce: true }));

test("port 0 picks again when TCP holds the port UDP got", async () => {
  const held = createServer();
  await new Promise((resolve) => held.listen(0, "127.0.0.1", resolve));
  const taken = held.address().port;
  // The first port the system gives UDP is the one TCP holds.
  const bind = Socket.prototype.bind;
  let first = true;
  Socket.prototype.bind = function (port, ...rest) {
    if (first && port === 0) {
      first = false;
      return bind.call(this, taken, ...rest);
    }
    return bind.call(this, port, ...rest);
  };
  try {
    let server;
    try {
      ({ server } = await start());
    } finally {
      Socket.prototype.bind = bind;
    }
    try {
      assert.equal(first, false);
      assert.notEqual(server.port, taken);
      assert.equal(header(await ask(server.port, rawQuery(ZONE, "SOA", 1)))[0], 0);
    } finally {
      await server.close();
    }
    // A port the caller names fails at once.
    await assert.rejects(
      serveDns({
        drop: { commit: async () => ({ status: 201 }) },
        zones: [{ zone: ZONE }],
        port: taken,
      }),
      (e) => e.code === "EADDRINUSE",
    );
  } finally {
    await new Promise((resolve) => held.close(resolve));
  }
});
