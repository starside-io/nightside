// SPDX-License-Identifier: Apache-2.0 OR MIT
// The sender and the name server over real sockets on 127.0.0.1 (an
// unprivileged port the system picks): a send through node:dns to
// serveDns, committed once by @starside-io/nightside-drop; a repeat is
// done with one stored copy; the zone's records and other names; and
// random, truncated and mutated packets that never stop the server.

import assert from "node:assert/strict";
import { createSocket, Socket } from "node:dgram";
import { connect, createServer } from "node:net";
import { test } from "node:test";
import { frameNames, send } from "@starside-io/nightside-carrier-dns";
import { serveDns } from "@starside-io/nightside-carrier-dns/server";
import { createDrop, memoryStore } from "@starside-io/nightside-drop";
import { header, rawQuery, read, stored } from "./helpers.js";

const ZONE = "in.drop.example.com";
const NOW = 1_796_637_642;

async function start(lines = []) {
  const store = memoryStore();
  const drop = await createDrop({
    descriptor: read("http/descriptors/drop.cbor"),
    store,
    now: () => NOW,
  });
  const server = await serveDns({
    drop,
    zones: [{ zone: ZONE, cap: 4096 }],
    port: 0,
    now: () => NOW,
    log: (line) => lines.push(line),
  });
  return { store, server, servers: [`127.0.0.1:${server.port}`] };
}

function udp(port, msg, timeout = 1000) {
  return new Promise((resolve) => {
    const socket = createSocket("udp4");
    const timer = setTimeout(() => {
      socket.close();
      resolve(undefined);
    }, timeout);
    socket.on("message", (reply) => {
      clearTimeout(timer);
      socket.close();
      resolve(new Uint8Array(reply));
    });
    socket.send(msg, port, "127.0.0.1");
  });
}

test("send through node:dns to serveDns, then a repeat", async () => {
  const lines = [];
  const { store, server, servers } = await start(lines);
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
  const { server } = await start();
  const port = server.port;
  try {
    assert.deepEqual(header(await udp(port, rawQuery(ZONE, "SOA", 1))), [0, 1, 0]);
    assert.deepEqual(header(await udp(port, rawQuery(ZONE, "NS", 2))), [0, 1, 0]);
    assert.deepEqual(header(await udp(port, rawQuery(ZONE, "TXT", 3))), [0, 0, 1]);
    assert.equal(header(await udp(port, rawQuery("example.org", "TXT", 4)))[0], 5);
    const names = await frameNames(read("sealed/xwing-one-recipient.cbor"), ZONE);
    assert.deepEqual(header(await udp(port, rawQuery(names[0], "A", 5))), [0, 0, 1]);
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
    await new Promise((r) => setTimeout(r, 200));
    socket.close();
    // A cut question: FORMERR; a response: no answer.
    assert.equal(header(await udp(port, base.slice(0, 20)))[0], 1);
    const response = base.slice();
    response[2] |= 0x80;
    assert.equal(await udp(port, response, 300), undefined);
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
    assert.equal(header(await udp(port, rawQuery(ZONE, "SOA", 7)))[0], 0);
    const reply = await new Promise((resolve, reject) => {
      const s = connect(port, "127.0.0.1", () => {
        const q = rawQuery(ZONE, "SOA", 8);
        s.write(Uint8Array.from([q.length >> 8, q.length & 0xff, ...q]));
      });
      let got = Buffer.alloc(0);
      s.on("data", (d) => {
        got = Buffer.concat([got, d]);
        if (got.length >= 2 && got.length >= 2 + got.readUInt16BE(0)) {
          s.destroy();
          resolve(new Uint8Array(got.subarray(2)));
        }
      });
      s.on("error", reject);
    });
    assert.deepEqual(header(reply), [0, 1, 0]);
  } finally {
    await server.close();
  }
});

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
      assert.equal(header(await udp(server.port, rawQuery(ZONE, "SOA", 1)))[0], 0);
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
