// SPDX-License-Identifier: Apache-2.0 OR MIT
// Check 14, the abuse limits of spec/carriers/dns.md N12, against both
// reference DNS drops over loopback: nightside-drop with its `dns` feature,
// and @starside-io/nightside-carrier-dns/server. carriers/dns.mjs calls
// `runLimits` with a starter for each drop.
//
// Loopback gives one source address, so every case is what one source
// sees; a second source key is the crate and package tests' to show (N12,
// "How it is shown"). Each case runs against each drop on a fresh start
// (a fresh drop has no source key, so its bucket is full), and then the
// drops are compared with each other.
//
// - Opening (rule 4): the first frames of 8 envelopes get `more`, the
//   first frame of a 9th gets `busy`, every other frame of a held
//   assembly still gets `more` and its last one `done`, and then the 9th
//   envelope's first frame gets `more`.
// - Answer size (rule 2): for a TXT frame, a TXT name that is not a frame,
//   SOA and NS at the apex, A for a frame name and a name outside the
//   zone, each with and without an OPT record, the UDP answer is at most
//   4 times its query.
// - Response rate (rule 3): 1,000 TXT queries for the zone apex, as fast
//   as the drop answers (at most 32 unresolved at once, so loopback buffers
//   do not drop any): the first 200 get full answers; every answer that is
//   not full is the question alone with TC and the query's OPT record,
//   no larger than the query; over the rate the answers go TC, nothing,
//   TC, nothing, a full answer starting the pairs again; and the full
//   answers are at most 200 plus 50 per second of the measured time
//   between the first query sent and the last answer read.
// - TCP (rule 3, last sentence): right after the flood, while the UDP
//   bucket is empty, 4 connections of 64 queries each get 256 full
//   answers, more than the 50 per second the bucket would allow in the
//   measured time.
//
// No wait here is a sleep that synchronises: each waits for an answer
// with a deadline, and the one wait for an absence (whether the last
// queries of the flood get an answer) is bounded at 1 second of quiet.

import { createSocket } from "node:dgram";
import { connect } from "node:net";
import { performance } from "node:perf_hooks";

const QUERIES = 1000;
const BURST = 200;
const RATE = 50;
const OPEN = 8;
const WINDOW = 32;
const TCP_CONNECTIONS = 4;
const TCP_QUERIES = 64;

const TYPES = { A: 1, NS: 2, SOA: 6, TXT: 16 };

/** A raw query: the name as given (case kept), with or without an OPT record. */
export function query(name, type, id, opt = true) {
  const out = [id >> 8, id & 0xff, 1, 0, 0, 1, 0, 0, 0, 0, 0, opt ? 1 : 0];
  for (const label of name.split(".")) {
    out.push(label.length, ...Buffer.from(label, "latin1"));
  }
  out.push(0, TYPES[type] >> 8, TYPES[type] & 0xff, 0, 1);
  if (opt) {
    out.push(0, 0, 41, 0x04, 0xd0, 0, 0, 0x80, 0, 0, 0);
  }
  return Buffer.from(out);
}

/** The header counts and flags of a DNS message. */
function header(m) {
  return {
    id: m.readUInt16BE(0),
    tc: (m[2] & 0x02) !== 0,
    rcode: m[3] & 0x0f,
    qd: m.readUInt16BE(4),
    an: m.readUInt16BE(6),
    ns: m.readUInt16BE(8),
    ar: m.readUInt16BE(10),
  };
}

/** "full", "tc" (the question alone with TC), or a description of anything else. */
function kind(reply, q) {
  const h = header(reply);
  if (!h.tc && h.rcode === 0 && h.qd === 1 && h.an + h.ns > 0) {
    return "full";
  }
  if (h.tc && h.rcode === 0 && h.qd === 1 && h.an === 0 && h.ns === 0) {
    const optOk = h.ar === header(q).ar;
    return optOk && reply.length <= q.length ? "tc" : `tc with ar ${h.ar}, ${reply.length} bytes for a ${q.length} byte query`;
  }
  return `rcode ${h.rcode}, tc ${h.tc}, qd ${h.qd}, an ${h.an}, ns ${h.ns}, ar ${h.ar}`;
}

/** A UDP client on 127.0.0.1; `ask` sends one query and waits for its answer, retried. */
async function udpClient(port) {
  const sock = createSocket("udp4");
  await new Promise((resolve, reject) => {
    sock.once("error", reject);
    sock.bind(0, "127.0.0.1", resolve);
  });
  const waiting = new Map();
  let onAny;
  sock.on("message", (m) => {
    onAny?.(m);
    const id = m.readUInt16BE(0);
    waiting.get(id)?.(m);
  });
  return {
    sock,
    send: (q) => sock.send(q, port, "127.0.0.1"),
    set onAny(fn) {
      onAny = fn;
    },
    /** Sends `q` and resolves its answer; a datagram lost on the way is sent again, 5 times at most. */
    async ask(q) {
      const id = q.readUInt16BE(0);
      try {
        for (let attempt = 1; attempt <= 5; attempt++) {
          const reply = await new Promise((resolve) => {
            const timer = setTimeout(() => resolve(undefined), 1000);
            waiting.set(id, (m) => {
              clearTimeout(timer);
              resolve(m);
            });
            sock.send(q, port, "127.0.0.1");
          });
          if (reply !== undefined) {
            return reply;
          }
        }
        throw new Error(`no answer to query ${id} in 5 tries`);
      } finally {
        waiting.delete(id);
      }
    },
    close: () => new Promise((resolve) => sock.close(resolve)),
  };
}

/** The text of a frame's answer (`more`, `done`, `busy`, ...). */
function frameAnswer(pkg, reply, name, id) {
  const records = pkg.decodeTxtResponse(new Uint8Array(reply), name.toLowerCase(), id);
  return records.map((r) => r.map((s) => Buffer.from(s).toString()).join("|")).join(",");
}

/** Rule 4: 8 openings, a 9th refused, the held assemblies still filled. */
async function opening(pkg, port, envelopes, zone) {
  const client = await udpClient(port);
  let id = 1;
  const seen = [];
  const frame = async (name) => {
    const n = id++;
    const got = frameAnswer(pkg, await client.ask(query(name, "TXT", n)), name, n);
    seen.push(got);
    return got;
  };
  try {
    const frames = [];
    for (const e of envelopes) {
      frames.push(await pkg.frameNames(new Uint8Array(e), zone));
    }
    const must = (got, want, what) => {
      if (got !== want) {
        throw new Error(`${what}: ${got}, expected ${want}`);
      }
    };
    for (let i = 0; i < OPEN; i++) {
      must(await frame(frames[i][0]), "more", `first frame of envelope ${i + 1}`);
    }
    must(await frame(frames[OPEN][0]), "busy", `first frame of envelope ${OPEN + 1}, the 9th opening`);
    const held = frames[0];
    for (let k = 1; k < held.length; k++) {
      must(
        await frame(held[k]),
        k === held.length - 1 ? "done" : "more",
        `frame ${k + 1} of ${held.length} of held envelope 1`,
      );
    }
    must(await frame(frames[OPEN][0]), "more", "the 9th envelope's first frame once envelope 1 is done");
    return { seen, note: `8 more, busy, ${held.length - 2} more and done for the held one, then more` };
  } finally {
    await client.close();
  }
}

/** Rule 2: the answer to each kind of query is at most 4 times the query. */
async function sizes(port, frameName, zone) {
  const client = await udpClient(port);
  const cases = [
    ["TXT frame", frameName, "TXT"],
    ["TXT, not a frame", `x.${zone}`, "TXT"],
    ["SOA at the apex", zone, "SOA"],
    ["NS at the apex", zone, "NS"],
    ["A for a frame name", frameName, "A"],
    ["outside the zone", "example.org", "TXT"],
  ];
  const replies = [];
  let id = 1;
  try {
    for (const [what, name, type] of cases) {
      for (const opt of [true, false]) {
        const q = query(name, type, id++, opt);
        const reply = await client.ask(q);
        if (reply.length > 4 * q.length) {
          throw new Error(`${what}${opt ? "" : " without OPT"}: ${reply.length} bytes for a ${q.length} byte query`);
        }
        replies.push([`${what}${opt ? "" : " without OPT"}`, reply]);
      }
    }
    return replies;
  } finally {
    await client.close();
  }
}

/**
 * Rule 3 over UDP: QUERIES queries for the apex as fast as the drop
 * answers. Resolves the outcome of each query (`full`, `tc`, `none`, or
 * what else came back), the first truncated answer, and the measured time.
 */
async function flood(port, zone) {
  const client = await udpClient(port);
  const queries = Array.from({ length: QUERIES }, (_, i) => query(zone, "TXT", i + 1));
  const outcome = new Array(QUERIES).fill("none");
  let sent = 0;
  let last = -1;
  let firstTc;
  const started = performance.now();
  let lastAnswer = started;
  try {
    await new Promise((resolve, reject) => {
      let quiet;
      const arm = () => {
        clearTimeout(quiet);
        // All sent: whatever has not come within 1 s of quiet gets nothing.
        // Not all sent and no answer for 5 s: the drop stopped answering.
        quiet = setTimeout(
          () =>
            sent === QUERIES
              ? resolve()
              : reject(new Error(`no answer for 5 s after ${sent} queries (last answered ${last + 1})`)),
          sent === QUERIES ? 1000 : 5000,
        );
      };
      const pump = () => {
        // A query is resolved once it, or a later query, is answered: the
        // drop answers in order. At most WINDOW are unresolved at once.
        while (sent < QUERIES && sent - last - 1 < WINDOW) {
          client.send(queries[sent++]);
        }
        arm();
        if (sent === QUERIES && last === QUERIES - 1) {
          clearTimeout(quiet);
          resolve();
        }
      };
      client.onAny = (m) => {
        const i = m.readUInt16BE(0) - 1;
        if (i < 0 || i >= QUERIES) {
          return;
        }
        lastAnswer = performance.now();
        outcome[i] = kind(m, queries[i]);
        if (outcome[i] === "tc" && firstTc === undefined) {
          firstTc = Buffer.from(m);
        }
        last = Math.max(last, i);
        pump();
      };
      pump();
    });
  } finally {
    await client.close();
  }
  return { outcome, firstTc, seconds: (lastAnswer - started) / 1000 };
}

/** Checks a flood's outcome; resolves a note, or throws. */
function judgeFlood({ outcome, seconds }) {
  const odd = outcome.findIndex((o) => !["full", "tc", "none"].includes(o));
  if (odd >= 0) {
    throw new Error(`query ${odd + 1}: ${outcome[odd]}`);
  }
  const early = outcome.slice(0, BURST).findIndex((o) => o !== "full");
  if (early >= 0) {
    throw new Error(`query ${early + 1} of the first ${BURST}: ${outcome[early]}, not a full answer`);
  }
  let firstOfPair = true;
  for (const [i, o] of outcome.entries()) {
    if (o === "full") {
      firstOfPair = true;
    } else if (o === "tc" && firstOfPair) {
      firstOfPair = false;
    } else if (o === "none" && !firstOfPair) {
      firstOfPair = true;
    } else {
      throw new Error(`query ${i + 1}: ${o === "tc" ? "TC" : "nothing"} where the pairs give ${firstOfPair ? "TC" : "nothing"}`);
    }
  }
  const full = outcome.filter((o) => o === "full").length;
  const bound = BURST + Math.floor(RATE * seconds) + 1;
  if (full > bound) {
    throw new Error(`${full} full answers in ${seconds.toFixed(3)} s, more than ${BURST} plus ${RATE} per second (${bound})`);
  }
  if (full === QUERIES) {
    throw new Error(`all ${QUERIES} answered in full in ${seconds.toFixed(3)} s: no response rate`);
  }
  const tc = outcome.filter((o) => o === "tc").length;
  return `${full} full (at most ${bound} in ${seconds.toFixed(3)} s), ${tc} TC, ${QUERIES - full - tc} nothing`;
}

/** Rule 3 does not count TCP: TCP_CONNECTIONS connections of TCP_QUERIES queries each, all full. */
async function tcp(port, zone) {
  const started = performance.now();
  const one = (c) =>
    new Promise((resolve, reject) => {
      const socket = connect({ port, host: "127.0.0.1" });
      const timer = setTimeout(() => {
        socket.destroy();
        reject(new Error(`connection ${c + 1}: no ${TCP_QUERIES} answers within 10 s`));
      }, 10_000);
      let buffered = Buffer.alloc(0);
      const kinds = [];
      socket.on("error", (e) => {
        clearTimeout(timer);
        reject(e);
      });
      socket.on("connect", () => {
        const frames = [];
        for (let i = 0; i < TCP_QUERIES; i++) {
          const q = query(zone, "TXT", 30_000 + c * TCP_QUERIES + i);
          const len = Buffer.alloc(2);
          len.writeUInt16BE(q.length);
          frames.push(len, q);
        }
        socket.write(Buffer.concat(frames));
      });
      socket.on("data", (chunk) => {
        buffered = Buffer.concat([buffered, chunk]);
        while (buffered.length >= 2 && buffered.length >= 2 + buffered.readUInt16BE(0)) {
          const m = buffered.subarray(2, 2 + buffered.readUInt16BE(0));
          buffered = buffered.subarray(2 + m.length);
          kinds.push(kind(m, query(zone, "TXT", 0)));
        }
        if (kinds.length === TCP_QUERIES) {
          clearTimeout(timer);
          socket.destroy();
          resolve(kinds);
        }
      });
    });
  const all = (await Promise.all(Array.from({ length: TCP_CONNECTIONS }, (_, c) => one(c)))).flat();
  const seconds = (performance.now() - started) / 1000;
  const notFull = all.filter((k) => k !== "full");
  if (notFull.length > 0) {
    throw new Error(`${notFull.length} of ${all.length} TCP answers not full: ${notFull[0]}`);
  }
  if (all.length <= Math.floor(RATE * seconds) + 1) {
    throw new Error(`${all.length} TCP answers in ${seconds.toFixed(3)} s show nothing against a rate of ${RATE} per second`);
  }
  return `${all.length} full answers over ${TCP_CONNECTIONS} connections in ${seconds.toFixed(3)} s, right after the UDP flood`;
}

/**
 * Registers the N12 cases. `drops` is `[[name, start]]`, `start()`
 * resolving `{ port, close }` for a fresh drop; `envelopes`, 9 sealed
 * envelopes (more than one frame each) to the drops' descriptor.
 */
export async function runLimits({ attempt, key, pkg, zone, drops, envelopes }) {
  const results = new Map();
  for (const [name, start] of drops) {
    const mine = {};
    results.set(name, mine);
    const fresh = async (body) => {
      const d = await start();
      try {
        return await body(d.port);
      } finally {
        await d.close();
      }
    };
    await attempt(key, [name], "N12 rule 4: the 9th opening from one source is busy, held assemblies still fill", () =>
      fresh(async (port) => {
        const r = await opening(pkg, port, envelopes, zone);
        mine.opening = r.seen;
        return r.note;
      }),
    );
    await attempt(key, [name], "N12 rule 2: every UDP answer is at most 4 times its query", () =>
      fresh(async (port) => {
        const frames = await pkg.frameNames(new Uint8Array(envelopes[0]), zone);
        mine.sizes = await sizes(port, frames[0], zone);
        return `${mine.sizes.length} queries, the largest answer ${Math.max(...mine.sizes.map(([, r]) => r.length))} bytes`;
      }),
    );
    await attempt(key, [name], "N12 rule 3: a UDP flood gets 200 full answers, then TC or nothing; TCP is not limited", () =>
      fresh(async (port) => {
        const f = await flood(port, zone);
        const note = judgeFlood(f);
        mine.flood = f;
        return `${note}; ${await tcp(port, zone)}`;
      }),
    );
  }
  const names = [...results.keys()];
  if (names.length < 2) {
    return;
  }
  const [a, b] = names.map((n) => results.get(n));
  await attempt(key, names, "N12: the same answers to the same openings", () => {
    if (a.opening === undefined || b.opening === undefined) {
      throw new Error("a drop gave no opening answers");
    }
    if (a.opening.join(",") !== b.opening.join(",")) {
      throw new Error(`${names[0]}: ${a.opening.join(",")}; ${names[1]}: ${b.opening.join(",")}`);
    }
  });
  await attempt(key, names, "N12: the same bytes for every query of the answer size case", () => {
    if (a.sizes === undefined || b.sizes === undefined) {
      throw new Error("a drop gave no answers");
    }
    for (const [i, [what, reply]] of a.sizes.entries()) {
      if (!reply.equals(b.sizes[i][1])) {
        throw new Error(`${what}: ${names[0]} ${reply.toString("hex")}, ${names[1]} ${b.sizes[i][1].toString("hex")}`);
      }
    }
  });
  await attempt(key, names, "N12: the same truncated answer, and both start truncating after the burst", () => {
    if (a.flood === undefined || b.flood === undefined) {
      throw new Error("a drop gave no flood");
    }
    const norm = (m) => (m === undefined ? "none" : m.subarray(2).toString("hex"));
    if (norm(a.flood.firstTc) !== norm(b.flood.firstTc)) {
      throw new Error(`first TC answer, id aside: ${names[0]} ${norm(a.flood.firstTc)}, ${names[1]} ${norm(b.flood.firstTc)}`);
    }
    const firstCut = (f) => f.outcome.findIndex((o) => o !== "full") + 1;
    return `first answer that is not full: query ${firstCut(a.flood)} (${names[0]}), ${firstCut(b.flood)} (${names[1]})`;
  });
}
