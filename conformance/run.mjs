// SPDX-License-Identifier: Apache-2.0 OR MIT
// The Nightside conformance suite: runs every binding in adapters/ against
// the test vectors and against every other binding (RELEASING.md, step 4).
//
//   node conformance/run.mjs [--vectors DIR] [--only NAME[,NAME]] [--adapter PATH]...
//
// Built-in Node modules only. Exits 1 if any check fails. See README.md.

import { existsSync, readdirSync, readFileSync, writeFileSync } from "node:fs";
import { request } from "node:http";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { createHash, randomBytes } from "node:crypto";
import { decode, encode } from "./lib/cbor.mjs";
import { declaredBy, problem, reasonOf } from "./lib/na.mjs";
import {
  hex,
  makeTemp,
  removeTemp,
  requireBinaries,
  sameBytes,
  stopAll,
  tcpRelay,
  toHex,
  utf8,
} from "./lib/util.mjs";
import { bodyOf, loadMessage } from "./lib/uploads.mjs";
import { loadVectors } from "./lib/vectors.mjs";
import * as dnsCarrier from "./carriers/dns.mjs";
import * as fileCarrier from "./carriers/file.mjs";
import * as folderCarrier from "./carriers/folder.mjs";
import * as qrCarrier from "./carriers/qr.mjs";
import * as severalDrops from "./drops/several.mjs";

const here = dirname(fileURLToPath(import.meta.url));
const root = resolve(here, "..");

// ---------------------------------------------------------------- options

const HELP = `Usage: node conformance/run.mjs [--vectors DIR] [--only NAME[,NAME]] [--adapter PATH]...

  --vectors DIR   Vectors root (default: test-vectors/v1)
  --only NAMES    Run only these bindings (adapter names, comma separated)
  --adapter PATH  Load one more adapter module from PATH, a file on this
                  machine (repeatable); see README.md, "Adapters"
`;

function options(argv) {
  const out = { vectors: join(root, "test-vectors/v1"), only: undefined, adapters: [] };
  for (let i = 0; i < argv.length; i++) {
    const value = argv[i + 1];
    if (argv[i] === "--vectors" && value !== undefined) {
      out.vectors = resolve(value);
      i++;
    } else if (argv[i] === "--only" && value !== undefined) {
      out.only = value.split(",");
      i++;
    } else if (argv[i] === "--adapter" && value !== undefined) {
      out.adapters.push(resolve(value));
      i++;
    } else if (argv[i] === "-h" || argv[i] === "--help") {
      process.stdout.write(HELP);
      process.exit(0);
    } else {
      process.stderr.write(`conformance: unknown argument ${argv[i]}\n${HELP}`);
      process.exit(2);
    }
  }
  return out;
}

// ---------------------------------------------------------------- results

// The 0.5 carriers, checks 12 to 15: each in its own case file under
// carriers/, which reads its own vectors and registers its own cases (see
// carriers/file.mjs for the interface).
const CARRIERS = [fileCarrier, qrCarrier, dnsCarrier, folderCarrier];

const CHECKS = {
  vectors: "1 vectors in",
  deterministic: "2 deterministic seal",
  cross: "3 cross seal",
  carrier: "4 cross carrier",
  armor: "5 armor",
  noscript: "6 no-script",
  uploads: "7 uploads",
  receipts: "8 receipts",
  replies: "9 replies",
  discovery: "10 discovery",
  dropReceipts: "11 drop receipts",
  ...Object.fromEntries(CARRIERS.map((c) => [c.check.key, c.check.title])),
  // Several drops (0.6), check 16: drops/several.mjs, no vectors.
  [severalDrops.check.key]: severalDrops.check.title,
};
const results = [];

/** Bindings found but not built, by name; set by main. */
const unbuilt = [];

/**
 * Records a case. A not applicable case is recorded through
 * `notApplicable` only, which carries its reason; "na" here with a bare
 * string has no declared reason and is recorded as a failure.
 */
function record(check, bindings, name, status, detail = "", extra = {}) {
  if (status === "na" && extra.reason === undefined) {
    record(check, bindings, name, "fail", `not applicable with no declared reason (${detail || "none"})`);
    return;
  }
  results.push({ check, bindings, name, status, detail, ...extra });
  const tag = { pass: "ok  ", fail: "FAIL", na: "n/a " }[status];
  const who = label(check, bindings).padEnd(12);
  process.stdout.write(`  ${tag}  ${who} ${name}${detail ? `: ${detail}` : ""}\n`);
}

/**
 * Records a case as not applicable for the reason `why` (lib/na.mjs):
 * `{ adapter, member }` when the adapter gives a reason string for the
 * member the case needs, or `{ suite, ... }` for one of the suite's own
 * reasons. A case whose reason does not stand (none declared, or the
 * adapter says it supports what it lacks, or a binding it needs is not
 * built) is recorded as a failure instead. No case is ever a pass for
 * want of running.
 */
function notApplicable(check, bindings, name, why) {
  const wrong = problem(why, { requireBinaries, unbuilt });
  if (wrong !== undefined) {
    record(check, bindings, name, "fail", `not applicable, and that is not allowed: ${wrong}`);
    return;
  }
  const reason = reasonOf(why);
  const by = declaredBy(why);
  record(check, bindings, name, "na", reason, { reason, by });
}

/** An operation (function) or a group of them (object) is offered. */
const offers = (adapter, member) => {
  let value = adapter;
  for (const key of member.split(".")) {
    value = value?.[key];
  }
  return typeof value === "function" || (typeof value === "object" && value !== null);
};

/**
 * The adapters that offer every member of `members`; each other adapter
 * gets one not applicable case, `what`, for the first member it lacks.
 */
function ableFor(adapters, check, members, what) {
  const able = [];
  for (const a of adapters) {
    const lacks = members.find((m) => !offers(a, m));
    if (lacks === undefined) {
      able.push(a);
    } else {
      notApplicable(check, [a.name], what, { adapter: a, member: lacks });
    }
  }
  return able;
}

async function attempt(check, bindings, name, fn) {
  try {
    const note = await fn();
    record(check, bindings, name, "pass", typeof note === "string" ? note : "");
  } catch (e) {
    record(check, bindings, name, "fail", oneLine(e));
  }
}

/** Checks whose cases are pairs: sealer and opener, or client and drop. */
const PAIRS = ["cross", "carrier", severalDrops.check.key];

/** "a -> b" for a pair (sealer and opener, client and drop), else "a, b". */
const label = (check, bindings) => bindings.join(PAIRS.includes(check) ? " -> " : ", ");

const oneLine = (e) =>
  String(e?.message ?? e)
    .replace(/\s+/g, " ")
    .slice(0, 600);

async function rejects(fn) {
  try {
    await fn();
  } catch (e) {
    if (e?.harness) {
      throw new Error(`not a rejection: ${oneLine(e)}`);
    }
    return oneLine(e);
  }
  throw new Error("accepted, but must be rejected");
}

function section(title) {
  process.stdout.write(`\n${title}\n`);
}

// ---------------------------------------------------------------- opened messages

const KINDS = { 1: "text", 2: "json", 3: "file", 4: "secret", 5: "ref" };

/** Compares what a binding opened with what was expected, field by field. */
function checkOpened(got, want) {
  const fields = (o) => `type ${JSON.stringify(o.type)}, from ${JSON.stringify(o.from)}`;
  if (got.type !== want.type || got.from !== want.from) {
    throw new Error(`manifest differs: got ${fields(got)}, expected ${fields(want)}`);
  }
  if (got.parts.length !== want.parts.length) {
    throw new Error(`got ${got.parts.length} parts, expected ${want.parts.length}`);
  }
  want.parts.forEach((w, i) => {
    const g = got.parts[i];
    for (const key of ["kind", "name", "media"]) {
      if (g[key] !== w[key]) {
        throw new Error(
          `part ${i + 1} ${key}: got ${JSON.stringify(g[key])}, expected ${JSON.stringify(w[key])}`,
        );
      }
    }
    sameBytes(`part ${i + 1} plaintext`, g.bytes, w.bytes);
  });
  if (want.id !== undefined && got.id !== undefined) {
    sameBytes("envelope id", got.id, want.id);
  }
}

/** What a valid sealed vector must open to, from its sidecar. */
function expectedFromSidecar(sidecar) {
  const manifest = decode(hex(sidecar.manifest));
  return {
    id: hex(sidecar.envelope_id),
    type: manifest.get(1),
    from: manifest.get(2),
    parts: manifest.get(5).map((p, i) => {
      const part = sidecar.parts[i];
      const bytes =
        part.plaintext === undefined
          ? Uint8Array.from({ length: part.size }, (_, j) => j % 251)
          : hex(part.plaintext);
      return { kind: KINDS[p.get(1)], name: p.get(2), media: p.get(3), bytes };
    }),
  };
}

const keysOf = (sidecar) =>
  sidecar.recipients.map((r) => ({
    kid: hex(r.kid),
    suite: sidecar.suite,
    privateKey: hex(r.private_key),
    publicKey: hex(r.public_key),
  }));

// ---------------------------------------------------------------- messages for checks 3 and 4

const pattern = (n, salt) => Uint8Array.from({ length: n }, (_, i) => (i * 7 + salt) % 256);
const TEXT = "Meet at the north gate at nine.";
const MESSAGES = [
  { name: "text only", text: TEXT, files: [] },
  { name: "text and sender details", text: TEXT, from: "Ada, ada@example.com", files: [] },
  {
    name: "text and two files, one empty",
    text: TEXT,
    files: [
      { name: "empty.txt", bytes: new Uint8Array(0) },
      { name: "notes.bin", bytes: pattern(5_000, 3) },
    ],
  },
  {
    // 1,048,576 is a Padme fixed point and fills one chunk exactly;
    // one byte more pads to 1,081,344 and takes two chunks.
    name: "parts at a padding boundary",
    text: TEXT,
    files: [
      { name: "one-chunk.bin", bytes: pattern(1_048_576, 5) },
      { name: "two-chunks.bin", bytes: pattern(1_048_577, 9) },
    ],
  },
  {
    name: "non-ASCII text",
    text: "Zoë Müller: 夜の門で会いましょう 🌃",
    from: "Zoë Müller, 東京",
    files: [{ name: "café-東京.txt", bytes: utf8("ünïcödé ✓") }],
  },
];

const expectedFromMessage = (m) => ({
  type: "tip/v1",
  from: m.from,
  parts: [
    { kind: "text", name: undefined, media: undefined, bytes: utf8(m.text) },
    ...m.files.map((f) => ({ kind: "file", name: f.name, media: undefined, bytes: f.bytes })),
  ],
});

const SUITES = ["mlkem1024-p384", "xwing"];

// ---------------------------------------------------------------- HTTP

/**
 * How many times each message vector is posted. Every answer must match.
 * A drop that answers a body before reading it (413) and then closes the
 * connection at once resets it under the client's upload, and the client
 * often never reads the answer (RFC 9112, section 9.6, "Tear-down"). One
 * post can miss that by luck; five in a row rarely do.
 */
const POSTS = 5;

/** One POST /v1/messages over loopback, with an exact Host and Content-Type. */
function postMessage(port, hostHeader, path, contentType, body) {
  return new Promise((done, fail) => {
    const headers = { Host: hostHeader, "Content-Length": body.length };
    if (contentType !== null) {
      headers["Content-Type"] = contentType;
    }
    const req = request(
      { host: "127.0.0.1", port, method: "POST", path, headers, agent: false },
      (res) => {
        const chunks = [];
        res.on("data", (c) => chunks.push(c));
        res.on("end", () =>
          done({ status: res.statusCode, body: new Uint8Array(Buffer.concat(chunks)) }),
        );
        res.on("error", fail);
      },
    );
    req.on("error", fail);
    req.end(body);
  });
}

// ---------------------------------------------------------------- check 1

async function checkVectors(adapters, v) {
  section(`${CHECKS.vectors}: index`);
  if (v.problems.length === 0) {
    record("vectors", ["all"], "every index entry exists and every file is indexed", "pass");
  }
  for (const p of v.problems) {
    record(
      "vectors",
      adapters.map((a) => a.name),
      `index ${p.name}`,
      "fail",
      p.detail,
    );
  }

  for (const a of adapters) {
    section(`${CHECKS.vectors}: ${a.name}`);

    // Encoding vectors: decode-only.
    const encodingCount = v.encoding.valid.length + v.encoding.invalid.length;
    if (typeof a.decode === "function") {
      for (const e of v.encoding.valid) {
        await attempt("vectors", [a.name], `valid/${e.name} decodes`, () =>
          a.decode(e.object, e.path),
        );
      }
      for (const e of v.encoding.invalid) {
        await attempt("vectors", [a.name], `invalid/${e.name} is rejected`, () =>
          rejects(() => a.decode(e.object, e.path)),
        );
      }
    } else {
      notApplicable("vectors", [a.name], `encoding vectors (${encodingCount})`, {
        adapter: a,
        member: "decode",
      });
    }

    // Signed descriptors: decode, verify, fingerprint.
    for (const e of v.signed.valid) {
      await attempt("vectors", [a.name], `signed/${e.name} verifies`, async () => {
        const want = JSON.parse(readFileSync(e.sidecar, "utf8")).fingerprint_base32;
        const got = await a.readDescriptor(e.path);
        sameBytes("fingerprint", utf8(got.fingerprint ?? ""), utf8(want));
      });
    }
    for (const e of v.signed.invalid) {
      await attempt("vectors", [a.name], `signed/${e.file} is rejected (${e.expect})`, () =>
        rejects(() => a.readDescriptor(e.path)),
      );
    }
    for (const e of v.http.descriptors) {
      await attempt("vectors", [a.name], `http/${e.file} verifies`, () => a.readDescriptor(e.path));
    }

    // Sealed vectors: open with each recipient key alone; invalid ones
    // must fail with every listed key.
    for (const e of v.sealed.valid) {
      const sidecar = JSON.parse(readFileSync(e.sidecar, "utf8"));
      const envelope = new Uint8Array(readFileSync(e.path));
      const want = expectedFromSidecar(sidecar);
      for (const key of keysOf(sidecar)) {
        const kid = Buffer.from(key.kid).toString("utf8");
        await attempt("vectors", [a.name], `sealed/${e.name} opens with ${kid}`, async () =>
          checkOpened(await a.open(envelope, [key]), want),
        );
      }
    }
    for (const e of v.sealed.invalid) {
      const sidecar = JSON.parse(readFileSync(e.sidecar, "utf8"));
      await attempt("vectors", [a.name], `sealed/${e.file} is rejected`, () =>
        rejects(() => a.open(new Uint8Array(readFileSync(e.path)), keysOf(sidecar))),
      );
    }

    // Drop descriptors: the drop starts or refuses as listed.
    if (typeof a.startDrop !== "function") {
      notApplicable(
        "vectors",
        [a.name],
        `drop vectors (${v.http.descriptors.length} descriptors, ${v.http.messages.length} messages)`,
        { adapter: a, member: "startDrop" },
      );
      continue;
    }
    if (typeof a.dropStarts !== "function") {
      notApplicable("vectors", [a.name], `drop descriptors (${v.http.descriptors.length})`, {
        adapter: a,
        member: "dropStarts",
      });
      await dropMessages(a, v);
      continue;
    }
    for (const e of v.http.descriptors) {
      const name = `drop ${e.drop === "start" ? "starts" : "refuses to start"} with http/${e.file}`;
      await attempt("vectors", [a.name], name, () =>
        e.drop === "start" ? a.dropStarts(e.path) : rejects(() => a.dropStarts(e.path)),
      );
    }
    await dropMessages(a, v);
  }
}

/** POST /v1/messages vectors: one drop per descriptor, every body posted to it. */
async function dropMessages(a, v) {
  const groups = new Map();
  for (const m of v.http.messages) {
    const refused = v.http.descriptors.find(
      (d) => d.path === m.descriptorPath && d.drop !== "start",
    );
    const label = `http message ${m.name}`;
    if (refused) {
      notApplicable("vectors", [a.name], `${label} (${m.descriptor})`, {
        suite: "descriptor-refused",
      });
    } else if (m.via !== null && typeof a.dropVia === "string") {
      notApplicable("vectors", [a.name], label, { adapter: a, member: "dropVia" });
    } else if (!m.room && typeof a.dropNoRoom === "string") {
      notApplicable("vectors", [a.name], label, { adapter: a, member: "dropNoRoom" });
    } else {
      const key = `${m.descriptorPath} ${m.room}`;
      groups.set(key, [...(groups.get(key) ?? []), m]);
    }
  }
  for (const list of groups.values()) {
    const first = list[0];
    let server;
    try {
      server = await a.startDrop(first.descriptorPath, { room: first.room, dir: makeTemp("drop") });
    } catch (e) {
      for (const m of list) {
        record("vectors", [a.name], `http message ${m.name}`, "fail", `drop: ${oneLine(e)}`);
      }
      continue;
    }
    try {
      for (const m of list) {
        await attempt("vectors", [a.name], `http message ${m.name}`, async () => {
          let host = `127.0.0.1:${server.port}`;
          let path = "/v1/messages";
          if (m.via !== null) {
            const url = new URL(m.via);
            host = url.host;
            path = `${url.pathname.replace(/\/$/, "")}/messages`;
          }
          const body = new Uint8Array(readFileSync(m.bodyPath));
          const want =
            m.code === null
              ? new Uint8Array(0)
              : new Uint8Array(readFileSync(v.http.errorBody(m.code)));
          for (let n = 1; n <= POSTS; n++) {
            const at = `post ${n} of ${POSTS}`;
            let got;
            try {
              got = await postMessage(server.port, host, path, m.content_type, body);
            } catch (e) {
              throw new Error(`${at}: no answer read (${oneLine(e)})`);
            }
            if (got.status !== m.status) {
              throw new Error(`${at}: status ${got.status}, expected ${m.status}`);
            }
            sameBytes(`${at}: response body`, got.body, want);
          }
        });
      }
    } finally {
      await server.stop();
    }
  }
}

// ---------------------------------------------------------------- check 2

/** 32 bytes of fixed entropy for check 2, from a label; the last byte is 0x01 (see below). */
const fixedEntropy = (label) => {
  const bytes = createHash("sha256").update(`nightside conformance check 2 ${label}`).digest();
  bytes[31] = 0x01;
  return bytes.toString("hex");
};

/**
 * Check 2, deterministic sealing, in two parts.
 *
 * - The sealed vectors byte for byte, for a binding with `sealVector`. No
 *   binding has it: each vector's seed fed nightside-core's HMAC-DRBG,
 *   which spec/sealing.md S10 leaves to the implementation, and the
 *   vectors seal to bare recipient keys with `media` on the text part,
 *   which no binding's seal takes (README.md, "Check 2").
 * - One message with a receipt, sealed to one owner with the same given
 *   entropy, for each binding with `deterministicSeal`: the same bytes
 *   twice, other bytes with other entropy, an envelope its own binding
 *   opens to the text, and the same bytes from every such binding.
 *
 * The entropy's last byte is 0x01 because the Rust binding's entry point
 * (receipt-tool `seal`) sets that byte to 0x01 itself.
 */
async function checkDeterministic(adapters, v, maker, vectorsRoot) {
  section(CHECKS.deterministic);
  for (const a of ableFor(
    adapters,
    "deterministic",
    ["sealVector"],
    `sealed vectors (${v.sealed.valid.length}) byte for byte`,
  )) {
    for (const e of v.sealed.valid) {
      await attempt("deterministic", [a.name], `sealed/${e.file} byte for byte`, async () =>
        sameBytes("envelope", await a.sealVector(e.sidecar), new Uint8Array(readFileSync(e.path))),
      );
    }
  }
  const able = ableFor(
    adapters,
    "deterministic",
    ["deterministicSeal"],
    "one message sealed with given entropy, byte for byte",
  );
  if (able.length === 0 || maker === undefined) {
    return;
  }
  const owner = await maker.makeOwner("https://drop.example.test/v1");
  const phraseHex = Buffer.from(readJson(join(vectorsRoot, "reply/xwing/vector.json")).phrase).toString("hex");
  const text = "Meet at the north gate at nine. Write back.";
  const input = (label) => ({ phraseHex, text, entropyHex: fixedEntropy(label) });
  const sealed = new Map();
  for (const a of able) {
    await attempt("deterministic", [a.name], "same message and entropy, same bytes; other entropy, other bytes", async () => {
      const first = await a.deterministicSeal(owner, input("first"));
      sameBytes("sealed again with the same entropy", await a.deterministicSeal(owner, input("first")), first);
      const other = await a.deterministicSeal(owner, input("second"));
      if (Buffer.from(other).equals(Buffer.from(first))) {
        throw new Error("other entropy gave the same envelope: the given entropy is not what seals");
      }
      if (typeof a.open === "function") {
        const opened = await a.open(first, owner.keys);
        if (opened.type !== "tip/v1" || opened.parts.length !== 1) {
          throw new Error(`opens to ${opened.type} with ${opened.parts.length} parts`);
        }
        sameBytes("opened text", opened.parts[0].bytes, utf8(text));
      }
      sealed.set(a.name, first);
      return `${first.length} bytes`;
    });
  }
  if (able.length > 1) {
    const names = able.map((a) => a.name);
    await attempt("deterministic", names, "same bytes from every binding", () => {
      if (sealed.size !== able.length) {
        throw new Error("a binding gave no envelope");
      }
      const [[firstName, first], ...rest] = [...sealed.entries()];
      for (const [name, bytes] of rest) {
        sameBytes(`${name} against ${firstName}`, bytes, first);
      }
    });
  }
}

// ---------------------------------------------------------------- check 3

async function checkCross(all, maker) {
  section(CHECKS.cross);
  const owner = await maker.makeOwner("https://drop.example.test/v1");
  const sealers = ableFor(all, "cross", ["seal"], "seal for every opener");
  const adapters = ableFor(all, "cross", ["open"], "open what every sealer sealed");
  for (const sealer of sealers) {
    for (const suite of SUITES) {
      for (const message of MESSAGES) {
        let envelope;
        try {
          envelope = await sealer.seal(owner, message, suite);
        } catch (e) {
          for (const opener of adapters) {
            record(
              "cross",
              [sealer.name, opener.name],
              `${suite}, ${message.name}`,
              "fail",
              `seal: ${oneLine(e)}`,
            );
          }
          continue;
        }
        for (const opener of adapters) {
          await attempt(
            "cross",
            [sealer.name, opener.name],
            `${suite}, ${message.name}`,
            async () =>
              checkOpened(await opener.open(envelope, owner.keys), expectedFromMessage(message)),
          );
        }
      }
    }
  }
}

// ---------------------------------------------------------------- check 4

/**
 * Starts a drop of `host` for a fresh owner whose descriptor names the
 * port of a relay already bound (lib/util.mjs, `tcpRelay`): the drop binds
 * a port of its own and the relay forwards to it, so no port is picked
 * and then bound later by another process. Resolves `{ server, relay,
 * owner, address, port, close }`, `port` being the relay's, the one every
 * request goes to.
 */
async function dropBehindRelay(host, maker, { form, ...options }) {
  const relay = await tcpRelay();
  try {
    const port = relay.port;
    const address = `https://127.0.0.1:${port}/v1`;
    const owner = await maker.makeOwner(address, form === undefined ? {} : { form });
    const server = await host.startDrop(owner.descriptorPath, options);
    relay.to(server.port);
    const close = async () => {
      await server.stop();
      await relay.close();
    };
    return { server, relay, owner, address, port, close };
  } catch (e) {
    await relay.close();
    throw e;
  }
}

async function checkCarrier(all, maker) {
  section(CHECKS.carrier);
  const adapters = ableFor(
    ableFor(all, "carrier", ["client"], "owner client against every drop"),
    "carrier",
    ["startDrop"],
    "drop for every client",
  );
  const message = MESSAGES[2];
  const withFrom = { ...message, name: "carrier", from: "Ada, ada@example.com" };
  for (const client of adapters) {
    for (const host of adapters) {
      const who = [client.name, host.name];
      const step = (name, fn) => attempt("carrier", who, name, fn);
      let started;
      try {
        started = await dropBehindRelay(host, maker, { dir: makeTemp("carrier") });
      } catch (e) {
        record("carrier", who, "drop starts", "fail", oneLine(e));
        continue;
      }
      const { owner, address } = started;
      try {
        const session = await client.client.session(owner, address);
        const steps = client.client.steps;
        let id;
        if (typeof session.descriptor === "function") {
          await step("descriptor fetched and verified", async () => {
            const fingerprint = await session.descriptor();
            if (fingerprint !== undefined) {
              sameBytes("fingerprint", utf8(fingerprint), utf8(owner.fingerprint));
            }
            return steps.descriptor ?? "";
          });
        }
        await step("send", async () => {
          id = await session.send(withFrom);
          if (!/^[a-z2-7]{52}$/.test(id ?? "")) {
            throw new Error(`no envelope id: ${id}`);
          }
          return steps.send ?? "";
        });
        if (id === undefined) {
          continue;
        }
        await step("inbox lists it", async () => {
          const ids = await session.list();
          if (!ids.includes(id)) {
            throw new Error(`${id} not in [${ids.join(", ")}]`);
          }
        });
        await step("fetch and open", async () => {
          checkOpened(await session.fetchOpen(id), expectedFromMessage(withFrom));
          return steps.fetch ?? "";
        });
        await step("ack", async () => {
          await session.ack(id);
          return steps.ack ?? "";
        });
        await step("gone after ack", async () => {
          const ids = await session.list();
          if (ids.includes(id)) {
            throw new Error(`${id} still listed`);
          }
        });
      } finally {
        await started.close();
      }
    }
  }
}

// ---------------------------------------------------------------- check 5

/** What an armor call gave: `{ ok: bytes }`, or `{ fail: class }` for a refusal. */
async function armorResult(call) {
  try {
    return { ok: await call() };
  } catch (e) {
    if (e?.harness || typeof e?.armorClass !== "string") {
      throw new Error(`not a refusal: ${oneLine(e)}`);
    }
    return { fail: e.armorClass };
  }
}

const describeResult = (r) => (r.ok ? `${r.ok.length} bytes` : r.fail);

/** Every binding gave the same result: the same class, or the same bytes. */
function sameResults(results) {
  const [first, ...rest] = [...results.entries()];
  for (const [name, r] of rest) {
    if (r.ok && first[1].ok) {
      sameBytes(`${name} against ${first[0]}`, r.ok, first[1].ok);
    } else if (r.fail !== first[1].fail) {
      throw new Error(`${name}: ${describeResult(r)}, ${first[0]}: ${describeResult(first[1])}`);
    }
  }
}

/**
 * Armor (spec/armor.md): every binding writes the identical block for every
 * valid sealed vector (the encode vector's file, where there is one), and
 * gives every decode and file vector its result: the envelope's bytes, or
 * the failure class. Then the bindings are compared with each other.
 */
async function checkArmor(adapters, v) {
  section(CHECKS.armor);
  const able = ableFor(adapters, "armor", ["armor"], "armor vectors");
  const names = able.map((a) => a.name);

  for (const s of v.sealed.valid) {
    const envelope = new Uint8Array(readFileSync(s.path));
    const vector = v.armor.encode.find((e) => e.envelopePath === s.path);
    const blocks = new Map();
    for (const a of able) {
      await attempt("armor", [a.name], `armor of sealed/${s.file}`, async () => {
        const block = await a.armor.encode(envelope);
        blocks.set(a.name, { ok: block });
        if (vector === undefined) {
          return "no encode vector; compared across bindings";
        }
        sameBytes("block", block, new Uint8Array(readFileSync(vector.path)));
      });
    }
    if (able.length > 1) {
      await attempt("armor", names, `same armor of sealed/${s.file}`, () => {
        if (blocks.size !== able.length) {
          throw new Error("a binding gave no block");
        }
        sameResults(blocks);
      });
    }
  }

  for (const [list, op] of [
    ["decode", "decode"],
    ["file", "readFile"],
  ]) {
    for (const e of v.armor[list]) {
      const results = new Map();
      const caseName = `${list} ${e.name}: ${e.expect}${e.rule ? ` (${e.rule})` : ""}`;
      for (const a of able) {
        await attempt("armor", [a.name], caseName, async () => {
          const got = await armorResult(() => a.armor[op](e.path, e.compact_cap));
          results.set(a.name, got);
          if (e.expect === "valid") {
            if (!got.ok) {
              throw new Error(`refused as ${got.fail}, expected the envelope ${e.envelope}`);
            }
            sameBytes("envelope", got.ok, new Uint8Array(readFileSync(e.envelopePath)));
          } else if (got.fail !== e.expect) {
            throw new Error(`${describeResult(got)}, expected ${e.expect}`);
          }
        });
      }
      if (able.length > 1) {
        await attempt("armor", names, `same result, ${list} ${e.name}`, () => {
          if (results.size !== able.length) {
            throw new Error("a binding gave no result");
          }
          sameResults(results);
        });
      }
    }
  }
}

// ---------------------------------------------------------------- checks 8 to 10

const readJson = (path) => JSON.parse(readFileSync(path, "utf8"));
const sha256 = (bytes) => new Uint8Array(createHash("sha256").update(bytes).digest());

/** Each named field of `got` equals the same field of `want`. */
function sameValues(got, want, keys) {
  for (const key of keys) {
    if (got[key] !== want[key]) {
      throw new Error(`${key}: got ${got[key]}, expected ${want[key]}`);
    }
  }
}

/**
 * A call that must be refused with the error `name`: resolves the note, or
 * throws when it is accepted, refused otherwise, or failed in the harness.
 */
async function refusedAs(name, call) {
  try {
    await call();
  } catch (e) {
    if (e?.harness || typeof e?.errorName !== "string") {
      throw new Error(`not a refusal: ${oneLine(e)}`);
    }
    if (e.errorName !== name) {
      throw new Error(`refused as ${e.errorName}, expected ${name}`);
    }
    return `refused: ${name}`;
  }
  throw new Error(`accepted, but must be refused as ${name}`);
}

const DERIVED = [
  "prk_r",
  "token",
  "token_text",
  "receipt_id",
  "receipt_id_text",
  "reply_seed_mlkem1024_p384",
  "reply_public_mlkem1024_p384",
  "reply_seed_xwing",
  "reply_public_xwing",
];

/**
 * Receipts (spec/sealing.md S17, S18): every derivation vector gives its
 * PRK_r, token, receipt id, text forms and both reply keys from its phrase
 * bytes, and every parse case its canonical phrase or InvalidPhrase.
 */
async function checkReceipts(adapters, v) {
  section(CHECKS.receipts);
  for (const a of ableFor(adapters, "receipts", ["receipts"], "receipt vectors")) {
    for (const d of v.receipt.derive) {
      await attempt("receipts", [a.name], `derive receipt/${d.name}`, async () => {
        const want = readJson(d.path);
        const keys = a.receipts.derived ?? DERIVED;
        sameValues(await a.receipts.derive(want.phrase_hex), want, keys);
        const secret = DERIVED.filter((k) => !keys.includes(k));
        return secret.length === 0 ? "" : `not exposed by this binding: ${secret.join(", ")}`;
      });
    }
    if (v.receipt.parse !== undefined) {
      for (const c of readJson(v.receipt.parse.path).cases) {
        await attempt("receipts", [a.name], `parse ${c.name}`, async () => {
          if (c.canonical === undefined) {
            return refusedAs(c.expect, () => a.receipts.parse(c.input));
          }
          sameValues(await a.receipts.parse(c.input), { canonical: toHex(utf8(c.canonical)) }, [
            "canonical",
          ]);
        });
      }
    }
  }
}

/** The owner keys and phrase of a reply vector's sidecar. */
const replyKeys = (vector) => ({
  ed25519: vector.owner_ed25519_public,
  mlDsa87: vector.owner_ml_dsa_87_public,
  phraseHex: toHex(utf8(vector.phrase)),
});

/**
 * Replies (spec/sealing.md S18, S19; spec/carriers/http.md H32): per
 * suite, the reply-to-sign bytes rebuilt here equal the vector's, the
 * signed reply verifies with the owner keys over them, the reply opens
 * with the phrase alone to its text, and both receipt-state bodies decode
 * and encode again to the same bytes. Every invalid vector is refused with
 * the error its index names.
 */
async function checkReplies(adapters, v) {
  section(CHECKS.replies);
  for (const a of ableFor(adapters, "replies", ["replies"], "reply vectors")) {
    for (const r of v.reply.valid) {
      const sidecar = readJson(r.paths.vector);
      const keys = replyKeys(sidecar);
      await attempt("replies", [a.name], `verify reply/${r.name}/signed-reply.cbor`, async () => {
        const reply = new Uint8Array(readFileSync(r.paths.reply));
        const toSign = encode(["nightside reply", hex(sidecar.receipt_id), sha256(reply)]);
        sameBytes("reply-to-sign", toSign, new Uint8Array(readFileSync(r.paths.reply_to_sign)));
        const got = await a.replies.verify(
          r.paths.signed_reply,
          sidecar.receipt_id,
          keys.ed25519,
          keys.mlDsa87,
        );
        sameValues(got, { verified: "true", envelope_sha256: sidecar.reply_sha256 }, [
          "verified",
          "envelope_sha256",
        ]);
      });
      await attempt("replies", [a.name], `open reply/${r.name}/reply.cbor`, async () => {
        const got = await a.replies.open(r.paths.reply, keys.phraseHex);
        sameValues(
          got,
          {
            suite: sidecar.suite,
            profile: "tip",
            type: "reply/v1",
            parts: "1",
            part1: toHex(utf8(sidecar.reply_text)),
          },
          ["suite", "profile", "type", "parts", "part1"],
        );
      });
      for (const [file, status, reply] of [
        ["receipt_state_held", "held", "none"],
        ["receipt_state_acknowledged", "acknowledged", toHex(readFileSync(r.paths.signed_reply))],
      ]) {
        await attempt("replies", [a.name], `receipt-state ${r.name} ${status}`, async () => {
          const got = await a.replies.receiptState(r.paths[file]);
          sameValues(got, { status, reencoded_same: "true", reply }, [
            "status",
            "reencoded_same",
            "reply",
          ]);
        });
      }
    }
    for (const bad of v.reply.invalid) {
      const suite = v.reply.valid.find((r) => bad.name.startsWith(`${r.name}-`));
      await attempt("replies", [a.name], `invalid ${bad.name}: ${bad.expect}`, async () => {
        if (suite === undefined) {
          throw new Error("no valid reply vector of its suite");
        }
        const keys = replyKeys(readJson(suite.paths.vector));
        if (bad.check === "verify") {
          return refusedAs(bad.expect, () =>
            a.replies.verify(bad.path, bad.receipt_id, keys.ed25519, keys.mlDsa87),
          );
        }
        return refusedAs(bad.expect, () => a.replies.open(bad.path, keys.phraseHex));
      });
    }
  }
}

/**
 * Discovery (spec/discovery.md D1 to D6): every address case, record case
 * and DNS response gives its result, and the query for the vectors' name
 * is the query file byte for byte.
 */
async function checkDiscovery(adapters, v) {
  section(CHECKS.discovery);
  const d = v.discovery;
  const or = (x) => (x === null || x === undefined ? "-" : String(x));
  for (const a of ableFor(adapters, "discovery", ["discovery"], "discovery vectors")) {
    if (d.addresses !== undefined) {
      for (const c of readJson(d.addresses.path).cases) {
        await attempt("discovery", [a.name], `address ${c.name}`, async () => {
          if (c.expect === "error") {
            return refusedAs(c.error, () => a.discovery.address(c.input));
          }
          const got = await a.discovery.address(c.input);
          const want = { kind: c.expect, ...c };
          if (c.expect === "drop-url") {
            sameValues(got, { kind: "drop-url", url: c.input }, ["kind", "url"]);
          } else if (c.expect === "key") {
            sameValues(got, want, ["kind", "canonical", "fingerprint", "host", "descriptor_url"]);
          } else {
            sameValues(got, want, ["kind", "canonical", "record_name"]);
          }
        });
      }
    }
    if (d.records !== undefined) {
      for (const c of readJson(d.records.path).cases) {
        await attempt("discovery", [a.name], `records ${c.name}`, async () => {
          if (c.expect === "error") {
            return refusedAs(c.error, () => a.discovery.records(c.records));
          }
          const got = await a.discovery.records(c.records);
          sameValues(got, { k: c.k, d_origin: or(c.d_origin), o_origin: or(c.o_origin) }, [
            "k",
            "d_origin",
            "o_origin",
          ]);
        });
      }
    }
    if (d.query !== undefined) {
      await attempt("discovery", [a.name], `query ${d.query.name}`, async () => {
        const got = await a.discovery.query(d.query.name);
        sameBytes("query", hex(got.query), new Uint8Array(readFileSync(d.query.path)));
      });
    }
    for (const c of d.responses) {
      await attempt("discovery", [a.name], `response ${c.name}`, async () => {
        const name = d.query?.name;
        if (name === undefined) {
          throw new Error("discovery/index.json gives no query name");
        }
        if (c.expect === "error") {
          return refusedAs(c.error, () => a.discovery.response(c.path, name));
        }
        const got = await a.discovery.response(c.path, name);
        const records =
          c.records_hex.length === 0 ? "-" : c.records_hex.map((r) => r.join(",")).join(";");
        sameValues(got, { records, authenticated: String(c.authenticated), ttl: or(c.ttl) }, [
          "records",
          "authenticated",
          "ttl",
        ]);
      });
    }
  }
}

// ---------------------------------------------------------------- check 6

/** Header fields of the HTTP shell, which differ between servers and are not compared. */
const TRANSPORT = new Set(["date", "content-length", "connection", "keep-alive", "transfer-encoding"]);

/**
 * One request over loopback with exact header fields. Resolves the status,
 * the header fields in order and as written (without the TRANSPORT ones),
 * and the body.
 */
function exchange(port, method, path, headers, body) {
  return new Promise((done, fail) => {
    const fields = { ...headers };
    if (body !== null) {
      fields["Content-Length"] = body.length;
    }
    const req = request(
      { host: "127.0.0.1", port, method, path, headers: fields, agent: false },
      (res) => {
        const chunks = [];
        res.on("data", (c) => chunks.push(c));
        res.on("end", () => {
          const raw = [];
          for (let i = 0; i < res.rawHeaders.length; i += 2) {
            if (!TRANSPORT.has(res.rawHeaders[i].toLowerCase())) {
              raw.push([res.rawHeaders[i], res.rawHeaders[i + 1]]);
            }
          }
          done({ status: res.statusCode, headers: raw, body: new Uint8Array(Buffer.concat(chunks)) });
        });
        res.on("error", fail);
      },
    );
    req.on("error", fail);
    req.end(body ?? undefined);
  });
}

/** spec/armor.md, A2, of any bytes, with the line ending `eol`. */
function armorText(bytes, eol) {
  const lines = Buffer.from(bytes).toString("base64").match(/.{1,64}/g) ?? [];
  return utf8(
    `-----BEGIN NIGHTSIDE MESSAGE-----${eol}${lines.map((l) => l + eol).join("")}-----END NIGHTSIDE MESSAGE-----${eol}`,
  );
}

const BOUNDARY = "nightsideexample7d3f";
const FORM_TYPE = `multipart/form-data; boundary=${BOUNDARY}`;

/** One form part around `content`, as test-vectors/README.md, "No-script paths", frames it. */
function onePart(head, content) {
  return new Uint8Array(
    Buffer.concat([
      Buffer.from(`--${BOUNDARY}\r\n${head}\r\n\r\n`),
      Buffer.from(content),
      Buffer.from(`\r\n--${BOUNDARY}--\r\n`),
    ]),
  );
}

/** The body of a vector built by the form rule (test-vectors/README.md). */
function formBody(form, envelope) {
  if (form === "paste") {
    return onePart('Content-Disposition: form-data; name="armor"', armorText(envelope, "\r\n"));
  }
  if (form === "file-binary") {
    return onePart(
      'Content-Disposition: form-data; name="file"; filename="message.nightside"\r\nContent-Type: application/octet-stream',
      envelope,
    );
  }
  return onePart(
    'Content-Disposition: form-data; name="file"; filename="message.txt"\r\nContent-Type: text/plain',
    armorText(envelope, "\n"),
  );
}

const sameFields = (what, got, want) => {
  const show = (h) => h.map(([n, v]) => `${n}: ${v}`).join(" | ");
  if (show(got) !== show(want)) {
    throw new Error(`${what}: got [${show(got)}], expected [${show(want)}]`);
  }
};

/**
 * Check 6. Every noscript_requests vector against every drop over loopback
 * HTTP, with the exact status, body and page header fields; the drops must
 * give each other byte-identical answers; then an envelope sealed by each
 * binding, pasted (its own armor) and uploaded (binary and armored) to each
 * drop, is listed, fetched, opened and acknowledged by each owner client.
 */
async function checkNoScript(adapters, v, maker) {
  section(CHECKS.noscript);
  const drops = ableFor(adapters, "noscript", ["startDrop"], "no-script vectors and the drop of the cross cases");
  const answers = new Map();
  for (const a of drops) {
    const mine = new Map();
    answers.set(a.name, mine);
    const groups = new Map();
    for (const r of v.noscript.requests) {
      const label = `no-script ${r.name}`;
      if (r.via !== null && typeof a.dropVia === "string") {
        notApplicable("noscript", [a.name], label, { adapter: a, member: "dropVia" });
      } else if (!r.room && typeof a.dropNoRoom === "string") {
        notApplicable("noscript", [a.name], label, { adapter: a, member: "dropNoRoom" });
      } else {
        const key = `${r.descriptorPath} ${r.room} ${r.no_script}`;
        groups.set(key, [...(groups.get(key) ?? []), r]);
      }
    }
    for (const list of groups.values()) {
      const first = list[0];
      let server;
      try {
        server = await a.startDrop(first.descriptorPath, {
          room: first.room,
          dir: makeTemp("noscript"),
          noScript: first.no_script,
        });
      } catch (e) {
        for (const r of list) {
          record("noscript", [a.name], `no-script ${r.name}`, "fail", `drop: ${oneLine(e)}`);
        }
        continue;
      }
      try {
        for (const r of list) {
          await attempt("noscript", [a.name], `no-script ${r.name}`, async () => {
            const headers = {
              Host: r.via === null ? `127.0.0.1:${server.port}` : new URL(r.via).host,
            };
            if (r.content_type !== null) {
              headers["Content-Type"] = r.content_type;
            }
            const body =
              r.bodyPath === undefined
                ? null
                : r.form === null
                  ? new Uint8Array(readFileSync(r.bodyPath))
                  : formBody(r.form, new Uint8Array(readFileSync(r.bodyPath)));
            const want =
              r.expectedPath === undefined ? new Uint8Array(0) : new Uint8Array(readFileSync(r.expectedPath));
            const times = r.method === "POST" ? (r.status === 413 ? POSTS : 2) : 1;
            for (let n = 1; n <= times; n++) {
              const at = `request ${n} of ${times}`;
              let got;
              try {
                got = await exchange(server.port, r.method, r.target, headers, body);
              } catch (e) {
                throw new Error(`${at}: no answer read (${oneLine(e)})`);
              }
              if (got.status !== r.status) {
                throw new Error(`${at}: status ${got.status}, expected ${r.status}`);
              }
              sameBytes(`${at}: body`, got.body, want);
              const allow = got.headers.find(([name]) => name.toLowerCase() === "allow")?.[1] ?? null;
              if (allow !== r.allow) {
                throw new Error(`${at}: Allow ${allow}, expected ${r.allow}`);
              }
              if (r.answer === "page" || (r.method === "HEAD" && r.status === 200)) {
                const fields = [...v.noscript.headers];
                if (r.status === 429 || r.status === 503) {
                  fields.push(["Retry-After", "3600"]);
                }
                sameFields(`${at}: header fields`, got.headers, fields);
              }
              mine.set(r.name, got);
            }
          });
        }
      } finally {
        await server.stop();
      }
    }
  }
  if (drops.length > 1) {
    const names = drops.map((a) => a.name);
    for (const r of v.noscript.requests) {
      const got = names.map((n) => answers.get(n).get(r.name));
      if (got.some((g) => g === undefined)) {
        continue;
      }
      await attempt("noscript", names, `same answer, no-script ${r.name}`, () => {
        const [a, ...rest] = got;
        for (const b of rest) {
          if (a.status !== b.status) {
            throw new Error(`status ${a.status} and ${b.status}`);
          }
          sameFields("header fields", b.headers, a.headers);
          sameBytes("body", b.body, a.body);
        }
      });
    }
  }

  // Sealed by each binding, handed over by paste and by file, read by each owner.
  const message = MESSAGES[1];
  const sent = new Uint8Array(
    readFileSync(v.noscript.pages.find((p) => p.name === "sent")?.path ?? ""),
  );
  const sealers = ableFor(adapters, "noscript", ["seal", "armor"], "sealed and handed to every drop by paste and by file");
  const owners = ableFor(adapters, "noscript", ["client"], "owner client of what was pasted or uploaded");
  for (const host of drops) {
    let started;
    try {
      started = await dropBehindRelay(host, maker, { dir: makeTemp("noscript-cross"), noScript: true });
    } catch (e) {
      record("noscript", [host.name], "drop starts with --no-script", "fail", oneLine(e));
      continue;
    }
    const { owner, address, port } = started;
    try {
      for (const sealer of sealers) {
        let envelope;
        let block;
        try {
          envelope = await sealer.seal(owner, message, "xwing");
          block = await sealer.armor.encode(envelope);
        } catch (e) {
          record("noscript", [sealer.name, host.name], "seal and armor", "fail", oneLine(e));
          continue;
        }
        const crlf = utf8(Buffer.from(block).toString("utf8").replaceAll("\n", "\r\n"));
        const ways = [
          ["paste", "/v1/paste", onePart('Content-Disposition: form-data; name="armor"', crlf)],
          [
            "binary file",
            "/v1/file",
            onePart(
              'Content-Disposition: form-data; name="file"; filename="message.nightside"\r\nContent-Type: application/octet-stream',
              envelope,
            ),
          ],
          [
            "armored file",
            "/v1/file",
            onePart('Content-Disposition: form-data; name="file"; filename="message.txt"', block),
          ],
        ];
        for (const client of owners) {
          for (const [way, path, body] of ways) {
            const who = [sealer.name, host.name, client.name];
            await attempt(
              "noscript",
              who,
              `sealed by ${sealer.name}, ${way} to ${host.name}, read by ${client.name}`,
              async () => {
                const got = await exchange(
                  port,
                  "POST",
                  path,
                  { Host: `127.0.0.1:${port}`, "Content-Type": FORM_TYPE },
                  body,
                );
                if (got.status !== 200) {
                  throw new Error(`status ${got.status}`);
                }
                sameBytes("success page", got.body, sent);
                const session = await client.client.session(owner, address);
                if (typeof session.descriptor === "function") {
                  await session.descriptor();
                }
                const ids = await session.list();
                if (ids.length !== 1) {
                  throw new Error(`inbox lists ${ids.length} messages, expected 1`);
                }
                checkOpened(await session.fetchOpen(ids[0]), expectedFromMessage(message));
                await session.ack(ids[0]);
                const left = await session.list();
                if (left.length !== 0) {
                  throw new Error(`${left.length} still listed after ack`);
                }
              },
            );
          }
        }
      }
    } finally {
      await started.close();
    }
  }
}

// ---------------------------------------------------------------- check 7

/**
 * Runs one upload scenario against a drop binding over loopback HTTP, in a
 * fresh store. The drop runs with its test clock at each step's `now`, and
 * is started again (same store) whenever the time moves; a sweep step is a
 * start at that time, since both drops sweep when they start, followed by
 * a count of the chunk files left. Resolves every answer, for comparison
 * across drops.
 */
async function runUpload(a, s, root, dir = makeTemp("uploads")) {
  const message = loadMessage(root, s.message);
  // A receipt scenario (check 11) has the form of an upload scenario, with
  // `receipts` and `no_script` in place of the upload options.
  const options = {
    dir,
    room: (s.quota ?? null) === null,
    uploads: s.uploads ?? true,
    ...(s.no_script === true ? { noScript: true } : {}),
    ...(s.receipts === false ? { receipts: false } : {}),
    ...((s.max_open_uploads ?? null) === null ? {} : { maxOpenUploads: s.max_open_uploads }),
  };
  if ((s.quota ?? null) !== null && s.quota !== 0) {
    throw new Error(`a quota of ${s.quota} has no drop option here`);
  }
  let server;
  let clock;
  const answers = [];
  const startAt = async (now) => {
    await server?.stop();
    server = undefined;
    server = await a.startDrop(s.descriptorPath, { ...options, clock: now });
    clock = now;
  };
  try {
    for (const [i, step] of s.steps.entries()) {
      const at = `step ${i}`;
      if (step.sweep) {
        await startAt(step.now);
        const left = a.chunkFiles(dir);
        if (left !== step.chunks_left) {
          throw new Error(`${at}: ${left} chunk files after the sweep, expected ${step.chunks_left}`);
        }
        answers.push({ sweep: left });
        continue;
      }
      if (server === undefined || clock !== step.now) {
        await startAt(step.now);
      }
      const headers = { Host: `127.0.0.1:${server.port}` };
      for (const [field, value] of [
        ["Content-Type", step.content_type],
        ["Authorization", step.authorization],
        ["Range", step.range],
      ]) {
        if (value !== null) {
          headers[field] = value;
        }
      }
      let body = bodyOf(step.body, message);
      if (body === null && (step.method === "POST" || step.method === "PUT")) {
        body = new Uint8Array(0);
      }
      // A refused body is sent five times, as in check 1; a signed request
      // only once, since the replay cache refuses it after.
      const times = step.status === 413 && step.authorization === null ? POSTS : 1;
      for (let n = 1; n <= times; n++) {
        let got;
        try {
          got = await exchange(server.port, step.method, step.target, headers, body);
        } catch (e) {
          throw new Error(`${at}: no answer read (${oneLine(e)})`);
        }
        if (got.status !== step.status) {
          throw new Error(`${at} (${step.method} ${step.target.slice(0, 60)}): status ${got.status}, expected ${step.status}`);
        }
        sameBytes(`${at}: body`, got.body, bodyOf(step.response, message) ?? new Uint8Array(0));
        const field = (name) =>
          got.headers.find(([f]) => f.toLowerCase() === name)?.[1] ?? null;
        if (field("allow") !== step.allow) {
          throw new Error(`${at}: Allow ${field("allow")}, expected ${step.allow}`);
        }
        if (step.methods !== null && field("access-control-allow-methods") !== step.methods) {
          throw new Error(`${at}: Access-Control-Allow-Methods ${field("access-control-allow-methods")}`);
        }
        if (n === 1) {
          answers.push(got);
        }
      }
    }
  } finally {
    await server?.stop();
  }
  return answers;
}

/**
 * The state bitmap of the one part of an `upload-state` body
 * (`{1: [h'..'], 2: expires}`), as a number.
 */
function firstBitmap(body) {
  return decode(body).get(1)[0][0];
}

/**
 * Check 7. Every upload scenario against every drop, with the exact status,
 * body and the Allow and Access-Control-Allow-Methods fields; the drops must
 * give each other byte-identical answers, header fields included. The same
 * message posted whole and uploaded must read the same (decision 58). Then
 * an upload of xwing-three-chunk-part interrupted at every chunk boundary,
 * the drop stopped and started again, resumed through a fresh open, must
 * complete to the same stored bytes.
 */
async function checkUploads(adapters, v, root) {
  section(CHECKS.uploads);
  const drops = ableFor(adapters, "uploads", ["startDrop", "chunkFiles"], "upload scenarios");
  const answers = new Map();
  for (const a of drops) {
    const mine = new Map();
    answers.set(a.name, mine);
    for (const s of v.uploads) {
      await attempt("uploads", [a.name], `upload ${s.name}`, async () => {
        mine.set(s.name, await runUpload(a, s, root));
      });
    }
    // The same message both ways: every read answer is the same.
    await attempt("uploads", [a.name], "same message posted whole and uploaded", () => {
      const reads = (name) =>
        (mine.get(name) ?? []).filter((g, i) => v.uploads.find((s) => s.name === name)?.steps[i]?.method === "GET");
      const compact = reads("same-message-compact");
      const upload = reads("same-message-upload");
      if (compact.length === 0 || compact.length !== upload.length) {
        throw new Error(`reads: ${compact.length} posted whole, ${upload.length} uploaded`);
      }
      compact.forEach((c, i) => {
        if (c.status !== upload[i].status) {
          throw new Error(`read ${i}: status ${c.status} and ${upload[i].status}`);
        }
        sameBytes(`read ${i}`, upload[i].body, c.body);
      });
      return `${compact.length} reads`;
    });
  }
  if (drops.length > 1) {
    const names = drops.map((a) => a.name);
    for (const s of v.uploads) {
      const got = names.map((n) => answers.get(n).get(s.name));
      if (got.some((g) => g === undefined)) {
        continue;
      }
      await attempt("uploads", names, `same answers, upload ${s.name}`, () => {
        const [first, ...rest] = got;
        for (const other of rest) {
          if (first.length !== other.length) {
            throw new Error(`${first.length} and ${other.length} answers`);
          }
          first.forEach((a, i) => {
            if (a.sweep !== undefined || other[i].sweep !== undefined) {
              if (a.sweep !== other[i].sweep) {
                throw new Error(`step ${i}: ${a.sweep} and ${other[i].sweep} chunk files`);
              }
              return;
            }
            if (a.status !== other[i].status) {
              throw new Error(`step ${i}: status ${a.status} and ${other[i].status}`);
            }
            sameFields(`step ${i}: header fields`, other[i].headers, a.headers);
            sameBytes(`step ${i}: body`, other[i].body, a.body);
          });
        }
      });
    }
  }

  // Interrupted at every chunk boundary and resumed through a fresh open.
  const upload = v.uploads.find((s) => s.name === "same-message-upload");
  if (upload === undefined) {
    return;
  }
  const message = loadMessage(root, upload.message);
  const [openStep, ...rest] = upload.steps;
  const puts = rest.filter((s) => s.method === "PUT");
  const commitStep = rest.find((s) => s.target.endsWith("/commit"));
  const reads = rest.filter((s) => s.method === "GET");
  const send = (port, step) =>
    exchange(
      port,
      step.method,
      step.target,
      {
        Host: `127.0.0.1:${port}`,
        ...(step.content_type === null ? {} : { "Content-Type": step.content_type }),
        ...(step.authorization === null ? {} : { Authorization: step.authorization }),
      },
      bodyOf(step.body, message) ?? (step.method === "GET" ? null : new Uint8Array(0)),
    );
  for (const a of drops) {
    for (let k = 0; k <= puts.length; k++) {
      await attempt("uploads", [a.name], `interrupted after ${k} of ${puts.length} chunks, resumed`, async () => {
        const dir = makeTemp("resume");
        const start = () =>
          a.startDrop(upload.descriptorPath, { dir, clock: openStep.now });
        let server = await start();
        try {
          if ((await send(server.port, openStep)).status !== 200) {
            throw new Error("the first open failed");
          }
          for (const put of puts.slice(0, k)) {
            if ((await send(server.port, put)).status !== 204) {
              throw new Error("a chunk before the interruption failed");
            }
          }
          await server.stop();
          server = await start();
          const resumed = await send(server.port, openStep);
          const bits = firstBitmap(resumed.body);
          const want = (0xff00 >> k) & 0xe0;
          if (resumed.status !== 200 || bits !== want) {
            throw new Error(`fresh open: status ${resumed.status}, bitmap ${bits}, expected ${want}`);
          }
          for (const [i, put] of puts.entries()) {
            if ((bits & (0x80 >> i)) === 0 && (await send(server.port, put)).status !== 204) {
              throw new Error(`missing chunk ${i} was refused`);
            }
          }
          const committed = await send(server.port, commitStep);
          if (committed.status !== 204) {
            throw new Error(`commit: status ${committed.status}`);
          }
          for (const read of reads) {
            const got = await send(server.port, read);
            if (got.status !== read.status) {
              throw new Error(`${read.target}: status ${got.status}`);
            }
            sameBytes(read.target, got.body, bodyOf(read.response, message));
          }
        } finally {
          await server.stop();
        }
      });
    }
  }
}

/**
 * Check 6, the form bundle (spec/carriers/http.md H21, decision 78): each
 * drop, given the four files of the built @starside-io/nightside-form and a
 * fresh owner whose descriptor pins the script, serves the script, its
 * module and the two modules it loads on demand. Each file is fetched at
 * the URL the script resolves for it (the file name, next to the script, as
 * packages/form/scripts/build-script.mjs pins it) and must have the
 * SHA-256 of packages/form/dist/nightside-form.json; the script must carry
 * the SHA-256 of both on-demand modules. Then both drops must answer the
 * four paths with byte-identical statuses, header fields and bodies.
 */
async function checkFormBundle(adapters, maker) {
  const dist = join(root, "packages/form/dist");
  // A binding without startDrop has its not applicable case in checkNoScript.
  const drops = adapters.filter((a) => typeof a.startDrop === "function");
  let pins;
  try {
    pins = readJson(join(dist, "nightside-form.json"));
  } catch {
    for (const a of drops) {
      record("noscript", [a.name], "form bundle with its on-demand modules", "fail", "packages/form is not built (pnpm build)");
    }
    return;
  }
  const files = [
    [pins.script, pins.sha256],
    [pins.wasm, pins.wasmSha256],
    [pins.replyWasm, pins.replyWasmSha256],
    [pins.discoveryWasm, pins.discoveryWasmSha256],
  ];
  const bundle = {
    script: join(dist, pins.script),
    wasm: join(dist, pins.wasm),
    replyWasm: join(dist, pins.replyWasm),
    discoveryWasm: join(dist, pins.discoveryWasm),
  };
  const answers = new Map();
  for (const a of drops) {
    await attempt("noscript", [a.name], "form bundle with its on-demand modules (decision 78)", async () => {
      const started = await dropBehindRelay(a, maker, {
        form: pins.sha256,
        dir: makeTemp("bundle"),
        formBundle: bundle,
      });
      const { address, port } = started;
      const server = { stop: started.close };
      const mine = [];
      try {
        const scriptUrl = new URL(`${address}/${pins.script}`);
        for (const [name, sha] of files) {
          const path = new URL(name, scriptUrl).pathname;
          const got = await exchange(port, "GET", path, { Host: `127.0.0.1:${port}` }, null);
          if (got.status !== 200) {
            throw new Error(`${path}: status ${got.status}`);
          }
          if (toHex(sha256(got.body)) !== sha) {
            throw new Error(`${path}: SHA-256 is not the one in nightside-form.json`);
          }
          mine.push(got);
        }
        const script = Buffer.from(mine[0].body).toString("latin1");
        for (const sha of [pins.replyWasmSha256, pins.discoveryWasmSha256]) {
          if (!script.includes(sha)) {
            throw new Error(`the served script does not pin ${sha}`);
          }
        }
      } finally {
        await server.stop();
      }
      answers.set(a.name, mine);
      return `${files.length} files, each at its SHA-256`;
    });
  }
  const names = drops.map((a) => a.name).filter((n) => answers.has(n));
  if (names.length > 1) {
    await attempt("noscript", names, "same answers, form bundle with its on-demand modules", () => {
      const [first, ...rest] = names.map((n) => answers.get(n));
      for (const other of rest) {
        first.forEach((g, i) => {
          if (g.status !== other[i].status) {
            throw new Error(`${files[i][0]}: status ${g.status} and ${other[i].status}`);
          }
          sameFields(`${files[i][0]}: header fields`, other[i].headers, g.headers);
          sameBytes(`${files[i][0]}: body`, other[i].body, g.body);
        });
      }
    });
  }
}

// ---------------------------------------------------------------- check 11

/** Where the CBOR item that starts at `at` in `bytes` ends. */
function itemEnd(bytes, at) {
  const ib = bytes[at];
  const major = ib >> 5;
  const info = ib & 31;
  let n = info;
  let o = at + 1;
  if (info >= 24) {
    const size = 1 << (info - 24);
    n = 0;
    for (let i = 0; i < size; i++) {
      n = n * 256 + bytes[o + i];
    }
    o += size;
  }
  if (major === 2 || major === 3) {
    return o + n;
  }
  if (major === 4 || major === 5) {
    for (let i = 0; i < (major === 5 ? 2 * n : n); i++) {
      o = itemEnd(bytes, o);
    }
  }
  return o;
}

const holds = (hay, needle) => needle.length > 0 && Buffer.from(hay).includes(Buffer.from(needle));

/**
 * The store of a drop after the `reply-after-ack` scenario: a contact
 * message, acknowledged (and so deleted), then answered. It must hold its
 * receipt, acknowledged and reply entries under the receipt id, and nothing
 * that ties them to the message (H34): no envelope id, in bytes or hex, no
 * header, no message, index or upload entry.
 */
function checkReceiptStore(entries, s) {
  const contact = hex(s.steps[0].body.hex);
  const header = contact.subarray(1, itemEnd(contact, 1));
  const id = createHash("sha256").update(header).digest();
  const receipt = Buffer.from(s.receipt_id, "hex");
  const reply = hex(s.steps[2].body.hex);
  const count = {};
  for (const { key, value } of entries) {
    const prefix = Buffer.from(key.subarray(0, 2)).toString("latin1");
    count[prefix] = (count[prefix] ?? 0) + 1;
    for (const needle of [id, utf8(id.toString("hex")), header]) {
      if (holds(key, needle) || holds(value, needle)) {
        throw new Error(`an entry under ${prefix} holds the message's envelope id or header`);
      }
    }
    if (["t/", "a/", "p/"].includes(prefix)) {
      if (!receipt.equals(Buffer.from(key.subarray(2)))) {
        throw new Error(`a ${prefix} entry is not under the receipt id`);
      }
      const want = { "t/": 8, "a/": 0, "p/": reply.length }[prefix];
      if (value.length !== want || (prefix === "p/" && !Buffer.from(value).equals(Buffer.from(reply)))) {
        throw new Error(`the ${prefix} entry holds ${value.length} bytes`);
      }
    }
  }
  for (const [prefix, want] of [["t/", 1], ["a/", 1], ["p/", 1], ["m/", 0], ["i/", 0], ["u/", 0], ["c/", 0]]) {
    if ((count[prefix] ?? 0) !== want) {
      throw new Error(`${count[prefix] ?? 0} entries under ${prefix}, expected ${want}`);
    }
  }
  return `${entries.length} entries, ${Object.keys(count).sort().join(" ")}`;
}

/**
 * Check 11. Receipts and replies on the drops (spec/carriers/http.md H32 to
 * H34): every receipt scenario against every drop, with the exact status,
 * body and fields as in check 7, and byte-identical answers across drops;
 * the store after an ack (H34); a message without a receipt files nothing;
 * then a round trip for each drop and owner client: a tip sealed with a
 * receipt is sent, its receipt read (held), the owner lists, fetches, opens
 * and acknowledges it, the receipt reads acknowledged, the owner's signed
 * reply is posted, and the sender reads, verifies and opens it.
 */
async function checkDropReceipts(adapters, v, root, maker) {
  section(CHECKS.dropReceipts);
  const drops = ableFor(adapters, "dropReceipts", ["startDrop", "storeEntries"], "receipt scenarios on the drop");
  const answers = new Map();
  for (const a of drops) {
    const mine = new Map();
    answers.set(a.name, mine);
    for (const s of v.dropReceipts) {
      await attempt("dropReceipts", [a.name], `receipt ${s.name}`, async () => {
        mine.set(s.name, await runUpload(a, s, root));
      });
    }
    const after = v.dropReceipts.find((s) => s.name === "reply-after-ack");
    if (after !== undefined) {
      await attempt("dropReceipts", [a.name], "store after an ack ties no receipt to the message (H34)", async () => {
        const dir = makeTemp("receipt-store");
        await runUpload(a, after, root, dir);
        return checkReceiptStore(a.storeEntries(dir), after);
      });
    }
    await attempt("dropReceipts", [a.name], "a message without a receipt files nothing", async () => {
      const dir = makeTemp("no-receipt");
      const server = await a.startDrop(join(root, "http/descriptors/drop.cbor"), { dir });
      try {
        const got = await exchange(
          server.port,
          "POST",
          "/v1/messages",
          { Host: `127.0.0.1:${server.port}`, "Content-Type": "application/cbor" },
          new Uint8Array(readFileSync(join(root, "sealed/xwing-one-recipient.cbor"))),
        );
        if (got.status !== 204) {
          throw new Error(`status ${got.status}`);
        }
      } finally {
        await server.stop();
      }
      const prefixes = a.storeEntries(dir).map((e) => Buffer.from(e.key.subarray(0, 2)).toString("latin1"));
      if (prefixes.some((p) => ["t/", "a/", "p/"].includes(p))) {
        throw new Error("a receipt entry was filed");
      }
      return prefixes.sort().join(" ");
    });
  }
  if (drops.length > 1) {
    const names = drops.map((a) => a.name);
    for (const s of v.dropReceipts) {
      const got = names.map((n) => answers.get(n).get(s.name));
      if (got.some((g) => g === undefined)) {
        continue;
      }
      await attempt("dropReceipts", names, `same answers, receipt ${s.name}`, () => {
        const [first, ...rest] = got;
        for (const other of rest) {
          if (first.length !== other.length) {
            throw new Error(`${first.length} and ${other.length} answers`);
          }
          first.forEach((a, i) => {
            if (a.status !== other[i].status) {
              throw new Error(`step ${i}: status ${a.status} and ${other[i].status}`);
            }
            sameFields(`step ${i}: header fields`, other[i].headers, a.headers);
            sameBytes(`step ${i}: body`, other[i].body, a.body);
          });
        }
      });
    }
  }

  // The round trip.
  const tools = ableFor(
    adapters,
    "dropReceipts",
    ["receipts", "receipts.seal", "receipts.reply", "replies"],
    "seal with a receipt, reply and open the reply",
  );
  const clients = ableFor(adapters, "dropReceipts", ["client"], "owner client of the round trip");
  if (maker === undefined) {
    return;
  }
  const phraseHex = Buffer.from(readJson(join(root, "reply/xwing/vector.json")).phrase).toString("hex");
  for (const tool of tools) {
    for (const host of drops) {
      for (const client of clients) {
        const who = [tool.name, client.name, host.name];
        await attempt("dropReceipts", who, "round trip: receipt held, acknowledged, replied, opened", async () => {
          const started = await dropBehindRelay(host, maker, { dir: makeTemp("round") });
          const { owner, address, port } = started;
          const server = { stop: started.close };
          const headers = { Host: `127.0.0.1:${port}` };
          try {
            const text = "Meet at the north gate at nine. Write back.";
            const sealed = await tool.receipts.seal(
              owner.descriptorPath,
              phraseHex,
              text,
              randomBytes(32).toString("hex"),
            );
            const ask = async (want) => {
              const got = await exchange(port, "GET", `/v1/receipts/${sealed.token_text}`, headers, null);
              if (got.status !== 200) {
                throw new Error(`receipt: status ${got.status}`);
              }
              const state = decode(got.body);
              if (state.get(1) !== want) {
                throw new Error(`receipt status ${state.get(1)}, expected ${want}`);
              }
              return got.body;
            };
            const sent = await exchange(
              port,
              "POST",
              "/v1/messages",
              { ...headers, "Content-Type": "application/cbor" },
              sealed.envelope,
            );
            if (sent.status !== 204) {
              throw new Error(`send: status ${sent.status}`);
            }
            await ask(1);
            const session = await client.client.session(owner, address);
            await session.descriptor?.();
            const id = sealed.envelope_id_text;
            if (!(await session.list()).includes(id)) {
              throw new Error("the owner does not list the message");
            }
            const opened = await session.fetchOpen(id);
            sameBytes("opened text", opened.parts[0].bytes, utf8(text));
            await session.ack(id);
            await ask(2);
            const key = owner.keys.find((k) => k.suite === sealed.suite);
            const answer = "Received. Thank you.";
            const reply = await tool.receipts.reply(
              sealed.envelope,
              key,
              owner.signing,
              answer,
              randomBytes(32).toString("hex"),
              address,
              Math.floor(Date.now() / 1000),
              owner.descriptor,
            );
            const posted = await exchange(
              port,
              "POST",
              `/v1/replies/${reply.receipt_id_text}`,
              { ...headers, "Content-Type": "application/cbor", Authorization: reply.authorization },
              reply.body,
            );
            if (posted.status !== 204) {
              throw new Error(`reply: status ${posted.status}`);
            }
            const state = await ask(2);
            sameBytes("receipt-state", state, new Uint8Array([0xa2, 0x01, 0x02, 0x02, ...reply.body]));
            const dir = makeTemp("round-reply");
            const objectPath = join(dir, "reply.cbor");
            const envelopePath = join(dir, "envelope.nightside");
            writeFileSync(objectPath, reply.body);
            writeFileSync(envelopePath, reply.body.subarray(1, itemEnd(reply.body, 1)));
            const ownerKey = decode(owner.descriptor).get(2);
            const verified = await tool.replies.verify(
              objectPath,
              sealed.receipt_id,
              toHex(ownerKey.get(-19)),
              toHex(ownerKey.get(-50)),
            );
            if (verified.verified !== "true") {
              throw new Error("the reply does not verify");
            }
            // A binding that draws its own phrase returns it.
            const read = await tool.replies.open(envelopePath, sealed.phrase_hex ?? phraseHex);
            if (read.part1 !== toHex(utf8(answer)) || read.type !== "reply/v1") {
              throw new Error(`the reply opens to ${read.type} ${read.part1}`);
            }
          } finally {
            await server.stop();
          }
          return `sealed, replied and opened by ${tool.name === "rust" ? "receipt-tool" : tool.name}`;
        });
      }
    }
  }
}

// ---------------------------------------------------------------- summary

function summary(adapters) {
  section("Summary");
  const names = adapters.map((a) => a.name);
  const cell = (binding, check) => {
    const mine = results.filter((r) => r.check === check && r.bindings.includes(binding));
    const count = (s) => mine.filter((r) => r.status === s).length;
    const [pass, fail, na] = [count("pass"), count("fail"), count("na")];
    const parts = [];
    if (fail > 0) {
      parts.push(`FAILED ${fail}`);
    }
    if (pass > 0) {
      parts.push(`passed ${pass}`);
    }
    if (na > 0) {
      parts.push(`n/a ${na}`);
    }
    return parts.join(", ") || "none";
  };
  const rows = [["binding", ...Object.values(CHECKS)]];
  for (const n of names) {
    rows.push([n, ...Object.keys(CHECKS).map((c) => cell(n, c))]);
  }
  const widths = rows[0].map((_, i) => Math.max(...rows.map((r) => r[i].length)));
  const line = (r) => `  ${r.map((c, i) => c.padEnd(widths[i])).join(" | ")}\n`;
  process.stdout.write(line(rows[0]));
  process.stdout.write(`  ${widths.map((w) => "-".repeat(w)).join("-+-")}\n`);
  for (const r of rows.slice(1)) {
    process.stdout.write(line(r));
  }
  process.stdout.write(
    "\n  Counts are cases: a vector per key or per drop, a message per suite and pair, a step per pair.\n",
  );

  for (const check of PAIRS) {
    process.stdout.write(
      `\n  ${CHECKS[check]}, ${check === "cross" ? "sealer by opener" : "client by drop"}:\n`,
    );
    const header = ["", ...names];
    const matrix = [header];
    for (const a of names) {
      matrix.push([
        a,
        ...names.map((b) => {
          const mine = results.filter(
            (r) => r.check === check && r.bindings[0] === a && r.bindings[1] === b,
          );
          const failed = mine.filter((r) => r.status === "fail").length;
          const na = mine.filter((r) => r.status === "na").length;
          const passed = mine.length - failed - na;
          return [
            failed > 0 ? `FAILED ${failed}/${mine.length}` : `passed ${passed}`,
            ...(na > 0 ? [`n/a ${na}`] : []),
          ].join(", ");
        }),
      ]);
    }
    const w = header.map((_, i) => Math.max(...matrix.map((r) => r[i].length)));
    for (const r of matrix) {
      process.stdout.write(`    ${r.map((c, i) => c.padEnd(w[i])).join(" | ")}\n`);
    }
  }

  const na = results.filter((r) => r.status === "na");
  process.stdout.write("\n  Not applicable, per binding (cases, in how many checks):\n");
  for (const n of names) {
    const mine = na.filter((r) => r.bindings.includes(n));
    const checks = new Set(mine.map((r) => r.check));
    process.stdout.write(
      `    ${n}: ${mine.length} case${mine.length === 1 ? "" : "s"} in ${checks.size} check${checks.size === 1 ? "" : "s"}` +
        `${checks.size === 0 ? "" : ` (${[...checks].map((c) => CHECKS[c].split(" ")[0]).join(", ")})`}\n`,
    );
  }
  if (na.length > 0) {
    process.stdout.write("\n  Not applicable, with the reason and who declared it:\n");
    const seen = new Set();
    for (const r of na) {
      const key = `${r.bindings.join(",")} ${r.check} ${r.reason}`;
      if (!seen.has(key)) {
        seen.add(key);
        const n = na.filter((x) => `${x.bindings.join(",")} ${x.check} ${x.reason}` === key);
        const what = n.length === 1 ? r.name : `${n.length} cases`;
        process.stdout.write(
          `    ${r.bindings.join(",")}, ${CHECKS[r.check]}, ${what}: ${r.reason} [${r.by}]\n`,
        );
      }
    }
  }
  const failed = results.filter((r) => r.status === "fail");
  if (failed.length > 0) {
    process.stdout.write(`\n  ${failed.length} failed:\n`);
    for (const r of failed) {
      process.stdout.write(`    ${label(r.check, r.bindings)} ${r.name}: ${r.detail}\n`);
    }
  }
  return failed.length;
}

// ---------------------------------------------------------------- main

/**
 * The built-in adapters (every .mjs file of adapters/), then each module
 * given with --adapter, in order. A module given with --adapter is read
 * from that path on this machine only: nothing is fetched. Each must
 * export `create(root)`, and every adapter's `name` must be its own.
 */
async function loadAdapters(paths) {
  const adapterDir = join(here, "adapters");
  const modules = readdirSync(adapterDir)
    .filter((f) => f.endsWith(".mjs"))
    .sort()
    .map((f) => join(adapterDir, f));
  for (const path of paths) {
    if (!existsSync(path)) {
      throw new Error(`--adapter ${path}: no such file`);
    }
    modules.push(path);
  }
  const all = [];
  for (const path of modules) {
    const module = await import(pathToFileURL(path).href);
    if (typeof module.create !== "function") {
      throw new Error(`${path}: an adapter module must export create(root)`);
    }
    const a = module.create(root);
    if (typeof a?.name !== "string" || !/^[a-z0-9-]+$/.test(a.name)) {
      throw new Error(`${path}: create(root) must return an object whose name is lower-case letters, digits or hyphens`);
    }
    if (all.some((b) => b.name === a.name)) {
      throw new Error(`${path}: another adapter is already named ${a.name}`);
    }
    if (typeof a.available !== "function") {
      throw new Error(`${path}: the ${a.name} adapter has no available()`);
    }
    if (a.supports !== undefined && !(Array.isArray(a.supports) && a.supports.every((s) => typeof s === "string"))) {
      throw new Error(`${path}: supports must be an array of member names`);
    }
    all.push(a);
  }
  return all;
}

async function main() {
  const started = Date.now();
  const opts = options(process.argv.slice(2));
  const all = await loadAdapters(opts.adapters);
  const adapters = all.filter((a) => opts.only === undefined || opts.only.includes(a.name));
  process.stdout.write(`Nightside conformance: ${adapters.map((a) => a.name).join(", ")}\n`);
  process.stdout.write(`vectors: ${opts.vectors}\n`);
  if (opts.adapters.length > 0) {
    process.stdout.write(`adapters loaded with --adapter: ${opts.adapters.join(", ")}\n`);
  }
  if (requireBinaries) {
    process.stdout.write("NIGHTSIDE_REQUIRE_BINARIES=1: a binding that is not built fails every check\n");
  }

  const ready = [];
  for (const a of all) {
    if (a.available() !== null) {
      unbuilt.push(a.name);
    }
  }
  for (const a of adapters) {
    const missing = a.available();
    if (missing === null) {
      ready.push(a);
    } else {
      for (const check of Object.keys(CHECKS)) {
        record(check, [a.name], "binding is built", "fail", missing);
      }
    }
  }

  const v = loadVectors(opts.vectors, CARRIERS);
  await checkVectors(ready, v);
  // Owner keys and descriptors come from the first built binding that can
  // make them, even one --only leaves out.
  const maker = all.find((a) => typeof a.makeOwner === "function" && a.available() === null);
  await checkDeterministic(ready, v, maker, opts.vectors);
  if (maker === undefined) {
    record(
      "cross",
      ready.map((a) => a.name),
      "owner keys",
      "fail",
      "no binding can make owner keys",
    );
  } else {
    process.stdout.write(`\nowner keys and descriptors for checks 3 and 4: ${maker.name}\n`);
    await checkCross(ready, maker);
    await checkCarrier(ready, maker);
  }
  await checkArmor(ready, v);
  if (maker !== undefined) {
    await checkNoScript(ready, v, maker);
    await checkFormBundle(ready, maker);
  }
  await checkUploads(ready, v, opts.vectors);
  await checkReceipts(ready, v);
  await checkReplies(ready, v);
  await checkDiscovery(ready, v);
  await checkDropReceipts(ready, v, opts.vectors, maker);
  for (const c of CARRIERS) {
    await c.run({
      adapters: ready,
      maker,
      vectors: v.carriers[c.check.key],
      vectorsRoot: opts.vectors,
      root,
      record,
      notApplicable,
      attempt,
      rejects,
      section,
    });
  }
  await severalDrops.run({
    adapters: ready,
    maker,
    root,
    record,
    notApplicable,
    attempt,
    rejects,
    section,
  });
  const failed = summary(adapters);
  process.stdout.write(`\n  ${((Date.now() - started) / 1000).toFixed(1)} s\n`);
  return failed;
}

let failed = 1;
try {
  failed = await main();
} catch (e) {
  process.stderr.write(`conformance: ${e?.stack ?? e}\n`);
} finally {
  await stopAll();
  removeTemp();
}
process.exitCode = failed === 0 ? 0 : 1;
