// SPDX-License-Identifier: Apache-2.0 OR MIT
// The Nightside conformance suite: runs every binding in adapters/ against
// the test vectors and against every other binding (RELEASING.md, step 4).
//
//   node conformance/run.mjs [--vectors DIR] [--only NAME[,NAME]]
//
// Built-in Node modules only. Exits 1 if any check fails. See README.md.

import { readdirSync, readFileSync } from "node:fs";
import { request } from "node:http";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { decode } from "./lib/cbor.mjs";
import { freePort, hex, makeTemp, removeTemp, sameBytes, stopAll, utf8 } from "./lib/util.mjs";
import { loadVectors } from "./lib/vectors.mjs";

const here = dirname(fileURLToPath(import.meta.url));
const root = resolve(here, "..");

// ---------------------------------------------------------------- options

const HELP = `Usage: node conformance/run.mjs [--vectors DIR] [--only NAME[,NAME]]

  --vectors DIR   Vectors root (default: test-vectors/v1)
  --only NAMES    Run only these bindings (adapter names, comma separated)
`;

function options(argv) {
  const out = { vectors: join(root, "test-vectors/v1"), only: undefined };
  for (let i = 0; i < argv.length; i++) {
    const value = argv[i + 1];
    if (argv[i] === "--vectors" && value !== undefined) {
      out.vectors = resolve(value);
      i++;
    } else if (argv[i] === "--only" && value !== undefined) {
      out.only = value.split(",");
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

const CHECKS = {
  vectors: "1 vectors in",
  deterministic: "2 deterministic seal",
  cross: "3 cross seal",
  carrier: "4 cross carrier",
  armor: "5 armor",
};
const results = [];

function record(check, bindings, name, status, detail = "") {
  results.push({ check, bindings, name, status, detail });
  const tag = { pass: "ok  ", fail: "FAIL", na: "n/a " }[status];
  const who = label(check, bindings).padEnd(12);
  process.stdout.write(`  ${tag}  ${who} ${name}${detail ? `: ${detail}` : ""}\n`);
}

async function attempt(check, bindings, name, fn) {
  try {
    const note = await fn();
    record(check, bindings, name, "pass", typeof note === "string" ? note : "");
  } catch (e) {
    record(check, bindings, name, "fail", oneLine(e));
  }
}

/** "a -> b" for a pair (sealer and opener, client and drop), else "a, b". */
const label = (check, bindings) =>
  bindings.join(check === "cross" || check === "carrier" ? " -> " : ", ");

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
      record("vectors", [a.name], `encoding vectors (${encodingCount})`, "na", a.decode);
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
      record("vectors", [a.name], label, "na", `a drop refuses to start with ${m.descriptor}`);
    } else if (m.via !== null && typeof a.dropVia === "string") {
      record("vectors", [a.name], label, "na", a.dropVia);
    } else if (!m.room && typeof a.dropNoRoom === "string") {
      record("vectors", [a.name], label, "na", a.dropNoRoom);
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

function checkDeterministic(adapters, v) {
  section(CHECKS.deterministic);
  for (const a of adapters) {
    if (typeof a.deterministicSeal === "string") {
      record(
        "deterministic",
        [a.name],
        `sealed vectors (${v.sealed.valid.length})`,
        "na",
        a.deterministicSeal,
      );
    }
  }
}

// ---------------------------------------------------------------- check 3

async function checkCross(adapters, maker) {
  section(CHECKS.cross);
  const owner = await maker.makeOwner("https://drop.example.test/v1");
  for (const sealer of adapters) {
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

async function checkCarrier(adapters, maker) {
  section(CHECKS.carrier);
  const message = MESSAGES[2];
  const withFrom = { ...message, name: "carrier", from: "Ada, ada@example.com" };
  for (const client of adapters) {
    for (const host of adapters) {
      const who = [client.name, host.name];
      const step = (name, fn) => attempt("carrier", who, name, fn);
      let server;
      let owner;
      let address;
      // The descriptor names the drop's port, so the port is picked first;
      // if another process takes it in between, try once more.
      for (let tries = 0; tries < 2 && server === undefined; tries++) {
        const port = await freePort();
        address = `https://127.0.0.1:${port}/v1`;
        owner = await maker.makeOwner(address);
        try {
          server = await host.startDrop(owner.descriptorPath, { port, dir: makeTemp("carrier") });
        } catch (e) {
          if (tries === 1) {
            record("carrier", who, "drop starts", "fail", oneLine(e));
          }
        }
      }
      if (server === undefined) {
        continue;
      }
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
        await server.stop();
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
  const able = [];
  for (const a of adapters) {
    if (typeof a.armor === "object") {
      able.push(a);
    } else {
      record("armor", [a.name], "armor vectors", "na", a.armor ?? "no armor operations");
    }
  }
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

  for (const check of ["cross", "carrier"]) {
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
          return failed > 0 ? `FAILED ${failed}/${mine.length}` : `passed ${mine.length}`;
        }),
      ]);
    }
    const w = header.map((_, i) => Math.max(...matrix.map((r) => r[i].length)));
    for (const r of matrix) {
      process.stdout.write(`    ${r.map((c, i) => c.padEnd(w[i])).join(" | ")}\n`);
    }
  }

  const na = results.filter((r) => r.status === "na");
  if (na.length > 0) {
    process.stdout.write("\n  Not applicable:\n");
    const seen = new Set();
    for (const r of na) {
      const key = `${r.bindings.join(",")} ${r.check} ${r.detail}`;
      if (!seen.has(key)) {
        seen.add(key);
        const n = na.filter((x) => `${x.bindings.join(",")} ${x.check} ${x.detail}` === key);
        const what = n.length === 1 ? r.name : `${n.length} cases`;
        process.stdout.write(
          `    ${r.bindings.join(",")}, ${CHECKS[r.check]}, ${what}: ${r.detail}\n`,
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

async function main() {
  const started = Date.now();
  const opts = options(process.argv.slice(2));
  const adapterDir = join(here, "adapters");
  const all = [];
  for (const file of readdirSync(adapterDir)
    .filter((f) => f.endsWith(".mjs"))
    .sort()) {
    all.push((await import(pathToFileURL(join(adapterDir, file)).href)).create(root));
  }
  const adapters = all.filter((a) => opts.only === undefined || opts.only.includes(a.name));
  process.stdout.write(`Nightside conformance: ${adapters.map((a) => a.name).join(", ")}\n`);
  process.stdout.write(`vectors: ${opts.vectors}\n`);

  const ready = [];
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

  const v = loadVectors(opts.vectors);
  await checkVectors(ready, v);
  checkDeterministic(ready, v);
  // Owner keys and descriptors come from the first built binding that can
  // make them, even one --only leaves out.
  const maker = all.find((a) => typeof a.makeOwner === "function" && a.available() === null);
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
    await checkCarrier(
      ready.filter((a) => a.client !== undefined && a.startDrop),
      maker,
    );
  }
  await checkArmor(ready, v);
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
