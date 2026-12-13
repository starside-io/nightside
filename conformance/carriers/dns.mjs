// SPDX-License-Identifier: Apache-2.0 OR MIT
// Check 14: the DNS carrier (spec/carriers/dns.md), against
// test-vectors/v1/dns/.
//
// - rust: crates/nightside-carriers/examples/dns-vectors.rs `--check`
//   builds every frame name and runs every drop script through the Rust
//   assembly and H6 checks (it panics on any answer other than the one the
//   script lists), and checks the files on disk byte for byte.
// - js: @starside-io/nightside-carrier-dns makes the same frame names,
//   refuses the over-cap envelope, and its name server gives every
//   scripted frame the same answer, committing with
//   @starside-io/nightside-drop.
// - Across, over UDP on 127.0.0.1: the Rust CLI's `send --via dns` to the
//   JS name server, and the JS sender to the Rust drop's `--dns-listen`
//   (nightside-drop built with its `dns` feature: this file builds it with
//   cargo if the binary refuses the flag). A repeat is `done` with one
//   stored copy.
//
// The interface is described in carriers/file.mjs.

import { existsSync, mkdirSync, readdirSync, readFileSync, statSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { pathToFileURL } from "node:url";
import { makeTemp, run as exec, startServer } from "../lib/util.mjs";
import { runLimits } from "./dns-limits.mjs";

export const check = { key: "dns", title: "14 DNS carrier" };

const ZONE = "in.drop.example.com";
const VECTORS_EXAMPLE = [
  "run",
  "-q",
  "-p",
  "nightside-carriers",
  "--example",
  "dns-vectors",
  "--features",
  "dns,drop,test-util",
  "--",
  "--check",
];

export function loadVectors({ readJson, name }) {
  const index = readJson("dns/index.json");
  for (const v of [...index.senders, ...index.refused]) {
    name(v.envelope, "dns/index.json");
  }
  for (const s of index.scripts) {
    name(s.descriptor, "dns/index.json");
    for (const file of [...s.preload, ...s.stored]) {
      name(file, "dns/index.json");
    }
  }
  return index;
}

const sameList = (a, b) => a.length === b.length && a.every((x, i) => x === b[i]);

/** A raw query: the case kept, any label length, with an OPT record. */
function rawQuery(name, type, id) {
  const types = { TXT: 16, A: 1, AAAA: 28 };
  const out = [id >> 8, id & 0xff, 1, 0, 0, 1, 0, 0, 0, 0, 0, 1];
  for (const label of name.split(".")) {
    out.push(label.length, ...Buffer.from(label, "latin1"));
  }
  out.push(0, types[type] >> 8, types[type] & 0xff, 0, 1);
  out.push(0, 0, 41, 0x04, 0xd0, 0, 0, 0x80, 0, 0, 0);
  return Uint8Array.from(out);
}

function count(hay, needle) {
  let n = 0;
  for (let at = hay.indexOf(needle); at >= 0; at = hay.indexOf(needle, at + 1)) {
    n += 1;
  }
  return n;
}

/** Every file under `dir`, concatenated. */
function treeBytes(dir) {
  const parts = [];
  const walk = (d) => {
    for (const name of readdirSync(d)) {
      const p = join(d, name);
      if (statSync(p).isDirectory()) {
        walk(p);
      } else {
        parts.push(readFileSync(p));
      }
    }
  };
  if (existsSync(dir)) {
    walk(dir);
  }
  return Buffer.concat(parts);
}

export async function run(ctx) {
  const { adapters, vectors, vectorsRoot, root, record, notApplicable, attempt, section } = ctx;
  section(check.title);
  const names = adapters.map((a) => a.name);
  const read = (rel) => new Uint8Array(readFileSync(join(vectorsRoot, rel)));
  const rust = names.includes("rust");
  const js = names.includes("js");
  for (const a of adapters.filter((a) => a.name !== "rust" && a.name !== "js")) {
    notApplicable(check.key, [a.name], "DNS carrier vectors and scripts", {
      suite: "glue-by-name",
      adapter: a,
      need: "glue:dns",
    });
  }

  if (rust) {
    await attempt(check.key, ["rust"], "frame names and scripted answers (dns-vectors --check)", async () => {
      const out = await exec("cargo", VECTORS_EXAMPLE, { cwd: root });
      if (out.code !== 0) {
        throw new Error(out.stderr.trim() || `exit ${out.code}`);
      }
      return `${vectors.senders.length} senders, ${vectors.scripts.length} scripts`;
    });
  }

  let pkg;
  let server;
  let drop;
  if (js) {
    const dist = join(root, "packages/carrier-dns/dist");
    if (!existsSync(join(dist, "index.js"))) {
      record(check.key, ["js"], "package is built", "fail", `${dist} missing; run "pnpm build"`);
    } else {
      pkg = await import(pathToFileURL(join(dist, "index.js")).href);
      server = await import(pathToFileURL(join(dist, "server.js")).href);
      drop = await import(pathToFileURL(join(root, "packages/drop/dist/index.js")).href);
    }
  }

  if (pkg !== undefined) {
    await attempt(check.key, ["js"], "frame names of every sender vector", async () => {
      for (const v of vectors.senders) {
        const got = await pkg.frameNames(read(v.envelope), v.zone);
        if (!sameList(got, v.frames)) {
          throw new Error(`${v.name}: frame names differ`);
        }
      }
      return `${vectors.senders.length} vectors`;
    });
    await attempt(check.key, ["js"], "over the cap is refused before sending", async () => {
      for (const v of vectors.refused) {
        const result = await pkg
          .send(read(v.envelope), { zone: v.zone, servers: ["127.0.0.1:9"] })
          .then(() => "sent", (e) => e.code);
        if (result !== "too-large") {
          throw new Error(`${v.name}: ${result}`);
        }
      }
    });
    for (const script of vectors.scripts) {
      await attempt(check.key, ["js"], `drop script ${script.name}`, async () => {
        const store = drop.memoryStore();
        const d = await drop.createDrop({
          descriptor: read(script.descriptor),
          store,
          now: () => vectors.now,
        });
        for (const file of script.preload) {
          await d.commit(read(file), { cap: script.cap });
        }
        const ns = new server.NameServer([{ zone: script.zone, cap: script.cap }], {
          maxOpen: script.max_open,
        });
        for (const [k, step] of script.steps.entries()) {
          if (step.name.split(".").some((l) => l.length > 63)) {
            if (pkg.classifyName(step.name, script.zone).kind !== "malformed") {
              throw new Error(`step ${k}: not malformed`);
            }
            continue;
          }
          const ex = await ns.answer(rawQuery(step.name, step.type, k), vectors.now, undefined, async (env, cap) => {
            const r = await d.commit(env, { cap });
            return r.status >= 200 && r.status < 300 ? "done" : r.code;
          });
          const got =
            ex.reply[7] === 0 && ex.reply[6] === 0
              ? null
              : pkg
                  .decodeTxtResponse(ex.reply, step.name.toLowerCase(), k)
                  .map((r) => r.map((s) => Buffer.from(s).toString()).join("|"))
                  .join(",");
          if (got !== step.answer) {
            throw new Error(`step ${k} (${step.type} ${step.name.slice(0, 40)}...): got ${got}, want ${step.answer}`);
          }
        }
        const values = Buffer.concat(store.entries().map((e) => Buffer.from(e.value)));
        for (const file of script.stored) {
          const n = count(values, Buffer.from(read(file)));
          if (n !== 1) {
            throw new Error(`${file} stored ${n} times`);
          }
        }
        if (script.stored.length === 0 && store.entries().length !== 0) {
          throw new Error("the store is not empty");
        }
      });
    }
  }

  if (!rust || pkg === undefined) {
    const missing = ["rust", "js"].find((n) => !names.includes(n));
    if (missing !== undefined) {
      notApplicable(check.key, names, "rust -> js and js -> rust over DNS", {
        suite: "needs-rust-and-js",
        missing,
      });
    }
    // Otherwise the package is not built, a failure recorded above.
    return;
  }
  const cli = process.env.NIGHTSIDE_CLI ?? join(root, "target/debug/nightside");
  const dropBin = process.env.NIGHTSIDE_DROP ?? join(root, "target/debug/nightside-drop");
  const dir = makeTemp("dns");
  const nightside = async (args) => {
    const out = await exec(cli, args, {
      cwd: dir,
      env: { ...process.env, HOME: join(dir, "home"), XDG_CONFIG_HOME: join(dir, "xdg"), XDG_STATE_HOME: join(dir, "state") },
    });
    if (out.code !== 0) {
      throw new Error(`nightside ${args[0]}: ${out.stderr.trim()}`);
    }
    return out;
  };
  let descriptorPath;
  try {
    await nightside(["init", "--dir", join(dir, "keys")]);
    descriptorPath = join(dir, "d.cbor");
    await nightside([
      "descriptor", "--key", join(dir, "keys", "key.cbor"), "--out", descriptorPath,
      "--carrier", "http=https://127.0.0.1:9/v1", "--carrier", `dns=${ZONE}`,
      "--limit-compact", "262144", "--limit-message", "1000000", "--accept", "tip/v1", "--profile", "tip",
    ]);
    writeFileSync(join(dir, "m.txt"), "across the DNS carrier\n");
  } catch (e) {
    record(check.key, ["rust", "js"], "owner keys with a dns carrier", "fail", String(e.message));
    return;
  }

  await attempt(check.key, ["rust -> js"], "CLI send --via dns to the JS name server, twice", async () => {
    const store = drop.memoryStore();
    const d = await drop.createDrop({ descriptor: new Uint8Array(readFileSync(descriptorPath)), store });
    const ns = await server.serveDns({ drop: d, zones: [{ zone: ZONE, cap: 4096 }], port: 0 });
    try {
      const at = `127.0.0.1:${ns.port}`;
      await nightside(["send", "--to", descriptorPath, "--via", "dns", "--dns-server", at, "--message", "m.txt", "--no-receipt", "--out", "e1.nightside"]);
      const envelope = readFileSync(join(dir, "e1.nightside"));
      const values = () => Buffer.concat(store.entries().map((e) => Buffer.from(e.value)));
      if (count(values(), envelope) !== 1) {
        throw new Error("not stored once");
      }
      // The same frames again: done at once, still one copy.
      const again = await pkg.send(new Uint8Array(envelope), { zone: ZONE, servers: [at] });
      if (count(values(), envelope) !== 1 || again.frames < 1) {
        throw new Error("a repeat changed the store");
      }
    } finally {
      await ns.close();
    }
  });

  await attempt(check.key, ["js -> rust"], "JS send to nightside-drop --dns-listen", async () => {
    const storeDir = join(dir, "rust-store");
    mkdirSync(storeDir, { recursive: true });
    const args = ["--descriptor", descriptorPath, "--store", join(storeDir, "s"), "--listen", "127.0.0.1:0", "--dns-listen", "127.0.0.1:0"];
    let drop0;
    try {
      drop0 = await startServer(dropBin, args);
    } catch (e) {
      if (!String(e.message).includes("dns feature")) {
        throw e;
      }
      const built = await exec("cargo", ["build", "-q", "-p", "nightside-drop", "--features", "dns"], { cwd: root });
      if (built.code !== 0) {
        throw new Error(`cargo build -p nightside-drop --features dns: ${built.stderr.trim()}`);
      }
      drop0 = await startServer(dropBin, args);
    }
    try {
      // The drop prints `dns listening ADDR` once its sockets are bound;
      // wait for that line itself (20 s at most), not for a fixed time.
      const port = (await drop0.waitFor(/dns listening 127\.0\.0\.1:(\d+)/))[1];
      await nightside(["seal", "--to", descriptorPath, "--message", "m.txt", "--no-receipt", "--out", "e2.nightside"]);
      const envelope = readFileSync(join(dir, "e2.nightside"));
      const servers = [`127.0.0.1:${port}`];
      await pkg.send(new Uint8Array(envelope), { zone: ZONE, servers });
      await pkg.send(new Uint8Array(envelope), { zone: ZONE, servers, window: 1 });
      const n = count(treeBytes(join(storeDir, "s")), envelope);
      if (n !== 1) {
        throw new Error(`stored ${n} times`);
      }
    } finally {
      await drop0.stop();
    }
  });

  // N12, the abuse limits, against both drops (carriers/dns-limits.mjs).
  let envelopes;
  try {
    envelopes = [];
    for (let i = 1; i <= 9; i++) {
      writeFileSync(join(dir, `n12-${i}.txt`), `opening ${i} of the N12 cases\n`);
      await nightside(["seal", "--to", descriptorPath, "--message", `n12-${i}.txt`, "--no-receipt", "--out", `n12-${i}.nightside`]);
      envelopes.push(readFileSync(join(dir, `n12-${i}.nightside`)));
    }
  } catch (e) {
    record(check.key, ["rust", "js"], "N12: nine envelopes to open with", "fail", String(e.message));
    return;
  }
  let runs = 0;
  const startRust = async () => {
    const store = join(dir, `n12-store-${++runs}`);
    const d = await startServer(dropBin, [
      "--descriptor", descriptorPath, "--store", store, "--listen", "127.0.0.1:0", "--dns-listen", "127.0.0.1:0",
    ]);
    try {
      const port = Number((await d.waitFor(/dns listening 127\.0\.0\.1:(\d+)/))[1]);
      return { port, close: d.stop };
    } catch (e) {
      await d.stop();
      throw e;
    }
  };
  const startJs = async () => {
    const d = await drop.createDrop({ descriptor: new Uint8Array(readFileSync(descriptorPath)), store: drop.memoryStore() });
    const ns = await server.serveDns({ drop: d, zones: [{ zone: ZONE, cap: 4096 }], port: 0 });
    return { port: ns.port, close: ns.close };
  };
  await runLimits({
    attempt,
    key: check.key,
    pkg,
    zone: ZONE,
    drops: [
      ["rust", startRust],
      ["js", startJs],
    ],
    envelopes,
  });
}
