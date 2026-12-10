// SPDX-License-Identifier: Apache-2.0 OR MIT
// Lazy loading: no WebAssembly at import, and @starside-io/nightside/seal never
// references or loads the owner build.

import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import { vectors } from "./helpers.js";

const dist = new URL("../dist/", import.meta.url);

/** Every relative module a dist file imports, statically or dynamically. */
function graph(entry) {
  const seen = new Set();
  const visit = (url) => {
    if (seen.has(url.href)) {
      return;
    }
    seen.add(url.href);
    const text = readFileSync(url, "utf8");
    for (const m of text.matchAll(/(?:from|import\()\s*["'](\.[^"']+)["']/g)) {
      visit(new URL(m[1], url));
    }
  };
  visit(new URL(entry, dist));
  return [...seen].map((href) => href.slice(dist.href.length));
}

test("the seal entry references the sender build only", () => {
  const files = graph("seal.js");
  assert.ok(files.includes("wasm/sender/nightside_wasm.js"));
  for (const file of files) {
    assert.ok(!file.includes("owner"), file);
    assert.ok(!readFileSync(new URL(file, dist), "utf8").includes("wasm/owner"), file);
  }
});

test("the carrier entry loads each build only through its own functions", () => {
  const files = graph("carrier.js");
  assert.ok(files.includes("carrier/sender.js") && files.includes("carrier/owner.js"));
  for (const file of graph("carrier/sender.js")) {
    assert.ok(!file.includes("owner"), file);
  }
  for (const file of graph("carrier/owner.js")) {
    assert.ok(!file.includes("wasm/sender"), file);
  }
});

test("the upload entry references the sender build only", () => {
  const files = graph("upload.js");
  assert.ok(files.includes("wasm/sender/nightside_wasm.js"));
  for (const file of files) {
    assert.ok(!file.includes("owner"), file);
    assert.ok(!readFileSync(new URL(file, dist), "utf8").includes("wasm/owner"), file);
  }
});

test("the seal and carrier entries do not reference the upload client", () => {
  for (const entry of ["seal.js", "carrier.js"]) {
    for (const file of graph(entry)) {
      assert.ok(!file.includes("upload") && !file.includes("seal-stream"), `${entry}: ${file}`);
    }
  }
});

test("the seal, carrier, upload and open entries never reference the discovery build", () => {
  for (const entry of ["seal.js", "carrier.js", "upload.js", "open.js", "armor.js"]) {
    for (const file of graph(entry)) {
      assert.ok(!file.includes("discovery"), `${entry}: ${file}`);
    }
  }
});

test("the discovery entry references the discovery and sender builds only", () => {
  const files = graph("discovery.js");
  assert.ok(files.includes("wasm/discovery/nightside_wasm.js"));
  assert.ok(files.includes("wasm/sender/nightside_wasm.js"));
  for (const file of files) {
    assert.ok(!file.includes("owner") && !file.includes("wasm/reply"), file);
  }
});

test("the open entry references the owner build only", () => {
  const files = graph("open.js");
  assert.ok(files.includes("wasm/owner/nightside_wasm.js"));
  assert.ok(files.every((f) => !f.includes("wasm/sender")));
});

// A fresh process records every module URL resolved and every file read or
// fetched, then imports @starside-io/nightside/seal, reads a descriptor and seals.
const probe = `
const fs = process.getBuiltinModule("node:fs/promises");
const { registerHooks } = process.getBuiltinModule("node:module");
const seen = [];
const readFile = fs.readFile;
fs.readFile = function (path, ...rest) { seen.push(String(path)); return readFile.call(this, path, ...rest); };
const fetch0 = globalThis.fetch;
globalThis.fetch = (url, ...rest) => { seen.push(String(url)); return fetch0(url, ...rest); };
registerHooks({ resolve(specifier, context, next) { const r = next(specifier, context); seen.push(r.url); return r; } });
const { readDescriptor, seal } = await import("@starside-io/nightside/seal");
const atImport = [...seen];
const bytes = new Uint8Array(process.getBuiltinModule("node:fs").readFileSync(process.argv[1]));
const { send } = await import("@starside-io/nightside/seal");
const drop = await readDescriptor(bytes);
const receipt = process.argv[2] === "receipt";
const sealed = await seal(drop, { message: "x", receipt });
if (receipt !== (sealed.receipt !== undefined)) throw new Error("receipt option ignored");
await send(drop, sealed, { fetch: async () => new Response(null, { status: 204 }) });
if (receipt) {
  const { checkReceipt } = await import("@starside-io/nightside/carrier");
  const held = new Uint8Array([0xa1, 0x01, 0x01]);
  const state = await checkReceipt(drop, sealed.receipt, { fetch: async () => new Response(held, { status: 200 }) });
  if (state.status !== "held") throw new Error("not held");
}
console.log(JSON.stringify({ atImport, all: seen }));
`;

function run(mode) {
  const out = execFileSync(
    process.execPath,
    ["--input-type=module", "-e", probe, `${vectors}/signed/minimal.cbor`, mode],
    { cwd: fileURLToPath(new URL("..", import.meta.url)), encoding: "utf8" },
  );
  return JSON.parse(out);
}

test("sealing and sending without a receipt loads the sender build alone, never the reply or discovery build", () => {
  const { all } = run("none");
  assert.ok(all.some((u) => u.endsWith("/wasm/sender/nightside_wasm_bg.wasm")));
  const others = all.filter((u) => /\/wasm\/(owner|reply|discovery)\//.test(u));
  assert.deepEqual(others, []);
});

test("a receipt is drawn, and a receipt without a reply checked, with the sender build alone", () => {
  const { all } = run("receipt");
  assert.ok(all.some((u) => u.endsWith("/wasm/sender/nightside_wasm_bg.wasm")));
  const others = all.filter((u) => /\/wasm\/(owner|reply|discovery)\//.test(u));
  assert.deepEqual(others, []);
});

test("importing and using @starside-io/nightside/seal, send included, never loads the owner build", () => {
  const { atImport, all } = run("receipt");
  assert.ok(atImport.some((u) => u.endsWith("/dist/seal.js")));
  assert.ok(
    atImport.every((u) => !u.includes("/wasm/")),
    "no glue and no module before the first call",
  );
  assert.ok(all.some((u) => u.endsWith("/wasm/sender/nightside_wasm_bg.wasm")));
  assert.ok(all.some((u) => u.endsWith("/wasm/sender/nightside_wasm.js")));
  assert.ok(
    all.every((u) => !u.includes("/wasm/owner/")),
    all.filter((u) => u.includes("owner")).join(", "),
  );
});
