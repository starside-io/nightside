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
await send(drop, await seal(drop, { message: "x" }), { fetch: async () => new Response(null, { status: 204 }) });
console.log(JSON.stringify({ atImport, all: seen }));
`;

test("importing and using @starside-io/nightside/seal, send included, never loads the owner build", () => {
  const out = execFileSync(
    process.execPath,
    ["--input-type=module", "-e", probe, `${vectors}/signed/minimal.cbor`],
    { cwd: fileURLToPath(new URL("..", import.meta.url)), encoding: "utf8" },
  );
  const { atImport, all } = JSON.parse(out);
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
