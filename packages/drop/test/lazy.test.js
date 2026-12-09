// SPDX-License-Identifier: Apache-2.0 OR MIT
// @starside-io/nightside-drop loads the drop WebAssembly build only, and only once a
// drop is created; it never references the sender or owner build.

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
    for (const m of text.matchAll(/(?:from|import\()\s*["']([^"']+)["']/g)) {
      assert.ok(m[1].startsWith(".") || m[1].startsWith("node:"), `${url.href} imports ${m[1]}`);
      if (m[1].startsWith(".")) {
        visit(new URL(m[1], url));
      }
    }
  };
  visit(new URL(entry, dist));
  return [...seen].map((href) => href.slice(dist.href.length));
}

test("the entry points import no package and no other build", () => {
  for (const entry of ["index.js", "file-store.js", "serve.js"]) {
    for (const file of graph(entry)) {
      assert.ok(!/sender|owner/.test(file), `${entry}: ${file}`);
    }
  }
  assert.ok(graph("index.js").includes("wasm/drop/nightside_wasm.js"));
  for (const file of graph("index.js")) {
    const text = readFileSync(new URL(file, dist), "utf8");
    assert.ok(!/(?:from|import\()\s*["']node:/.test(text), `index.js imports Node from ${file}`);
  }
});

const probe = `
const fs = process.getBuiltinModule("node:fs/promises");
const { registerHooks } = process.getBuiltinModule("node:module");
const seen = [];
const readFile = fs.readFile;
fs.readFile = function (path, ...rest) { seen.push(String(path)); return readFile.call(this, path, ...rest); };
registerHooks({ resolve(specifier, context, next) { const r = next(specifier, context); seen.push(r.url); return r; } });
const { createDrop, memoryStore } = await import("@starside-io/nightside-drop");
const atImport = [...seen];
const descriptor = new Uint8Array(process.getBuiltinModule("node:fs").readFileSync(process.argv[1]));
const drop = await createDrop({ descriptor, store: memoryStore() });
await drop.fetch(new Request("https://drop.example.com/.well-known/nightside"));
console.log(JSON.stringify({ atImport, all: seen }));
`;

test("importing and using @starside-io/nightside-drop loads the drop build only", () => {
  const out = execFileSync(
    process.execPath,
    ["--input-type=module", "-e", probe, `${vectors}/signed/minimal.cbor`],
    { cwd: fileURLToPath(new URL("..", import.meta.url)), encoding: "utf8" },
  );
  const { atImport, all } = JSON.parse(out);
  assert.ok(
    atImport.every((u) => !u.includes("/wasm/")),
    "no glue and no module at import",
  );
  assert.ok(all.some((u) => u.endsWith("/wasm/drop/nightside_wasm_bg.wasm")));
  assert.ok(
    all.every(
      (u) => !u.includes("/wasm/sender/") && !u.includes("/wasm/owner/") && !u.includes("/js/"),
    ),
    all.join(", "),
  );
});
