// SPDX-License-Identifier: Apache-2.0 OR MIT
// setSenderWasm: the caller hands over the sender module's bytes. Each case
// runs in a fresh process, because the module is loaded once per process.

import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import { vectors } from "./helpers.js";

const cwd = fileURLToPath(new URL("..", import.meta.url));

/** Runs `body` as a module in a fresh process and returns its JSON output. */
function run(body) {
  const prelude = `
const fs = process.getBuiltinModule("node:fs");
const fsp = process.getBuiltinModule("node:fs/promises");
const read = [];
const readFile = fsp.readFile;
fsp.readFile = function (path, ...rest) { read.push(String(path)); return readFile.call(this, path, ...rest); };
let instantiated = 0;
const instantiate = WebAssembly.instantiate;
WebAssembly.instantiate = (...args) => { instantiated++; return instantiate(...args); };
const descriptor = new Uint8Array(fs.readFileSync(process.argv[1]));
const moduleBytes = new Uint8Array(fs.readFileSync(new URL("./dist/wasm/sender/nightside_wasm_bg.wasm", "file://" + process.cwd() + "/")));
const js = await import("@starside-io/nightside/seal");
`;
  const out = execFileSync(
    process.execPath,
    ["--input-type=module", "-e", prelude + body, `${vectors}/signed/minimal.cbor`],
    { cwd, encoding: "utf8" },
  );
  return JSON.parse(out);
}

test("the module comes from the source set, not from the file next to the package", () => {
  const out = run(`
let calls = 0;
js.setSenderWasm(async () => { calls++; return moduleBytes.slice(); });
const drop = await js.readDescriptor(descriptor);
await js.seal(drop, { message: "x" });
console.log(JSON.stringify({ calls, read, instantiated, fingerprint: drop.fingerprint }));
`);
  assert.equal(out.calls, 1);
  assert.equal(out.instantiated, 1);
  assert.equal(out.fingerprint, "rr6gbckj44s6mx7eo5bwzfzaeykj4q43q2xi5fsqnzlib3wadfhq");
  assert.ok(
    out.read.every((p) => !p.includes("nightside_wasm_bg.wasm")),
    out.read.join(", "),
  );
});

test("a source that rejects instantiates nothing, and the next call tries it again", () => {
  const out = run(`
let calls = 0;
js.setSenderWasm(async () => { calls++; if (calls === 1) throw new Error("refused by the caller"); return moduleBytes.slice(); });
let first;
try { await js.readDescriptor(descriptor); } catch (e) { first = e.message; }
const afterFirst = instantiated;
const drop = await js.readDescriptor(descriptor);
console.log(JSON.stringify({ first, afterFirst, calls, instantiated, ok: drop.fingerprint.length }));
`);
  assert.equal(out.first, "refused by the caller");
  assert.equal(out.afterFirst, 0);
  assert.equal(out.calls, 2);
  assert.equal(out.instantiated, 1);
  assert.equal(out.ok, 52);
});

test("the source cannot change once the module has started loading", () => {
  const out = run(`
await js.readDescriptor(descriptor);
let message;
try { js.setSenderWasm(async () => moduleBytes); } catch (e) { message = e.message; }
console.log(JSON.stringify({ message }));
`);
  assert.match(out.message, /already started loading/);
});
