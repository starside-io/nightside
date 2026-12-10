// SPDX-License-Identifier: Apache-2.0 OR MIT
// The one-file script: deterministic, self-contained (the upload client
// included), its hashes right, and free of browser storage and other
// origins. And the library entry registers nothing on import, and loads the
// upload client only on demand.

import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { mkdtempSync, readdirSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { after, test } from "node:test";
import { fileURLToPath } from "node:url";

const pkg = fileURLToPath(new URL("..", import.meta.url));
const dist = new URL("../dist/", import.meta.url);
const dirs = [];
after(() => {
  for (const dir of dirs) {
    rmSync(dir, { recursive: true, force: true });
  }
});

function buildInto() {
  const dir = mkdtempSync(join(tmpdir(), "nightside-form-"));
  dirs.push(dir);
  execFileSync(process.execPath, ["scripts/build-script.mjs", "--out", dir], { cwd: pkg });
  return dir;
}

const NAMES = [
  "nightside-form-discovery.wasm",
  "nightside-form-reply.wasm",
  "nightside-form.js",
  "nightside-form.json",
  "nightside-form.wasm",
];

test("two builds from the same tree are byte-identical, and match dist", () => {
  const a = buildInto();
  const b = buildInto();
  assert.deepEqual(readdirSync(a).sort(), NAMES);
  for (const name of NAMES) {
    const bytes = readFileSync(join(a, name));
    assert.ok(bytes.equals(readFileSync(join(b, name))), name);
    assert.ok(bytes.equals(readFileSync(new URL(name, dist))), `${name} differs from dist`);
  }
});

test("the json holds the SHA-256 of the script and of the module", () => {
  const script = readFileSync(new URL("nightside-form.js", dist));
  const wasm = readFileSync(new URL("nightside-form.wasm", dist));
  const sender = readFileSync(
    new URL(
      "wasm/sender/nightside_wasm_bg.wasm",
      import.meta.resolve("@starside-io/nightside/seal"),
    ),
  );
  const info = JSON.parse(readFileSync(new URL("nightside-form.json", dist), "utf8"));
  const digest = createHash("sha256").update(script).digest();
  assert.equal(info.sha256, digest.toString("hex"));
  assert.equal(info.integrity, `sha256-${digest.toString("base64")}`);
  assert.ok(wasm.equals(sender), "the module is a copy of the sender build");
  const wasmHash = createHash("sha256").update(wasm).digest("hex");
  assert.equal(info.wasmSha256, wasmHash);
  // The script carries the module hash it checks.
  assert.ok(script.toString("utf8").includes(`"${wasmHash}"`));
});

test("the json and the script pin the reply and discovery modules too", () => {
  const script = readFileSync(new URL("nightside-form.js", dist), "utf8");
  const info = JSON.parse(readFileSync(new URL("nightside-form.json", dist), "utf8"));
  for (const [build, name, key] of [
    ["reply", "nightside-form-reply.wasm", "replyWasm"],
    ["discovery", "nightside-form-discovery.wasm", "discoveryWasm"],
  ]) {
    const copy = readFileSync(new URL(name, dist));
    const original = readFileSync(
      new URL(
        `wasm/${build}/nightside_wasm_bg.wasm`,
        import.meta.resolve("@starside-io/nightside/seal"),
      ),
    );
    assert.ok(copy.equals(original), `${name} is a copy of the ${build} build`);
    const hash = createHash("sha256").update(copy).digest("hex");
    assert.equal(info[key], name);
    assert.equal(info[`${key}Sha256`], hash);
    // Pinned in the script, next to its file name, and checked before use.
    assert.ok(script.includes(`new URL("${name}",import.meta.url),sha256:"${hash}"`), name);
  }
  assert.ok(script.includes('"nightside-form.wasm",import.meta.url),sha256:"'));
});

test("the script turns off form history on both forms, the message, the contact details and the words", () => {
  // No DOM here: the built script must set the attribute on exactly those five nodes.
  const script = readFileSync(new URL("nightside-form.js", dist), "utf8");
  assert.equal(script.match(/autocomplete:"off"/g)?.length, 5);
  assert.equal(script.match(/"form","form",\{autocomplete:"off"\}/g)?.length, 2);
  for (const part of [
    'name:"message",autocomplete:"off"',
    'name:"from",type:"text",autocomplete:"off"',
    'id:"words",type:"text",autocomplete:"off",autocapitalize:"off",autocorrect:"off",spellcheck:"false"',
  ]) {
    assert.ok(script.includes(part), part);
  }
});

test("the script is one file: no import of another module, no storage, no other origin", () => {
  const text = readFileSync(new URL("nightside-form.js", dist), "utf8");
  const code = text.replace(/^\/\/.*$/gm, "");
  assert.doesNotMatch(code, /\bimport\s*[\s{*"'(]/, "a static or dynamic import");
  assert.doesNotMatch(code, /\brequire\s*\(/);
  for (const forbidden of [
    "localStorage",
    "sessionStorage",
    "indexedDB",
    "document.cookie",
    "caches.",
    "innerHTML",
    "outerHTML",
    "insertAdjacentHTML",
    "document.write",
    "eval(",
  ]) {
    assert.ok(!code.includes(forbidden), forbidden);
  }
  assert.doesNotMatch(code, /(?:https?|wss?):\/\//, "an absolute URL");
});

test("the upload client is inside the one pinned script, not a second file", () => {
  // The upload client of @starside-io/nightside/upload is inlined, so the
  // SHA-256 the descriptor pins (H16, descriptor field 9) covers it: there
  // is no third file to fetch, check or tamper with.
  const script = readFileSync(new URL("nightside-form.js", dist), "utf8");
  assert.ok(script.includes("Upload.send() was called again"), "the upload client");
  assert.ok(script.includes("over-message-cap"), "its message cap check");
  const files = readdirSync(dist).filter((n) => n.startsWith("nightside-form"));
  assert.deepEqual(files.sort(), NAMES);
  const info = JSON.parse(readFileSync(new URL("nightside-form.json", dist), "utf8"));
  assert.deepEqual(Object.keys(info).sort(), [
    "discoveryWasm",
    "discoveryWasmSha256",
    "integrity",
    "replyWasm",
    "replyWasmSha256",
    "script",
    "sha256",
    "wasm",
    "wasmSha256",
  ]);
  // The library entry for bundlers loads it with a dynamic import instead.
  const logic = readFileSync(new URL("logic.js", dist), "utf8");
  assert.match(logic, /import\("@starside-io\/nightside\/upload"\)/);
  assert.doesNotMatch(logic, /from "@starside-io\/nightside\/upload"/);
});

// A fresh process with a stand-in for the two DOM globals the module uses
// at load: what it registers, and that it fetches nothing on load.
const probe = `
const defined = [];
let fetched = 0;
globalThis.HTMLElement = class {};
globalThis.customElements = { get: () => undefined, define: (name, c) => defined.push([name, typeof c]) };
globalThis.fetch = async () => { fetched++; throw new Error("no fetch at load"); };
await import(process.argv[1]);
console.log(JSON.stringify({ defined, fetched }));
`;

function load(file) {
  const out = execFileSync(
    process.execPath,
    ["--input-type=module", "-e", probe, fileURLToPath(new URL(file, dist))],
    { cwd: pkg, encoding: "utf8" },
  );
  return JSON.parse(out);
}

test("the one-file script registers both elements when it runs, and fetches nothing", () => {
  assert.deepEqual(load("nightside-form.js"), {
    defined: [
      ["nightside-form", "function"],
      ["nightside-receipt", "function"],
    ],
    fetched: 0,
  });
});

test("importing the library entry registers nothing", () => {
  assert.deepEqual(load("index.js"), { defined: [], fetched: 0 });
});

test("every hosted file named in the json resolves through the package's exports", () => {
  const info = JSON.parse(readFileSync(new URL("nightside-form.json", dist), "utf8"));
  const hosted = [
    info.script,
    info.wasm,
    info.replyWasm,
    info.discoveryWasm,
    "nightside-form.json",
  ];
  assert.equal(new Set(hosted).size, 5);
  for (const name of hosted) {
    const url = import.meta.resolve(`@starside-io/nightside-form/${name}`);
    assert.equal(url, new URL(name, dist).href, name);
  }
});

test("the script names no module location it does not pin", () => {
  // The library's fallbacks (`../wasm/<build>/nightside_wasm_bg.wasm`, the
  // glue's own `nightside_wasm_bg.wasm`) are replaced at build time; the
  // only module files the script names are the three next to it.
  const script = readFileSync(new URL("nightside-form.js", dist), "utf8");
  assert.doesNotMatch(script, /\.\.\/wasm\//);
  assert.doesNotMatch(script, /nightside_wasm_bg\.wasm/);
  assert.equal(script.match(/\.wasm"/g)?.length, 3);
  assert.ok(script.includes("the form script loads only the modules it pins"));
});

test("the packed package carries NOTICE, every hosted file and nothing of the tests", () => {
  const out = execFileSync("npm", ["pack", "--dry-run", "--json", "--ignore-scripts"], {
    cwd: pkg,
    encoding: "utf8",
    stdio: ["ignore", "pipe", "ignore"],
  });
  const files = JSON.parse(out)[0].files.map((f) => f.path);
  for (const name of [
    "NOTICE",
    "LICENSE-APACHE",
    "LICENSE-MIT",
    ...NAMES.map((n) => `dist/${n}`),
  ]) {
    assert.ok(files.includes(name), name);
  }
  assert.ok(!files.some((f) => f.startsWith("test/") || f.startsWith("src/")));
  const notice = readFileSync(new URL("../NOTICE", import.meta.url), "utf8");
  const core = readFileSync(
    new URL("../../../crates/nightside-core/NOTICE", import.meta.url),
    "utf8",
  );
  const attribution = core.slice(
    core.indexOf("  The EFF large wordlist"),
    core.indexOf("  The list is compiled in only"),
  );
  assert.ok(notice.includes(attribution.trimEnd()), "the core crate's attribution, as is");
});
