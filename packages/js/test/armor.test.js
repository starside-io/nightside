// SPDX-License-Identifier: Apache-2.0 OR MIT
// @starside-io/nightside/armor against test-vectors/v1/armor and
// spec/armor.md, through the built WebAssembly.

import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import {
  armor,
  armorCap,
  dearmor,
  envelopeId,
  NightsideError,
  readNightsideFile,
} from "@starside-io/nightside/armor";
import { read, readJson, sha256, vectors } from "./helpers.js";

const index = readJson(`${vectors}/armor/index.json`);
const sealed = readJson(`${vectors}/sealed/index.json`);
const v1 = (path) => read(`${vectors}/${path}`);
const CODES = { invalid: "armor-invalid", "too-large": "armor-too-large" };

const coded = (code) => (e) => e instanceof NightsideError && e.code === code;

for (const vector of index.encode) {
  test(`armor writes armor/${vector.name}`, async () => {
    const block = await armor(v1(vector.envelope));
    assert.equal(block, readFileSync(`${vectors}/${vector.file}`, "utf8"));
  });
}

for (const [list, call] of [
  ["decode", dearmor],
  ["file", readNightsideFile],
]) {
  for (const vector of index[list]) {
    test(`${call.name} ${list}/${vector.name}: ${vector.expect}`, async () => {
      const input = v1(vector.file);
      if (vector.expect === "valid") {
        assert.deepEqual(await call(input, vector.compact_cap), v1(vector.envelope));
      } else {
        await assert.rejects(call(input, vector.compact_cap), coded(CODES[vector.expect]));
      }
    });
  }
}

test("the coverage of spec/armor.md A6", () => {
  const count = (list, expect) => index[list].filter((v) => v.expect === expect).length;
  assert.equal(index.encode.length, 7);
  assert.deepEqual([count("decode", "valid"), count("decode", "invalid")], [19, 23]);
  assert.equal(count("decode", "too-large"), 2);
  assert.equal(index.file.length, 7);
});

test("the A6 example: 1,870 bytes and the SHA-256 the spec gives", async () => {
  const block = await armor(v1("sealed/xwing-one-recipient.cbor"));
  assert.equal(block.length, 1870);
  assert.equal(
    sha256(new TextEncoder().encode(block)),
    "181b8d730f3dd1c9d9965231b95d96e7c7079f4d4c1d0c76ee94a77fb2d8c642",
  );
});

test("dearmor reads a string as UTF-8", async () => {
  const envelope = v1("sealed/xwing-one-recipient.cbor");
  for (const name of ["crlf", "text-around", "byte-order-mark", "spaces-inside-lines"]) {
    const text = readFileSync(`${vectors}/armor/valid/${name}.txt`, "utf8");
    assert.deepEqual(await dearmor(text, 262_144), envelope, name);
  }
  await assert.rejects(dearmor("no block here", 262_144), coded("armor-invalid"));
});

test("armor and dearmor round trip every sealed vector, the large one included", async () => {
  for (const vector of sealed.valid) {
    const envelope = v1(`sealed/${vector.file}`);
    const block = await armor(envelope);
    const b = 4 * Math.ceil(envelope.length / 3);
    assert.equal(block.length, 34 + b + Math.ceil(b / 64) + 32, vector.name);
    const pasted = block.replaceAll("\n", "\r\n");
    assert.ok(pasted.length <= (await armorCap(envelope.length)), vector.name);
    assert.deepEqual(await dearmor(pasted, envelope.length), envelope, vector.name);
    await assert.rejects(dearmor(pasted, envelope.length - 1), coded("armor-too-large"));
    assert.deepEqual(await readNightsideFile(envelope, envelope.length), envelope);
  }
});

test("armor refuses bytes that are not an envelope", async () => {
  for (const bytes of [
    new Uint8Array(0),
    new TextEncoder().encode("hello"),
    v1("http/envelopes/trailing-byte.cbor"),
  ]) {
    await assert.rejects(armor(bytes), coded("envelope-invalid"));
  }
});

test("armorCap gives A(C) of spec/armor.md A4", async () => {
  const cases = [
    [0, 1024],
    [1, 1030],
    [48, 1090],
    [49, 1096],
    [1332, 2856],
    [262_144, 361_476],
  ];
  for (const [c, a] of cases) {
    assert.equal(await armorCap(c), a, `C = ${c}`);
  }
});

test("a compact cap that is not a non-negative safe integer throws a RangeError", async () => {
  const text = v1("armor/encode/xwing-one-recipient.txt");
  for (const bad of [-1, 0.5, Number.NaN, Number.POSITIVE_INFINITY, 2 ** 53]) {
    await assert.rejects(dearmor(text, bad), RangeError);
    await assert.rejects(readNightsideFile(text, bad), RangeError);
    await assert.rejects(armorCap(bad), RangeError);
  }
});

// A fresh process records every module URL resolved and every file read,
// imports @starside-io/nightside/armor, then calls armor and dearmor.
const probe = `
const fs = process.getBuiltinModule("node:fs/promises");
const { registerHooks } = process.getBuiltinModule("node:module");
const seen = [];
const readFile = fs.readFile;
fs.readFile = function (path, ...rest) { seen.push(String(path)); return readFile.call(this, path, ...rest); };
registerHooks({ resolve(specifier, context, next) { const r = next(specifier, context); seen.push(r.url); return r; } });
const { armor, dearmor } = await import("@starside-io/nightside/armor");
const atImport = [...seen];
const envelope = new Uint8Array(process.getBuiltinModule("node:fs").readFileSync(process.argv[1]));
const block = await armor(envelope);
const afterArmor = [...seen];
await dearmor(block, envelope.length);
console.log(JSON.stringify({ atImport, afterArmor, all: seen }));
`;

test("armor loads the sender build only, dearmor the owner build, none at import", () => {
  const out = execFileSync(
    process.execPath,
    ["--input-type=module", "-e", probe, `${vectors}/sealed/xwing-one-recipient.cbor`],
    { cwd: fileURLToPath(new URL("..", import.meta.url)), encoding: "utf8" },
  );
  const { atImport, afterArmor, all } = JSON.parse(out);
  assert.ok(atImport.some((u) => u.endsWith("/dist/armor.js")));
  assert.ok(atImport.every((u) => !u.includes("/wasm/")));
  assert.ok(afterArmor.some((u) => u.endsWith("/wasm/sender/nightside_wasm_bg.wasm")));
  assert.ok(afterArmor.every((u) => !u.includes("/wasm/owner/")));
  assert.ok(all.some((u) => u.endsWith("/wasm/owner/nightside_wasm_bg.wasm")));
});

test("envelopeId gives every sealed vector's envelope id", async () => {
  const all = [...sealed.valid];
  assert.ok(all.length >= 8);
  for (const vector of all) {
    const sidecar = readJson(`${vectors}/sealed/${vector.file.replace(/\.cbor$/, ".json")}`);
    const id = await envelopeId(v1(`sealed/${vector.file}`));
    assert.equal(Buffer.from(id).toString("hex"), sidecar.envelope_id, vector.file);
  }
  await assert.rejects(envelopeId(new Uint8Array([0x82, 0x01])), coded("envelope-invalid"));
});
