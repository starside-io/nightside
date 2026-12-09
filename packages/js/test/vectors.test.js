// SPDX-License-Identifier: Apache-2.0 OR MIT
// readDescriptor against test-vectors/v1/signed and open against
// test-vectors/v1/sealed, through the built WebAssembly.

import assert from "node:assert/strict";
import { readdirSync } from "node:fs";
import { test } from "node:test";
import { NightsideError, open } from "@starside-io/nightside/open";
import { readDescriptor } from "@starside-io/nightside/seal";
import { hex, read, readJson, ruleBytes, sha256, toHex, vectors } from "./helpers.js";

const signed = readJson(`${vectors}/signed/index.json`);
const sealed = readJson(`${vectors}/sealed/index.json`);

for (const vector of signed.valid) {
  test(`readDescriptor accepts signed/${vector.file}`, async () => {
    const sidecar = readJson(`${vectors}/signed/${vector.name}.json`);
    const drop = await readDescriptor(read(`${vectors}/signed/${vector.file}`));
    assert.equal(drop.fingerprint, sidecar.fingerprint_base32);
    assert.ok(Object.isFrozen(drop));
    assert.ok(drop.suites.length > 0 && drop.accepts.length > 0 && drop.profiles.length > 0);
  });
}

test("readDescriptor reports suites in the owner's order", async () => {
  const drop = await readDescriptor(read(`${vectors}/signed/several-recipients.cbor`));
  assert.deepEqual(drop.suites, ["mlkem1024-p384", "xwing"]);
  assert.deepEqual(drop.accepts, ["contact/v1", "tip/v1"]);
  assert.deepEqual(drop.profiles, ["tip", "contact"]);
});

const invalidSigned = readdirSync(`${vectors}/signed/invalid`).filter((f) => f.endsWith(".cbor"));
assert.equal(invalidSigned.length, signed.invalid.length);
for (const file of invalidSigned) {
  test(`readDescriptor rejects signed/invalid/${file}`, async () => {
    await assert.rejects(
      readDescriptor(read(`${vectors}/signed/invalid/${file}`)),
      (e) => e instanceof NightsideError && e.code === "descriptor-invalid",
    );
  });
}

function keysOf(sidecar) {
  return sidecar.recipients.map((r) => ({
    kid: hex(r.kid),
    suite: sidecar.suite,
    privateKey: hex(r.private_key),
  }));
}

for (const vector of sealed.valid) {
  test(`open opens sealed/${vector.file} with each recipient key`, async () => {
    const sidecar = readJson(`${vectors}/sealed/${vector.name}.json`);
    const envelope = read(`${vectors}/sealed/${vector.file}`);
    for (const key of keysOf(sidecar)) {
      const opened = await open(envelope, [key]);
      assert.equal(toHex(opened.id), sidecar.envelope_id);
      assert.equal(opened.parts.length, sidecar.parts.length);
      sidecar.parts.forEach((expected, i) => {
        const got = opened.parts[i].bytes;
        assert.equal(got.length, expected.size);
        assert.equal(sha256(got), expected.sha256);
        const plaintext =
          expected.plaintext === undefined ? ruleBytes(expected.size) : hex(expected.plaintext);
        assert.deepEqual(got, plaintext);
      });
    }
  });
}

test("open returns the manifest fields of sealed/mlkem1024-p384-all-fields", async () => {
  const sidecar = readJson(`${vectors}/sealed/mlkem1024-p384-all-fields.json`);
  const opened = await open(
    read(`${vectors}/sealed/mlkem1024-p384-all-fields.cbor`),
    keysOf(sidecar),
  );
  assert.equal(opened.type, "secret/v1");
  assert.equal(opened.from, "Ana, desk 4");
  assert.equal(opened.body, 1);
  assert.deepEqual(
    opened.parts.map(({ kind, name, media }) => ({ kind, name, media })),
    [
      { kind: "text", name: "note", media: "text/markdown" },
      { kind: "json", name: "meta.json", media: "application/json" },
      { kind: "file", name: "report.csv", media: "text/csv" },
      { kind: "secret", name: "Staging API key", media: undefined },
      { kind: "ref", name: "ticket", media: "text/uri-list" },
    ],
  );
  assert.equal("media" in opened.parts[3], false, "an absent field is left out");
});

for (const vector of sealed.invalid) {
  test(`open rejects sealed/${vector.file}`, async () => {
    const sidecar = readJson(`${vectors}/sealed/${vector.file.replace(/\.cbor$/, ".json")}`);
    await assert.rejects(
      open(read(`${vectors}/sealed/${vector.file}`), keysOf(sidecar)),
      (e) => e instanceof NightsideError && e.code === "open-failed",
    );
  });
}

test("open wipes the keys layout it passes in", async () => {
  const sidecar = readJson(`${vectors}/sealed/xwing-one-recipient.json`);
  const envelope = read(`${vectors}/sealed/xwing-one-recipient.cbor`);
  await open(envelope, keysOf(sidecar)); // instantiates the module the glue holds
  const glue = await import("../dist/wasm/owner/nightside_wasm.js");
  const keys = new Uint8Array([1, 0, 0, 0, 2, 0, 0, 0, 0x6b, 0x31, 5, 0, 0, 0, 0x78, 0x77, 0x69]);
  assert.throws(() => glue.open(envelope, keys), /malformed call/);
  assert.deepEqual(keys, new Uint8Array(keys.length));
});
