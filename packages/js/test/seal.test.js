// SPDX-License-Identifier: Apache-2.0 OR MIT
// seal: selection rules, rejections, fresh entropy, and a round trip
// through open with the signed vector recipient keys.

import assert from "node:assert/strict";
import { test } from "node:test";
import { open } from "@nightside/js/open";
import { readDescriptor, seal } from "@nightside/js/seal";
import { read, readJson, signedKeys, vectors } from "./helpers.js";

const minimal = read(`${vectors}/signed/minimal.cbor`);
const several = read(`${vectors}/signed/several-recipients.cbor`);
const minimalFingerprint = readJson(`${vectors}/signed/minimal.json`).fingerprint_base32;

test("seal then open, every recipient with a key for the suite", async () => {
  const drop = await readDescriptor(several);
  for (const suite of ["mlkem1024-p384", "xwing"]) {
    const sealed = await seal(drop, {
      message: "Meet at the north gate at nine.",
      files: [
        new File([new Uint8Array([1, 2, 3])], "a.bin"),
        new Blob([new Uint8Array(0)]),
        { name: "given.txt", bytes: new Uint8Array([9]) },
        { bytes: new Uint8Array([8]) },
      ],
      type: "tip/v1",
      profile: "tip",
      suite,
    });
    assert.equal(sealed.id.length, 32);
    const keys = signedKeys("several-recipients", suite);
    assert.equal(keys.length, 2);
    for (const key of keys) {
      const opened = await open(sealed.envelope, [key]);
      assert.deepEqual(opened.id, sealed.id);
      assert.equal(opened.type, "tip/v1");
      assert.equal(opened.body, 1);
      assert.deepEqual(
        opened.parts.map(({ kind, name }) => ({ kind, name })),
        [
          { kind: "text", name: undefined },
          { kind: "file", name: "a.bin" },
          { kind: "file", name: undefined },
          { kind: "file", name: "given.txt" },
          { kind: "file", name: undefined },
        ],
      );
      assert.equal(
        new TextDecoder().decode(opened.parts[0].bytes),
        "Meet at the north gate at nine.",
      );
      assert.deepEqual(opened.parts[1].bytes, new Uint8Array([1, 2, 3]));
      assert.equal(opened.parts[2].bytes.length, 0);
      assert.ok(opened.parts.every((p) => !("media" in p)));
    }
  }
});

test("seal takes descriptor bytes, defaults the only type and profile, and the first suite", async () => {
  const sealed = await seal(minimal, { message: new Uint8Array([104, 105]) });
  const opened = await open(sealed.envelope, signedKeys("minimal"));
  assert.equal(opened.type, "tip/v1");
  assert.deepEqual(opened.parts[0].bytes, new Uint8Array([104, 105]));
});

test("no message means no body", async () => {
  const sealed = await seal(minimal, { files: [{ bytes: new Uint8Array([1]) }] });
  const opened = await open(sealed.envelope, signedKeys("minimal"));
  assert.equal("body" in opened, false);
  assert.equal(opened.parts.length, 1);
});

test("two seals of the same input differ, and both open", async () => {
  const options = { message: "same", fingerprint: minimalFingerprint };
  const a = await seal(minimal, options);
  const b = await seal(minimal, options);
  assert.notDeepEqual(a.envelope, b.envelope);
  assert.notDeepEqual(a.id, b.id);
  for (const sealed of [a, b]) {
    const opened = await open(sealed.envelope, signedKeys("minimal"));
    assert.equal(new TextDecoder().decode(opened.parts[0].bytes), "same");
  }
});

test("seal re-verifies the descriptor, whatever the Drop says", async () => {
  const drop = await readDescriptor(minimal);
  const tampered = new Uint8Array(minimal);
  tampered[tampered.length - 1] ^= 1;
  await assert.rejects(readDescriptor(tampered), /owner signature does not verify/);
  await assert.rejects(seal(tampered, { message: "x" }), /owner signature does not verify/);
  await assert.rejects(
    seal({ ...drop, bytes: tampered }, { message: "x" }),
    /owner signature does not verify/,
  );
});

test("seal rejects a wrong or malformed fingerprint", async () => {
  const other = readJson(`${vectors}/signed/all-fields.json`).fingerprint_base32;
  await assert.rejects(seal(minimal, { fingerprint: other }), /does not match.*nothing sealed/);
  await assert.rejects(seal(minimal, { fingerprint: "abc" }), /52 characters/);
  await seal(minimal, { fingerprint: minimalFingerprint });
});

test("seal rejects an unlisted type, profile or suite", async () => {
  await assert.rejects(seal(minimal, { type: "tip/v2" }), /does not accept type 'tip\/v2'/);
  await assert.rejects(seal(minimal, { profile: "secret" }), /does not offer profile secret/);
  await assert.rejects(seal(minimal, { profile: "nope" }), /unknown profile 'nope'/);
  await assert.rejects(seal(minimal, { suite: "mlkem1024-p384" }), /does not list suite/);
  await assert.rejects(seal(minimal, { suite: "hqc" }), /reserved and not supported/);
  await assert.rejects(seal(minimal, { suite: "nope" }), /unknown suite 'nope'/);
});

test("seal requires type and profile when several are offered", async () => {
  await assert.rejects(seal(several, { profile: "tip" }), /several types/);
  await assert.rejects(seal(several, { type: "tip/v1" }), /several profiles/);
});

test("seal throws when crypto.getRandomValues is missing", async () => {
  await readDescriptor(minimal);
  const saved = Object.getOwnPropertyDescriptor(globalThis, "crypto");
  Object.defineProperty(globalThis, "crypto", { value: undefined, configurable: true });
  try {
    await assert.rejects(seal(minimal, { message: "x" }), /getRandomValues is not available/);
  } finally {
    Object.defineProperty(globalThis, "crypto", saved);
  }
});

test("seal wipes the entropy and request it passes in", async () => {
  // The wrapper's own buffers are not reachable from here; check the export
  // contract on the glue instead: both arguments come back zeroed.
  await readDescriptor(minimal); // instantiates the module the glue holds
  const glue = await import("../dist/wasm/sender/nightside_wasm.js");
  const request = new Uint8Array([0xff, 0xff, 0xff, 0xff, 1, 2, 3]);
  const entropy = new Uint8Array(32).fill(7);
  assert.throws(() => glue.seal(minimal, request, entropy), /malformed call/);
  assert.deepEqual(request, new Uint8Array(request.length));
  assert.deepEqual(entropy, new Uint8Array(32));
});
