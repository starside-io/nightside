// SPDX-License-Identifier: Apache-2.0 OR MIT
// Cross-implementation: the JS wrapper against the native CLI built by
// `cargo build -p nightside-cli`.
//
// - CLI init and descriptor, JS seal, CLI open.
// - CLI seal to test-vectors/v1/signed/several-recipients.cbor, JS open with
//   that descriptor's recipient keys from test/fixtures/signed-recipients.json.
//   The CLI's own key file is never read here.

import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { after, test } from "node:test";
import { open } from "@starside-io/nightside/open";
import { readDescriptor, seal } from "@starside-io/nightside/seal";
import { cli, cliPresent, read, readJson, signedKeys, vectors } from "./helpers.js";

const skip = cliPresent
  ? false
  : `native CLI not found at ${cli}; run "cargo build -p nightside-cli" to run these tests`;

const dir = mkdtempSync(join(tmpdir(), "nightside-js-"));
after(() => rmSync(dir, { recursive: true, force: true }));

function nightside(...args) {
  return execFileSync(cli, args, { encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] });
}

/** Crosses the 1,048,576-byte chunk boundary twice. */
const big = new Uint8Array(3 * 1_048_576 + 17);
for (let i = 0; i < big.length; i++) {
  big[i] = (i * 7 + 3) % 256;
}
const text = "Meet at the north gate at nine.";

test("JS seal, CLI open", { skip }, async () => {
  const keys = join(dir, "keys");
  const printed = nightside("init", "--dir", keys);
  const fingerprint = printed.match(/^fingerprint ([a-z2-7]{52})$/m)[1];
  const descriptorPath = join(dir, "descriptor.cbor");
  nightside(
    "descriptor",
    "--key",
    join(keys, "key.cbor"),
    "--out",
    descriptorPath,
    "--carrier",
    "http=https://drop.example.test/v1",
    "--limit-compact",
    "1000000",
    "--limit-message",
    "100000000",
    "--accept",
    "tip/v1",
    "--profile",
    "tip",
  );
  const drop = await readDescriptor(read(descriptorPath));
  assert.equal(drop.fingerprint, fingerprint);
  assert.deepEqual(drop.suites, ["mlkem1024-p384", "xwing"]);

  for (const suite of [undefined, "xwing"]) {
    // With sender details under the default suite, without under xwing.
    const from = suite === undefined ? "Ada, ada@example.com" : undefined;
    const sealed = await seal(drop, {
      message: text,
      files: [new File([], "empty.txt"), { name: "big.bin", bytes: big }],
      fingerprint,
      ...(suite === undefined ? {} : { suite }),
      ...(from === undefined ? {} : { from }),
    });
    const name = suite ?? "default";
    const envelopePath = join(dir, `js-${name}.nightside`);
    writeFileSync(envelopePath, sealed.envelope);
    const outDir = join(dir, `out-${name}`);
    const manifest = nightside(
      "open",
      envelopePath,
      "--out-dir",
      outDir,
      "--key",
      join(keys, "key.cbor"),
    );
    assert.match(manifest, /empty\.txt/);
    assert.match(manifest, /big\.bin/);
    if (from === undefined) {
      assert.doesNotMatch(manifest, /\/ from \//);
    } else {
      assert.ok(manifest.includes(`/ from / 2: "${from}"`), manifest);
    }
    assert.equal(readFileSync(join(outDir, "part-1"), "utf8"), text);
    assert.equal(readFileSync(join(outDir, "part-2")).length, 0);
    assert.deepEqual(new Uint8Array(readFileSync(join(outDir, "part-3"))), big);
  }
});

test("CLI seal, JS open", { skip }, async () => {
  const descriptor = `${vectors}/signed/several-recipients.cbor`;
  const fingerprint = readJson(`${vectors}/signed/several-recipients.json`).fingerprint_base32;
  const messagePath = join(dir, "message.txt");
  const emptyPath = join(dir, "empty.txt");
  const bigPath = join(dir, "big.bin");
  writeFileSync(messagePath, text);
  writeFileSync(emptyPath, new Uint8Array(0));
  writeFileSync(bigPath, big);
  for (const suite of ["mlkem1024-p384", "xwing"]) {
    // With sender details under mlkem1024-p384, without under xwing.
    const from = suite === "xwing" ? undefined : "Ada, ada@example.com";
    const envelopePath = join(dir, `cli-${suite}.nightside`);
    nightside(
      "seal",
      ...(from === undefined ? [] : ["--from", from]),
      "--to",
      descriptor,
      "--fingerprint",
      fingerprint,
      "--type",
      "contact/v1",
      "--profile",
      "contact",
      "--suite",
      suite,
      "--message",
      messagePath,
      "--file",
      emptyPath,
      "--file",
      bigPath,
      "--out",
      envelopePath,
    );
    const envelope = read(envelopePath);
    const keys = signedKeys("several-recipients", suite);
    assert.equal(keys.length, 2);
    for (const key of keys) {
      const opened = await open(envelope, [key]);
      assert.equal(opened.type, "contact/v1");
      assert.equal(opened.from, from);
      assert.equal("from" in opened, from !== undefined);
      assert.equal(opened.body, 1);
      assert.deepEqual(
        opened.parts.map(({ kind, name }) => ({ kind, name })),
        [
          { kind: "text", name: undefined },
          { kind: "file", name: "empty.txt" },
          { kind: "file", name: "big.bin" },
        ],
      );
      assert.equal(new TextDecoder().decode(opened.parts[0].bytes), text);
      assert.equal(opened.parts[1].bytes.length, 0);
      assert.deepEqual(opened.parts[2].bytes, big);
    }
  }
});
