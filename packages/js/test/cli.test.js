// SPDX-License-Identifier: Apache-2.0 OR MIT
// Cross-implementation: the JS wrapper against the native CLI built by
// `cargo build -p nightside-cli`.
//
// - CLI init and descriptor, JS seal, CLI open.
// - CLI seal to test-vectors/v1/signed/several-recipients.cbor, JS open with
//   that descriptor's recipient keys from test/fixtures/signed-recipients.json.
// - CLI init, JS readKeyFile on that key file (a test key, made in a
//   temporary directory with HOME and XDG pointed there), JS describeDrop,
//   and the reply-to file of CLI open read and written in JS.

import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { after, test } from "node:test";
import {
  describeDrop,
  open,
  readKeyFile,
  readReplyTo,
  replyToText,
  sealReply,
} from "@starside-io/nightside/open";
import { readDescriptor, seal } from "@starside-io/nightside/seal";
import {
  assertBuilt,
  cli,
  cliPresent,
  read,
  readJson,
  signedKeys,
  skipUnlessBuilt,
  toHex,
  vectors,
} from "./helpers.js";

const missing = `native CLI not found at ${cli}; run "cargo build -p nightside-cli" to run these tests`;
const skip = skipUnlessBuilt(cliPresent, missing);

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
  assertBuilt(cliPresent, missing);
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
  assertBuilt(cliPresent, missing);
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

test("CLI init, JS readKeyFile: the same fingerprint, keys that open, a reply-to file read and written alike", {
  skip,
}, async () => {
  assertBuilt(cliPresent, missing);
  // Test keys only: HOME and the XDG directories point into the temporary directory.
  const home = join(dir, "home");
  const env = {
    ...process.env,
    HOME: home,
    XDG_CONFIG_HOME: join(home, "config"),
    XDG_STATE_HOME: join(home, "state"),
  };
  const run = (...args) =>
    execFileSync(cli, args, { encoding: "utf8", stdio: ["ignore", "pipe", "pipe"], env });
  const keyDir = join(dir, "keyfile");
  const keyPath = join(keyDir, "key.cbor");
  const fingerprint = run("init", "--dir", keyDir).match(/^fingerprint ([a-z2-7]{52})$/m)[1];
  const descriptorPath = join(dir, "keyfile-descriptor.cbor");
  run(
    ...["descriptor", "--key", keyPath, "--out", descriptorPath],
    ...["--carrier", "http=https://drop.example.test/v1", "--carrier-max", "5000000"],
    ...["--limit-compact", "1000000", "--limit-message", "100000000"],
    ...["--accept", "contact/v1", "--profile", "contact"],
  );

  const bytes = read(keyPath);
  const before = bytes.slice();
  const file = await readKeyFile(bytes);
  assert.deepEqual(bytes, before, "the caller's bytes are left as they were");
  assert.equal(file.fingerprint, fingerprint);
  assert.equal(file.owner.ed25519Seed.length, 32);
  assert.equal(file.owner.mlDsa87Seed.length, 32);
  assert.deepEqual(
    file.keys.map((k) => [k.kid.length, k.suite, k.privateKey.length]),
    [
      [8, "mlkem1024-p384", 32],
      [8, "xwing", 32],
    ],
  );

  const drop = await readDescriptor(read(descriptorPath));
  assert.deepEqual(await describeDrop(drop), {
    fingerprint,
    suites: ["mlkem1024-p384", "xwing"],
    carriers: [{ kind: "http", addresses: ["https://drop.example.test/v1"], max: 5000000 }],
    profiles: [{ name: "contact", ttl: 2_592_000, archive: false }],
    recipients: [{ kid: toHex(file.keys[0].kid), suites: ["mlkem1024-p384", "xwing"] }],
    limits: { compact: 1000000, message: 100000000 },
  });
  await assert.rejects(describeDrop(new Uint8Array([1, 2, 3])), { code: "descriptor-invalid" });

  // The key file's keys open what JS sealed; the CLI writes the reply-to
  // file of the same message, which JS reads to the same target and writes
  // byte for byte.
  const sealed = await seal(drop, { message: text, type: "contact/v1", profile: "contact" });
  const opened = await open(sealed.envelope, file.keys);
  assert.equal(opened.profile, "contact");
  assert.equal(opened.canReply, true);
  const envelopePath = join(dir, "keyfile.nightside");
  writeFileSync(envelopePath, sealed.envelope);
  const outDir = join(dir, "keyfile-out");
  run("open", envelopePath, "--out-dir", outDir, "--key", keyPath);
  const replyTo = read(join(outDir, "reply-to"));
  const target = await readReplyTo(replyTo);
  assert.deepEqual({ ...target }, { ...opened.replyTarget });
  assert.equal(await replyToText(opened.replyTarget), new TextDecoder().decode(replyTo));
  await assert.rejects(readReplyTo(new TextEncoder().encode("nightside reply target 1\n")), {
    code: "request-invalid",
  });
  // The owner seeds are the descriptor's: a reply signs.
  const reply = await sealReply(drop, file.owner, target, { message: "Received." });
  assert.equal(reply.receiptIdText, target.receiptIdText);

  file.wipe();
  for (const b of [
    file.owner.ed25519Seed,
    file.owner.mlDsa87Seed,
    ...file.keys.map((k) => k.privateKey),
  ]) {
    assert.ok(b.every((x) => x === 0));
  }
  await assert.rejects(readKeyFile(new Uint8Array([0xa0])), { code: "key-invalid" });
});
