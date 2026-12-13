// SPDX-License-Identifier: Apache-2.0 OR MIT
// Rules of spec/plugins.md P8 and P15 that the larger runs do not show on
// their own: no symbolic link inside the folder is followed (rule 8), a key
// file others can read is refused (P8), one network tool at a time (rule
// 10), log lines without ids or paths (rule 9), and the leak scanner of
// check 2 itself.

import assert from "node:assert/strict";
import { chmodSync, mkdirSync, symlinkSync, writeFileSync } from "node:fs";
import { createServer } from "node:http";
import { join } from "node:path";
import { test } from "node:test";
import { nightsideTools } from "../dist/tools.js";
import {
  assertNoSecrets,
  Client,
  freePort,
  runCli,
  skipWithoutBinaries,
  tempHome,
} from "./helpers.js";

const ID = "e".repeat(52);

function message(dir, id, parts) {
  const m = join(dir, id);
  mkdirSync(m, { recursive: true, mode: 0o700 });
  writeFileSync(
    join(m, "message.json"),
    JSON.stringify({
      v: 1,
      id,
      profile: "contact",
      hour: 0,
      canReply: false,
      type: "contact/v1",
      parts: parts.map((kind, i) => ({ part: i + 1, kind, size: 6 })),
    }),
  );
  return m;
}

test("rule 8: a symbolic link inside the folder is not followed, neither for a message nor for a part", async () => {
  const home = tempHome();
  try {
    const dir = join(home.dir, "messages");
    const outside = join(home.dir, "outside");
    // A message directory elsewhere, linked into the folder.
    message(outside, ID, ["text"]);
    writeFileSync(join(outside, ID, "part-1"), "secret");
    mkdirSync(dir, { recursive: true });
    symlinkSync(join(outside, ID), join(dir, ID));
    // A real message whose part files are links out of the folder.
    const other = "f".repeat(52);
    const m = message(dir, other, ["text", "file"]);
    writeFileSync(join(home.dir, "private.txt"), "secret");
    symlinkSync(join(home.dir, "private.txt"), join(m, "part-1"));
    symlinkSync(join(home.dir, "private.txt"), join(m, "part-2"));
    // A link where a message's metadata would be.
    const third = "g".repeat(52);
    mkdirSync(join(dir, third));
    symlinkSync(join(outside, ID, "message.json"), join(dir, third, "message.json"));

    const tools = new Map(
      nightsideTools({ dir, key: join(home.dir, "k") }).map((t) => [t.name, t]),
    );
    const listed = await tools.get("nightside.messages").handler({});
    assert.deepEqual(listed.messages.map((x) => x.id).sort(), [other, third].sort());
    await assert.rejects(tools.get("nightside.read").handler({ id: ID }), { code: "not_found" });
    const read = await tools.get("nightside.read").handler({ id: other });
    for (const part of read.untrusted.parts) {
      assert.equal(part.text, undefined);
      assert.equal(part.path, undefined);
    }
    assert.ok(!JSON.stringify(read).includes("secret"));
    // The linked metadata is not read: unknown profile, not shown.
    const linked = listed.messages.find((x) => x.id === third);
    assert.equal(linked.profile, null);
    assert.equal(linked.shown, false);
  } finally {
    home.remove();
  }
});

test("P8: a key file group or others can read is refused, as the CLI refuses it", {
  skip: skipWithoutBinaries,
}, async () => {
  const home = tempHome();
  try {
    await runCli(["init", "--dir", join(home.dir, "keys")], home.env);
    const key = join(home.dir, "keys", "key.cbor");
    chmodSync(key, 0o644);
    const tools = new Map(
      nightsideTools({ key, at: "https://127.0.0.1:9/v1", dir: join(home.dir, "m") }).map((t) => [
        t.name,
        t,
      ]),
    );
    const status = await tools.get("nightside.status").handler({});
    assert.deepEqual(status.keyFile, { configured: true, readable: false });
    await assert.rejects(tools.get("nightside.inbox").handler({}), {
      code: "unavailable",
      message:
        "The key file can be read by group or others: run chmod 600 on it, as the CLI asks, and call again.",
    });
    chmodSync(key, 0o600);
    const fine = await tools.get("nightside.status").handler({});
    assert.equal(fine.keyFile.readable, true);
    assert.match(fine.keyFile.fingerprint, /^[a-z2-7]{52}$/);
  } finally {
    home.remove();
  }
});

test("rule 10: the server runs at most one tool that reaches the network at once", {
  skip: skipWithoutBinaries,
}, async () => {
  const home = tempHome();
  let inFlight = 0;
  let most = 0;
  let calls = 0;
  const slow = createServer((_req, res) => {
    calls++;
    inFlight++;
    most = Math.max(most, inFlight);
    setTimeout(() => {
      inFlight--;
      res.writeHead(503);
      res.end();
    }, 150);
  });
  const port = await freePort();
  await new Promise((resolve) => slow.listen(port, "127.0.0.1", resolve));
  try {
    await runCli(["init", "--dir", join(home.dir, "keys")], home.env);
    const client = new Client(
      [
        "--key",
        join(home.dir, "keys", "key.cbor"),
        "--at",
        `https://127.0.0.1:${port}/v1`,
        "--dir",
        join(home.dir, "messages"),
        "--insecure-plain-http-loopback",
      ],
      home.env,
    );
    try {
      await client.initialize();
      const answers = await Promise.all([
        client.error("descriptor"),
        client.error("inbox"),
        client.error("collect"),
        client.error("descriptor"),
      ]);
      for (const a of answers) {
        assert.equal(a.code, "unavailable");
      }
      assert.equal(calls, 4);
      assert.equal(most, 1, "two network tools ran at once");
      // Rule 9: one line per call, the tool, the code and the time; no id, no path, no address.
      const lines = client.stderr.trim().split("\n");
      for (const line of lines) {
        assert.doesNotMatch(line, /[a-z2-7]{52}|127\.0\.0\.1|\//);
      }
      assert.equal(lines.filter((l) => / nightside\.\w+ unavailable$/.test(l)).length, 4);
      await client.close();
    } finally {
      client.stop();
    }
  } finally {
    slow.close();
    home.remove();
  }
});

test("check 2: the scanner itself finds a key in hex, base64 or part, and a receipt phrase", () => {
  const secret = new Uint8Array(32).map((_, i) => i * 7 + 1);
  const hex = Buffer.from(secret).toString("hex");
  assert.throws(() => assertNoSecrets([`x ${hex} y`], [secret]));
  assert.throws(() => assertNoSecrets([Buffer.from(secret).toString("base64")], [secret]));
  assert.throws(() => assertNoSecrets([hex.slice(16, 48)], [secret]));
  assert.throws(() => assertNoSecrets(["Words: Apple Banana"], [], ["apple banana"]));
  assertNoSecrets(["nothing here"], [secret], ["apple banana"]);
});
