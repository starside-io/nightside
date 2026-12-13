// SPDX-License-Identifier: Apache-2.0 OR MIT
// The plugin-seed bridge, @starside-io/nightside-mcp/tools (spec/plugins.md
// P13): build check 11, resolveRef, and that /tools loads none of the
// server.

import assert from "node:assert/strict";
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import { moduleFragment, NightsideToolError, nightsideTools, resolveRef } from "../dist/tools.js";
import { Client, tempHome } from "./helpers.js";

const ID = "c".repeat(52);
const HOUR = 1_796_637_600; // 2026-12-07T10:00:00Z

/** A messages folder with one message as the server stores it. */
function fixture(home) {
  const dir = join(home.dir, "messages");
  const m = join(dir, ID);
  mkdirSync(m, { recursive: true, mode: 0o700 });
  writeFileSync(join(m, "part-1"), "Hello there.", { mode: 0o600 });
  writeFileSync(join(m, "part-2"), "%PDF", { mode: 0o600 });
  writeFileSync(
    join(m, "message.json"),
    JSON.stringify({
      v: 1,
      id: ID,
      profile: "contact",
      hour: HOUR,
      canReply: false,
      type: "contact/v1",
      from: "Ann",
      body: 1,
      parts: [
        { part: 1, kind: "text", size: 12 },
        { part: 2, kind: "file", size: 4, name: "a.pdf", media: "application/pdf" },
      ],
    }),
    { mode: 0o600 },
  );
  return dir;
}

test("check 11: nightsideTools gives the same names, kinds, schemas and results as the server, and moduleFragment's tool lists match", async () => {
  const home = tempHome();
  const dir = fixture(home);
  const key = join(home.dir, "no-key.cbor");
  const client = new Client(
    ["--key", key, "--dir", dir, "--enable", "ack", "--enable", "reply"],
    home.env,
  );
  try {
    await client.initialize();
    const listed = (await client.request("tools/list")).result.tools;
    const tools = nightsideTools({ key, dir, enable: ["ack", "reply"] });
    assert.deepEqual(
      tools.map((t) => t.name.replace(".", "_")),
      listed.map((t) => t.name),
    );
    for (const [i, t] of tools.entries()) {
      assert.equal(listed[i].title, t.title);
      assert.equal(listed[i].description, t.summary);
      assert.deepEqual(listed[i].inputSchema, t.inputSchema);
      assert.deepEqual(listed[i].annotations, t.annotations);
      assert.deepEqual(Object.keys(t.annotations).sort(), [
        "destructiveHint",
        "idempotentHint",
        "openWorldHint",
        "readOnlyHint",
      ]);
    }
    // Kinds against the fragment.
    const byKind = (kind) => tools.filter((t) => t.kind === kind).map((t) => t.name);
    assert.deepEqual(byKind("read"), moduleFragment.tools.read);
    assert.deepEqual(byKind("write"), moduleFragment.tools.write);
    assert.deepEqual(byKind("needs-ok"), moduleFragment.tools.needsOk);
    assert.deepEqual(moduleFragment.permissions, {
      network: "drops",
      files: "own",
      connectors: [],
    });
    assert.deepEqual(moduleFragment.events.emits, [
      "nightside.message.stored",
      "nightside.message.labelled",
      "nightside.message.acknowledged",
      "nightside.reply.posted",
    ]);
    // Without enable: ack and reply are not there.
    assert.deepEqual(
      nightsideTools({ key, dir }).map((t) => t.name),
      [
        ...moduleFragment.tools.read.slice(0, 3),
        "nightside.collect",
        "nightside.messages",
        "nightside.read",
        "nightside.label",
      ],
    );

    // Results: the same for the same call.
    const byName = new Map(tools.map((t) => [t.name, t]));
    const same = async (verb, input) => {
      const server = await client.call(verb, input);
      try {
        const result = await byName.get(`nightside.${verb}`).handler(input);
        assert.equal(server.isError, false, verb);
        assert.deepEqual(server.structuredContent, result, verb);
      } catch (e) {
        assert.ok(e instanceof NightsideToolError, String(e));
        const error = { code: e.code, message: e.message };
        if (e.detail !== undefined) {
          error.detail = e.detail;
        }
        assert.equal(server.isError, true, verb);
        assert.deepEqual(server.structuredContent, { error }, verb);
      }
    };
    await same("status", {});
    await same("messages", {});
    await same("messages", { limit: 1, after: ID });
    await same("read", { id: ID });
    await same("read", { id: ID, part: 1, offset: 6 });
    await same("read", { id: "d".repeat(52) });
    await same("read", { id: "nope" });
    await same("read", { id: ID, extra: 1 });
    await same("inbox", {});
    await same("ack", { ids: [ID] });
    await same("reply", { id: ID, text: "x" });
    await same("label", { id: ID, labels: ["seen"] });
    await same("read", { id: ID });

    const read = await byName.get("nightside.read").handler({ id: ID });
    assert.deepEqual(read.untrusted.parts, [
      { part: 1, kind: "text", size: 12, text: "Hello there.", offset: 0, more: false },
      {
        part: 2,
        kind: "file",
        size: 4,
        name: "a.pdf",
        media: "application/pdf",
        path: join(dir, ID, "part-2"),
      },
    ]);
    assert.equal(read.untrusted.body, 1);
    await client.close();
  } finally {
    client.stop();
    home.remove();
  }
});

test("P13: handlers check their own input and throw NightsideToolError", async () => {
  const home = tempHome();
  try {
    const [status, , , , messages] = nightsideTools({
      dir: join(home.dir, "m"),
      key: join(home.dir, "k"),
    });
    await assert.rejects(
      status.handler({ x: 1 }),
      (e) => e instanceof NightsideToolError && e.code === "invalid_input",
    );
    await assert.rejects(messages.handler(null), { code: "invalid_input" });
    await assert.rejects(messages.handler({ limit: 0 }), { code: "invalid_input" });
    await assert.rejects(messages.handler({ limit: 257 }), { code: "invalid_input" });
    assert.deepEqual(await messages.handler({}), { messages: [] });
    assert.ok(Object.isFrozen(status.inputSchema));
  } finally {
    home.remove();
  }
});

test("P13, P14: resolveRef labels a message from checked facts only", async () => {
  const home = tempHome();
  try {
    const dir = fixture(home);
    const ref = `module://nightside/message/${ID}`;
    assert.deepEqual(await resolveRef(ref, { dir }), {
      status: "resolved",
      ref,
      label: "contact message, 2 parts, 7 December 2026 10:00",
      detail: { id: ID, profile: "contact", hour: HOUR, parts: 2, canReply: false },
    });
    const missing = await resolveRef(`module://nightside/message/${"d".repeat(52)}`, { dir });
    assert.equal(missing.status, "unavailable");
    for (const bad of [
      "module://nightside/message/../x",
      "module://other/message/x",
      "",
      `${ref}/`,
    ]) {
      assert.equal((await resolveRef(bad, { dir })).status, "unavailable", bad);
    }
  } finally {
    home.remove();
  }
});

test("P13: importing /tools loads none of the stdio server", () => {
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
  visit(new URL("../dist/tools.js", import.meta.url));
  const files = [...seen].map((u) => fileURLToPath(u).split("/dist/")[1]);
  for (const server of ["server.js", "jsonrpc.js", "bin.js", "args.js", "index.js"]) {
    assert.ok(!files.includes(server), `/tools loads ${server}`);
  }
  assert.ok(files.includes("toolset.js"));
});
