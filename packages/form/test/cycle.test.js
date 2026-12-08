// SPDX-License-Identifier: Apache-2.0 OR MIT
// The real path: the form's flow with the real getDescriptor, seal and send,
// the sender module loaded through the pinned hash check, against
// @nightside/drop in process over memoryStore. The owner then lists,
// fetches and opens the stored envelope. The client's fetch hands each
// request to drop.fetch with no socket (as packages/drop/test/cycle.test.js
// does): the descriptors list https://drop.example.com/v1.

import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import { createDrop, memoryStore } from "@nightside/drop";
import { fetchMessage, inbox, open } from "@nightside/js/open";
import { readConfig, Sender } from "../dist/logic.js";
import { pinSenderWasm } from "../dist/wasm.js";

const root = new URL("../../../", import.meta.url);
const vectors = new URL("test-vectors/v1/", root);
const read = (path) => new Uint8Array(readFileSync(new URL(path, vectors)));
const hex = (text) => new Uint8Array(Buffer.from(text, "hex"));

const ORIGIN = "https://drop.example.com";
const TO = `${ORIGIN}/v1`;
const FP = "rr6gbckj44s6mx7eo5bwzfzaeykj4q43q2xi5fsqnzlib3wadfhq";
const sidecar = JSON.parse(readFileSync(new URL("signed/minimal.json", vectors), "utf8"));
const owner = {
  ed25519Seed: hex(sidecar.owner_ed25519_seed),
  mlDsa87Seed: hex(sidecar.owner_ml_dsa_87_seed),
};
const recipientKeys = JSON.parse(
  readFileSync(new URL("packages/js/test/fixtures/http-drop-recipients.json", root), "utf8"),
).keys.map((k) => ({ kid: hex(k.kid), suite: k.suite, privateKey: hex(k.private_key) }));

// The sender module, served from the script's origin and pinned to its hash.
const WASM_URL = new URL("https://www.example.org/nightside-form.wasm");
const moduleBytes = new Uint8Array(
  readFileSync(
    new URL("wasm/sender/nightside_wasm_bg.wasm", import.meta.resolve("@nightside/js/seal")),
  ),
);
let wasmFetches = 0;
pinSenderWasm(WASM_URL, createHash("sha256").update(moduleBytes).digest("hex"), async (url) => {
  assert.equal(String(url), WASM_URL.href);
  wasmFetches++;
  return new Response(moduleBytes.slice(), { status: 200 });
});

/** A fetch that hands every request for ORIGIN to drop.fetch, and counts them. */
function routeTo(drop, seen = []) {
  return async (url, init) => {
    const text = String(url);
    assert.ok(text.startsWith(`${ORIGIN}/`), `unexpected host in ${text}`);
    seen.push(`${init?.method ?? "GET"} ${text}`);
    return drop.fetch(new Request(text, init));
  };
}

test("a message and a file sealed by the form arrive intact", async () => {
  const drop = await createDrop({
    descriptor: read("http/descriptors/drop.cbor"),
    store: memoryStore(),
  });
  const seen = [];
  const fetch = routeTo(drop, seen);
  const config = readConfig({ to: TO, fingerprint: FP, profile: null, type: null });
  const sender = new Sender(config, undefined, fetch);

  const message = "Meet at the north gate at nine.";
  const fileBytes = new TextEncoder().encode("a,b\n1,2\n");
  await sender.submit({ message, files: [new File([fileBytes], "table.csv")] });
  assert.deepEqual(seen, [`GET ${ORIGIN}/.well-known/nightside`, `POST ${TO}/messages`]);
  assert.equal(wasmFetches, 1);

  const d = await sender.descriptor();
  const page = await inbox(d, owner, { fetch });
  assert.equal(page.entries.length, 1);
  const envelope = await fetchMessage(d, owner, page.entries[0].idText, { fetch });
  const opened = await open(envelope, recipientKeys);
  assert.equal(opened.type, "contact/v1");
  assert.equal(opened.body, 1);
  assert.equal(opened.parts.length, 2);
  assert.equal(opened.parts[0].kind, "text");
  assert.equal(new TextDecoder().decode(opened.parts[0].bytes), message);
  assert.equal(opened.parts[1].kind, "file");
  assert.equal(opened.parts[1].name, "table.csv");
  assert.deepEqual(opened.parts[1].bytes, fileBytes);
});

test("the real refusals: another fingerprint, a profile not offered, too large", async () => {
  const drop = await createDrop({
    descriptor: read("http/descriptors/drop-max.cbor"),
    store: memoryStore(),
  });
  const seen = [];
  const fetch = routeTo(drop, seen);
  const input = { message: "hello", files: [] };
  const reason = async (attributes, given = input) => {
    try {
      await new Sender(readConfig({ to: TO, ...attributes }), undefined, fetch).submit(given);
    } catch (e) {
      return e.reason;
    }
    return "sent";
  };

  assert.equal(await reason({ fingerprint: "a".repeat(52) }), "fingerprint");
  assert.equal(await reason({ profile: "secret", type: "secret/v1" }), "profile");
  assert.equal(await reason({ type: "report/v1" }), "type");
  // drop-max: its http carrier takes at most 1,024 bytes, and no sealed
  // envelope is that small. Nothing is posted.
  assert.equal(await reason({ fingerprint: FP }), "tooLarge");
  assert.ok(
    seen.every((line) => line.startsWith("GET ")),
    seen.join(", "),
  );

  // minimal.cbor offers tip only: the default profile contact is refused.
  const tipOnly = await createDrop({
    descriptor: read("signed/minimal.cbor"),
    store: memoryStore(),
  });
  const onlyTip = new Sender(readConfig({ to: TO }), undefined, routeTo(tipOnly));
  await assert.rejects(onlyTip.submit(input), (e) => e.reason === "profile");
});
