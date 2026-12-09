// SPDX-License-Identifier: Apache-2.0 OR MIT
// The real path: the form's flow with the real getDescriptor, seal and send,
// the sender module loaded through the pinned hash check, against
// @starside-io/nightside-drop in process over memoryStore. The owner then lists,
// fetches and opens the stored envelope. The client's fetch hands each
// request to drop.fetch with no socket (as packages/drop/test/cycle.test.js
// does): the descriptors list https://drop.example.com/v1.

import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import { fetchMessage, inbox, open } from "@starside-io/nightside/open";
import { getDescriptor, NightsideError, seal, send } from "@starside-io/nightside/seal";
import { createDrop, memoryStore } from "@starside-io/nightside-drop";
import { classify, isOnion, readConfig, Sender } from "../dist/logic.js";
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
    new URL(
      "wasm/sender/nightside_wasm_bg.wasm",
      import.meta.resolve("@starside-io/nightside/seal"),
    ),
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
  const from = "Ada, ada@example.com";
  const fileBytes = new TextEncoder().encode("a,b\n1,2\n");
  await sender.submit({ message, from, files: [new File([fileBytes], "table.csv")] });
  assert.deepEqual(seen, [`GET ${ORIGIN}/.well-known/nightside`, `POST ${TO}/messages`]);
  assert.equal(wasmFetches, 1);

  const d = await sender.descriptor();
  const page = await inbox(d, owner, { fetch });
  assert.equal(page.entries.length, 1);
  const envelope = await fetchMessage(d, owner, page.entries[0].idText, { fetch });
  const opened = await open(envelope, recipientKeys);
  assert.equal(opened.type, "contact/v1");
  assert.equal(opened.from, from);
  assert.equal(opened.body, 1);
  assert.equal(opened.parts.length, 2);
  assert.equal(opened.parts[0].kind, "text");
  assert.equal(new TextDecoder().decode(opened.parts[0].bytes), message);
  assert.equal(opened.parts[1].kind, "file");
  assert.equal(opened.parts[1].name, "table.csv");
  assert.deepEqual(opened.parts[1].bytes, fileBytes);
});

test("an untyped or blank from field seals a manifest with no from", async () => {
  const drop = await createDrop({
    descriptor: read("http/descriptors/drop.cbor"),
    store: memoryStore(),
  });
  const fetch = routeTo(drop);
  const sender = new Sender(readConfig({ to: TO, fingerprint: FP }), undefined, fetch);
  await sender.submit({ message: "one", files: [] });
  await sender.submit({ message: "two", from: "", files: [] });
  await sender.submit({ message: "three", from: " \t ", files: [] });
  const d = await sender.descriptor();
  const page = await inbox(d, owner, { fetch });
  assert.equal(page.entries.length, 3);
  for (const entry of page.entries) {
    const opened = await open(await fetchMessage(d, owner, entry.idText, { fetch }), recipientKeys);
    assert.equal("from" in opened, false);
    assert.equal(opened.from, undefined);
  }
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
  const cause = async (attributes, given = input) => {
    try {
      await new Sender(readConfig({ to: TO, ...attributes }), undefined, fetch).submit(given);
    } catch (e) {
      return e.cause;
    }
    return undefined;
  };
  // The fingerprint refusal comes from WebAssembly, with its code.
  const pinRefusal = await cause({ fingerprint: "a".repeat(52) });
  assert.ok(pinRefusal instanceof NightsideError);
  assert.equal(pinRefusal.code, "fingerprint-mismatch");
  assert.equal(await reason({ profile: "secret", type: "secret/v1" }), "profile");
  assert.equal(await reason({ type: "report/v1" }), "type");
  // drop-max: its http carrier takes at most 1,024 bytes, and no sealed
  // envelope is that small. Nothing is posted.
  assert.equal(await reason({ fingerprint: FP }), "tooLarge");
  // The exact check in send refused it, with its code.
  const overCap = await cause({ fingerprint: FP });
  assert.ok(overCap instanceof NightsideError);
  assert.equal(overCap.code, "over-compact-cap");
  // Plaintext of exactly the cap (1,024 bytes) passes the early check and
  // reaches that exact check; one byte more never gets to sealing.
  const capped = (size) => ({ message: "m".repeat(size - 4), files: [new Blob(["1234"])] });
  assert.equal((await cause({ fingerprint: FP }, capped(1024)))?.code, "over-compact-cap");
  assert.equal(await reason({ fingerprint: FP }, capped(1025)), "tooLarge");
  assert.equal(await cause({ fingerprint: FP }, capped(1025)), undefined, "refused before sealing");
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

test("a seal that finds another fingerprint maps by its code", async () => {
  const drop = await createDrop({
    descriptor: read("http/descriptors/drop.cbor"),
    store: memoryStore(),
  });
  const d = await getDescriptor(TO, { fetch: routeTo(drop) });
  const e = await seal(d, {
    message: "x",
    type: "contact/v1",
    profile: "contact",
    fingerprint: "a".repeat(52),
  }).then(
    () => assert.fail("sealed"),
    (error) => error,
  );
  assert.ok(e instanceof NightsideError);
  assert.equal(e.code, "fingerprint-mismatch");
  assert.equal(classify(e, "seal", false).reason, "fingerprint");
});

// spec/carriers/onion.md, O4 "In a browser" and O7.
const ONION_ORIGIN = "http://exampleabcxyz.onion";
const ONION_TO = `${ONION_ORIGIN}/v1`;

/** As routeTo, for the clearnet and the onion origin of drop.cbor, with extra response fields. */
function routeBoth(drop, seen, extra = {}) {
  return async (url, init) => {
    const text = String(url);
    assert.ok(
      text.startsWith(`${ORIGIN}/`) || text.startsWith(`${ONION_ORIGIN}/`),
      `unexpected host in ${text}`,
    );
    seen.push(`${init?.method ?? "GET"} ${text}`);
    const response = await drop.fetch(new Request(text, init));
    const headers = new Headers(response.headers);
    for (const [name, value] of Object.entries(extra)) {
      headers.set(name, value);
    }
    return new Response(response.body, { status: response.status, headers });
  };
}

test("an onion to sends to the descriptor's onion address", async () => {
  const drop = await createDrop({
    descriptor: read("http/descriptors/drop.cbor"),
    store: memoryStore(),
  });
  const seen = [];
  const sender = new Sender(
    readConfig({ to: ONION_TO, fingerprint: FP }),
    undefined,
    routeBoth(drop, seen),
  );
  await sender.submit({ message: "over tor", files: [] });
  assert.deepEqual(seen, [
    `GET ${ONION_ORIGIN}/.well-known/nightside`,
    `POST ${ONION_TO}/messages`,
  ]);
  const page = await inbox(await sender.descriptor(), owner, { fetch: routeTo(drop) });
  assert.equal(page.entries.length, 1);
});

test("an onion to whose descriptor lists no onion address posts nothing", async () => {
  const drop = await createDrop({
    descriptor: read("signed/minimal.cbor"),
    store: memoryStore(),
  });
  const seen = [];
  const sender = new Sender(
    readConfig({ to: ONION_TO, profile: "tip", type: "tip/v1" }),
    undefined,
    routeBoth(drop, seen),
  );
  await assert.rejects(sender.submit({ message: "x", files: [] }), (e) => {
    assert.equal(e.reason, "onionMissing");
    return true;
  });
  assert.deepEqual(seen, [`GET ${ONION_ORIGIN}/.well-known/nightside`]);
  // The same drop through its https address sends as in 0.1.
  const clear = new Sender(
    readConfig({ to: TO, profile: "tip", type: "tip/v1" }),
    undefined,
    routeBoth(drop, seen),
  );
  await clear.submit({ message: "x", files: [] });
  assert.equal(seen.at(-1), `POST ${TO}/messages`);
});

test("an onion to fails closed when the descriptor fetch fails", async () => {
  const sender = new Sender(readConfig({ to: ONION_TO }), undefined, async () => {
    throw new TypeError("fetch failed");
  });
  await assert.rejects(sender.submit({ message: "x", files: [] }), (e) => {
    assert.equal(e.reason, "unreachable");
    return true;
  });
});

test("Onion-Location on a response is ignored", async () => {
  const drop = await createDrop({
    descriptor: read("http/descriptors/drop.cbor"),
    store: memoryStore(),
  });
  const seen = [];
  const fetch = routeBoth(drop, seen, { "Onion-Location": `${ONION_TO}/messages` });
  await new Sender(readConfig({ to: TO, fingerprint: FP }), undefined, fetch).submit({
    message: "clearnet",
    files: [],
  });
  assert.deepEqual(seen, [`GET ${ORIGIN}/.well-known/nightside`, `POST ${TO}/messages`]);
});

test("isOnion agrees with the onion test send makes on its to", async () => {
  // minimal.cbor lists no onion address: send refuses an onion `to` and
  // posts any other to its http address.
  const descriptor = read("signed/minimal.cbor");
  const sealed = await seal(descriptor, { message: "x", profile: "tip", type: "tip/v1" });
  for (const [to, onion] of [
    ["http://x.onion/v1", true],
    ["https://x.onion./v1", true],
    ["HTTPS://X.ONION/v1", true],
    ["https://x.onion.example.com/v1", false],
    ["https://notonion/v1", false],
    ["https://[2001:db8::1]/v1", false],
    ["x.onion", false],
  ]) {
    assert.equal(isOnion(to), onion, to);
    const posted = [];
    const fetch = async (url) => {
      posted.push(String(url));
      return new Response(null, { status: 204 });
    };
    const library = await send(descriptor, sealed, { fetch, to }).then(
      () => "http",
      (e) => (e instanceof NightsideError && e.code === "address-refused" ? e.message : e),
    );
    if (onion) {
      assert.match(library, /lists no onion address/, to);
    } else if (to === "x.onion") {
      // Not a URL: neither calls it onion; send refuses it, readConfig too.
      assert.match(library, /not a URL/, to);
      assert.equal(readConfig({ to }).reason, "toInvalid");
    } else {
      assert.equal(library, "http", to);
      assert.deepEqual(posted, [`${TO}/messages`], to);
    }
    if (library !== "http") {
      assert.deepEqual(posted, [], to);
    }
  }
});
