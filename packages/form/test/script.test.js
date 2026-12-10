// SPDX-License-Identifier: Apache-2.0 OR MIT
// The one-file script itself, dist/nightside-form.js, run on the stand-in
// DOM of dom.js: every module it loads is one of the three files next to
// it, pinned and checked, in every flow (a plain send, an upload, a receipt
// check that meets a reply, a key address). No request and no file read
// ever goes to the library's default module locations
// (`../wasm/<build>/nightside_wasm_bg.wasm`, the glue's
// `nightside_wasm_bg.wasm`), which do not exist next to the script.

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import { createDrop, memoryStore } from "@starside-io/nightside-drop";
import { connect, disconnect, installDom, part, parts, until } from "./dom.js";

const { registry, storage } = installDom({ baseURI: "https://www.example.org/" });

const dist = new URL("../dist/", import.meta.url);
const NEXT_TO_SCRIPT = [
  "nightside-form.wasm",
  "nightside-form-reply.wasm",
  "nightside-form-discovery.wasm",
].map((name) => new URL(name, dist).href);
const DEFAULT = /\/wasm\/(?:sender|reply|discovery|owner)\/|(?:^|\/)nightside_wasm_bg\.wasm$/;

// Any file the library would read in place of fetching (its Node path).
const reads = [];
const builtin = process.getBuiltinModule.bind(process);
process.getBuiltinModule = (id) => {
  const module = builtin(id);
  if (id !== "node:fs/promises") {
    return module;
  }
  return {
    ...module,
    readFile: (path, ...rest) => {
      // The in-process drop reads its own module; that is not the page.
      if (!String(path).includes("/packages/drop/")) {
        reads.push(String(path));
      }
      return module.readFile(path, ...rest);
    },
  };
};

const root = new URL("../../../", import.meta.url);
const vectors = new URL("test-vectors/v1/", root);
const read = (path) => new Uint8Array(readFileSync(new URL(path, vectors)));
const hex = (text) => new Uint8Array(Buffer.from(text, "hex"));
const ORIGIN = "https://drop.example.com";
const TO = `${ORIGIN}/v1`;
const FP = "rr6gbckj44s6mx7eo5bwzfzaeykj4q43q2xi5fsqnzlib3wadfhq";
const DESCRIPTOR = read("http/descriptors/drop.cbor");
const sidecar = JSON.parse(readFileSync(new URL("signed/minimal.json", vectors), "utf8"));
const owner = {
  ed25519Seed: hex(sidecar.owner_ed25519_seed),
  mlDsa87Seed: hex(sidecar.owner_ml_dsa_87_seed),
};
const recipientKeys = JSON.parse(
  readFileSync(new URL("packages/js/test/fixtures/http-drop-recipients.json", root), "utf8"),
).keys.map((k) => ({ kid: hex(k.kid), suite: k.suite, privateKey: hex(k.private_key) }));

const drop = await createDrop({ descriptor: DESCRIPTOR, store: memoryStore() });
const seen = [];
globalThis.fetch = async (input, init) => {
  const url = typeof input === "string" ? input : input instanceof URL ? input.href : input.url;
  seen.push(url);
  if (NEXT_TO_SCRIPT.includes(url)) {
    return new Response(new Uint8Array(readFileSync(fileURLToPath(url))), { status: 200 });
  }
  if (new URL(url).origin === ORIGIN) {
    return drop.fetch(new Request(url, init));
  }
  throw new TypeError(`no such location in the test: ${url}`);
};

await import("../dist/nightside-form.js");
const NightsideForm = registry.get("nightside-form");
const NightsideReceipt = registry.get("nightside-receipt");

/** The modules fetched so far, and nothing at a default location. */
function modules() {
  for (const url of [...seen, ...reads]) {
    assert.doesNotMatch(url, DEFAULT, "a default module location was used");
  }
  return seen.filter((u) => u.startsWith("file:")).map((u) => u.slice(u.lastIndexOf("/") + 1));
}

function element(Class, attributes) {
  const e = new Class();
  for (const [name, value] of Object.entries(attributes)) {
    e.setAttribute(name, value);
  }
  return connect(e);
}

async function send(attributes, files) {
  const form = element(NightsideForm, attributes);
  part(form, "message").value = "hello";
  if (files !== undefined) {
    part(form, "files").files = files;
  }
  part(form, "submit").click();
  await until(() => form.state === "sent" || form.state === "failed");
  assert.equal(form.state, "sent", part(form, "status").textContent);
  const words = parts(form, "receipt-word")
    .map((n) => n.textContent)
    .join(" ");
  part(form, "receipt-done").click();
  disconnect(form);
  return words;
}

let phrase;

test("a plain send: the sender module next to the script, nothing else", async () => {
  phrase = await send({ to: TO, fingerprint: FP });
  assert.deepEqual(modules(), ["nightside-form.wasm"]);
  assert.deepEqual(reads, []);
});

test("an upload: still the one sender module", async () => {
  await send({ to: TO, fingerprint: FP }, [new File([new Uint8Array(300 * 1024)], "big.bin")]);
  assert.ok(seen.some((u) => u.endsWith("/commit")));
  assert.deepEqual(modules(), ["nightside-form.wasm"]);
});

test("a receipt check that meets a reply: the reply module next to the script", async () => {
  // The owner replies with the library, from its own files, outside the page.
  const { fetchMessage, inbox, open, postReply, sealReply } = await import(
    "@starside-io/nightside/open"
  );
  const { getDescriptor } = await import("@starside-io/nightside/seal");
  const ownerFetch = async (url, init) => drop.fetch(new Request(String(url), init));
  const d = await getDescriptor(TO, { fetch: ownerFetch });
  const page = await inbox(d, owner, { fetch: ownerFetch });
  const opened = await open(
    await fetchMessage(d, owner, page.entries.find((e) => e.size < 262_144).idText, {
      fetch: ownerFetch,
    }),
    recipientKeys,
  );
  await postReply(
    d,
    owner,
    await sealReply(d, owner, opened.replyTarget, { message: "Received." }),
    { fetch: ownerFetch },
  );
  reads.length = 0; // the owner's own library reads, not the page's

  const receipt = element(NightsideReceipt, { to: TO, fingerprint: FP });
  part(receipt, "words").value = phrase;
  part(receipt, "submit").click();
  await until(() => receipt.state === "done" || receipt.state === "failed");
  assert.equal(parts(receipt, "reply-text")[0]?.textContent, "Received.");
  disconnect(receipt);
  assert.deepEqual(modules(), ["nightside-form.wasm", "nightside-form-reply.wasm"]);
  assert.deepEqual(reads, []);
});

test("a key address: the discovery module next to the script", async () => {
  await send({ to: `ns1:${FP}@drop.example.com` });
  assert.deepEqual(modules(), [
    "nightside-form.wasm",
    "nightside-form-reply.wasm",
    "nightside-form-discovery.wasm",
  ]);
  assert.deepEqual(reads, []);
  assert.deepEqual(storage.touches, []);
});
