// SPDX-License-Identifier: Apache-2.0 OR MIT
// The three WebAssembly modules of the one-file script, pinned as the
// script pins them (spec/carriers/http.md H16, decision 31) and served from
// the script's origin, and when each is fetched: a plain small send loads
// the sender module only; a receipt check loads the reply module only when
// the drop holds a reply; only a key or name address loads the discovery
// module. On the stand-in DOM of dom.js, against
// @starside-io/nightside-drop in process.

import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import { fetchMessage, inbox, open, postReply, sealReply } from "@starside-io/nightside/open";
import { getDescriptor } from "@starside-io/nightside/seal";
import { createDrop, memoryStore } from "@starside-io/nightside-drop";
import { connect, disconnect, installDom, part, parts, until } from "./dom.js";

const { storage } = installDom({ baseURI: "https://www.example.org/contact/" });
const { define, NightsideForm, NightsideReceipt } = await import("../dist/index.js");

const root = new URL("../../../", import.meta.url);
const vectors = new URL("test-vectors/v1/", root);
const read = (path) => new Uint8Array(readFileSync(new URL(path, vectors)));
const hex = (text) => new Uint8Array(Buffer.from(text, "hex"));
const library = (build) =>
  new Uint8Array(
    readFileSync(
      new URL(
        `wasm/${build}/nightside_wasm_bg.wasm`,
        import.meta.resolve("@starside-io/nightside/seal"),
      ),
    ),
  );

const SCRIPT = "https://www.example.org";
const modules = {
  "/assets/nightside-form.wasm": library("sender"),
  "/assets/nightside-form-reply.wasm": library("reply"),
  "/assets/nightside-form-discovery.wasm": library("discovery"),
};
const pin = (path) => ({
  url: new URL(`${SCRIPT}${path}`),
  sha256: createHash("sha256").update(modules[path]).digest("hex"),
});
define({
  wasm: pin("/assets/nightside-form.wasm"),
  replyWasm: pin("/assets/nightside-form-reply.wasm"),
  discoveryWasm: pin("/assets/nightside-form-discovery.wasm"),
});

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

const drop = await createDrop({
  descriptor: read("http/descriptors/drop.cbor"),
  store: memoryStore(),
});
const seen = [];
globalThis.fetch = async (input, init) => {
  const url = typeof input === "string" ? input : input instanceof URL ? input.href : input.url;
  seen.push(url);
  const { origin, pathname } = new URL(url);
  if (origin === SCRIPT && modules[pathname] !== undefined) {
    assert.equal(init.credentials, "omit");
    assert.equal(init.redirect, "error");
    return new Response(modules[pathname].slice(), { status: 200 });
  }
  if (origin === ORIGIN) {
    return drop.fetch(new Request(url, init));
  }
  throw new TypeError(`no such host in the test: ${url}`);
};

/** The modules fetched so far, by file name. */
const fetchedModules = () =>
  seen.filter((u) => u.startsWith(`${SCRIPT}/`)).map((u) => u.slice(u.lastIndexOf("/") + 1));

function element(Class, attributes) {
  const e = new Class();
  for (const [name, value] of Object.entries(attributes)) {
    e.setAttribute(name, value);
  }
  return connect(e);
}

let phrase;

test("a plain small send fetches the script's sender module and nothing else", async () => {
  const form = element(NightsideForm, {
    to: TO,
    fingerprint: FP,
    wasm: "/assets/nightside-form.wasm",
  });
  part(form, "message").value = "small";
  part(form, "submit").click();
  await until(() => form.state === "sent" || form.state === "failed");
  assert.equal(form.state, "sent", part(form, "status").textContent);
  assert.deepEqual(fetchedModules(), ["nightside-form.wasm"]);
  assert.deepEqual(
    seen.filter((u) => !u.startsWith(SCRIPT)),
    [`${ORIGIN}/.well-known/nightside`, `${TO}/messages`],
  );
  phrase = parts(form, "receipt-word")
    .map((n) => n.textContent)
    .join(" ");
  part(form, "receipt-done").click();
  disconnect(form);
});

test("a receipt check without a reply does not fetch the reply module", async () => {
  const receipt = element(NightsideReceipt, {
    to: TO,
    fingerprint: FP,
    wasm: "/assets/nightside-form.wasm",
  });
  part(receipt, "words").value = phrase;
  part(receipt, "submit").click();
  await until(() => receipt.state === "done" || receipt.state === "failed");
  assert.match(part(receipt, "receipt-status").textContent, /^Held\./);
  assert.deepEqual(fetchedModules(), ["nightside-form.wasm"]);
  disconnect(receipt);
});

test("a receipt check that meets a reply fetches the reply module, checked, once", async () => {
  const fetch = globalThis.fetch;
  const d = await getDescriptor(TO, { fetch });
  const page = await inbox(d, owner, { fetch });
  const opened = await open(
    await fetchMessage(d, owner, page.entries[0].idText, { fetch }),
    recipientKeys,
  );
  await postReply(
    d,
    owner,
    await sealReply(d, owner, opened.replyTarget, { message: "Received." }),
    { fetch },
  );
  const receipt = element(NightsideReceipt, {
    to: TO,
    fingerprint: FP,
    wasm: "/assets/nightside-form.wasm",
  });
  for (let i = 0; i < 2; i++) {
    part(receipt, "words").value = phrase;
    part(receipt, "submit").click();
    await until(() => receipt.state === "done" || receipt.state === "failed");
    assert.equal(part(receipt, "status").textContent, "");
    assert.equal(parts(receipt, "reply-text")[0]?.textContent, "Received.");
  }
  assert.deepEqual(fetchedModules(), ["nightside-form.wasm", "nightside-form-reply.wasm"]);
  disconnect(receipt);
});

test("only a key address fetches the discovery module, next to the sender module", async () => {
  const form = element(NightsideForm, {
    to: `ns1:${FP}@drop.example.com`,
    wasm: "/assets/nightside-form.wasm",
  });
  part(form, "message").value = "by key address";
  part(form, "submit").click();
  await until(() => form.state === "sent" || form.state === "failed");
  assert.equal(form.state, "sent", part(form, "status").textContent);
  assert.deepEqual(fetchedModules(), [
    "nightside-form.wasm",
    "nightside-form-reply.wasm",
    "nightside-form-discovery.wasm",
  ]);
  part(form, "receipt-done").click();
  disconnect(form);
  assert.deepEqual(storage.touches, []);
  const origins = new Set(seen.map((u) => new URL(u).origin));
  assert.deepEqual([...origins].sort(), [ORIGIN, SCRIPT]);
});

test("a wasm attribute on another origin is refused before anything is fetched", () => {
  const before = seen.length;
  for (const Class of [NightsideForm, NightsideReceipt]) {
    const e = element(Class, { to: TO, wasm: "https://cdn.example.net/nightside-form.wasm" });
    assert.equal(e.state, "failed");
    assert.equal(
      part(e, "status").textContent,
      "This form's wasm attribute points to another origin than the form script.",
    );
    disconnect(e);
  }
  assert.equal(seen.length, before);
});
