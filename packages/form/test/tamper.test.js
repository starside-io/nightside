// SPDX-License-Identifier: Apache-2.0 OR MIT
// A tampered reply module or discovery module (spec/carriers/http.md H16,
// decision 31): the script pins each by its SHA-256, so a module whose
// bytes differ is never instantiated, and nothing from the drop is shown.
// (The sender module's check is in wasm.test.js.) On the stand-in DOM of
// dom.js, against @starside-io/nightside-drop in process.

import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import { fetchMessage, inbox, open, postReply, sealReply } from "@starside-io/nightside/open";
import { getDescriptor, seal, send } from "@starside-io/nightside/seal";
import { createDrop, memoryStore } from "@starside-io/nightside-drop";
import { connect, disconnect, dump, installDom, part, until } from "./dom.js";

installDom({ baseURI: "https://www.example.org/" });
const { define, NightsideForm, NightsideReceipt, defaultStrings } = await import(
  "../dist/index.js"
);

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
const flip = (bytes) => {
  const out = bytes.slice();
  out[out.length - 1] ^= 1;
  return out;
};

const SCRIPT = "https://www.example.org";
const real = {
  "/nightside-form.wasm": library("sender"),
  "/nightside-form-reply.wasm": library("reply"),
  "/nightside-form-discovery.wasm": library("discovery"),
};
const served = {
  "/nightside-form.wasm": real["/nightside-form.wasm"],
  "/nightside-form-reply.wasm": flip(real["/nightside-form-reply.wasm"]),
  "/nightside-form-discovery.wasm": flip(real["/nightside-form-discovery.wasm"]),
};
const pin = (path) => ({
  url: new URL(`${SCRIPT}${path}`),
  sha256: createHash("sha256").update(real[path]).digest("hex"),
});
define({
  wasm: pin("/nightside-form.wasm"),
  replyWasm: pin("/nightside-form-reply.wasm"),
  discoveryWasm: pin("/nightside-form-discovery.wasm"),
});

// Every module instantiated, by its length.
const instantiated = [];
const instantiate = WebAssembly.instantiate;
WebAssembly.instantiate = (source, ...rest) => {
  if (ArrayBuffer.isView(source) || source instanceof ArrayBuffer) {
    instantiated.push(source.byteLength);
  }
  return instantiate(source, ...rest);
};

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
const libraryFetch = async (url, init) => drop.fetch(new Request(String(url), init));
globalThis.fetch = async (input, init) => {
  const url = typeof input === "string" ? input : input instanceof URL ? input.href : input.url;
  seen.push(url);
  const { origin, pathname } = new URL(url);
  if (origin === SCRIPT && served[pathname] !== undefined) {
    return new Response(served[pathname].slice(), { status: 200 });
  }
  if (origin === ORIGIN) {
    return drop.fetch(new Request(url, init));
  }
  throw new TypeError(`no such host in the test: ${url}`);
};

test("a tampered discovery module: a key address fails, and no drop is contacted", async () => {
  const form = connect(new NightsideForm());
  form.setAttribute("to", `ns1:${FP}@drop.example.com`);
  part(form, "message").value = "x";
  part(form, "submit").click();
  await until(() => form.state === "sent" || form.state === "failed");
  assert.equal(form.state, "failed");
  assert.equal(part(form, "status").textContent, defaultStrings.integrity);
  assert.deepEqual(seen, [`${SCRIPT}/nightside-form-discovery.wasm`]);
  assert.ok(!instantiated.includes(served["/nightside-form-discovery.wasm"].length));
  disconnect(form);
});

test("a tampered reply module: the check shows nothing from the drop", async () => {
  // Sent and answered with the library, outside the page.
  const sealed = await seal(DESCRIPTOR, { message: "m", profile: "contact", type: "contact/v1" });
  await send(DESCRIPTOR, sealed, { fetch: libraryFetch });
  const words = sealed.receipt.words();
  sealed.receipt.wipe();
  const d = await getDescriptor(TO, { fetch: libraryFetch });
  const page = await inbox(d, owner, { fetch: libraryFetch });
  const opened = await open(
    await fetchMessage(d, owner, page.entries[0].idText, { fetch: libraryFetch }),
    recipientKeys,
  );
  await postReply(
    d,
    owner,
    await sealReply(d, owner, opened.replyTarget, { message: "the reply text" }),
    { fetch: libraryFetch },
  );

  seen.length = 0;
  const receipt = connect(new NightsideReceipt());
  receipt.setAttribute("to", TO);
  part(receipt, "words").value = words;
  part(receipt, "submit").click();
  await until(() => receipt.state === "done" || receipt.state === "failed");
  assert.equal(receipt.state, "failed");
  assert.equal(part(receipt, "status").textContent, defaultStrings.checkIntegrity);
  assert.equal(part(receipt, "result").hidden, true);
  const tree = dump(receipt);
  assert.ok(!tree.includes("the reply text"));
  assert.ok(!tree.includes("Held"));
  assert.ok(seen.includes(`${SCRIPT}/nightside-form-reply.wasm`));
  assert.ok(!instantiated.includes(served["/nightside-form-reply.wasm"].length));
  assert.equal(part(receipt, "words").value, "");
  disconnect(receipt);
});
