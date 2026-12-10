// SPDX-License-Identifier: Apache-2.0 OR MIT
// Key and name addresses in `to` (spec/discovery.md D1 to D6) for both
// elements, on the stand-in DOM of dom.js: the drop is
// @starside-io/nightside-drop in process, and a DNS over HTTPS responder
// answers from test-vectors/v1/discovery. Nothing here reaches a network.
// The record of ok-one-record names k = the drop's fingerprint and
// d = https://drop.example.net/v1; the descriptor lists
// https://drop.example.com/v1, where the message goes.

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import { createDrop, memoryStore } from "@starside-io/nightside-drop";
import { connect, disconnect, installDom, part, parts, until } from "./dom.js";

const { storage } = installDom();
const { define, NightsideForm, NightsideReceipt, defaultStrings } = await import(
  "../dist/index.js"
);
const { readConfig, readTarget, resolveTarget, Sender } = await import("../dist/logic.js");
define();

const root = new URL("../../../", import.meta.url);
const vectors = new URL("test-vectors/v1/", root);
const read = (path) => new Uint8Array(readFileSync(new URL(path, vectors)));
const index = JSON.parse(readFileSync(new URL("discovery/index.json", vectors), "utf8"));
const dnsAnswer = (name) => read(index.responses.find((r) => r.name === name).file);
const query = read(index.query.file);

const FP = "rr6gbckj44s6mx7eo5bwzfzaeykj4q43q2xi5fsqnzlib3wadfhq";
const OTHER = "budaova4okvutfkkam6gfpeeuc6w2rlqr3jjzeydct2s4grpzgoa";
const NAME = "tips@example.com";
const KEY = `ns1:${FP}@drop.example.com`;
const DOH = "https://doh.example/dns-query";
const SEND = "https://drop.example.com";
const RECORD_D = "https://drop.example.net";

let drop;
let dns = dnsAnswer("ok-one-record");
const seen = [];
globalThis.fetch = async (input, init) => {
  const url = typeof input === "string" ? input : input instanceof URL ? input.href : input.url;
  const method = init?.method ?? "GET";
  seen.push(`${method} ${url}`);
  if (url === DOH) {
    assert.equal(method, "POST");
    assert.deepEqual(new Uint8Array(init.body), query, "the query is the vector's");
    return new Response(dns, {
      status: 200,
      headers: { "Content-Type": "application/dns-message" },
    });
  }
  const origin = new URL(url).origin;
  if (origin === SEND || origin === RECORD_D) {
    return drop.fetch(new Request(url, init));
  }
  throw new TypeError(`no such host in the test: ${url}`);
};

const errors = [];
console.error = (...args) => errors.push(args.join(" "));

async function fresh() {
  drop = await createDrop({
    descriptor: read("http/descriptors/drop.cbor"),
    store: memoryStore(),
  });
  dns = dnsAnswer("ok-one-record");
  seen.length = 0;
  errors.length = 0;
}

function element(Class, attributes) {
  const e = new Class();
  for (const [name, value] of Object.entries(attributes)) {
    e.setAttribute(name, value);
  }
  return connect(e);
}

async function send(form, message = "hello") {
  part(form, "message").value = message;
  part(form, "submit").click();
  await until(() => form.state === "sent" || form.state === "failed");
}

async function check(receipt, words) {
  part(receipt, "words").value = words;
  part(receipt, "submit").click();
  await until(() => receipt.state === "done" || receipt.state === "failed");
}

const words = (form) =>
  parts(form, "receipt-word")
    .map((n) => n.textContent)
    .join(" ");

test("readTarget tells the three forms apart and needs doh for a name address", () => {
  assert.deepEqual(readTarget({ to: KEY, fingerprint: null }), { to: KEY, address: "key" });
  assert.deepEqual(
    readTarget({ to: ` NS1:${FP.toUpperCase()}@Drop.Example.com `, fingerprint: null }),
    {
      to: `NS1:${FP.toUpperCase()}@Drop.Example.com`,
      address: "key",
    },
  );
  assert.equal(readTarget({ to: NAME, fingerprint: null }).reason, "dohMissing");
  assert.equal(readTarget({ to: NAME, fingerprint: null, doh: "  " }).reason, "dohMissing");
  for (const doh of ["http://doh.example/dns-query", "doh.example", "https://u:p@doh.example/q"]) {
    assert.equal(readTarget({ to: NAME, fingerprint: null, doh }).reason, "dohInvalid", doh);
  }
  assert.deepEqual(readTarget({ to: NAME, fingerprint: FP, doh: DOH }), {
    to: NAME,
    address: "name",
    fingerprint: FP,
    doh: DOH,
  });
  assert.equal(readTarget({ to: "a@b@c", fingerprint: null }).reason, "toInvalid");
  assert.equal(readConfig({ to: NAME, fingerprint: null, doh: DOH }).address, "name");
});

test("a name address without doh is refused before any request, with a note for the page author", async () => {
  await fresh();
  for (const Class of [NightsideForm, NightsideReceipt]) {
    const e = element(Class, { to: NAME });
    assert.equal(e.state, "failed");
    assert.equal(part(e, "status").textContent, defaultStrings.dohMissing);
    assert.equal(part(e, "fieldset").disabled, true);
    disconnect(e);
  }
  assert.equal(errors.length, 2);
  assert.match(errors[0], /^<nightside-form>: This form's drop address is a name address/);
  assert.match(errors[1], /^<nightside-receipt>: /);
  assert.deepEqual(seen, []);
});

test("a key address: the descriptor on its host, pinned to its fingerprint; then the receipt check", async () => {
  await fresh();
  // A doh attribute is ignored for a key address: its server is never contacted.
  const form = element(NightsideForm, { to: KEY, doh: DOH });
  await send(form);
  assert.equal(form.state, "sent", part(form, "status").textContent);
  assert.deepEqual(seen, [`GET ${SEND}/.well-known/nightside`, `POST ${SEND}/v1/messages`]);
  assert.equal(part(form, "receipt-address").textContent, `Drop address: ${KEY}`);
  const phrase = words(form);
  disconnect(form);

  seen.length = 0;
  const receipt = element(NightsideReceipt, { to: KEY, doh: DOH });
  await check(receipt, phrase);
  assert.match(part(receipt, "receipt-status").textContent, /^Held\./);
  assert.equal(seen.length, 2);
  assert.equal(seen[0], `GET ${SEND}/.well-known/nightside`);
  assert.match(seen[1], /^GET https:\/\/drop\.example\.com\/v1\/receipts\/[a-z2-7]{52}$/);
  disconnect(receipt);
});

test("a name address: exactly the DNS over HTTPS server, the record's origin and the descriptor's address", async () => {
  await fresh();
  const form = element(NightsideForm, { to: NAME, doh: DOH });
  await send(form);
  assert.equal(form.state, "sent", part(form, "status").textContent);
  assert.deepEqual(seen, [
    `POST ${DOH}`,
    `GET ${RECORD_D}/.well-known/nightside`,
    `POST ${SEND}/v1/messages`,
  ]);
  assert.equal(part(form, "receipt-address").textContent, `Drop address: ${NAME}`);
  const phrase = words(form);
  disconnect(form);

  seen.length = 0;
  const receipt = element(NightsideReceipt, { to: NAME, doh: DOH, fingerprint: FP });
  await check(receipt, phrase);
  assert.match(part(receipt, "receipt-status").textContent, /^Held\./);
  assert.deepEqual(seen.slice(0, 2), [`POST ${DOH}`, `GET ${RECORD_D}/.well-known/nightside`]);
  assert.match(seen[2], /^GET https:\/\/drop\.example\.com\/v1\/receipts\/[a-z2-7]{52}$/);
  assert.equal(seen.length, 3);
  disconnect(receipt);
  assert.deepEqual(storage.touches, []);
});

test("fingerprint mismatches show both values and send nothing", async () => {
  await fresh();
  // The page's fingerprint against a key address: stopped before any request.
  const key = element(NightsideForm, { to: KEY, fingerprint: OTHER });
  await send(key);
  assert.equal(key.state, "failed");
  const text = part(key, "status").textContent;
  assert.equal(
    text,
    defaultStrings.fingerprintPair.replace("{expected}", OTHER).replace("{found}", FP),
  );
  assert.deepEqual(seen, []);
  disconnect(key);

  // A key address whose host serves another owner's descriptor.
  const host = element(NightsideForm, { to: `ns1:${OTHER}@drop.example.com` });
  await send(host);
  assert.equal(
    part(host, "status").textContent,
    defaultStrings.fingerprintPair.replace("{expected}", OTHER).replace("{found}", FP),
  );
  assert.deepEqual(seen, [`GET ${SEND}/.well-known/nightside`]);
  disconnect(host);

  // The page's fingerprint against the record's k: stopped after the lookup,
  // before the descriptor is fetched.
  seen.length = 0;
  const name = element(NightsideReceipt, { to: NAME, doh: DOH, fingerprint: OTHER });
  await check(name, "abacus ".repeat(10).trim());
  assert.equal(
    part(name, "status").textContent,
    defaultStrings.fingerprintPair.replace("{expected}", OTHER).replace("{found}", FP),
  );
  assert.deepEqual(seen, [`POST ${DOH}`]);
  seen.length = 0;
  const sender = new Sender(readConfig({ to: NAME, doh: DOH, fingerprint: OTHER }));
  await assert.rejects(sender.submit({ message: "x", files: [] }), (e) => {
    assert.equal(e.reason, "fingerprintPair");
    assert.deepEqual(e.pair, { expected: OTHER, found: FP });
    return true;
  });
  assert.deepEqual(seen, [`POST ${DOH}`]);
  disconnect(name);
});

test("a bogus or missing record, and an unreachable DNS server, keep their own texts", async () => {
  await fresh();
  for (const [answer, key] of [
    ["servfail", "lookup"],
    ["nxdomain", "record"],
  ]) {
    dns = dnsAnswer(answer);
    seen.length = 0;
    const form = element(NightsideForm, { to: NAME, doh: DOH });
    await send(form);
    assert.equal(part(form, "status").textContent, defaultStrings[key], answer);
    assert.deepEqual(seen, [`POST ${DOH}`], answer);
    disconnect(form);
  }
  const down = new Sender(readConfig({ to: NAME, doh: DOH }), undefined, async () => {
    throw new TypeError("fetch failed");
  });
  await assert.rejects(down.submit({ message: "x", files: [] }), (e) => e.reason === "lookup");
});

test("the guard refuses any other request during discovery, before it is made", async () => {
  await fresh();
  const asked = [];
  const base = async (url) => {
    asked.push(String(url));
    return new Response(null, { status: 500 });
  };
  const target = readTarget({ to: NAME, fingerprint: null, doh: DOH });
  // A resolve that tries other origins, as a compromised record or a bug might.
  const attempts = [
    [`GET ${RECORD_D}/.well-known/nightside`], // before the lookup
    [`POST ${DOH}`, `POST ${DOH}`], // a second lookup
    [`POST ${DOH}`, "GET https://tracker.example/pixel"],
    [
      `POST ${DOH}`,
      `GET ${RECORD_D}/.well-known/nightside`,
      `GET ${RECORD_D}/.well-known/nightside`,
    ],
    [`POST ${DOH}`, `POST ${RECORD_D}/.well-known/nightside`],
  ];
  for (const steps of attempts) {
    asked.length = 0;
    const loadDiscovery = async () => ({
      resolve: async (_text, options) => {
        for (const step of steps) {
          const [method, url] = step.split(" ");
          await options.fetch(url, { method });
        }
        throw new Error("not reached");
      },
    });
    await assert.rejects(
      resolveTarget(target, { loadDiscovery, getDescriptor: undefined }, () => base),
      (e) => e.reason === "failed" && e.cause?.constructor.name === "OriginRefused",
      steps.join(", "),
    );
    assert.deepEqual(
      asked,
      steps.slice(0, -1).map((s) => s.split(" ")[1]),
      "every refused request was never made",
    );
  }
  // A key address may fetch its own host's descriptor only.
  const key = readTarget({ to: KEY, fingerprint: null, doh: DOH });
  for (const url of [`${RECORD_D}/.well-known/nightside`, DOH, `${SEND}/v1/messages`]) {
    asked.length = 0;
    const loadDiscovery = async () => ({
      resolve: async (_text, options) => options.fetch(url, { method: "GET" }),
    });
    await assert.rejects(
      resolveTarget(key, { loadDiscovery, getDescriptor: undefined }, () => base),
      (e) => e.cause?.constructor.name === "OriginRefused",
      url,
    );
    assert.deepEqual(asked, [], url);
  }
});

test("a drop URL never loads discovery", async () => {
  await fresh();
  let loads = 0;
  const sender = new Sender(readConfig({ to: `${SEND}/v1`, fingerprint: FP, doh: DOH }), {
    loadDiscovery: async () => {
      loads++;
      throw new Error("not expected");
    },
  });
  const phrase = await sender.submit({ message: "x", files: [] });
  phrase.wipe();
  assert.equal(loads, 0);
  assert.deepEqual(seen, [`GET ${SEND}/.well-known/nightside`, `POST ${SEND}/v1/messages`]);
});
