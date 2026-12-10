// SPDX-License-Identifier: Apache-2.0 OR MIT
// Receipts in the browser elements (spec/carriers/http.md H16, H35): the
// form shows the ten words once after a send and wipes them on Done or on
// leaving the page; <nightside-receipt> checks them and shows the owner's
// verified reply. Both elements run on the stand-in DOM of dom.js against
// @starside-io/nightside-drop in process over memoryStore, with the real
// library and modules; the owner reads and replies with the library. A
// global fetch hands each request for the drop to drop.fetch with no
// socket, and records it. Nothing is stored in the browser, and no other
// origin is contacted, through every test.

import assert from "node:assert/strict";
import { resolveObjectURL } from "node:buffer";
import { readFileSync } from "node:fs";
import { after, test } from "node:test";
import { ack, fetchMessage, inbox, open, postReply, sealReply } from "@starside-io/nightside/open";
import { getDescriptor, seal } from "@starside-io/nightside/seal";
import { createDrop, memoryStore } from "@starside-io/nightside-drop";
import {
  connect,
  disconnect,
  dump,
  installDom,
  part,
  parts,
  text as textOf,
  until,
} from "./dom.js";
import { checkable, leaks } from "./leak.js";

const { storage } = installDom();
const { define, NightsideForm, NightsideReceipt, defaultStrings } = await import(
  "../dist/index.js"
);
define();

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

// Every phrase the library hands out, and every wipe, seen through the
// phrase class itself (the one the form's own copy of the library uses).
const probe = await seal(DESCRIPTOR, { message: "x", profile: "contact", type: "contact/v1" });
const Phrase = probe.receipt.constructor;
probe.receipt.wipe();
const shown = new Map();
const wiped = new Set();
const words = Phrase.prototype.words;
const wipe = Phrase.prototype.wipe;
Phrase.prototype.words = function () {
  const text = words.call(this);
  shown.set(this, text);
  return text;
};
Phrase.prototype.wipe = function () {
  wiped.add(this);
  wipe.call(this);
};

// The network: every request recorded; the drop answers for its origin.
const seen = [];
let drop;
let transform = (response) => response;
let offline = false;
globalThis.fetch = async (input, init) => {
  const url = typeof input === "string" ? input : input instanceof URL ? input.href : input.url;
  seen.push(`${init?.method ?? "GET"} ${url}`);
  if (offline) {
    throw new TypeError("fetch failed");
  }
  if (new URL(url).origin !== ORIGIN) {
    throw new TypeError(`no such host in the test: ${url}`);
  }
  return transform(await drop.fetch(new Request(url, init)), url);
};

async function fresh(options = {}) {
  drop = await createDrop({ descriptor: DESCRIPTOR, store: memoryStore(), ...options });
  transform = (response) => response;
  offline = false;
  return drop;
}

after(() => {
  // H16: nothing stored in the browser, and no other origin contacted.
  assert.deepEqual(storage.touches, []);
  const origins = new Set(seen.map((line) => new URL(line.split(" ")[1]).origin));
  assert.deepEqual([...origins], [ORIGIN]);
});

function form(attributes = {}) {
  const element = new NightsideForm();
  for (const [name, value] of Object.entries({ to: TO, fingerprint: FP, ...attributes })) {
    element.setAttribute(name, value);
  }
  return connect(element);
}

function checker(attributes = {}) {
  const element = new NightsideReceipt();
  for (const [name, value] of Object.entries({ to: TO, fingerprint: FP, ...attributes })) {
    element.setAttribute(name, value);
  }
  return connect(element);
}

/** Types a message and sends it; resolves once the form says sent or failed. */
async function send(element, message = "Meet at the north gate at nine.", files) {
  part(element, "message").value = message;
  if (files !== undefined) {
    part(element, "files").files = files;
  }
  part(element, "submit").click();
  await until(() => element.state === "sent" || element.state === "failed");
}

/** The words shown by a form, read from its list. */
const listed = (element) => parts(element, "receipt-word").map((n) => n.textContent);

/** Types the words and checks; resolves once the check ends. */
async function check(element, typed) {
  part(element, "words").value = typed;
  part(element, "submit").click();
  await until(() => element.state === "done" || element.state === "failed");
}

/** Everything the element exposes through its own getters, as JSON. */
function exposed(element, Class) {
  const out = {};
  for (const [name, d] of Object.entries(Object.getOwnPropertyDescriptors(Class.prototype))) {
    if (d.get !== undefined) {
      out[name] = element[name];
    }
  }
  return JSON.stringify(out);
}

/** A tree as both its dump and its text content: where a phrase on the page would show. */
function onPage(element) {
  return `${dump(element)}\n${textOf(element)}`;
}

// What the page shows and exposes before any phrase is on it: both
// elements' trees, their getters, every string, the state names. A word of
// a phrase that occurs here is ordinary page text, not a leak (leak.js).
function baselineText() {
  // "[receipt phrase]" is what the library shows for any phrase object.
  const out = [JSON.stringify(defaultStrings), "idle working sent failed done", "[receipt phrase]"];
  for (const [Class, attributes] of [
    [NightsideForm, { profile: "tip", type: "tip/v1" }],
    [NightsideReceipt, {}],
  ]) {
    const e = Class === NightsideForm ? form(attributes) : checker(attributes);
    out.push(onPage(e), exposed(e, Class));
    disconnect(e);
  }
  return out.join("\n");
}
const BASELINE = baselineText();

/** The phrase does not show in `text` (leak.js); `options.singles: false` for URLs. */
function absent(phraseWords, text, where, options) {
  assert.deepEqual(leaks(phraseWords, text, BASELINE, options), [], `the phrase in ${where}`);
}

test("contact: the ten words are shown once, numbered, with the address; Done removes and wipes them", async () => {
  await fresh();
  const element = form();
  const baseline = dump(element);
  await send(element);
  assert.equal(element.state, "sent");
  assert.equal(part(element, "status").textContent, defaultStrings.sent);
  const list = listed(element);
  assert.equal(list.length, 10);
  assert.equal(part(element, "receipt-words").tagName, "OL", "numbered by the list");
  const phrase = [...shown.keys()].at(-1);
  const text = shown.get(phrase);
  assert.equal(list.join(" "), text);
  assert.equal(part(element, "receipt").hidden, false);
  assert.equal(part(element, "receipt-address").textContent, `Drop address: ${TO}`);
  assert.equal(part(element, "receipt-intro").textContent, defaultStrings.receiptIntro);
  assert.equal(part(element, "receipt-once").textContent, defaultStrings.receiptOnce);
  assert.equal(part(element, "fieldset").disabled, true, "nothing else is sent before Done");
  assert.equal(wiped.has(phrase), false);
  // The words are in the list's text, and nowhere else: no attribute, no
  // label, no live region, nothing the element exposes.
  for (const node of [element, ...parts(element, "receipt-word")]) {
    absent(text, [...node.attributes].join(" "), "an attribute");
  }
  absent(text, part(element, "status").textContent, "the live region");
  absent(text, exposed(element, NightsideForm), "the element's getters");
  absent(text, JSON.stringify(phrase), "the phrase as JSON");
  assert.equal(seen.filter((l) => l.includes("/receipts/")).length, 0, "no receipt asked on send");

  // A second submit while the words are shown does nothing.
  const before = seen.length;
  part(element, "submit").click();
  assert.equal(seen.length, before);

  part(element, "receipt-done").click();
  assert.equal(parts(element, "receipt-word").length, 0);
  assert.equal(part(element, "receipt").hidden, true);
  assert.equal(part(element, "fieldset").disabled, false);
  assert.ok(wiped.has(phrase), "the phrase is wiped");
  assert.throws(() => words.call(phrase), /wiped/);
  const afterDone = dump(element);
  absent(text, onPage(element), "the tree after Done");
  // The tree is the one before the send, but for the state and its status line.
  const plain = (tree) =>
    tree.replace(/data-state=\w+/, "").replace(`polite\n\n${defaultStrings.sent}`, "polite\n");
  assert.equal(plain(afterDone), plain(baseline));
  disconnect(element);
});

test("tip shows the words; file and receipt=off show none, and say sent as in 0.3", async () => {
  await fresh();
  const tip = form({ profile: "tip", type: "tip/v1" });
  await send(tip);
  assert.equal(listed(tip).length, 10);
  disconnect(tip);

  const count = shown.size;
  for (const attributes of [
    { profile: "file", type: "file/v1" },
    { receipt: "off" },
    { receipt: "OFF", profile: "tip", type: "tip/v1" },
  ]) {
    const element = form(attributes);
    await send(element);
    assert.equal(element.state, "sent", JSON.stringify(attributes));
    assert.equal(part(element, "status").textContent, "Your message was sent.");
    assert.equal(part(element, "receipt").hidden, true);
    assert.equal(parts(element, "receipt-word").length, 0);
    assert.equal(part(element, "fieldset").disabled, false);
    assert.equal(part(element, "receipt-address").textContent, "");
    disconnect(element);
  }
  assert.equal(shown.size, count, "no phrase was drawn or shown");
  // What the drop holds: tip with a receipt, the three others without.
  const d = await getDescriptor(TO, { fetch: globalThis.fetch });
  const page = await inbox(d, owner, { fetch: globalThis.fetch });
  const replies = [];
  for (const entry of page.entries) {
    const opened = await open(
      await fetchMessage(d, owner, entry.idText, { fetch: globalThis.fetch }),
      recipientKeys,
    );
    replies.push(opened.canReply);
  }
  assert.deepEqual(replies.sort(), [false, false, false, true]);

  const refused = form({ receipt: "yes" });
  assert.equal(refused.state, "failed");
  assert.equal(part(refused, "status").textContent, defaultStrings.receiptInvalid);
  disconnect(refused);
});

test("leaving the page wipes the words shown", async () => {
  await fresh();
  const element = form();
  await send(element);
  const phrase = [...shown.keys()].at(-1);
  assert.equal(listed(element).length, 10);
  disconnect(element);
  assert.ok(wiped.has(phrase));
  assert.equal(parts(element, "receipt-word").length, 0);
});

test("a send that fails wipes its phrase and shows no words", async () => {
  await fresh();
  const element = form();
  transform = (response, url) =>
    url.endsWith("/messages")
      ? new Response(new Uint8Array([0xa1, 1, 13]), { status: 503 })
      : response;
  const before = new Set(shown.keys());
  await send(element);
  assert.equal(element.state, "failed");
  assert.equal(parts(element, "receipt-word").length, 0);
  assert.equal(shown.size, before.size, "never shown");
  disconnect(element);
});

test("the whole loop: send, check held, the owner replies, then acknowledged with the verified reply", async () => {
  await fresh();
  const element = form();
  await send(element, "Is the gate still open?");
  const phrase = listed(element).join(" ");
  part(element, "receipt-done").click();
  disconnect(element);

  const receipt = checker();
  // Typed as a person might: other case, extra spaces.
  await check(receipt, `  ${phrase.toUpperCase().replaceAll(" ", "   ")} `);
  assert.equal(receipt.state, "done");
  assert.equal(
    part(receipt, "receipt-status").textContent,
    `${defaultStrings.statusHeld} ${defaultStrings.noReply}`,
  );
  assert.equal(part(receipt, "reply").hidden, true);
  assert.equal(part(receipt, "words").value, "", "the words leave the field");
  assert.equal(seen.filter((l) => l.includes("/receipts/")).length, 1);
  absent(phrase, seen.join("\n"), "a request", { singles: false });

  // The owner reads the message and replies, with markup in the text and a file.
  const fetch = globalThis.fetch;
  const d = await getDescriptor(TO, { fetch });
  const page = await inbox(d, owner, { fetch });
  const id = page.entries.at(-1).idText;
  const opened = await open(await fetchMessage(d, owner, id, { fetch }), recipientKeys);
  assert.equal(opened.canReply, true);
  const replyText = 'Yes. <img src=x onerror="alert(1)"> & <b>see the file</b>';
  const fileBytes = new TextEncoder().encode("<script>alert(1)</script>");
  await postReply(
    d,
    owner,
    await sealReply(d, owner, opened.replyTarget, {
      message: replyText,
      files: [new File([fileBytes], "../../map.html", { type: "text/html" })],
    }),
    { fetch },
  );

  const urls = [];
  const create = URL.createObjectURL;
  const revoke = URL.revokeObjectURL;
  const revoked = [];
  URL.createObjectURL = (blob) => {
    const url = create(blob);
    urls.push(url);
    return url;
  };
  URL.revokeObjectURL = (url) => {
    revoked.push(url);
    revoke(url);
  };
  try {
    await check(receipt, phrase);
    assert.equal(
      part(receipt, "receipt-status").textContent,
      defaultStrings.statusHeld,
      "a reply, so no 'no reply yet'",
    );
    assert.equal(part(receipt, "reply").hidden, false);
    assert.equal(part(receipt, "reply-verified").textContent, defaultStrings.replyVerified);
    const texts = parts(receipt, "reply-text");
    assert.equal(texts.length, 1);
    assert.equal(texts[0].textContent, replyText, "shown as text, exactly");
    assert.equal(texts[0].childNodes.length, 1, "one text node: no markup was parsed");
    assert.equal(texts[0].childNodes[0].tagName, undefined);
    const links = parts(receipt, "reply-download");
    assert.equal(links.length, 1);
    assert.equal(links[0].getAttribute("download"), "map.html", "no path, no leading dots");
    assert.equal(links[0].textContent, "Download map.html");
    assert.equal(links[0].getAttribute("href"), urls[0]);
    const blob = resolveObjectURL(urls[0]);
    assert.equal(blob.type, "application/octet-stream", "a generic type: never rendered");
    assert.deepEqual(new Uint8Array(await blob.arrayBuffer()), fileBytes);

    // Acknowledged: the owner's ack, and the reply is still there.
    await ack(d, owner, [id], { fetch });
    await check(receipt, phrase);
    assert.equal(part(receipt, "receipt-status").textContent, defaultStrings.statusAcknowledged);
    assert.equal(parts(receipt, "reply-text")[0].textContent, replyText);
    assert.deepEqual(revoked, [urls[0]], "the earlier result's URL was revoked");

    part(receipt, "clear").click();
    assert.deepEqual(revoked, urls, "every object URL is revoked on Clear");
    assert.equal(resolveObjectURL(urls[1]), undefined);
    assert.equal(parts(receipt, "reply-text").length, 0);
    assert.equal(part(receipt, "result").hidden, true);
    absent(phrase, onPage(receipt), "the receipt element");
    absent(phrase, exposed(receipt, NightsideReceipt), "the receipt element's getters");

    // Leaving the page clears a shown reply too.
    await check(receipt, phrase);
    disconnect(receipt);
    assert.equal(revoked.length, urls.length);
    assert.equal(parts(receipt, "reply-text").length, 0);
  } finally {
    URL.createObjectURL = create;
    URL.revokeObjectURL = revoke;
  }
});

test("words that are not ten listed words are refused before anything is asked", async () => {
  await fresh();
  const receipt = checker();
  const before = seen.length;
  for (const typed of [
    "abacus abdomen abdominal abide abiding ability ablaze able abnormal",
    "abacus abdomen abdominal abide abiding ability ablaze able abnormal zzzzz",
  ]) {
    await check(receipt, typed);
    assert.equal(receipt.state, "failed");
    const status = part(receipt, "status").textContent;
    assert.equal(status, defaultStrings.wordsInvalid);
    absent(typed, status, "the error text");
    assert.equal(part(receipt, "words").value, "");
  }
  await check(receipt, "   ");
  assert.equal(part(receipt, "status").textContent, defaultStrings.wordsMissing);
  assert.equal(seen.length, before, "no request at all");
  disconnect(receipt);
});

test("a drop without receipts, and one that 404s the path, show nothing known", async () => {
  await fresh({ receipts: false });
  const element = form();
  await send(element);
  const phrase = listed(element).join(" ");
  disconnect(element);
  const receipt = checker();
  await check(receipt, phrase);
  assert.equal(
    part(receipt, "receipt-status").textContent,
    `${defaultStrings.statusUnknown} ${defaultStrings.noReply}`,
  );

  await fresh();
  transform = (response, url) =>
    url.includes("/receipts/")
      ? new Response(new Uint8Array([0xa1, 1, 5]), {
          status: 404,
          headers: { "Content-Type": "application/cbor" },
        })
      : response;
  await check(receipt, phrase);
  assert.equal(receipt.state, "done");
  assert.match(part(receipt, "receipt-status").textContent, /^Nothing known\./);
  disconnect(receipt);
});

test("a reply that does not verify shows nothing from the drop", async () => {
  await fresh();
  const element = form();
  await send(element);
  const phrase = listed(element).join(" ");
  disconnect(element);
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
    await sealReply(d, owner, opened.replyTarget, { message: "secret reply text" }),
    { fetch },
  );
  transform = async (response, url) => {
    if (!url.includes("/receipts/")) {
      return response;
    }
    const body = new Uint8Array(await response.arrayBuffer());
    body[body.length - 1] ^= 1;
    return new Response(body, { status: 200, headers: response.headers });
  };
  const receipt = checker();
  await check(receipt, phrase);
  assert.equal(receipt.state, "failed");
  assert.equal(part(receipt, "status").textContent, defaultStrings.replyInvalid);
  assert.equal(part(receipt, "result").hidden, true);
  assert.equal(part(receipt, "reply").hidden, true);
  const tree = onPage(receipt);
  assert.ok(!tree.includes("secret reply text"));
  assert.ok(!tree.includes(defaultStrings.statusHeld));
  absent(phrase, tree, "the tree");
  disconnect(receipt);
});

test("an unreachable drop and a wrong fingerprint keep their own texts", async () => {
  await fresh();
  const receipt = checker();
  const element = form();
  await send(element);
  const phrase = listed(element).join(" ");
  disconnect(element);
  offline = true;
  await check(receipt, phrase);
  assert.equal(part(receipt, "status").textContent, defaultStrings.unreachable);
  offline = false;
  receipt.setAttribute("fingerprint", "a".repeat(52));
  await check(receipt, phrase);
  assert.equal(part(receipt, "status").textContent, defaultStrings.fingerprint);
  assert.ok(!seen.at(-1).includes("/receipts/"), "nothing asked of a drop that is not the owner's");
  disconnect(receipt);
});

test("a large upload shows the words once it completes", async () => {
  await fresh();
  const element = form();
  const big = new File([new Uint8Array(300 * 1024).fill(7)], "big.bin");
  await send(element, "large", [big]);
  assert.equal(element.state, "sent");
  assert.ok(seen.some((l) => /\/uploads\/[a-z2-7]{52}\/commit$/.test(l)));
  assert.equal(listed(element).length, 10);
  const phrase = listed(element).join(" ");
  part(element, "receipt-done").click();
  disconnect(element);
  const receipt = checker();
  await check(receipt, phrase);
  assert.equal(part(receipt, "receipt-status").textContent.startsWith("Held."), true);
  disconnect(receipt);
});

test("a phrase made only of the page's own words is still told apart: shown, hidden, leaked", async () => {
  // The worst case for a text search: every word is one the page itself
  // shows. The library draws the phrase; here what `words()` hands the
  // page is replaced, for this test only, so the page displays these.
  const forced = "drop send owner message reply address words done your sent";
  const { runs, singles } = checkable(forced, BASELINE);
  assert.deepEqual(singles, [], "no single word can be checked: all are page text");
  const pairs = forced.split(" ").map((w, i, all) => `${w} ${all[i + 1]}`);
  for (const pair of pairs.slice(0, -1)) {
    assert.ok(runs.includes(pair), `${pair} is checkable`);
  }
  const real = Phrase.prototype.words;
  Phrase.prototype.words = function () {
    real.call(this);
    return forced;
  };
  try {
    await fresh();
    const element = form();
    await send(element);
    assert.equal(listed(element).join(" "), forced);
    // Displayed where it should be: found in the tree, as the list's text.
    assert.notDeepEqual(leaks(forced, onPage(element), BASELINE), []);
    const list = part(element, "receipt-words").textContent;
    assert.ok(leaks(forced, list, BASELINE).includes(forced.replaceAll(" ", "")));
    // And nowhere else, though each word is everywhere.
    for (const node of [element, ...parts(element, "receipt-word")]) {
      absent(forced, [...node.attributes].join(" "), "an attribute");
    }
    absent(forced, part(element, "status").textContent, "the live region");
    absent(forced, exposed(element, NightsideForm), "the element's getters");
    part(element, "receipt-done").click();
    absent(forced, onPage(element), "the tree after Done");
    // A leak after Done is caught, in any of the ways it could be written.
    for (const written of [forced, forced.replaceAll(" ", "\n"), "words done", "ownermessage"]) {
      element.setAttribute("data-leak", written);
      assert.notDeepEqual(leaks(forced, onPage(element), BASELINE), [], written);
    }
    element.removeAttribute("data-leak");
    absent(forced, onPage(element), "the tree after the leak is removed");
    disconnect(element);
  } finally {
    Phrase.prototype.words = real;
  }
});
