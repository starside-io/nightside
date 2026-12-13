// SPDX-License-Identifier: Apache-2.0 OR MIT
// Several drops (spec/carriers/http.md H36 to H41) from the form's flow,
// with the real library calls, against three @starside-io/nightside-drop
// instances in process, each reached by its own host. Compact sends to
// every address with partial success counted, an upload to each address
// that is held and resumed, the onion rule, and the receipt check asking
// every address.

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import { collect, sealReply } from "@starside-io/nightside/open";
import { createDrop, memoryStore } from "@starside-io/nightside-drop";
import { Checker } from "../dist/check.js";
import { readConfig, requestTimeout, Sender } from "../dist/logic.js";
import { defaultStrings } from "../dist/strings.js";
import { connect, installDom, part, until } from "./dom.js";

installDom();
const { define, NightsideForm } = await import("../dist/index.js");
define();

const fixtures = new URL("../../js/test/fixtures/several-drops/", import.meta.url);
const THREE = new Uint8Array(readFileSync(new URL("three.cbor", fixtures)));
const fixture = JSON.parse(readFileSync(new URL("keys.json", fixtures), "utf8"));
const hex = (text) => new Uint8Array(Buffer.from(text, "hex"));
const owner = {
  ed25519Seed: hex(fixture.owner_ed25519_seed),
  mlDsa87Seed: hex(fixture.owner_ml_dsa_87_seed),
};
const keys = fixture.keys.map((k) => ({
  kid: hex(k.kid),
  suite: k.suite,
  privateKey: hex(k.private_key),
}));
const FP = fixture.fingerprint;
const A = "https://a.drop.test/v1";
const ONION = `http://${"a".repeat(56)}.onion/v1`;
const hostsOf = ["a.drop.test", "b.drop.test", "c.drop.test"];
const onions = [`${"a".repeat(56)}.onion`, `${"b".repeat(56)}.onion`];
const FAST = { retries: 0, delay: 1, maxDelay: 2 };

/** Three drops, and a fetch that routes by host; `down` holds the hosts that do not answer. */
async function three(names = hostsOf) {
  const drops = {};
  for (const name of names) {
    drops[name] = await createDrop({ descriptor: THREE, store: memoryStore() });
  }
  const down = new Set();
  const seen = [];
  const fetch = async (url, init = {}) => {
    const u = new URL(String(url));
    seen.push(`${init.method ?? "GET"} ${u.host}${u.pathname}`);
    if (down.has(u.host) || drops[u.host] === undefined) {
      throw new TypeError("fetch failed");
    }
    return drops[u.host].fetch(new Request(String(url), init));
  };
  return { drops, down, seen, fetch };
}

test("the form sends to every address and counts those that took it", async () => {
  const net = await three();
  net.down.add("c.drop.test");
  const sender = new Sender(readConfig({ to: A, fingerprint: FP }), undefined, net.fetch);
  const phrase = await sender.submit({ message: "to every drop", files: [] });
  assert.ok(phrase !== undefined, "one address took it: the words are shown");
  assert.deepEqual(sender.count, { committed: 2, tried: 3 });
  assert.match(defaultStrings.sentSome, /\{committed\} of \{tried\} drop addresses/);
  // Every address down: nothing sent, and the words are wiped.
  net.down.add("a.drop.test");
  net.down.add("b.drop.test");
  await assert.rejects(sender.submit({ message: "nowhere", files: [] }), {
    reason: "unreachable",
  });
  assert.equal(sender.count, undefined);
  // The receipt check asks every address: held at the two that have it.
  net.down.clear();
  const check = await new Checker(
    readConfig({ to: A, fingerprint: FP }),
    undefined,
    net.fetch,
  ).check(phrase.words());
  assert.equal(check.status, "held");
  for (const host of hostsOf) {
    assert.ok(
      net.seen.some((l) => l.startsWith(`GET ${host}/v1/receipts/`)),
      host,
    );
  }
  // The owner answers at a only; the check still finds the reply.
  const kept = [];
  await collect(THREE, owner, keys, (m) => kept.push(m), { fetch: net.fetch, address: A });
  const { postReply } = await import("@starside-io/nightside/open");
  await postReply(
    THREE,
    owner,
    await sealReply(THREE, owner, kept[0].replyTarget, { message: "ok" }),
    {
      fetch: net.fetch,
      address: A,
    },
  );
  net.down.add("b.drop.test");
  const answered = await new Checker(
    readConfig({ to: A, fingerprint: FP }),
    undefined,
    net.fetch,
  ).check(phrase.words());
  assert.equal(answered.status, "acknowledged");
  assert.equal(new TextDecoder().decode(answered.reply.parts[0].bytes), "ok");
  phrase.wipe();
});

test("a large message is uploaded to each address; interrupted everywhere, it resumes with nothing sealed again", async () => {
  const net = await three();
  let failing = true;
  const fetch = async (url, init = {}) => {
    if (failing && init.method === "PUT") {
      throw new TypeError("fetch failed");
    }
    return net.fetch(url, init);
  };
  const sender = new Sender(readConfig({ to: A, fingerprint: FP }), undefined, fetch, FAST);
  const file = new Blob([new Uint8Array(40_000).fill(7)]);
  const first = await sender.submit({ message: "big", files: [file] }).then(
    () => assert.fail("sent"),
    (e) => e,
  );
  assert.equal(first.reason, "interrupted");
  assert.equal(sender.resumable, true);
  failing = false;
  const progress = [];
  const phrase = await sender.resume({ onProgress: (p) => progress.push(p) });
  assert.deepEqual(sender.count, { committed: 3, tried: 3 });
  assert.equal(sender.resumable, false);
  const last = progress.at(-1);
  assert.equal(last.sent, last.total);
  // One message, the same at every drop: one seal, so one id everywhere.
  const ids = new Set(
    net.seen.map((l) => l.match(/\/uploads\/([a-z2-7]{52})/)?.[1]).filter(Boolean),
  );
  assert.equal(ids.size, 1);
  const kept = [];
  const out = await collect(THREE, owner, keys, (m) => kept.push(m), {
    fetch: net.fetch,
    taken: { has: () => false, add: () => {} },
  });
  assert.equal(out.stored.length, 1);
  phrase?.wipe();
});

test("an upload that one address refuses for good still sends to the others", async () => {
  const net = await three();
  const fetch = async (url, init = {}) => {
    if (String(url).startsWith("https://b.drop.test/v1/uploads/") && init.method === "PUT") {
      return new Response(new Uint8Array([0xa1, 0x01, 0x0e]), { status: 409 });
    }
    return net.fetch(url, init);
  };
  const sender = new Sender(readConfig({ to: A, fingerprint: FP }), undefined, fetch, FAST);
  const phrase = await sender.submit({
    message: "big",
    files: [new Blob([new Uint8Array(40_000).fill(1)])],
  });
  assert.deepEqual(sender.count, { committed: 2, tried: 3 });
  phrase?.wipe();
});

test("an onion to sends to every onion address and never to an http one", async () => {
  const net = await three(["a.drop.test", ...onions]);
  const sender = new Sender(readConfig({ to: ONION, fingerprint: FP }), undefined, net.fetch);
  const phrase = await sender.submit({ message: "over tor", files: [] });
  assert.deepEqual(sender.count, { committed: 2, tried: 2 });
  assert.ok(
    net.seen.every((l) => l.includes(".onion/")),
    net.seen.join("\n"),
  );
  phrase?.wipe();
});

test("the element says how many addresses took the message", async () => {
  const net = await three();
  net.down.add("b.drop.test");
  const saved = globalThis.fetch;
  globalThis.fetch = net.fetch;
  try {
    const element = new NightsideForm();
    element.setAttribute("to", A);
    element.setAttribute("fingerprint", FP);
    connect(element);
    part(element, "message").value = "to two of three";
    part(element, "submit").click();
    await until(() => element.state === "sent" || element.state === "failed");
    assert.equal(element.state, "sent");
    assert.equal(
      part(element, "status").textContent,
      "Your message was sent to 2 of 3 drop addresses.",
    );
    part(element, "receipt-done").click();
  } finally {
    globalThis.fetch = saved;
  }
});

test("a hung address does not hold the form: each request has a timeout", async () => {
  assert.equal(requestTimeout(A), 120_000);
  assert.equal(requestTimeout(ONION), 300_000);
  const net = await three();
  const fetch = (url, init = {}) =>
    String(url).startsWith("https://c.drop.test/v1/messages")
      ? new Promise((_, reject) => {
          init.signal?.addEventListener("abort", () => reject(init.signal.reason));
        })
      : net.fetch(url, init);
  const timeouts = [];
  const sender = new Sender(
    readConfig({ to: A, fingerprint: FP }),
    {
      send: async (drop, sealed, options) => {
        timeouts.push(options.timeout);
        const { send } = await import("@starside-io/nightside/seal");
        return send(drop, sealed, { ...options, timeout: 200 });
      },
    },
    fetch,
  );
  const phrase = await sender.submit({ message: "one hangs", files: [] });
  assert.deepEqual(timeouts, [120_000], "the default goes to the library");
  assert.deepEqual(sender.count, { committed: 2, tried: 3 });
  phrase?.wipe();
  // The override reaches the library too.
  const quick = new Sender(readConfig({ to: A, fingerprint: FP }), undefined, fetch, {
    timeout: 200,
  });
  (await quick.submit({ message: "one hangs", files: [] }))?.wipe();
  assert.deepEqual(quick.count, { committed: 2, tried: 3 });
});
