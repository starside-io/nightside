// SPDX-License-Identifier: Apache-2.0 OR MIT
// The DOM-free logic of <nightside-form> with fake getDescriptor, seal and
// send: attribute checks, states, every refusal and every failure message.

import assert from "node:assert/strict";
import { test } from "node:test";
import { CarrierError, NightsideError } from "@starside-io/nightside/seal";
import {
  carrierKind,
  checkDrop,
  checkSize,
  classify,
  compactCap,
  DEFAULT_PROFILE,
  DEFAULT_TYPE,
  FormFailure,
  isOnion,
  messageFor,
  next,
  readConfig,
  Sender,
  utf8Length,
} from "../dist/logic.js";
import { defaultStrings } from "../dist/strings.js";
import { IntegrityError } from "../dist/wasm.js";

const FP = "rr6gbckj44s6mx7eo5bwzfzaeykj4q43q2xi5fsqnzlib3wadfhq";
const OTHER_FP = "a".repeat(52);
const TO = "https://drop.example.com/v1";

function attrs(overrides = {}) {
  return { to: TO, fingerprint: null, profile: null, type: null, ...overrides };
}

function fakeDrop(overrides = {}) {
  return {
    fingerprint: FP,
    suites: ["xwing"],
    accepts: ["contact/v1", "tip/v1"],
    profiles: ["tip", "contact"],
    addresses: [TO, "http://exampleabcxyz.onion/v1"],
    carriers: [
      { address: TO, kind: "http" },
      { address: "http://exampleabcxyz.onion/v1", kind: "onion" },
    ],
    limits: { compact: 262_144, message: 2_147_483_648 },
    bytes: new Uint8Array([1]),
    ...overrides,
  };
}

/** Fake calls that record what they get. Each step may be replaced. */
function fakeCalls(steps = {}) {
  const log = { getDescriptor: [], seal: [], send: [], envelopes: [] };
  const calls = {
    async getDescriptor(where, options) {
      log.getDescriptor.push({ where, options });
      if (steps.getDescriptor) {
        return steps.getDescriptor(where, options);
      }
      return fakeDrop(steps.drop);
    },
    async seal(drop, options) {
      log.seal.push({ drop, options });
      if (steps.seal) {
        return steps.seal(drop, options);
      }
      const sealed = { envelope: new Uint8Array([7, 7, 7]), id: new Uint8Array(32) };
      log.envelopes.push(sealed.envelope);
      return sealed;
    },
    async send(drop, sealed, options) {
      log.send.push({ drop, sealed, options });
      if (steps.send) {
        return steps.send(drop, sealed, options);
      }
      return { id: sealed.id, idText: "x".repeat(52) };
    },
  };
  return { calls, log };
}

const input = { message: "hello", files: [] };

async function failure(promise) {
  try {
    await promise;
  } catch (e) {
    assert.ok(e instanceof FormFailure, `not a FormFailure: ${e}`);
    return e;
  }
  assert.fail("did not reject");
}

test("readConfig refuses a missing to, a bad scheme and a bad fingerprint", () => {
  assert.equal(readConfig(attrs({ to: null })).reason, "toMissing");
  assert.equal(readConfig(attrs({ to: "  " })).reason, "toMissing");
  for (const to of [
    "drop.example.com",
    "tips@example.com",
    "http://drop.example.com/v1",
    "ftp://drop.example.com",
    "javascript:alert(1)",
    "https://user:pass@drop.example.com/v1",
    "http://onion.example.com",
  ]) {
    assert.equal(readConfig(attrs({ to })).reason, "toInvalid", to);
  }
  for (const fingerprint of ["abc", FP.toUpperCase(), `${FP}a`, `${FP.slice(0, 51)}1`]) {
    assert.equal(readConfig(attrs({ fingerprint })).reason, "fingerprintInvalid", fingerprint);
  }
});

test("readConfig takes https, http on .onion, and the defaults", () => {
  assert.deepEqual(readConfig(attrs()), { to: TO, profile: "contact", type: "contact/v1" });
  assert.equal(DEFAULT_PROFILE, "contact");
  assert.equal(DEFAULT_TYPE, "contact/v1");
  assert.equal(readConfig(attrs({ to: "http://exampleabcxyz.onion/v1" })).to.endsWith("/v1"), true);
  assert.equal(
    readConfig(attrs({ to: "https://drop.example.com" })).to,
    "https://drop.example.com",
  );
  assert.deepEqual(readConfig(attrs({ fingerprint: FP, profile: "tip", type: "tip/v1" })), {
    to: TO,
    fingerprint: FP,
    profile: "tip",
    type: "tip/v1",
  });
  assert.equal(readConfig(attrs({ profile: "", type: "" })).profile, "contact");
});

test("the states move only as the table says", () => {
  assert.equal(next("idle", "submit"), "working");
  assert.equal(next("working", "submit"), undefined, "no second submit while working");
  assert.equal(next("working", "edit"), undefined);
  assert.equal(next("working", "done"), "sent");
  assert.equal(next("working", "fail"), "failed");
  assert.equal(next("sent", "edit"), "idle");
  assert.equal(next("failed", "edit"), "idle");
  assert.equal(next("failed", "submit"), "working");
  assert.equal(next("sent", "submit"), "working");
  assert.equal(next("idle", "done"), undefined);
  assert.equal(next("idle", "fail"), "failed");
});

test("every cause has a message, and refused names the drop's code", () => {
  for (const reason of [
    "toMissing",
    "toInvalid",
    "fingerprintInvalid",
    "wasmInvalid",
    "messageMissing",
    "unreachable",
    "descriptor",
    "fingerprint",
    "profile",
    "type",
    "onionMissing",
    "tooLarge",
    "refused",
    "busy",
    "full",
    "integrity",
    "failed",
  ]) {
    const text = messageFor(new FormFailure(reason), defaultStrings);
    assert.ok(text.length > 0 && !text.includes("{code}"), reason);
  }
  assert.equal(
    messageFor(new FormFailure("refused", "suite"), defaultStrings),
    "The drop refused the message (suite). Nothing was stored.",
  );
  assert.equal(
    messageFor(new FormFailure("busy"), { ...defaultStrings, busy: "Occupied." }),
    "Occupied.",
  );
});

test("no visible string has an en or em dash", () => {
  for (const text of Object.values(defaultStrings)) {
    for (const dash of [0x2013, 0x2014]) {
      assert.ok(!text.includes(String.fromCharCode(dash)), text);
    }
  }
});

test("checkDrop refuses another fingerprint, a profile not offered and a type not accepted", () => {
  const config = { to: TO, profile: "contact", type: "contact/v1" };
  assert.equal(checkDrop(fakeDrop(), config), undefined);
  assert.equal(checkDrop(fakeDrop(), { ...config, fingerprint: FP }), undefined);
  assert.equal(checkDrop(fakeDrop(), { ...config, fingerprint: OTHER_FP }).reason, "fingerprint");
  assert.equal(checkDrop(fakeDrop({ profiles: ["tip"] }), config).reason, "profile");
  assert.equal(checkDrop(fakeDrop({ accepts: ["tip/v1"] }), config).reason, "type");
});

test("a profile not offered, a type not accepted or another fingerprint seals nothing", async () => {
  for (const [drop, reason, fingerprint] of [
    [{ profiles: ["tip"] }, "profile"],
    [{ accepts: ["tip/v1"] }, "type"],
    [{ fingerprint: OTHER_FP }, "fingerprint", FP],
  ]) {
    const { calls, log } = fakeCalls({ drop });
    const config = readConfig(attrs({ fingerprint: fingerprint ?? null }));
    const e = await failure(new Sender(config, calls).submit(input));
    assert.equal(e.reason, reason);
    assert.equal(log.seal.length, 0);
    assert.equal(log.send.length, 0);
  }
});

test("the pinned fingerprint goes to getDescriptor and seal, and its refusal maps", async () => {
  const { calls, log } = fakeCalls();
  await new Sender(readConfig(attrs({ fingerprint: FP })), calls).submit(input);
  assert.equal(log.getDescriptor[0].options.fingerprint, FP);
  assert.equal(log.seal[0].options.fingerprint, FP);
  assert.equal(log.seal[0].options.profile, "contact");
  assert.equal(log.seal[0].options.type, "contact/v1");
  const refusing = fakeCalls({
    getDescriptor: () => {
      throw new NightsideError("any text", "fingerprint-mismatch");
    },
  });
  const e = await failure(
    new Sender(readConfig(attrs({ fingerprint: FP })), refusing.calls).submit(input),
  );
  assert.equal(e.reason, "fingerprint");
});

test("an empty message is refused before anything is fetched", async () => {
  const { calls, log } = fakeCalls();
  const e = await failure(
    new Sender(readConfig(attrs()), calls).submit({ message: " \n", files: [] }),
  );
  assert.equal(e.reason, "messageMissing");
  assert.equal(log.getDescriptor.length, 0);
});

test("an envelope over the compact cap is refused before it is sent", async () => {
  let fetched = 0;
  const { calls } = fakeCalls({
    send: () => {
      throw new NightsideError("any text", "over-compact-cap");
    },
  });
  const sender = new Sender(readConfig(attrs()), calls, async () => {
    fetched++;
    return new Response(null, { status: 204 });
  });
  assert.equal((await failure(sender.submit(input))).reason, "tooLarge");
  assert.equal(fetched, 0);
  // And a drop that answers 413 itself.
  const drop413 = fakeCalls({
    send: () => {
      throw new CarrierError("send: the drop answered 413 too-large", 413, "too-large");
    },
  });
  assert.equal(
    (await failure(new Sender(readConfig(attrs()), drop413.calls).submit(input))).reason,
    "tooLarge",
  );
});

test("each failure of the drop maps to its own message", async () => {
  const cases = [
    [new CarrierError("x", 429, "busy"), "busy", "busy"],
    [new CarrierError("x", 503, "full"), "full", "full"],
    [new CarrierError("x", 422, "suite"), "refused", "suite"],
    [new CarrierError("x", 422, "recipient"), "refused", "recipient"],
    [new CarrierError("x", 400, "malformed"), "refused", "malformed"],
    [new CarrierError("x", 500), "refused", "500"],
    [new Error("something else"), "failed", undefined],
  ];
  for (const [error, reason, code] of cases) {
    const { calls } = fakeCalls({
      send: () => {
        throw error;
      },
    });
    const e = await failure(new Sender(readConfig(attrs()), calls).submit(input));
    assert.equal(e.reason, reason, error.message);
    assert.equal(e.code, code);
  }
});

test("the descriptor step: unreachable, not verifying, busy, full, not found", async () => {
  const network = fakeCalls({
    getDescriptor: async (where, options) =>
      options.fetch(`${new URL(where).origin}/.well-known/nightside`),
  });
  const down = new Sender(readConfig(attrs()), network.calls, async () => {
    throw new TypeError("fetch failed");
  });
  assert.equal((await failure(down.submit(input))).reason, "unreachable");

  for (const [error, reason] of [
    [new Error("signature does not verify"), "descriptor"],
    [new CarrierError("x", 404, "not-found"), "descriptor"],
    [new CarrierError("x", 429, "busy"), "busy"],
    [new CarrierError("x", 503, "full"), "full"],
    [new IntegrityError(), "integrity"],
  ]) {
    const { calls, log } = fakeCalls({
      getDescriptor: () => {
        throw error;
      },
    });
    const e = await failure(new Sender(readConfig(attrs()), calls).submit(input));
    assert.equal(e.reason, reason, error.message);
    assert.equal(log.seal.length, 0);
  }
});

test("a send that cannot reach the drop is unreachable", async () => {
  const { calls } = fakeCalls({
    send: async (drop, _sealed, options) => options.fetch(`${drop.addresses[0]}/messages`),
  });
  const sender = new Sender(readConfig(attrs()), calls, async () => {
    throw new TypeError("fetch failed");
  });
  assert.equal((await failure(sender.submit(input))).reason, "unreachable");
});

test("requests go only to the origin of to and of the descriptor's addresses", async () => {
  const seen = [];
  const base = async (url) => {
    seen.push(String(url));
    return new Response(null, { status: 204 });
  };
  const elsewhere = fakeCalls({
    getDescriptor: async (_where, options) => {
      await options.fetch("https://tracker.example.net/pixel");
      return fakeDrop();
    },
  });
  const e = await failure(new Sender(readConfig(attrs()), elsewhere.calls, base).submit(input));
  assert.equal(e.reason, "failed");
  assert.deepEqual(seen, []);

  const allowed = fakeCalls({
    send: async (drop, sealed, options) => {
      await options.fetch(`${drop.addresses[0]}/messages`);
      await options.fetch("http://exampleabcxyz.onion/v1/messages");
      await assert.rejects(options.fetch("https://other.example.org/v1/messages"));
      return { id: sealed.id, idText: "" };
    },
  });
  await new Sender(readConfig(attrs()), allowed.calls, base).submit(input);
  assert.deepEqual(seen, [
    "https://drop.example.com/v1/messages",
    "http://exampleabcxyz.onion/v1/messages",
  ]);
});

test("the descriptor is fetched once, and again only after a failure", async () => {
  let fail = false;
  const { calls, log } = fakeCalls({
    send: () => {
      if (fail) {
        throw new CarrierError("x", 422, "recipient");
      }
      return { id: new Uint8Array(32), idText: "" };
    },
  });
  const sender = new Sender(readConfig(attrs()), calls);
  await sender.descriptor();
  await sender.descriptor();
  await sender.submit(input);
  await sender.submit(input);
  assert.equal(log.getDescriptor.length, 1);
  fail = true;
  await failure(sender.submit(input));
  fail = false;
  await sender.submit(input);
  assert.equal(log.getDescriptor.length, 2);
});

test("the sealed envelope is wiped once sent, and on failure too", async () => {
  const ok = fakeCalls();
  await new Sender(readConfig(attrs()), ok.calls).submit({
    message: "m",
    files: [new Blob(["f"])],
  });
  assert.deepEqual([...ok.log.envelopes[0]], [0, 0, 0]);
  assert.equal(ok.log.seal[0].options.files.length, 1);
  const bad = fakeCalls({
    send: () => {
      throw new CarrierError("x", 503, "full");
    },
  });
  await failure(new Sender(readConfig(attrs()), bad.calls).submit(input));
  assert.deepEqual([...bad.log.envelopes[0]], [0, 0, 0]);
});

test("classify keeps a FormFailure as it is", () => {
  const f = new FormFailure("profile");
  assert.equal(classify(f, "descriptor", true), f);
});

test("classify branches on codes, never on message text", () => {
  const text = "the descriptor's owner fingerprint is not the pinned fingerprint; compact cap";
  // The old texts without a code: nothing special.
  assert.equal(classify(new Error(text), "descriptor", false).reason, "descriptor");
  assert.equal(classify(new Error(text), "seal", false).reason, "failed");
  assert.equal(classify(new Error(text), "send", false).reason, "failed");
  // The codes, whatever the text.
  const mismatch = new NightsideError("x", "fingerprint-mismatch");
  assert.equal(classify(mismatch, "descriptor", false).reason, "fingerprint");
  assert.equal(classify(mismatch, "seal", false).reason, "fingerprint");
  assert.equal(classify(mismatch, "descriptor", false).cause, mismatch);
  const overCap = new NightsideError("x", "over-compact-cap");
  assert.equal(classify(overCap, "send", false).reason, "tooLarge");
  // Other codes: the generic causes.
  assert.equal(
    classify(new NightsideError("x", "descriptor-invalid"), "descriptor", false).reason,
    "descriptor",
  );
  assert.equal(classify(new NightsideError("x", "internal"), "seal", false).reason, "failed");
  assert.equal(
    classify(new NightsideError("x", "address-refused"), "send", false).reason,
    "failed",
  );
});

test("utf8Length counts UTF-8 bytes without encoding", () => {
  for (const text of [
    "",
    "a",
    "caf\u00e9",
    "\u2713",
    "\u{1f319}",
    "a\u{1f319}b\u00e9",
    "\ud800",
    "x\udc00y",
  ]) {
    assert.equal(utf8Length(text), new TextEncoder().encode(text).length, JSON.stringify(text));
  }
});

test("compactCap is the smaller of limits.compact and the first http carrier's max", () => {
  assert.equal(compactCap(fakeDrop()), 262_144);
  const withMax = (max, compact = 262_144) =>
    fakeDrop({
      carriers: [
        { address: "http://exampleabcxyz.onion/v1", kind: "onion", max: 10 },
        { address: TO, kind: "http", max },
      ],
      limits: { compact, message: 1 },
    });
  assert.equal(compactCap(withMax(1024)), 1024, "the onion max is not the one send uses");
  assert.equal(compactCap(withMax(1_000_000)), 262_144);
  assert.equal(compactCap(withMax(500, 400)), 400);
});

test("checkSize counts the message bytes and the file sizes", () => {
  const drop = fakeDrop({ limits: { compact: 10, message: 1 } });
  assert.equal(checkSize({ message: "x".repeat(10), files: [] }, drop), undefined);
  assert.equal(checkSize({ message: "x".repeat(11), files: [] }, drop).reason, "tooLarge");
  // Five two-byte characters is ten bytes; one more is over.
  assert.equal(checkSize({ message: "\u00e9".repeat(5), files: [] }, drop), undefined);
  assert.equal(
    checkSize({ message: `${"\u00e9".repeat(5)}x`, files: [] }, drop).reason,
    "tooLarge",
  );
  const file = new Blob([new Uint8Array(6)]);
  assert.equal(checkSize({ message: "1234", files: [file] }, drop), undefined);
  assert.equal(checkSize({ message: "12345", files: [file] }, drop).reason, "tooLarge");
});

test("input over the cap is refused before anything is sealed", async () => {
  const cap = { carriers: [{ address: TO, kind: "http", max: 100 }] };
  for (const [what, input] of [
    ["message only", { message: "m".repeat(101), files: [] }],
    ["message and files", { message: "m".repeat(50), files: [new Blob([new Uint8Array(51)])] }],
  ]) {
    const { calls, log } = fakeCalls({ drop: cap });
    const e = await failure(new Sender(readConfig(attrs()), calls).submit(input));
    assert.equal(e.reason, "tooLarge", what);
    assert.equal(e.cause, undefined, what);
    assert.equal(log.getDescriptor.length, 1, what);
    assert.equal(log.seal.length, 0, what);
    assert.equal(log.send.length, 0, what);
  }
  // Just under: sealed and handed to send, whose exact check decides.
  const { calls, log } = fakeCalls({
    drop: cap,
    send: () => {
      throw new NightsideError("x", "over-compact-cap");
    },
  });
  const input = { message: "m".repeat(50), files: [new Blob([new Uint8Array(50)])] };
  const e = await failure(new Sender(readConfig(attrs()), calls).submit(input));
  assert.equal(e.reason, "tooLarge");
  assert.equal(e.cause.code, "over-compact-cap");
  assert.equal(log.seal.length, 1);
  assert.equal(log.send.length, 1);
});

test("from goes to seal only when typed", async () => {
  for (const [from, expected] of [
    ["Ada, ada@example.com", "Ada, ada@example.com"],
    ["  Ada  ", "  Ada  "],
    ["", undefined],
    [" \t ", undefined],
    [undefined, undefined],
  ]) {
    const { calls, log } = fakeCalls();
    const input =
      from === undefined ? { message: "m", files: [] } : { message: "m", from, files: [] };
    await new Sender(readConfig(attrs()), calls).submit(input);
    assert.equal(log.seal[0].options.from, expected, JSON.stringify(from));
    assert.equal("from" in log.seal[0].options, expected !== undefined);
  }
});

// spec/carriers/onion.md, O4, "In a browser".
const ONION = "http://exampleabcxyz.onion/v1";
const SECOND_ONION = "http://secondonionxyz.onion/v1";

test("isOnion is true only for a host that ends in .onion", () => {
  assert.equal(isOnion(ONION), true);
  assert.equal(isOnion("https://exampleabcxyz.onion/v1"), true);
  assert.equal(isOnion(TO), false);
  assert.equal(isOnion("https://onion.example.com/v1"), false);
  assert.equal(isOnion("https://drop.example.com/x.onion"), false);
  assert.equal(isOnion("not a url"), false);
});

test("an onion to needs an onion carrier, and is checked against the first one's cap", () => {
  const onionConfig = readConfig(attrs({ to: ONION }));
  assert.equal(carrierKind(onionConfig), "onion");
  assert.equal(carrierKind(readConfig(attrs())), "http");
  assert.equal(checkDrop(fakeDrop(), onionConfig), undefined);
  const two = fakeDrop({
    carriers: [
      { address: TO, kind: "http", max: 30 },
      { address: SECOND_ONION, kind: "onion", max: 20 },
      { address: ONION, kind: "onion", max: 10 },
    ],
  });
  assert.equal(checkDrop(two, onionConfig), undefined);
  // The cap of the address send uses: the first onion address, not ONION.
  assert.equal(compactCap(two, "onion"), 20);
  assert.equal(compactCap(two, carrierKind(onionConfig)), 20);
  const none = fakeDrop({ addresses: [TO], carriers: [{ address: TO, kind: "http" }] });
  assert.equal(checkDrop(none, onionConfig).reason, "onionMissing");
  // Not an onion to: the first http address, as in 0.1.
  assert.equal(checkDrop(none, readConfig(attrs())), undefined);
  assert.equal(compactCap(two, carrierKind(readConfig(attrs()))), 30);
});

test("an onion to sends to the onion address and checks its carrier's cap", async () => {
  const { calls, log } = fakeCalls();
  await new Sender(readConfig(attrs({ to: ONION })), calls).submit(input);
  assert.equal(log.send.length, 1);
  // send picks the onion address from `to` (O4); the form names no address.
  assert.equal(log.send[0].options.to, ONION);
  assert.equal("address" in log.send[0].options, false);
  assert.equal(compactCap(fakeDrop(), "onion"), 262_144);
  const capped = fakeDrop({
    carriers: [
      { address: TO, kind: "http", max: 1_000 },
      { address: ONION, kind: "onion", max: 10 },
    ],
  });
  assert.equal(compactCap(capped, "onion"), 10);
  assert.equal(compactCap(capped), 1_000);
  const small = fakeCalls({ drop: { carriers: capped.carriers } });
  const e = await failure(
    new Sender(readConfig(attrs({ to: ONION })), small.calls).submit({
      message: "x".repeat(11),
      files: [],
    }),
  );
  assert.equal(e.reason, "tooLarge");
  assert.equal(small.log.seal.length, 0);
});

test("an onion to with no onion carrier fails and seals and sends nothing", async () => {
  const seen = [];
  const { calls, log } = fakeCalls({
    drop: { addresses: [TO], carriers: [{ address: TO, kind: "http" }] },
  });
  const sender = new Sender(readConfig(attrs({ to: ONION })), calls, async (url) => {
    seen.push(String(url));
    return new Response(null, { status: 204 });
  });
  await assert.rejects(sender.descriptor(), (e) => e.reason === "onionMissing");
  const e = await failure(sender.submit(input));
  assert.equal(e.reason, "onionMissing");
  assert.equal(
    messageFor(e, defaultStrings),
    "This form's drop address is an onion address, but the drop lists none. Nothing was sent.",
  );
  assert.equal(log.seal.length, 0);
  assert.equal(log.send.length, 0);
  assert.deepEqual(seen, []);
});

test("a non-onion to passes its to and no address to send, as in 0.1", async () => {
  for (const drop of [
    undefined,
    {
      carriers: [
        { address: ONION, kind: "onion" },
        { address: TO, kind: "http" },
      ],
    },
  ]) {
    const { calls, log } = fakeCalls({ drop });
    await new Sender(readConfig(attrs()), calls).submit(input);
    assert.equal("address" in log.send[0].options, false);
    assert.equal(log.send[0].options.to, TO);
  }
});

test("with an onion to, requests go only to the allowed origins", async () => {
  const seen = [];
  const base = async (url) => {
    seen.push(String(url));
    return new Response(null, { status: 204 });
  };
  const { calls } = fakeCalls({
    getDescriptor: async (where, options) => {
      await options.fetch(`${new URL(where).origin}/.well-known/nightside`);
      await assert.rejects(options.fetch("https://drop.example.com/.well-known/nightside"));
      return fakeDrop();
    },
    send: async (_drop, sealed, options) => {
      assert.equal(options.to, ONION);
      await options.fetch(`${ONION}/messages`);
      await assert.rejects(options.fetch("https://tracker.example.net/pixel"));
      await assert.rejects(options.fetch("http://otheronionxyz.onion/v1/messages"));
      return { id: sealed.id, idText: "" };
    },
  });
  await new Sender(readConfig(attrs({ to: ONION })), calls, base).submit(input);
  assert.deepEqual(seen, [
    "http://exampleabcxyz.onion/.well-known/nightside",
    "http://exampleabcxyz.onion/v1/messages",
  ]);
});
