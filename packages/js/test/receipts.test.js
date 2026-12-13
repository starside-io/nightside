// SPDX-License-Identifier: Apache-2.0 OR MIT
// Receipts and replies through the JS bindings: every vector of
// test-vectors/v1/receipt and reply, then the whole loop for both suites
// against the JS drop in process (seal with a receipt, send, the owner
// reads and replies, the sender checks), and every way it must refuse.
// The phrase must never show in an error or in JSON.

import assert from "node:assert/strict";
import { test } from "node:test";
import {
  ack,
  CarrierError,
  checkReceipt,
  fetchMessage,
  inbox,
  NightsideError,
  open,
  openHead,
  parsePhrase,
  postReply,
  seal,
  sealReply,
  send,
} from "@starside-io/nightside";
import { sealStream } from "@starside-io/nightside/upload";
import { createDrop, memoryStore } from "../../drop/dist/index.js";
import { openReplyEnvelope, verifyReplyWithKeys } from "../dist/carrier/receipt.js";
import { canonicalPhrase, deriveReceipt, replyPublicKey } from "../dist/internal/receipt.js";
import { senderWasm } from "../dist/internal/sender-wasm.js";
import { hex, read, readJson, signedKeys, toHex, vectors } from "./helpers.js";

const ORIGIN = "https://drop.example.com";
const index = readJson(`${vectors}/receipt/index.json`);
const replies = readJson(`${vectors}/reply/index.json`);
const several = read(`${vectors}/signed/several-recipients.cbor`);
const allFields = read(`${vectors}/signed/all-fields.cbor`);
const minimal = read(`${vectors}/signed/minimal.cbor`);
const sidecar = readJson(`${vectors}/signed/several-recipients.json`);
const owner = {
  ed25519Seed: hex(sidecar.owner_ed25519_seed),
  mlDsa87Seed: hex(sidecar.owner_ml_dsa_87_seed),
};
const SUITES = ["mlkem1024-p384", "xwing"];
const utf8 = (s) => new TextEncoder().encode(s);
const text = (b) => new TextDecoder().decode(b);

/** A fetch that hands every request for the drop's origin to `drop.fetch`, through `edit`. */
function routeTo(drop, edit = (r) => r, seen = []) {
  return async (url, init) => {
    const target = String(url);
    if (!target.startsWith(`${ORIGIN}/`)) {
      throw new TypeError(`unexpected host in ${target}`);
    }
    seen.push(target);
    return edit(await drop.fetch(new Request(target, init)), target);
  };
}

async function fresh(options = {}) {
  const drop = await createDrop({ descriptor: several, store: memoryStore(), ...options });
  return { drop, fetch: routeTo(drop) };
}

/** Every message of an error and its causes, and its own properties, as one string. */
function errorText(e) {
  const parts = [];
  for (let x = e; x !== undefined && x !== null; x = x.cause) {
    parts.push(String(x.message), String(x.stack), JSON.stringify(x));
  }
  return parts.join("\n");
}

/**
 * Asserts that the phrase does not show in `where`: neither whole nor any
 * two of its words in a row, in any case or spacing. (Single words are
 * ordinary English, so a message may contain one by chance.)
 */
function hidden(words, where, label) {
  const flat = where.toLowerCase().replace(/\s+/g, " ");
  const list = words.split(" ");
  assert.ok(!flat.includes(words), `${label}: the phrase shows`);
  for (let i = 0; i + 1 < list.length; i++) {
    const pair = `${list[i]} ${list[i + 1]}`;
    assert.ok(!flat.includes(pair), `${label}: "${pair}" shows`);
  }
}

// ---------------------------------------------------------------- vectors

for (const d of index.derive) {
  test(`receipt/${d.name}: the derivations equal the vector`, async () => {
    const v = readJson(`${vectors}/${d.file}`);
    const phrase = canonicalPhrase(hex(v.phrase_hex));
    const got = await deriveReceipt(phrase);
    assert.equal(toHex(got.token), v.token);
    assert.equal(got.tokenText, v.token_text);
    assert.equal(toHex(got.receiptId), v.receipt_id);
    assert.equal(got.receiptIdText, v.receipt_id_text);
    assert.equal(
      toHex(await replyPublicKey(phrase, "mlkem1024-p384")),
      v.reply_public_mlkem1024_p384,
    );
    assert.equal(toHex(await replyPublicKey(phrase, "xwing")), v.reply_public_xwing);
    if (v.on_list) {
      assert.equal((await parsePhrase(v.phrase)).words(), v.phrase);
    } else {
      await assert.rejects(parsePhrase(v.phrase), { code: "phrase-invalid" });
    }
    if (v.draw_entropy !== undefined) {
      const glue = await senderWasm();
      const drawn = glue.draw_phrase(v.draw_suite, hex(v.draw_entropy));
      assert.equal(text(drawn), v.phrase, "drawn from the vector's entropy");
    }
  });
}

test("receipt/parse.json: every case gives its canonical phrase or is refused", async () => {
  const { cases } = readJson(`${vectors}/${index.parse.file}`);
  assert.ok(cases.length > 5);
  for (const c of cases) {
    if (c.canonical !== undefined) {
      assert.equal((await parsePhrase(c.input)).words(), c.canonical, c.name);
    } else {
      await assert.rejects(
        parsePhrase(c.input),
        (e) =>
          e instanceof NightsideError &&
          e.code === "phrase-invalid" &&
          e.reason === c.expect &&
          !e.message.includes(c.input.trim().split(/\s+/)[0] || "\u0000"),
        c.name,
      );
    }
  }
});

for (const r of replies.valid) {
  test(`reply/${r.name}: verifies, opens with the phrase alone, and its states read back`, async () => {
    const v = readJson(`${vectors}/${r.files.vector}`);
    const got = await verifyReplyWithKeys(
      hex(v.owner_ed25519_public),
      hex(v.owner_ml_dsa_87_public),
      hex(v.receipt_id),
      read(`${vectors}/${r.files.signed_reply}`),
    );
    assert.equal(toHex(got.sha256), v.reply_sha256);
    assert.deepEqual(got.envelope, read(`${vectors}/${r.files.reply}`));
    const opened = await openReplyEnvelope(await parsePhrase(v.phrase), got.envelope);
    assert.equal(opened.type, "reply/v1");
    assert.equal(opened.profile, "tip");
    assert.equal(opened.suite, v.suite);
    assert.equal(opened.parts.length, 1);
    assert.equal(text(opened.parts[0].bytes), v.reply_text);

    const glue = await senderWasm();
    for (const [file, status, reply] of [
      ["receipt_state_held", 1, undefined],
      ["receipt_state_acknowledged", 2, read(`${vectors}/${r.files.signed_reply}`)],
    ]) {
      const out = glue.read_receipt(200, read(`${vectors}/${r.files[file]}`));
      const view = new DataView(out.buffer, out.byteOffset);
      assert.equal(view.getUint32(0, true), 0);
      assert.equal(view.getUint32(4, true), status);
      if (reply === undefined) {
        assert.equal(view.getUint32(8, true), 0xffff_ffff);
      } else {
        assert.deepEqual(out.subarray(12), reply);
      }
    }
  });
}

for (const bad of replies.invalid) {
  test(`reply/${bad.name}: refused as ${bad.expect}`, async () => {
    const suite = replies.valid.find((r) => bad.name.startsWith(`${r.name}-`));
    const v = readJson(`${vectors}/${suite.files.vector}`);
    const call =
      bad.check === "verify"
        ? verifyReplyWithKeys(
            hex(v.owner_ed25519_public),
            hex(v.owner_ml_dsa_87_public),
            hex(bad.receipt_id),
            read(`${vectors}/${bad.file}`),
          )
        : openReplyEnvelope(await parsePhrase(v.phrase), read(`${vectors}/${bad.file}`));
    await assert.rejects(call, { code: "reply-invalid", reason: bad.expect });
  });
}

// ---------------------------------------------------------------- the loop

for (const suite of SUITES) {
  test(`${suite}: seal with a receipt, send, the owner replies, the sender reads the reply`, async () => {
    const { fetch } = await fresh();
    const sealed = await seal(several, {
      message: "Meet at nine.",
      type: "tip/v1",
      profile: "tip",
      suite,
    });
    const words = sealed.receipt.words();
    assert.equal(words.split(" ").length, 10);
    await send(several, sealed, { fetch });

    assert.deepEqual(await checkReceipt(several, sealed.receipt, { fetch }), { status: "held" });

    const page = await inbox(several, owner, { fetch });
    const envelope = await fetchMessage(several, owner, page.entries[0].id, { fetch });
    const opened = await open(envelope, signedKeys("several-recipients", suite));
    assert.equal(opened.canReply, true);
    const target = opened.replyTarget;
    assert.ok(Object.isFrozen(target));
    assert.equal(target.profile, "tip");
    assert.equal(target.suite, suite);
    const derived = await deriveReceipt(sealed.receipt);
    assert.deepEqual(target.receiptId, derived.receiptId);
    assert.equal(target.receiptIdText, derived.receiptIdText);
    assert.deepEqual(target.replyKey, await replyPublicKey(sealed.receipt, suite));
    // The target is plain public data: it survives a copy.
    const kept = { ...target };

    await ack(several, owner, [page.entries[0].id], { fetch });
    assert.deepEqual(await checkReceipt(several, sealed.receipt, { fetch }), {
      status: "acknowledged",
    });

    const reply = await sealReply(several, owner, kept, {
      message: "Received. Thank you.",
      from: "the desk",
      files: [{ name: "note.txt", bytes: utf8("a file") }],
    });
    assert.equal(reply.receiptIdText, target.receiptIdText);
    await postReply(several, owner, reply, { fetch });
    // The same reply again gets the same answer.
    await postReply(several, owner, reply, { fetch });

    // The words as a person types them.
    const typed = `  ${words.toUpperCase().split(" ").join("\n\t")} `;
    const check = await checkReceipt(several, typed, { fetch });
    assert.equal(check.status, "acknowledged");
    assert.equal(check.reply.type, "reply/v1");
    assert.equal(check.reply.from, "the desk");
    assert.equal(check.reply.body, 1);
    assert.equal(check.reply.profile, "tip");
    assert.equal(check.reply.suite, suite);
    assert.equal(text(check.reply.parts[0].bytes), "Received. Thank you.");
    assert.deepEqual(
      check.reply.parts.map((p) => [p.kind, p.name]),
      [
        ["text", undefined],
        ["file", "note.txt"],
      ],
    );
    hidden(words, JSON.stringify(check), "the check");
    hidden(words, JSON.stringify(sealed), "the sealed message");
    hidden(words, String(sealed.receipt), "String()");
    hidden(words, JSON.stringify(reply), "the reply");
    sealed.receipt.wipe();
    assert.throws(() => sealed.receipt.words(), /wiped/);
  });
}

test("the reply target shows in openHead, and a message without a receipt has none", async () => {
  const { fetch } = await fresh();
  const withReceipt = await seal(several, {
    message: "a",
    type: "tip/v1",
    profile: "tip",
    suite: "xwing",
  });
  const without = await seal(several, {
    message: "b",
    type: "tip/v1",
    profile: "tip",
    suite: "xwing",
    receipt: false,
  });
  assert.equal(without.receipt, undefined);
  const keys = signedKeys("several-recipients", "xwing");
  const plain = await open(without.envelope, keys);
  assert.equal(plain.canReply, false);
  assert.equal("replyTarget" in plain, false);
  // The header's profile, with or without a receipt.
  assert.equal(plain.profile, "tip");
  await send(several, withReceipt, { fetch });
  const { fetchHead } = await import("@starside-io/nightside/open");
  const head = await fetchHead(several, owner, withReceipt.id, { fetch });
  const m = await openHead(head, keys);
  assert.equal(m.canReply, true);
  assert.equal(m.profile, "tip");
  assert.equal(m.replyTarget.suite, "xwing");
  assert.deepEqual(m.replyTarget, (await open(withReceipt.envelope, keys)).replyTarget);
});

test("receipts by default on tip and contact, off elsewhere, and refused where replies are not", async () => {
  // tip and contact: a receipt unless turned off.
  for (const [type, profile] of [
    ["tip/v1", "tip"],
    ["contact/v1", "contact"],
  ]) {
    const on = await seal(several, { message: "x", type, profile });
    assert.ok(on.receipt !== undefined, profile);
    assert.equal(
      (await seal(several, { message: "x", type, profile, receipt: false })).receipt,
      undefined,
    );
  }
  // The descriptor's only profile, tip, by default.
  assert.ok((await seal(minimal, { message: "x" })).receipt !== undefined);
  // secret takes no replies: never by default, refused when asked for.
  const secret = await seal(allFields, { message: "x", type: "secret/v1", profile: "secret" });
  assert.equal(secret.receipt, undefined);
  await assert.rejects(
    seal(allFields, { message: "x", type: "secret/v1", profile: "secret", receipt: true }),
    { code: "receipt-refused", reason: "ReceiptNotAllowed" },
  );
  // The errors seal reported before still come first.
  await assert.rejects(seal(several, { message: "x" }), { code: "type-refused" });
  await assert.rejects(
    seal(several, {
      message: "x",
      fingerprint: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
    }),
    { code: "fingerprint-mismatch" },
  );
});

test("a streamed seal carries the receipt too, and its envelope is the one seal would give", async () => {
  const s = await sealStream(several, {
    message: "streamed",
    type: "tip/v1",
    profile: "tip",
    suite: "xwing",
  });
  assert.ok(s.receipt !== undefined);
  assert.equal(String(s.receipt), "[receipt phrase]");
  const envelope = await s.toEnvelope();
  assert.equal(envelope.length, s.size);
  const opened = await open(envelope, signedKeys("several-recipients", "xwing"));
  assert.deepEqual(opened.replyTarget.receiptId, (await deriveReceipt(s.receipt)).receiptId);
  const off = await sealStream(several, {
    message: "x",
    type: "tip/v1",
    profile: "tip",
    receipt: false,
  });
  assert.equal(off.receipt, undefined);
  off.close();
});

test("a tampered reply is refused unopened, with nothing returned", async () => {
  const { drop } = await fresh();
  const sealed = await seal(several, {
    message: "m",
    type: "tip/v1",
    profile: "tip",
    suite: "xwing",
  });
  const fetch = routeTo(drop);
  await send(several, sealed, { fetch });
  const opened = await open(sealed.envelope, signedKeys("several-recipients", "xwing"));
  await postReply(
    several,
    owner,
    await sealReply(several, owner, opened.replyTarget, { message: "r" }),
    {
      fetch,
    },
  );
  // The drop's answer with the last byte of the reply's ML-DSA signature flipped.
  const tampered = routeTo(drop, async (response, url) => {
    if (!url.includes("/receipts/")) {
      return response;
    }
    const body = new Uint8Array(await response.arrayBuffer());
    body[body.length - 1] ^= 1;
    return new Response(body, { status: 200, headers: response.headers });
  });
  await assert.rejects(checkReceipt(several, sealed.receipt, { fetch: tampered }), (e) => {
    hidden(sealed.receipt.words(), errorText(e), "the error");
    return e.code === "reply-invalid" && e.reason === "SignatureInvalid";
  });
});

test("a drop without receipts, and a 0.3 drop that 404s the path, report unknown", async () => {
  const { fetch } = await fresh({ receipts: false });
  const sealed = await seal(several, { message: "m", type: "tip/v1", profile: "tip" });
  await send(several, sealed, { fetch });
  assert.deepEqual(await checkReceipt(several, sealed.receipt, { fetch }), { status: "unknown" });
  const opened = await open(sealed.envelope, signedKeys("several-recipients", "mlkem1024-p384"));
  const reply = await sealReply(several, owner, opened.replyTarget, { message: "r" });
  await assert.rejects(
    postReply(several, owner, reply, { fetch }),
    (e) => e instanceof CarrierError && e.status === 404 && e.code === "not-found",
  );
  // A 0.3 drop: 404 not-found on every receipt path.
  const seen = [];
  const old = async (url) => {
    seen.push(String(url));
    return new Response(new Uint8Array([0xa1, 0x01, 0x0a]), {
      status: 404,
      headers: { "Content-Type": "application/cbor" },
    });
  };
  assert.deepEqual(await checkReceipt(several, sealed.receipt, { fetch: old }), {
    status: "unknown",
  });
  const { tokenText } = await deriveReceipt(sealed.receipt);
  assert.deepEqual(seen, [`${ORIGIN}/v1/receipts/${tokenText}`]);
  // Any other status is a CarrierError.
  await assert.rejects(
    checkReceipt(several, sealed.receipt, {
      fetch: async () => new Response(new Uint8Array([0xa1, 0x01, 0x0c]), { status: 429 }),
    }),
    (e) => e instanceof CarrierError && e.status === 429 && e.code === "busy",
  );
});

test("the phrase never shows in an error message or in JSON", async () => {
  const sealed = await seal(several, { message: "m", type: "tip/v1", profile: "tip" });
  const words = sealed.receipt.words();
  const errors = [];
  const catchIt = async (p) => {
    try {
      await p;
    } catch (e) {
      errors.push(e);
    }
  };
  // A typed phrase with one word changed, one missing, one extra.
  const list = words.split(" ");
  await catchIt(parsePhrase([...list.slice(0, 9), "notaword"].join(" ")));
  await catchIt(parsePhrase(list.slice(0, 9).join(" ")));
  await catchIt(checkReceipt(several, `${words} extra`, {}));
  // The drop cannot be reached; the descriptor is tampered.
  await catchIt(
    checkReceipt(several, sealed.receipt, {
      fetch: async () => {
        throw new TypeError("offline");
      },
    }),
  );
  const tampered = new Uint8Array(several);
  tampered[tampered.length - 1] ^= 1;
  await catchIt(checkReceipt(tampered, sealed.receipt, { fetch: async () => new Response() }));
  await catchIt(checkReceipt(several, words, { address: "https://elsewhere.example/v1" }));
  assert.equal(errors.length, 6);
  for (const e of errors) {
    hidden(words, errorText(e), e.message);
  }
  for (const shown of [JSON.stringify(sealed), JSON.stringify({ sealed }), `${sealed.receipt}`]) {
    hidden(words, shown, shown.slice(0, 40));
  }
  const { inspect } = await import("node:util");
  hidden(words, inspect(sealed, { depth: 5, showHidden: true }), "util.inspect");
  assert.deepEqual(Object.keys(sealed.receipt), []);
});

test("checkReceipt asks through the address the message went to, and through onion for an onion `to`", async () => {
  const sealed = await seal(allFields, { message: "m", type: "tip/v1", profile: "tip" });
  const seen = [];
  const f = async (url) => {
    seen.push(String(url));
    return new Response(null, { status: 404 });
  };
  await checkReceipt(allFields, sealed.receipt, { fetch: f, to: "http://exampleabcxyz.onion/v1" });
  assert.match(seen[0], /^http:\/\/exampleabcxyz\.onion\/v1\/receipts\/[a-z2-7]{52}$/);
});
