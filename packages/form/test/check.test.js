// SPDX-License-Identifier: Apache-2.0 OR MIT
// The DOM-free part of <nightside-receipt>: how a verified reply is shown
// (text as text, files with a safe type and name), how each failure of a
// check is told apart, and that the phrase is wiped whatever happens.

import assert from "node:assert/strict";
import { test } from "node:test";
import { CarrierError, NightsideError } from "@starside-io/nightside/seal";
import {
  Checker,
  classifyCheck,
  DOWNLOAD_TYPES,
  downloadName,
  downloadType,
  replyView,
} from "../dist/check.js";
import { FormFailure, readTarget } from "../dist/logic.js";
import { IntegrityError } from "../dist/wasm.js";

const TO = "https://drop.example.com/v1";

test("downloads keep a media type only from the short allow list", () => {
  assert.deepEqual(DOWNLOAD_TYPES, ["text/plain", "application/pdf", "image/png", "image/jpeg"]);
  for (const [media, type] of [
    ["text/plain", "text/plain"],
    ["Text/Plain; charset=utf-8", "text/plain"],
    ["application/pdf", "application/pdf"],
    ["image/png", "image/png"],
    ["image/jpeg", "image/jpeg"],
    ["text/html", "application/octet-stream"],
    ["image/svg+xml", "application/octet-stream"],
    ["application/javascript", "application/octet-stream"],
    ["application/xhtml+xml", "application/octet-stream"],
    ["", "application/octet-stream"],
    [undefined, "application/octet-stream"],
  ]) {
    assert.equal(downloadType(media), type, String(media));
  }
});

test("download names lose path separators, control characters and leading dots", () => {
  assert.equal(downloadName("report.pdf", 2), "report.pdf");
  assert.equal(downloadName("../../etc/passwd", 2), "etcpasswd");
  assert.equal(downloadName("a\\b\u0000c\u001fd\u007f.txt", 2), "abcd.txt");
  assert.equal(downloadName("...", 3), "reply-part-3");
  assert.equal(downloadName(undefined, 4), "reply-part-4");
  assert.equal(downloadName("x".repeat(300), 2).length, 100);
});

test("replyView: text parts as text, other parts as files, the reply's bytes wiped", () => {
  const enc = (t) => new TextEncoder().encode(t);
  const reply = {
    id: new Uint8Array(32),
    type: "reply/v1",
    from: "<i>owner</i>",
    body: 1,
    parts: [
      { kind: "text", bytes: enc("<b>hi</b>") },
      { kind: "file", name: "../a.html", media: "text/html", bytes: enc("<script>") },
      { kind: "file", name: "b.txt", media: "text/plain", bytes: enc("plain") },
      { kind: "text", bytes: new Uint8Array([0x68, 0xff]) },
    ],
    profile: "contact",
    suite: "xwing",
  };
  const view = replyView(reply);
  assert.equal(view.from, "<i>owner</i>");
  assert.deepEqual(view.texts, ["<b>hi</b>", "h�"]);
  assert.deepEqual(
    view.files.map((f) => [f.name, f.type, new TextDecoder().decode(f.bytes)]),
    [
      ["a.html", "application/octet-stream", "<script>"],
      ["b.txt", "text/plain", "plain"],
    ],
  );
  for (const part of reply.parts) {
    assert.ok(
      part.bytes.every((b) => b === 0),
      "wiped",
    );
  }
});

test("each failure of a check keeps its own cause", () => {
  const code = (c) => new NightsideError("x", c);
  assert.equal(classifyCheck(code("phrase-invalid"), false).reason, "wordsInvalid");
  assert.equal(classifyCheck(code("reply-invalid"), false).reason, "replyInvalid");
  assert.equal(classifyCheck(new IntegrityError(), false).reason, "checkIntegrity");
  assert.equal(classifyCheck(new FormFailure("integrity"), false).reason, "checkIntegrity");
  assert.equal(classifyCheck(new TypeError("fetch failed"), true).reason, "unreachable");
  assert.equal(classifyCheck(new CarrierError("busy", 429, "busy"), false).reason, "busy");
  assert.equal(classifyCheck(new FormFailure("fingerprint"), false).reason, "fingerprint");
  assert.equal(classifyCheck(new Error("?"), false).reason, "failed");
});

test("the phrase is wiped after every check, and refused words fetch nothing", async () => {
  const wiped = [];
  const phrase = { wipe: () => wiped.push(1) };
  const asked = [];
  const drop = { addresses: [TO], bytes: new Uint8Array(1) };
  const calls = (checkReceipt, parse = async () => phrase) => ({
    getDescriptor: async (where) => {
      asked.push(where);
      return drop;
    },
    loadCarrier: async () => ({ parsePhrase: parse, checkReceipt }),
  });
  const target = readTarget({ to: TO, fingerprint: null });
  const ok = new Checker(
    target,
    calls(async () => ({ status: "held" })),
  );
  assert.deepEqual(await ok.check("w ".repeat(10)), { status: "held" });
  const bad = new Checker(
    target,
    calls(async () => {
      throw new NightsideError("x", "reply-invalid");
    }),
  );
  await assert.rejects(bad.check("w ".repeat(10)), (e) => e.reason === "replyInvalid");
  assert.deepEqual(wiped, [1, 1]);
  asked.length = 0;
  const refused = new Checker(
    target,
    calls(
      async () => assert.fail("not asked"),
      async () => {
        throw new NightsideError("x", "phrase-invalid");
      },
    ),
  );
  await assert.rejects(refused.check("nope"), (e) => e.reason === "wordsInvalid");
  await assert.rejects(refused.check("  "), (e) => e.reason === "wordsMissing");
  assert.deepEqual(asked, [], "no descriptor fetched for refused words");
});
