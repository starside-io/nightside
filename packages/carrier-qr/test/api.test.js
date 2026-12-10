// SPDX-License-Identifier: Apache-2.0 OR MIT
import assert from "node:assert/strict";
import { test } from "node:test";
import * as qr from "@starside-io/nightside-carrier-qr";

test("exports", () => {
  assert.deepEqual(Object.keys(qr).sort(), [
    "DEFAULT_FRAME_BYTES",
    "MAX_FRAMES",
    "MAX_FRAME_BYTES",
    "MAX_FRAMING",
    "MAX_PAYLOAD",
    "MIN_FRAME_BYTES",
    "QUIET_ZONE",
    "QrError",
    "Reader",
    "alphanumericCapacity",
    "encode",
    "fold",
    "frames",
    "maxFrameBytes",
    "parseFrame",
    "tag",
    "toSvg",
  ]);
});

test("capacities and the largest F per level (Q3)", () => {
  assert.deepEqual(
    ["L", "M", "Q", "H"].map((l) => qr.alphanumericCapacity(40, l)),
    [4296, 3391, 2420, 1852],
  );
  assert.deepEqual(
    ["L", "M", "Q", "H"].map((l) => qr.alphanumericCapacity(1, l)),
    [25, 20, 16, 10],
  );
  assert.equal(qr.alphanumericCapacity(0, "L"), 0);
  assert.deepEqual(
    ["L", "M", "Q", "H"].map((l) => qr.maxFrameBytes(l)),
    [2667, 2101, 1495, 1140],
  );
  for (const level of ["L", "M", "Q", "H"]) {
    const f = qr.maxFrameBytes(level);
    const frame = `NS1M/99/99/${"A".repeat(16)}/${"A".repeat(Math.ceil((f * 8) / 5))}`;
    assert.equal(qr.encode(frame, level).version, 40);
    const over = `NS1M/99/99/${"A".repeat(16)}/${"A".repeat(Math.ceil(((f + 1) * 8) / 5))}`;
    assert.throws(
      () => qr.encode(over, level),
      (e) => e.code === "too-long",
    );
  }
});

test("the encoder refuses what it cannot encode", () => {
  assert.throws(
    () => qr.encode("hello", "M"),
    (e) => e.code === "not-alphanumeric",
  );
  assert.throws(
    () => qr.encode("A".repeat(4297), "L"),
    (e) => e.code === "too-long",
  );
  assert.throws(() => qr.encode("A", "X"), TypeError);
  assert.equal(qr.encode("HELLO WORLD").level, "M");
});

test("tag is the first 10 bytes of SHA-256 in base32", async () => {
  assert.equal(await qr.tag(new Uint8Array()), "4OYMIQUY7QOBJGX3");
});

test("empty payload", async () => {
  await assert.rejects(qr.frames("M", new Uint8Array()), (e) => e.code === "empty");
});

test("fold and parseFrame", () => {
  assert.equal(qr.fold(" \t\r\nns1m/1/1 x\n"), "NS1M/1/1 X");
  assert.deepEqual(qr.parseFrame("https://drop.example.com/v1"), { type: "not-a-frame" });
  assert.deepEqual(qr.parseFrame("NS1M"), { type: "not-a-frame" });
  assert.deepEqual(qr.parseFrame("NS1M/"), { type: "damaged-frame", reason: "grammar" });
  const parsed = qr.parseFrame("ns1d/1/1/aaaaaaaaaaaaaaaa/aa");
  assert.equal(parsed.type, "frame");
  assert.deepEqual(parsed.frame.data, new Uint8Array([0]));
});

test("progress names the missing indices", async () => {
  const p = Uint8Array.from({ length: 4000 }, (_, i) => (i * 7) % 256);
  const fs = await qr.frames("M", p, 1000);
  const reader = new qr.Reader();
  const first = await reader.scan(fs[2]);
  assert.equal(first.type, "added");
  assert.deepEqual(first.progress.missing, [1, 2, 4]);
  assert.equal(first.progress.have, 1);
  await reader.scan(fs[0]);
  assert.deepEqual(reader.progress()[0].missing, [2, 4]);
  await reader.scan(fs[1]);
  const done = await reader.scan(fs[3]);
  assert.equal(done.type, "complete");
  assert.deepEqual(done.payload, p);
  assert.deepEqual(reader.progress(), []);
});
