// SPDX-License-Identifier: Apache-2.0 OR MIT
// Runs every vector of test-vectors/v1/qr/ against the package: the
// writer's frames, the reader's result for each scan, the encoder's
// matrix (the one nightside-carriers gives, module for module) and the
// SVG string.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import { encode, frames, Reader, toSvg } from "@starside-io/nightside-carrier-qr";

const v1 = new URL("../../../test-vectors/v1/", import.meta.url);
const index = JSON.parse(readFileSync(new URL("qr/index.json", v1), "utf8"));

function payload(p) {
  if (typeof p === "string") {
    return new Uint8Array(readFileSync(new URL(p, v1)));
  }
  return Uint8Array.from({ length: p.length }, (_, i) => i % 251);
}

const writers = new Map(index.writer.map((w) => [w.name, w]));
const scanText = (s) => (typeof s === "string" ? s : writers.get(s[0]).frames[s[1] - 1]);

for (const w of index.writer) {
  test(`writer ${w.name}`, async () => {
    const run = () => frames(w.kind, payload(w.payload), w.frame_bytes);
    if (w.error === undefined) {
      assert.deepEqual(await run(), w.frames);
    } else {
      await assert.rejects(run, (e) => e.code === w.error);
    }
  });
}

for (const r of index.reader) {
  test(`reader ${r.name}`, async () => {
    const reader = new Reader();
    const completed = [...r.completed];
    const got = [];
    for (const s of r.scans) {
      const scan = await reader.scan(scanText(s));
      got.push(scan.type === "damaged-frame" ? `damaged-frame:${scan.reason}` : scan.type);
      if (scan.type === "complete") {
        const want = completed.shift();
        assert.equal(scan.kind, want.kind);
        assert.deepEqual(scan.payload, payload(want.payload));
      }
    }
    assert.deepEqual(got, r.results);
    assert.equal(completed.length, 0);
  });
}

for (const e of index.encoder) {
  test(`encoder ${e.name}`, () => {
    const symbol = encode(scanText(e.text), e.level);
    assert.equal(symbol.version, e.version);
    assert.equal(symbol.mask, e.mask);
    const rows = [];
    for (let y = 0; y < symbol.size; y++) {
      rows.push(
        Array.from(symbol.modules.subarray(y * symbol.size, (y + 1) * symbol.size)).join(""),
      );
    }
    assert.equal(`${rows.join("\n")}\n`, readFileSync(new URL(e.file, v1), "utf8"));
  });
}

for (const s of index.svg) {
  test(`svg ${s.file}`, () => {
    const frame = writers.get(s.writer).frames[s.index - 1];
    assert.equal(toSvg(encode(frame, s.level)), readFileSync(new URL(s.file, v1), "utf8"));
  });
}
