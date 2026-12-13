// SPDX-License-Identifier: Apache-2.0 OR MIT
// The file carrier against test-vectors/v1/file/ (spec/carriers/file.md):
// the first-byte rule (E3), the expected kind, the default name (E2) and
// the download Blob. Run after the build.

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import {
  ARMOR_MEDIA_TYPE,
  BINARY_MEDIA_TYPE,
  DESCRIPTOR_FILE_NAME,
  FileKindError,
  fileKind,
  fileName,
  NightsideError,
  readFile,
  toBlob,
} from "@starside-io/nightside-carrier-file";
import { loadMessage } from "../../../conformance/lib/uploads.mjs";

const root = new URL("../../../test-vectors/v1/", import.meta.url);
const read = (rel) => new Uint8Array(readFileSync(new URL(rel, root)));
const index = JSON.parse(readFileSync(new URL("file/index.json", root), "utf8"));
const sealedIndex = JSON.parse(readFileSync(new URL("sealed/index.json", root), "utf8"));
const XWING = "sealed/xwing-one-recipient.cbor";

test("the first byte decides the kind, for every byte", () => {
  assert.equal(fileKind(new Uint8Array(0)), "armor");
  for (let b = 0; b < 256; b++) {
    const want =
      b >= 0x80 && b <= 0x9b ? "envelope" : b >= 0xa0 && b <= 0xbb ? "descriptor" : "armor";
    assert.equal(fileKind(Uint8Array.of(b, 0)), want, `0x${b.toString(16)}`);
  }
});

test("kinds: every E3 vector reads as listed", async () => {
  assert.equal(index.kinds.length, 10);
  for (const v of index.kinds) {
    const file = read(v.file);
    assert.equal(fileKind(file), v.kind, v.name);
    if (v.expect === "invalid") {
      await assert.rejects(readFile(file, { compactCap: v.compact_cap }), (e) => {
        assert.ok(e instanceof NightsideError, v.name);
        assert.equal(e.code, "armor-invalid", v.name);
        return true;
      });
      continue;
    }
    const got = await readFile(file, { compactCap: v.compact_cap });
    assert.equal(got.kind, v.expect, v.name);
    if (v.expect === "envelope") {
      assert.equal(got.form, v.form, v.name);
      assert.deepEqual(got.bytes, read(v.envelope), v.name);
    } else {
      assert.deepEqual(got.bytes, read(v.descriptor), v.name);
    }
  }
});

test("expected kind: a file of another kind is refused, naming what it is", async () => {
  for (const v of index.expected_kind) {
    await assert.rejects(
      readFile(read(v.file), { expect: v.expected, compactCap: v.compact_cap }),
      (e) => {
        assert.ok(e instanceof FileKindError, v.name);
        assert.ok(e instanceof NightsideError, v.name);
        assert.equal(e.code, "file-wrong-kind");
        assert.equal(e.expected, v.expected);
        assert.equal(e.found, v.found, v.name);
        return true;
      },
    );
  }
  // The kinds a reader expects are read.
  assert.equal((await readFile(read(XWING), { expect: "message" })).kind, "envelope");
  assert.equal(
    (await readFile(read("signed/minimal.cbor"), { expect: "descriptor" })).kind,
    "descriptor",
  );
});

test("a binary file over the cap is too large", async () => {
  const file = read(XWING);
  await readFile(file, { compactCap: file.length });
  await assert.rejects(readFile(file, { compactCap: file.length - 1 }), {
    code: "armor-too-large",
  });
  await assert.rejects(readFile(file, { compactCap: -1 }), RangeError);
});

test("names: {id}.nightside for every sealed vector", async () => {
  // The 8 stored valid vectors and xwing-three-chunk-part, which
  // sealed/index.json defines by rule (`streamed:` in place of a path).
  assert.equal(index.names.length, 9);
  for (const v of index.names) {
    const streamed = v.envelope.startsWith("streamed:");
    const sidecar = streamed
      ? sealedIndex.streamed.find((s) => `streamed:${s.name}` === v.envelope)
      : JSON.parse(readFileSync(new URL(v.envelope.replace(/\.cbor$/, ".json"), root), "utf8"));
    const envelope = streamed
      ? loadMessage(fileURLToPath(root), v.envelope).envelope
      : read(v.envelope);
    const id = new Uint8Array(Buffer.from(sidecar.envelope_id, "hex"));
    assert.equal(await fileName(envelope), v.file_name, v.name);
    assert.equal(await fileName(id), v.file_name, v.name);
    assert.equal(await fileName({ id }), v.file_name, v.name);
    assert.equal(await fileName(v.file_name.slice(0, 52)), v.file_name, v.name);
  }
  assert.equal(DESCRIPTOR_FILE_NAME, "nightside-descriptor.cbor");
  await assert.rejects(fileName(new Uint8Array(31)), { code: "envelope-invalid" });
  await assert.rejects(fileName({ id: new Uint8Array(31) }), TypeError);
  await assert.rejects(fileName("A".repeat(52)), TypeError);
  // 256 bits leave four zero bits in the last character.
  await assert.rejects(fileName(`${"a".repeat(51)}b`), TypeError);
});

test("toBlob: the media type of each form", async () => {
  const envelope = read(XWING);
  const binary = await toBlob(envelope);
  assert.equal(binary.type, BINARY_MEDIA_TYPE);
  assert.deepEqual(new Uint8Array(await binary.arrayBuffer()), envelope);
  const armored = await toBlob(envelope, "armored");
  assert.equal(armored.type, ARMOR_MEDIA_TYPE);
  assert.deepEqual(
    new Uint8Array(await armored.arrayBuffer()),
    read("armor/encode/xwing-one-recipient.txt"),
  );
  await assert.rejects(toBlob(read("signed/minimal.cbor")), FileKindError);
});
