// SPDX-License-Identifier: Apache-2.0 OR MIT
// The folder carrier against test-vectors/v1/folder/ and on real
// directories: each test works in a fresh temporary directory, removed
// again at the end.

import assert from "node:assert/strict";
import {
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  statSync,
  utimesSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import { loadMessage } from "../../../conformance/lib/uploads.mjs";
import {
  classify,
  decide,
  envelopeId,
  isStale,
  listMessages,
  messageName,
  randomChars,
  readMessage,
  removeMessage,
  removes,
  startOfHour,
  tempName,
  writeMessage,
} from "../dist/index.js";

const root = join(dirname(fileURLToPath(import.meta.url)), "../../..");
const v1 = join(root, "test-vectors/v1");
const vectors = JSON.parse(readFileSync(join(v1, "folder/index.json"), "utf8"));
const read = (rel) => new Uint8Array(readFileSync(join(v1, rel)));

function fresh(t) {
  const dir = mkdtempSync(join(tmpdir(), "nightside-carrier-folder-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  return dir;
}

const names = (dir) => readdirSync(dir).sort();

test("names of every sealed vector (F2)", async () => {
  // The 8 stored valid vectors and xwing-three-chunk-part, which
  // sealed/index.json defines by rule (`streamed:` in place of a path).
  assert.equal(vectors.names.length, 9);
  for (const v of vectors.names) {
    const envelope = v.envelope.startsWith("streamed:")
      ? loadMessage(v1, v.envelope).envelope
      : read(v.envelope);
    const id = await envelopeId(envelope);
    assert.equal(id, v.id, v.envelope);
    assert.equal(messageName(id), v.name);
  }
});

test("temporary names, classes and the clock", async () => {
  for (const v of vectors.temp_names) {
    const id = await envelopeId(read(v.envelope));
    const r = randomChars(new Uint8Array(Buffer.from(v.random, "hex")));
    assert.equal(tempName(id, r), v.name);
  }
  for (const v of vectors.classify) {
    assert.equal(classify(v.name, v.kind).class, v.class, `${v.name} (${v.kind})`);
  }
  for (const v of vectors.stale) {
    assert.equal(isStale(v.modified, v.now), v.stale, `${v.modified} ${v.now}`);
  }
  for (const v of vectors.start_of_hour) {
    assert.equal(startOfHour(v.now), v.start);
  }
  assert.match(randomChars(), /^[a-z2-7]{8}$/);
  assert.throws(() => tempName("a".repeat(52), "abc"), RangeError);
  assert.throws(() => messageName("A".repeat(52)), RangeError);
});

test("the reader's decisions on the vector listing (F4)", async (t) => {
  for (const listing of vectors.listings) {
    const dir = fresh(t);
    const now = Math.floor(Date.now() / 1000);
    for (const e of listing.entries) {
      const path = join(dir, e.name);
      if (e.kind === "directory") {
        mkdirSync(path);
      } else {
        writeFileSync(path, read(e.contents));
        utimesSync(path, now - e.age, now - e.age);
      }
    }
    const listed = await listMessages(dir);
    assert.equal(listed.descriptor, true);
    const byName = new Map();
    for (const m of listed.messages) {
      byName.set(m.name, { class: "message", ...m });
    }
    for (const m of listed.temporaries) {
      byName.set(m.name, { class: "temporary", ...m });
    }
    for (const name of listed.ignored) {
      byName.set(name, { class: "ignored" });
    }
    for (const e of listing.entries) {
      const got = byName.get(e.name);
      if (e.class === "descriptor") {
        assert.equal(got, undefined);
        continue;
      }
      assert.equal(got?.class, e.class, e.name);
      if (e.class === "message") {
        const result = await readMessage(dir, e.name, { held: listing.held.includes(got.id) });
        assert.equal(result.decision, e.decision, e.name);
        assert.equal(removes(result.decision), e.removed, e.name);
        const reported =
          result.decision === "report" ||
          (result.decision === "leave" && isStale(got.modified, now));
        assert.equal(reported, e.reported, e.name);
        if (result.decision === "report") {
          assert.equal(result.found, await envelopeId(read(e.contents)));
        }
        if (result.decision === "open") {
          assert.deepEqual(new Uint8Array(result.envelope), read(e.contents));
        }
      } else if (e.class === "temporary") {
        assert.equal(isStale(got.modified, now) ? "remove" : "keep", e.decision, e.name);
      }
    }
  }
  assert.equal(decide("x", true, undefined), "skip");
});

test("a message written twice is one file (F3)", async (t) => {
  const dir = fresh(t);
  const envelope = read("sealed/xwing-one-recipient.cbor");
  const first = await writeMessage(dir, envelope);
  assert.equal(first.written, true);
  assert.equal(first.name, `${first.id}.nightside`);
  assert.deepEqual(names(dir), [first.name]);
  assert.deepEqual(new Uint8Array(readFileSync(join(dir, first.name))), envelope);
  assert.equal(statSync(join(dir, first.name)).mtimeMs % 3_600_000, 0);
  const second = await writeMessage(dir, envelope);
  assert.deepEqual(second, { ...first, written: false });
  assert.deepEqual(names(dir), [first.name]);
});

test("a name already present is never replaced (F3 step 2)", async (t) => {
  for (const v of vectors.writes) {
    const dir = fresh(t);
    if (v.present) {
      writeFileSync(join(dir, v.name), "someone else's bytes");
    }
    const result = await writeMessage(dir, read(v.envelope));
    assert.equal(result.written, v.write);
    assert.deepEqual(names(dir), [v.name]);
    if (v.present) {
      assert.equal(readFileSync(join(dir, v.name), "utf8"), "someone else's bytes");
    }
  }
});

test("armor text and other bytes are never written (decision 3)", async (t) => {
  const dir = fresh(t);
  await assert.rejects(writeMessage(dir, read("armor/encode/xwing-one-recipient.txt")), RangeError);
  await assert.rejects(writeMessage(dir, new Uint8Array([0x80])), RangeError);
  assert.deepEqual(names(dir), []);
});

test("read, then remove", async (t) => {
  const dir = fresh(t);
  const envelope = read("sealed/mlkem1024-p384-one-recipient.cbor");
  const { id, name } = await writeMessage(dir, envelope);
  const result = await readMessage(dir, name);
  assert.equal(result.decision, "open");
  assert.equal(result.id, id);
  assert.equal(await removeMessage(dir, id), true);
  assert.equal(await removeMessage(dir, id), false);
  assert.deepEqual(names(dir), []);
  await assert.rejects(readMessage(dir, "notes.txt"), RangeError);
});

test("a multi-megabyte envelope", async (t) => {
  const dir = fresh(t);
  const envelope = read("sealed/xwing-large-part.cbor");
  assert.ok(envelope.length > 1_000_000);
  const { name } = await writeMessage(dir, envelope);
  const result = await readMessage(dir, name);
  assert.equal(result.decision, "open");
  assert.deepEqual(new Uint8Array(result.envelope), envelope);
});
