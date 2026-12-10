// SPDX-License-Identifier: Apache-2.0 OR MIT
// test-vectors/v1/dns/ (spec/carriers/dns.md, "Test vectors"): frame names
// byte for byte, the sender's refusal over the cap, and every drop script
// through the name server with the drop's commit, as the Rust tests run
// them (crates/nightside-carriers/tests/dns_vectors.rs).

import assert from "node:assert/strict";
import { test } from "node:test";
import {
  classifyName,
  DnsSendError,
  decodeTxtResponse,
  frameNames,
  send,
  tagOf,
} from "@starside-io/nightside-carrier-dns";
import { NameServer } from "@starside-io/nightside-carrier-dns/server";
import { createDrop, memoryStore } from "@starside-io/nightside-drop";
import { header, rawQuery, read, readJson, stored } from "./helpers.js";

const index = readJson("dns/index.json");

test("sender vectors: frame names byte for byte", async () => {
  assert.equal(index.senders.length, 10);
  for (const v of index.senders) {
    const envelope = read(v.envelope);
    assert.equal(await tagOf(envelope), v.tag, v.name);
    assert.deepEqual(await frameNames(envelope, v.zone), v.frames, v.name);
  }
});

test("refused vectors: over the cap, nothing sent", async () => {
  for (const v of index.refused) {
    const envelope = read(v.envelope);
    await assert.rejects(
      send(envelope, { zone: v.zone, servers: ["127.0.0.1:9"] }),
      (e) => e instanceof DnsSendError && e.code === "too-large",
    );
    // A cap of the descriptor's lowers it further.
    await assert.rejects(
      send(read("sealed/xwing-one-recipient.cbor"), {
        zone: v.zone,
        max: 1000,
        servers: ["127.0.0.1:9"],
      }),
      (e) => e instanceof DnsSendError && e.code === "too-large",
    );
  }
});

for (const script of index.scripts) {
  test(`drop script ${script.name}`, async () => {
    const store = memoryStore();
    const drop = await createDrop({
      descriptor: read(script.descriptor),
      store,
      now: () => index.now,
    });
    for (const file of script.preload) {
      assert.equal((await drop.commit(read(file), { cap: script.cap })).status, 204);
    }
    const server = new NameServer([{ zone: script.zone, cap: script.cap }], {
      maxOpen: script.max_open,
    });
    for (const [k, step] of script.steps.entries()) {
      const where = `${script.name} step ${k}`;
      if (step.name.split(".").some((l) => l.length > 63)) {
        assert.equal(classifyName(step.name, script.zone).kind, "malformed", where);
        assert.equal(step.answer, "malformed");
        continue;
      }
      const msg = rawQuery(step.name, step.type, k);
      const ex = await server.answer(msg, index.now, undefined, async (env, cap) => {
        const r = await drop.commit(env, { cap });
        return r.status >= 200 && r.status < 300 ? "done" : r.code;
      });
      assert.deepEqual(header(ex.reply).slice(0, 1), [0], where);
      if (step.answer === null) {
        assert.equal(header(ex.reply)[1], 0, where);
        assert.equal(ex.frame, undefined, where);
      } else {
        const records = decodeTxtResponse(ex.reply, step.name.toLowerCase(), k);
        assert.deepEqual(
          records.map((r) => r.map((s) => Buffer.from(s).toString())),
          [[step.answer]],
          where,
        );
        assert.equal(ex.frame, step.answer, where);
      }
    }
    for (const file of script.stored) {
      assert.equal(stored(store, read(file)), 1, `${script.name}: ${file}`);
    }
    if (script.stored.length === 0) {
      assert.equal(store.entries().length, 0, script.name);
    }
  });
}
