// SPDX-License-Identifier: Apache-2.0 OR MIT
// Large messages from the form (spec/carriers/http.md H23 to H27, H31): the
// form's flow with the real getDescriptor, seal, send and upload client,
// against @starside-io/nightside-drop in process over memoryStore, as
// cycle.test.js does. Compact up to the compact cap C, an upload above it up
// to the message cap M, cancel and network failure then continue, the
// refusals before sealing, the lazy load of the upload client, nothing in
// browser storage, requests to the allowed origins only, and the memory
// bound with a generated 16 MiB file.

import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import { fetchMessage, inbox, open, readMessage } from "@starside-io/nightside/open";
import { getDescriptor } from "@starside-io/nightside/seal";
import * as uploadClient from "@starside-io/nightside/upload";
import { createDrop, memoryStore } from "@starside-io/nightside-drop";
import { readConfig, Sender } from "../dist/logic.js";
import { defaultStrings } from "../dist/strings.js";
import { pinSenderWasm } from "../dist/wasm.js";

const root = new URL("../../../", import.meta.url);
const vectors = new URL("test-vectors/v1/", root);
const read = (path) => new Uint8Array(readFileSync(new URL(path, vectors)));
const hex = (text) => new Uint8Array(Buffer.from(text, "hex"));
const sha = (bytes) => createHash("sha256").update(bytes).digest("hex");

const ORIGIN = "https://drop.example.com";
const TO = `${ORIGIN}/v1`;
const ONION_ORIGIN = "http://exampleabcxyz.onion";
const ONION_TO = `${ONION_ORIGIN}/v1`;
const FP = "rr6gbckj44s6mx7eo5bwzfzaeykj4q43q2xi5fsqnzlib3wadfhq";
const MiB = 1024 * 1024;
const C = 262_144;
/** Upload requests are sent again quickly in these tests. */
const FAST = { retries: 1, delay: 1, maxDelay: 2 };

const sidecar = JSON.parse(readFileSync(new URL("signed/minimal.json", vectors), "utf8"));
const owner = {
  ed25519Seed: hex(sidecar.owner_ed25519_seed),
  mlDsa87Seed: hex(sidecar.owner_ml_dsa_87_seed),
};
const recipientKeys = JSON.parse(
  readFileSync(new URL("packages/js/test/fixtures/http-drop-recipients.json", root), "utf8"),
).keys.map((k) => ({ kid: hex(k.kid), suite: k.suite, privateKey: hex(k.private_key) }));

// The sender module, served from the script's origin and pinned to its hash.
const WASM_URL = new URL("https://www.example.org/nightside-form.wasm");
const moduleBytes = new Uint8Array(
  readFileSync(
    new URL(
      "wasm/sender/nightside_wasm_bg.wasm",
      import.meta.resolve("@starside-io/nightside/seal"),
    ),
  ),
);
pinSenderWasm(WASM_URL, createHash("sha256").update(moduleBytes).digest("hex"), async () => {
  return new Response(moduleBytes.slice(), { status: 200 });
});

// Browser storage, trapped for the whole file: any read or write of it is
// recorded (H16, "Nothing kept"; H31). Node has no such stores of its own
// that the form could use, so a touch can only come from the form's code.
const touched = [];
for (const name of ["localStorage", "sessionStorage", "indexedDB", "caches"]) {
  Object.defineProperty(globalThis, name, {
    configurable: true,
    get() {
      touched.push(name);
      return undefined;
    },
    set() {
      touched.push(name);
    },
  });
}
Object.defineProperty(globalThis, "document", {
  configurable: true,
  value: Object.defineProperty({}, "cookie", {
    get() {
      touched.push("document.cookie");
      return "";
    },
    set() {
      touched.push("document.cookie");
    },
  }),
});

/** Deterministic bytes, different for each `seed`. */
function pattern(length, seed = 1) {
  const out = new Uint8Array(length);
  let x = seed * 2_654_435_761;
  for (let i = 0; i < length; i++) {
    x = (x * 1_103_515_245 + 12_345) >>> 0;
    out[i] = x >>> 24;
  }
  return out;
}

async function fresh(descriptor = "http/descriptors/drop.cbor", options = {}) {
  return createDrop({ descriptor: read(descriptor), store: memoryStore(), ...options });
}

/**
 * A fetch for the clearnet and onion origins of the descriptors that hands
 * every request to drop.fetch and records it. `hook(method, url, init)` may
 * answer instead, or throw.
 */
function route(drop, seen = [], hook) {
  return async (url, init) => {
    const text = String(url);
    assert.ok(
      text.startsWith(`${ORIGIN}/`) || text.startsWith(`${ONION_ORIGIN}/`),
      `unexpected host in ${text}`,
    );
    const method = init?.method ?? "GET";
    seen.push(`${method} ${text}`);
    const answer = await hook?.(method, text, init);
    if (answer !== undefined) {
      return answer;
    }
    return drop.fetch(new Request(text, init));
  };
}

/** The upload client, with its loads and its seals by streaming counted. */
function counted() {
  const count = { loads: 0, streams: 0, seals: 0 };
  const calls = {
    loadUpload: async () => {
      count.loads++;
      return {
        createUploads: uploadClient.createUploads,
        sealStream: (...args) => {
          count.streams++;
          return uploadClient.sealStream(...args);
        },
      };
    },
  };
  return { calls, count };
}

/** Real calls with `seal` counted too. */
function countedAll() {
  const { calls, count } = counted();
  return {
    count,
    calls: {
      ...calls,
      seal: async (...args) => {
        count.seals++;
        const { seal } = await import("@starside-io/nightside/seal");
        return seal(...args);
      },
    },
  };
}

/** The upload ids in the request lines. */
function uploadIds(seen) {
  return new Set(seen.map((l) => l.match(/\/uploads\/([a-z2-7]{52})/)?.[1]).filter(Boolean));
}

/** Reads part `n` of the owner's only message back, whole, by head and chunk. */
async function readBack(drop, n = 2) {
  const fetch = route(drop);
  const d = await getDescriptor(TO, { fetch });
  const page = await inbox(d, owner, { fetch });
  assert.equal(page.entries.length, 1, "exactly one message arrived");
  const message = await readMessage(d, owner, page.entries[0].id, recipientKeys, { fetch });
  const reader = await message.readPart(n);
  const pieces = [];
  for await (const chunk of reader.chunks()) {
    pieces.push(chunk.provisionalBytes.slice());
  }
  await reader.finish();
  message.close();
  return { bytes: Buffer.concat(pieces), entry: page.entries[0], message };
}

test("compact up to C without the upload client, an upload just above it", async () => {
  const d = await getDescriptor(TO, { fetch: route(await fresh()) });
  // The largest file whose compact envelope is still at most C, by the
  // exact length sealStream knows before it reads anything.
  const size = async (n) => {
    const s = await uploadClient.sealStream(d, {
      message: "m",
      files: [new File([new Uint8Array(n)], "f.bin")],
      type: "contact/v1",
      profile: "contact",
      fingerprint: FP,
    });
    s.close();
    return s.size;
  };
  let lo = C - 8192;
  let hi = C - 1;
  assert.ok((await size(lo)) <= C && (await size(hi)) > C);
  while (hi - lo > 1) {
    const mid = (lo + hi) >> 1;
    if ((await size(mid)) <= C) {
      lo = mid;
    } else {
      hi = mid;
    }
  }
  for (const [n, how] of [
    [lo, "compact"],
    [lo + 1, "upload of the envelope"],
    [C, "upload by streaming"],
  ]) {
    const drop = await fresh();
    const seen = [];
    const { calls, count } = countedAll();
    const sender = new Sender(readConfig({ to: TO, fingerprint: FP }), calls, route(drop, seen));
    const bytes = pattern(n, n);
    const result = await sender.submit({ message: "m", files: [new File([bytes], "f.bin")] });
    // contact seals with a receipt (decision 77): its phrase, and nothing else, comes back.
    assert.equal(String(result), "[receipt phrase]", how);
    assert.equal(result.words().split(" ").length, 10, how);
    result.wipe();
    assert.equal(sender.resumable, false, how);
    if (how === "compact") {
      assert.deepEqual(seen, [`GET ${ORIGIN}/.well-known/nightside`, `POST ${TO}/messages`]);
      assert.equal(count.loads, 0, "a small message never loads the upload client");
    } else {
      assert.equal(count.loads, 1, how);
      assert.ok(!seen.includes(`POST ${TO}/messages`), how);
      assert.equal(seen[1], `POST ${TO}/uploads`, how);
      assert.match(seen.at(-1), /^POST .*\/uploads\/[a-z2-7]{52}\/commit$/, how);
      assert.ok(
        seen.some((l) => l.startsWith("PUT ")),
        how,
      );
      // Just over C by the envelope only: that envelope is uploaded, not
      // sealed again. Over C by the plaintext: sealed by streaming only.
      assert.deepEqual(
        [count.seals, count.streams],
        how === "upload of the envelope" ? [1, 0] : [0, 1],
        how,
      );
    }
    const back = await readBack(drop);
    assert.equal(sha(back.bytes), sha(bytes), how);
    assert.equal(back.entry.size > C, how !== "compact", how);
  }
});

test("a multi-chunk file round-trips and the owner reads it back byte for byte", async () => {
  const drop = await fresh();
  const seen = [];
  const sender = new Sender(readConfig({ to: TO, fingerprint: FP }), undefined, route(drop, seen));
  const bytes = pattern(3 * MiB + 123, 7);
  const progress = [];
  let uploads = 0;
  await sender.submit(
    { message: "The files are attached.", from: "Ada", files: [new File([bytes], "big.bin")] },
    { onUpload: () => uploads++, onProgress: (p) => progress.push(p) },
  );
  assert.equal(uploads, 1);
  // Four chunks of part 2 (3 MiB and a bit) and one of part 1.
  assert.equal(seen.filter((l) => l.startsWith("PUT ")).length, 5);
  assert.equal(uploadIds(seen).size, 1);
  assert.ok(progress.length >= 5);
  for (let i = 1; i < progress.length; i++) {
    assert.ok(progress[i].sent >= progress[i - 1].sent, "progress never goes back");
  }
  assert.equal(progress.at(-1).sent, progress.at(-1).total);

  const fetch = route(drop);
  const d = await getDescriptor(TO, { fetch });
  const [entry] = (await inbox(d, owner, { fetch })).entries;
  assert.equal(entry.size, progress.at(-1).total, "the inbox size is the compact envelope length");
  const message = await readMessage(d, owner, entry.id, recipientKeys, { fetch });
  assert.equal(message.type, "contact/v1");
  assert.equal(message.from, "Ada");
  assert.deepEqual(
    message.parts.map((p) => [p.kind, p.name, p.size]),
    [
      ["text", undefined, 23],
      ["file", "big.bin", bytes.length],
    ],
  );
  const text = await message.readPart(1);
  const words = [];
  for await (const chunk of text.chunks()) {
    words.push(chunk.provisionalBytes.slice());
  }
  await text.finish();
  assert.equal(Buffer.concat(words).toString("utf8"), "The files are attached.");
  const reader = await message.readPart(2);
  const pieces = [];
  for await (const chunk of reader.chunks()) {
    pieces.push(chunk.provisionalBytes.slice());
  }
  await reader.finish();
  assert.ok(Buffer.concat(pieces).equals(Buffer.from(bytes)), "byte for byte");
  message.close();
});

test("cancel, then continue: the same upload, nothing sealed again", async () => {
  const drop = await fresh();
  const seen = [];
  const controller = new AbortController();
  let puts = 0;
  const fetch = route(drop, seen, async (method, url, init) => {
    if (method === "PUT" && ++puts === 2) {
      const answer = await drop.fetch(new Request(url, init));
      controller.abort();
      return answer;
    }
    return undefined;
  });
  const { calls, count } = countedAll();
  const sender = new Sender(readConfig({ to: TO, fingerprint: FP }), calls, fetch, FAST);
  const bytes = pattern(4 * MiB, 3);
  await assert.rejects(
    sender.submit(
      { message: "m", files: [new File([bytes], "f.bin")] },
      { signal: controller.signal },
    ),
    (e) => e.reason === "cancelled",
  );
  assert.equal(sender.resumable, true);
  assert.equal(
    (await inbox(await getDescriptor(TO, { fetch }), owner, { fetch })).entries.length,
    0,
  );
  const before = seen.length;
  await sender.resume();
  assert.equal(sender.resumable, false, "released once sent");
  // The resume opens the same upload again and commits it.
  assert.equal(seen[before], seen[1], "the same open");
  assert.equal(uploadIds(seen).size, 1, "the same envelope id");
  assert.deepEqual([count.loads, count.streams, count.seals], [1, 1, 0], "sealed once");
  assert.equal(sha((await readBack(drop)).bytes), sha(bytes));
  assert.deepEqual(touched, []);
});

test("a network failure, then continue: the same upload goes on", async () => {
  const drop = await fresh();
  const seen = [];
  let down = false;
  let puts = 0;
  const fetch = route(drop, seen, async (method) => {
    if (method === "PUT" && ++puts > 2) {
      down = true;
    }
    if (down) {
      throw new TypeError("fetch failed");
    }
    return undefined;
  });
  const { calls, count } = counted();
  const sender = new Sender(readConfig({ to: TO, fingerprint: FP }), calls, fetch, FAST);
  const bytes = pattern(5 * MiB + 5, 4);
  const e = await sender.submit({ message: "m", files: [new File([bytes], "f.bin")] }).then(
    () => assert.fail("sent"),
    (error) => error,
  );
  assert.equal(e.reason, "interrupted");
  assert.equal(sender.resumable, true);
  // Still down: interrupted again, still resumable.
  await assert.rejects(sender.resume(), (f) => f.reason === "interrupted");
  assert.equal(sender.resumable, true);
  down = false;
  puts = Number.NEGATIVE_INFINITY;
  await sender.resume();
  assert.equal(sender.resumable, false);
  assert.equal(uploadIds(seen).size, 1, "the same envelope id throughout");
  assert.equal(count.streams, 1, "sealed once");
  assert.equal(sha((await readBack(drop)).bytes), sha(bytes));
  assert.deepEqual(touched, [], "nothing in browser storage, during or after");
});

test("a chunk slot holding other bytes is a conflict: not resumable, released", async () => {
  const drop = await fresh();
  let first = true;
  const fetch = route(drop, [], async (method, url, init) => {
    if (method === "PUT" && first) {
      first = false;
      // Someone else filled this slot first, with bytes of the right length.
      const other = new Uint8Array(init.body.length).fill(1);
      await drop.fetch(new Request(url, { ...init, body: other }));
    }
    return undefined;
  });
  const sender = new Sender(readConfig({ to: TO, fingerprint: FP }), undefined, fetch, FAST);
  await assert.rejects(
    sender.submit({ message: "m", files: [new File([pattern(2 * MiB)], "f.bin")] }),
    (e) => e.reason === "conflict" && e.code === "conflict",
  );
  assert.equal(sender.resumable, false);
  assert.equal(
    defaultStrings.conflict,
    "This upload cannot be completed. Send the message again to start a new one.",
  );
});

test("over the message cap M: refused before anything is sealed or sent", async () => {
  // drop-message-cap: compact cap 1,200, message cap 1,300.
  const drop = await fresh("http/descriptors/drop-message-cap.cbor");
  for (const [length, stage] of [
    [1301, "plaintext"],
    [1250, "exact length"],
  ]) {
    const seen = [];
    const { calls, count } = countedAll();
    const sender = new Sender(readConfig({ to: TO, fingerprint: FP }), calls, route(drop, seen));
    await assert.rejects(
      sender.submit({ message: "m".repeat(length), files: [] }),
      (e) => e.reason === "overMessageCap",
    );
    assert.deepEqual(seen, [`GET ${ORIGIN}/.well-known/nightside`], stage);
    assert.equal(count.seals, 0, stage);
    if (stage === "plaintext") {
      // Over M by the plaintext alone: the upload client is not even loaded.
      assert.deepEqual([count.loads, count.streams], [0, 0]);
    } else {
      // Under M by the plaintext, over it by the exact length: refused by
      // createUpload, before any part is read and before any upload request.
      assert.deepEqual([count.loads, count.streams], [1, 1]);
    }
  }
});

test("a drop that takes no uploads: over C is too large, nothing loaded or sent", async () => {
  // drop-no-uploads: its message cap is its compact cap.
  const drop = await fresh("http/descriptors/drop-no-uploads.cbor");
  const seen = [];
  const { calls, count } = countedAll();
  const sender = new Sender(readConfig({ to: TO, fingerprint: FP }), calls, route(drop, seen));
  await assert.rejects(
    sender.submit({ message: "m", files: [new File([new Uint8Array(C)], "f.bin")] }),
    (e) => e.reason === "tooLarge",
  );
  // Within C by the plaintext, over it sealed: the exact check in send.
  await assert.rejects(
    sender.submit({ message: "m", files: [new File([new Uint8Array(C - 100)], "f.bin")] }),
    (e) => e.reason === "tooLarge" && e.cause?.code === "over-compact-cap",
  );
  assert.deepEqual([count.loads, count.streams], [0, 0]);
  assert.ok(
    seen.every((l) => l.startsWith("GET ")),
    seen.join(", "),
  );

  // A drop whose descriptor allows uploads but which answers them 404.
  const off = await fresh("http/descriptors/drop.cbor", { uploads: false });
  const offSeen = [];
  const offSender = new Sender(
    readConfig({ to: TO, fingerprint: FP }),
    undefined,
    route(off, offSeen),
  );
  await assert.rejects(
    offSender.submit({ message: "m", files: [new File([new Uint8Array(C + 1)], "f.bin")] }),
    (e) => e.reason === "tooLarge" && e.code === "not-found",
  );
  assert.equal(offSender.resumable, false);
  assert.deepEqual(offSeen.slice(1), [`POST ${TO}/uploads`]);
});

test("uploads go only to the allowed origins, PUT among the methods", async () => {
  const drop = await fresh();
  const seen = [];
  const sender = new Sender(readConfig({ to: TO, fingerprint: FP }), undefined, route(drop, seen));
  await sender.submit({ message: "m", files: [new File([pattern(MiB + 1)], "f.bin")] });
  const allowed = new Set([ORIGIN, ONION_ORIGIN]);
  for (const line of seen) {
    const [method, url] = line.split(" ");
    assert.ok(["GET", "POST", "PUT"].includes(method), line);
    assert.ok(allowed.has(new URL(url).origin), line);
  }
  assert.deepEqual([...new Set(seen.map((l) => l.split(" ")[0]))].sort(), ["GET", "POST", "PUT"]);
});

test("an onion to uploads through the onion address only (O4)", async () => {
  const drop = await fresh();
  const seen = [];
  const sender = new Sender(
    readConfig({ to: ONION_TO, fingerprint: FP }),
    undefined,
    route(drop, seen),
  );
  const bytes = pattern(MiB + 17, 9);
  await sender.submit({ message: "over tor", files: [new File([bytes], "f.bin")] });
  assert.ok(seen.length > 3);
  for (const line of seen) {
    assert.ok(line.split(" ")[1].startsWith(`${ONION_ORIGIN}/`), line);
  }
  assert.ok(seen.some((l) => l.startsWith(`PUT ${ONION_TO}/uploads/`)));
  assert.equal(sha((await readBack(drop)).bytes), sha(bytes));
});

test("a wrong fingerprint sends nothing and loads nothing, however large the file", async () => {
  const drop = await fresh();
  const seen = [];
  const { calls, count } = countedAll();
  const sender = new Sender(
    readConfig({ to: TO, fingerprint: "a".repeat(52) }),
    calls,
    route(drop, seen),
  );
  await assert.rejects(
    sender.submit({ message: "m", files: [new File([new Uint8Array(2 * MiB)], "f.bin")] }),
    (e) => e.reason === "fingerprint",
  );
  assert.deepEqual(seen, [`GET ${ORIGIN}/.well-known/nightside`]);
  assert.deepEqual([count.loads, count.streams, count.seals], [0, 0, 0]);
});

/**
 * A File of `size` generated bytes that holds none of them: only `slice`
 * works, and each slice is made on demand and logged. Reading the file
 * whole in any other way throws.
 */
class GeneratedFile extends File {
  #size;
  #log;

  constructor(size, log) {
    super([], "generated.bin");
    this.#size = size;
    this.#log = log;
  }

  get size() {
    return this.#size;
  }

  slice(start = 0, end = this.#size) {
    const from = Math.max(0, start);
    const to = Math.min(this.#size, end);
    this.#log.slices.push(to - from);
    this.#log.read += to - from;
    this.#log.peak = Math.max(this.#log.peak, this.#log.read - this.#log.confirmed);
    return new Blob([pattern(to - from, 1 + from / MiB)]);
  }

  arrayBuffer() {
    throw new Error("the whole file was read");
  }

  bytes() {
    throw new Error("the whole file was read");
  }

  text() {
    throw new Error("the whole file was read");
  }

  stream() {
    throw new Error("the whole file was read");
  }
}

test("a 16 MiB file: read by slices of one chunk, a few chunks held at most", async () => {
  const drop = await fresh();
  const log = { slices: [], read: 0, confirmed: 0, peak: 0 };
  const seen = [];
  const fetch = route(drop, seen, async (method, url, init) => {
    if (method !== "PUT") {
      return undefined;
    }
    const answer = await drop.fetch(new Request(url, init));
    if (answer.status === 204) {
      // A chunk the drop holds is one the form may let go of.
      log.confirmed += init.body.length - 16;
    }
    return answer;
  });
  const sender = new Sender(readConfig({ to: TO, fingerprint: FP }), undefined, fetch);
  const size = 16 * MiB + 3;
  await sender.submit({ message: "m", files: [new GeneratedFile(size, log)] });
  assert.equal(log.read, size, "every byte read once");
  assert.ok(
    log.slices.every((n) => n <= MiB),
    "no slice over one chunk",
  );
  // Read and not yet confirmed by the drop: at most 4 chunks in flight
  // and one being sealed (H25, H31), never the whole file.
  assert.ok(log.peak <= 5 * MiB, `peak ${log.peak}`);
  assert.equal(seen.filter((l) => l.startsWith("PUT ")).length, 18);
  assert.equal(sender.resumable, false);

  // The owner reads it back: the same generated bytes.
  const fetchOwner = route(drop);
  const d = await getDescriptor(TO, { fetch: fetchOwner });
  const [entry] = (await inbox(d, owner, { fetch: fetchOwner })).entries;
  const message = await readMessage(d, owner, entry.id, recipientKeys, { fetch: fetchOwner });
  const reader = await message.readPart(2);
  const hash = createHash("sha256");
  let at = 0;
  for await (const chunk of reader.chunks()) {
    const expected = pattern(chunk.provisionalBytes.length, 1 + at / MiB);
    assert.ok(Buffer.from(chunk.provisionalBytes).equals(Buffer.from(expected)), `chunk at ${at}`);
    hash.update(chunk.provisionalBytes);
    at += chunk.provisionalBytes.length;
  }
  await reader.finish();
  message.close();
  assert.equal(at, size);
  assert.deepEqual(touched, []);
});

test("a compact message the owner fetches whole is the same either way", async () => {
  // A small message keeps its 0.2 path: one POST, fetched whole.
  const drop = await fresh();
  const fetch = route(drop);
  await new Sender(readConfig({ to: TO, fingerprint: FP }), undefined, fetch).submit({
    message: "small",
    files: [],
  });
  const d = await getDescriptor(TO, { fetch });
  const [entry] = (await inbox(d, owner, { fetch })).entries;
  const opened = await open(await fetchMessage(d, owner, entry.idText, { fetch }), recipientKeys);
  assert.equal(new TextDecoder().decode(opened.parts[0].bytes), "small");
  assert.deepEqual(touched, []);
});

test("an upload's phrase is handed out once it completes, and wiped when it is abandoned", async () => {
  const drop = await fresh();
  let down = false;
  let puts = 0;
  const fetch = route(drop, [], async (method) => {
    if (method === "PUT" && ++puts > 1) {
      down = true;
    }
    if (down) {
      throw new TypeError("fetch failed");
    }
    return undefined;
  });
  const streams = [];
  const calls = {
    loadUpload: async () => ({
      createUploads: uploadClient.createUploads,
      sealStream: async (...args) => {
        const stream = await uploadClient.sealStream(...args);
        streams.push(stream);
        return stream;
      },
    }),
  };
  const bytes = pattern(3 * MiB, 5);
  const input = { message: "m", files: [new File([bytes], "f.bin")] };

  // Interrupted, then continued: the phrase comes back from the resume.
  const sender = new Sender(readConfig({ to: TO, fingerprint: FP }), calls, fetch, FAST);
  await assert.rejects(sender.submit(input), (e) => e.reason === "interrupted");
  const held = streams[0].receipt;
  assert.equal(held.words().split(" ").length, 10, "held, not wiped, while resumable");
  down = false;
  puts = Number.NEGATIVE_INFINITY;
  const phrase = await sender.resume();
  assert.equal(phrase, held, "the stream's phrase, once the upload completed");
  phrase.wipe();

  // Interrupted, then abandoned (the page left, or the sender edited): wiped.
  puts = 0;
  const left = new Sender(readConfig({ to: TO, fingerprint: FP }), calls, fetch, FAST);
  await assert.rejects(left.submit(input), (e) => e.reason === "interrupted");
  assert.equal(left.resumable, true);
  left.release();
  assert.throws(() => streams[1].receipt.words(), /wiped/);

  // Interrupted, then a new submit: the old phrase is wiped, a new one drawn.
  down = false;
  puts = 0;
  const again = new Sender(readConfig({ to: TO, fingerprint: FP }), calls, fetch, FAST);
  await assert.rejects(again.submit(input), (e) => e.reason === "interrupted");
  down = false;
  puts = Number.NEGATIVE_INFINITY;
  const fresh2 = await again.submit(input);
  assert.throws(() => streams[2].receipt.words(), /wiped/);
  assert.equal(fresh2, streams[3].receipt);
  assert.equal(fresh2.words().split(" ").length, 10);
  fresh2.wipe();
  assert.deepEqual(touched, []);
});
