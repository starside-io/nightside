// SPDX-License-Identifier: Apache-2.0 OR MIT
// Large messages through the JS drop, in process: the streaming seal, the
// upload client (compact or upload at the compact cap, retries, resume,
// abort, conflict) and reading by head and chunk with the S15 rule. The
// client's fetch hands each request to drop.fetch with no socket.

import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { test } from "node:test";
import {
  ack,
  CarrierError,
  fetchHead,
  fetchMessage,
  inbox,
  NightsideError,
  open,
  openHead,
  readMessage,
  seal,
  send,
} from "@starside-io/nightside";
import { createUpload, sealStream, sendMessage } from "@starside-io/nightside/upload";
import { createDrop, memoryStore } from "../../drop/dist/index.js";
import { read, readJson, signedKeys, vectors } from "./helpers.js";

const ORIGIN = "https://drop.example.com";
const minimal = read(`${vectors}/signed/minimal.cbor`);
const sidecar = readJson(`${vectors}/signed/minimal.json`);
const owner = {
  ed25519Seed: new Uint8Array(Buffer.from(sidecar.owner_ed25519_seed, "hex")),
  mlDsa87Seed: new Uint8Array(Buffer.from(sidecar.owner_ml_dsa_87_seed, "hex")),
};
const keys = signedKeys("minimal");
const MiB = 1_048_576;
const fast = { delay: 1, maxDelay: 5 };

/** A fetch that hands every request for the drop's origin to `drop.fetch`. */
function routeTo(drop, seen = []) {
  return async (url, init) => {
    const text = String(url);
    if (!text.startsWith(`${ORIGIN}/`)) {
      throw new TypeError(`unexpected host in ${text}`);
    }
    const request = new Request(text, init);
    seen.push({ method: request.method, url: text });
    return drop.fetch(request);
  };
}

async function fresh(descriptor = minimal) {
  const drop = await createDrop({ descriptor, store: memoryStore() });
  return { drop, fetch: routeTo(drop) };
}

/** Bytes of a rule: byte i is (i * 7 + seed) mod 256. */
function pattern(size, seed = 0) {
  const out = new Uint8Array(size);
  for (let i = 0; i < size; i++) {
    out[i] = (i * 7 + seed) & 0xff;
  }
  return out;
}

/** A sized stream that generates `size` bytes of the pattern in pieces of 65,537 bytes. */
function generated(size, seed = 0, name) {
  async function* pieces() {
    for (let at = 0; at < size; at += 65_537) {
      const n = Math.min(65_537, size - at);
      const out = new Uint8Array(n);
      for (let i = 0; i < n; i++) {
        out[i] = ((at + i) * 7 + seed) & 0xff;
      }
      yield out;
    }
  }
  const s = { size, stream: pieces() };
  if (name !== undefined) {
    s.name = name;
  }
  return s;
}

/** An async iterable of the pieces given. */
async function* of(...pieces) {
  yield* pieces;
}

const sha = (bytes) => createHash("sha256").update(bytes).digest("hex");

async function readAll(stream) {
  const reader = stream.getReader();
  const hash = createHash("sha256");
  let length = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) {
      return { length, sha256: hash.digest("hex") };
    }
    hash.update(value);
    length += value.length;
  }
}

/** The largest message size whose sealed message fits the compact cap of minimal.cbor. */
async function largestCompact(cap) {
  let lo = 0;
  let hi = cap;
  while (lo < hi) {
    const mid = Math.ceil((lo + hi) / 2);
    const s = await sealStream(minimal, { files: [{ bytes: new Uint8Array(mid) }] });
    s.close();
    if (s.size <= cap) {
      lo = mid;
    } else {
      hi = mid - 1;
    }
  }
  return lo;
}

test("compact up to the compact cap C, upload above it (H23)", async () => {
  const C = 262_144;
  const n = await largestCompact(C);
  for (const [size, mode] of [
    [n, "compact"],
    [n + 1, "upload"],
  ]) {
    const { drop } = await fresh();
    const seen = [];
    const fetch = routeTo(drop, seen);
    const bytes = pattern(size, 1);
    const s = await sealStream(minimal, { files: [{ name: "f", bytes }] });
    assert.equal(s.size <= C, mode === "compact", `${size}: ${s.size}`);
    const sent = await sendMessage(minimal, s, { fetch, ...fast });
    assert.equal(sent.mode, mode);
    assert.equal(sent.idText, s.idText);
    if (mode === "compact") {
      assert.deepEqual(
        seen.map((r) => `${r.method} ${r.url.slice(ORIGIN.length)}`),
        ["POST /v1/messages"],
      );
    } else {
      assert.equal(seen[0].url, `${ORIGIN}/v1/uploads`);
      assert.equal(seen.at(-1).url, `${ORIGIN}/v1/uploads/${s.idText}/commit`);
      assert.ok(seen.some((r) => r.method === "PUT"));
    }
    const [entry] = (await inbox(minimal, owner, { fetch })).entries;
    assert.equal(entry.size, s.size, "inbox size is the compact envelope length either way");
    const m = await readMessage(minimal, owner, entry.id, keys, { fetch });
    assert.equal((await readAll((await m.readPart(1)).stream())).sha256, sha(bytes));
    if (mode === "compact") {
      const opened = await open(await fetchMessage(minimal, owner, entry.id, { fetch }), keys);
      assert.equal(sha(opened.parts[0].bytes), sha(bytes));
    }
  }
  // The same size, in memory: send refuses it over C; sendMessage uploads it.
  const big = await seal(minimal, { files: [{ bytes: pattern(n + 1) }] });
  const { fetch } = await fresh();
  await assert.rejects(send(minimal, big, { fetch }), (e) => e.code === "over-compact-cap");
  assert.equal((await sendMessage(minimal, big, { fetch, ...fast })).mode, "upload");
});

test("a message over the message cap M is refused before anything is sent", async () => {
  const noUploads = read(`${vectors}/http/descriptors/drop-no-uploads.cbor`);
  const seen = [];
  const fetch = async (url) => {
    seen.push(url);
    throw new Error("no request expected");
  };
  const s = await sealStream(noUploads, {
    type: "file/v1",
    profile: "file",
    files: [{ bytes: new Uint8Array(300_000) }],
  });
  await assert.rejects(
    sendMessage(noUploads, s, { fetch }),
    (e) => e instanceof NightsideError && e.code === "over-message-cap",
  );
  await assert.rejects(createUpload(noUploads, s, { fetch }), (e) => e.code === "over-message-cap");
  s.close();
  assert.equal(seen.length, 0);
});

test("a multi-chunk, two-part message round-trips through upload, head and chunk reads", async () => {
  const { fetch } = await fresh();
  const message = "Meet at the north gate at nine. ".repeat(40_000); // 1,280,000 bytes: 2 chunks
  const file = pattern(3 * MiB + 12_345, 9);
  const s = await sealStream(minimal, {
    message,
    files: [new File([file], "big.bin")],
    from: "Ada",
  });
  assert.equal(s.chunkCount, 2 + 4);
  const progress = [];
  const sent = await sendMessage(minimal, s, {
    fetch,
    ...fast,
    onProgress: (p) => progress.push(p),
  });
  assert.equal(sent.mode, "upload");
  assert.deepEqual(progress.at(-1), {
    sentBytes: s.size,
    totalBytes: s.size,
    sentChunks: 6,
    totalChunks: 6,
  });

  const head = await fetchHead(minimal, owner, sent.idText, { fetch });
  const m = await openHead(head, keys);
  assert.deepEqual(m.id, s.id);
  assert.equal(m.idText, s.idText);
  assert.equal(m.from, "Ada");
  assert.equal(m.body, 1);
  assert.deepEqual(
    m.parts.map((p) => [p.part, p.kind, p.name, p.size, p.chunks]),
    [
      [1, "text", undefined, 1_280_000, 2],
      [2, "file", "big.bin", file.length, 4],
    ],
  );
  m.close();

  const remote = await readMessage(minimal, owner, sent.id, keys, { fetch });
  // Part 2 first (lazy and in any order), by chunks then finish.
  const p2 = await remote.readPart(2);
  const hash = createHash("sha256");
  const indexes = [];
  for await (const c of p2.chunks()) {
    indexes.push(c.index);
    hash.update(c.provisionalBytes);
  }
  assert.deepEqual(indexes, [0, 1, 2, 3]);
  assert.deepEqual(await p2.finish(), { part: 2, size: file.length });
  assert.equal(hash.digest("hex"), sha(file));
  // Part 1 as a stream that closes once accepted.
  const p1 = await remote.readPart(1);
  const got = await readAll(p1.stream());
  assert.equal(got.sha256, sha(new TextEncoder().encode(message)));
  remote.close();

  await ack(minimal, owner, [sent.id], { fetch });
});

test("one seal, both transports: the stored bytes are the compact envelope", async () => {
  const sealed = await seal(minimal, { message: "both ways", files: [{ bytes: pattern(70_000) }] });
  const a = await fresh();
  const b = await fresh();
  assert.equal((await sendMessage(minimal, sealed, { fetch: a.fetch })).mode, "compact");
  assert.equal(
    (await sendMessage(minimal, sealed, { fetch: b.fetch, mode: "upload", ...fast })).mode,
    "upload",
  );
  for (const { fetch } of [a, b]) {
    assert.deepEqual(await fetchMessage(minimal, owner, sealed.id, { fetch }), sealed.envelope);
  }
  // A streaming seal, uploaded, opens to the plaintext given, at the length announced.
  const file = pattern(200_000, 4);
  const s = await sealStream(minimal, { message: "both ways", files: [{ bytes: file }] });
  const { fetch } = await fresh();
  await sendMessage(minimal, s, { fetch, mode: "upload", ...fast });
  const stored = await fetchMessage(minimal, owner, s.id, { fetch });
  assert.equal(stored.length, s.size);
  const opened = await open(stored, keys);
  assert.equal(new TextDecoder().decode(opened.parts[0].bytes), "both ways");
  assert.deepEqual(opened.parts[1].bytes, file);
  // A streaming seal's compact envelope opens the same way.
  const t = await sealStream(minimal, { message: "both ways", files: [new Blob([file])] });
  const envelope = await t.toEnvelope();
  assert.equal(envelope.length, t.size);
  assert.deepEqual((await open(envelope, keys)).parts[1].bytes, file);
});

/**
 * A fetch that injects one fault into the first attempt of every request
 * (by method and URL), cycling through: the request lost, the answer lost,
 * and the answer cut short.
 */
function faulty(inner) {
  const seen = new Set();
  let n = 0;
  const faults = { lost: 0, unanswered: 0, truncated: 0 };
  const f = async (url, init) => {
    const k = `${init.method} ${url}`;
    if (seen.has(k)) {
      return inner(url, init);
    }
    seen.add(k);
    const kind = ["lost", "unanswered", "truncated"][n++ % 3];
    faults[kind]++;
    if (kind === "lost") {
      throw new TypeError("fetch failed (injected: request lost)");
    }
    const response = await inner(url, init);
    if (kind === "unanswered" || response.body === null) {
      throw new TypeError("fetch failed (injected: answer lost)");
    }
    const body = new ReadableStream({
      start(controller) {
        controller.enqueue(new Uint8Array([0xa2]));
        controller.error(new TypeError("terminated (injected: answer cut short)"));
      },
    });
    return new Response(body, { status: response.status, headers: response.headers });
  };
  f.faults = faults;
  return f;
}

test("a fault at every request: the upload still completes, once", async () => {
  const { fetch: inner } = await fresh();
  const fetch = faulty(inner);
  const file = pattern(5 * MiB + 1, 2);
  const s = await sealStream(minimal, { files: [{ size: file.length, stream: of(file) }] });
  const sent = await sendMessage(minimal, s, { fetch, ...fast });
  assert.equal(sent.mode, "upload");
  assert.ok(fetch.faults.lost > 0 && fetch.faults.unanswered > 0 && fetch.faults.truncated > 0);
  const page = await inbox(minimal, owner, { fetch: inner });
  assert.equal(page.entries.length, 1);
  const m = await readMessage(minimal, owner, sent.id, keys, { fetch: faulty(inner), ...fast });
  const got = await readAll((await m.readPart(1)).stream());
  assert.equal(got.sha256, sha(file));
});

test("429 and 503 are retried after Retry-After; a long Retry-After fails the call", async () => {
  const { fetch: inner } = await fresh();
  let busy = 0;
  const fetch = async (url, init) => {
    if (init.method === "PUT" && busy < 2) {
      busy++;
      return new Response(new Uint8Array([0xa1, 0x01, 0x0c]), {
        status: 429,
        headers: { "Retry-After": "0" },
      });
    }
    return inner(url, init);
  };
  const s = await sealStream(minimal, { files: [{ bytes: pattern(2 * MiB) }] });
  await sendMessage(minimal, s, { fetch, ...fast });
  assert.equal(busy, 2);

  const full = async (url, init) =>
    init.method === "PUT"
      ? new Response(new Uint8Array([0xa1, 0x01, 0x0d]), {
          status: 503,
          headers: { "Retry-After": "3600" },
        })
      : inner(url, init);
  const t = await sealStream(minimal, { files: [{ bytes: pattern(2 * MiB, 1) }] });
  const upload = await createUpload(minimal, t, { fetch: full, ...fast });
  await assert.rejects(
    upload.send(),
    (e) => e instanceof CarrierError && e.status === 503 && e.code === "full",
  );
  // Resumed later, when the drop has room.
  await upload.send({ fetch: inner });
  assert.equal((await inbox(minimal, owner, { fetch: inner })).entries.length, 2);
});

test("abort mid-upload, then resume: no new seal, one message", async () => {
  const { fetch } = await fresh();
  const file = pattern(9 * MiB, 5);
  const s = await sealStream(minimal, { message: "resume me", files: [generated(file.length, 5)] });
  const upload = await createUpload(minimal, s, { fetch, ...fast });
  const controller = new AbortController();
  await assert.rejects(
    upload.send({
      signal: controller.signal,
      onProgress: (p) => {
        if (p.sentChunks >= 3) {
          controller.abort();
        }
      },
    }),
    (e) => e.name === "AbortError",
  );
  const partway = upload.progress;
  assert.ok(
    partway.sentChunks >= 3 && partway.sentChunks < partway.totalChunks,
    partway.sentChunks,
  );
  const sent = await upload.send();
  assert.equal(sent.idText, s.idText, "the same envelope id: nothing sealed again");
  assert.equal(upload.progress.sentBytes, s.size);
  assert.deepEqual(await upload.send(), sent, "done is done");
  const page = await inbox(minimal, owner, { fetch });
  assert.deepEqual(
    page.entries.map((e) => e.idText),
    [s.idText],
  );
  const m = await readMessage(minimal, owner, s.id, keys, { fetch });
  assert.equal((await readAll((await m.readPart(2)).stream())).sha256, sha(file));
});

test("an envelope held whole resumes even after its upload is gone", async () => {
  const sealed = await seal(minimal, { files: [{ bytes: pattern(3 * MiB, 8) }] });
  let failPuts = true;
  const a = await fresh();
  const fetch = async (url, init) => {
    if (failPuts && init.method === "PUT" && url.endsWith("/1/2")) {
      throw new TypeError("fetch failed (injected)");
    }
    return a.fetch(url, init);
  };
  const upload = await createUpload(minimal, sealed, { fetch, retries: 1, ...fast });
  await assert.rejects(upload.send(), /could not be reached/);
  failPuts = false;
  await upload.send();
  const m = await readMessage(minimal, owner, sealed.id, keys, { fetch: a.fetch });
  const head = await fetchHead(minimal, owner, sealed.id, { fetch: a.fetch });
  // [header, part 0] and [header, part 0, part 1]: the same bytes after the array head.
  assert.deepEqual(head.subarray(1), sealed.envelope.subarray(1, head.length));
  assert.deepEqual((await (await m.readPart(1)).finish()).part, 1);
});

test("409 conflict on a chunk is fatal", async () => {
  const { drop, fetch: inner } = await fresh();
  const s = await sealStream(minimal, { files: [{ bytes: pattern(2 * MiB + 5) }] });
  // Someone who saw the header fills chunk 0 of part 1 with other bytes
  // after the open and before the sender's own chunk.
  let squatted = false;
  const fetch = async (url, init) => {
    if (!squatted && init.method === "PUT" && url.endsWith("/1/0")) {
      squatted = true;
      const squat = await drop.fetch(
        new Request(url, {
          method: "PUT",
          headers: { "Content-Type": "application/octet-stream" },
          body: new Uint8Array(MiB + 16),
        }),
      );
      assert.equal(squat.status, 204);
    }
    return inner(url, init);
  };
  const upload = await createUpload(minimal, s, { fetch, ...fast });
  const isConflict = (e) => e instanceof CarrierError && e.status === 409 && e.code === "conflict";
  await assert.rejects(upload.send(), isConflict);
  await assert.rejects(upload.send(), isConflict, "every later call repeats it");
  assert.equal((await inbox(minimal, owner, { fetch })).entries.length, 0);
});

test("a corrupted chunk on download rejects the part, and nothing is acknowledged", async () => {
  const { fetch } = await fresh();
  const file = pattern(3 * MiB, 6);
  const s = await sealStream(minimal, { message: "ok", files: [{ bytes: file }] });
  const sent = await sendMessage(minimal, s, { fetch, ...fast });
  const m = await readMessage(minimal, owner, sent.id, keys, { fetch });
  const head = await fetchHead(minimal, owner, sent.id, { fetch });
  const { fetchChunk } = await import("@starside-io/nightside/open");
  const corrupt = async (part, index) => {
    const chunk = new Uint8Array(await fetchChunk(minimal, owner, head, part, index, { fetch }));
    if (index === 1) {
      chunk[100] ^= 1;
    }
    return chunk;
  };
  // By chunks: the bad chunk rejects, finish rejects, no bytes past it.
  const p = await m.readPart(2, corrupt);
  const handed = [];
  await assert.rejects(
    (async () => {
      for await (const c of p.chunks()) {
        handed.push(c.index);
      }
    })(),
    (e) => e instanceof NightsideError && e.code === "open-failed",
  );
  assert.deepEqual(handed, [0], "only chunks whose tag verified were handed out");
  await assert.rejects(p.finish(), (e) => e.code === "open-failed");
  // As a stream: it errors and never closes cleanly.
  const q = await m.readPart(2, corrupt);
  await assert.rejects(readAll(q.stream()), (e) => e.code === "open-failed");
  // finish() alone opens every chunk and rejects too.
  const r = await m.readPart(2, corrupt);
  await assert.rejects(r.finish(), (e) => e.code === "open-failed");
  // The message is still there: ack is explicit, and was not called.
  assert.deepEqual(
    (await inbox(minimal, owner, { fetch })).entries.map((e) => e.idText),
    [sent.idText],
  );
});

test("a source shorter or longer than its size fails with part-size", async () => {
  const short = await sealStream(minimal, { files: [{ size: 10, stream: of(new Uint8Array(9)) }] });
  await assert.rejects(short.next(), (e) => e.code === "part-size");
  await assert.rejects(short.next(), (e) => e.code === "part-size", "and stays failed");
  const long = await sealStream(minimal, {
    files: [
      { size: 3, stream: of(new Uint8Array(2), new Uint8Array(2)) },
      { bytes: new Uint8Array(1) },
    ],
  });
  await assert.rejects(
    (async () => {
      for await (const _ of long) {
        // drain
      }
    })(),
    (e) => e.code === "part-size" && /longer/.test(e.message),
  );
  await assert.rejects(
    sealStream(minimal, { files: [{ size: 2 ** 53, stream: of() }] }),
    (e) => e instanceof RangeError && /MAX_SAFE_INTEGER/.test(e.message),
  );
  const text = await sealStream(minimal, { message: new Uint8Array([0xc3, 0x28]) });
  await assert.rejects(text.next(), (e) => e.code === "text-invalid");
});

test("freed handles fail cleanly with handle-invalid", async () => {
  const { senderWasm } = await import("../dist/internal/sender-wasm.js");
  const { ownerWasm } = await import("../dist/internal/owner-wasm.js");
  const glue = await senderWasm();
  const s = await sealStream(minimal, { message: "x" });
  const handle = s.handle;
  s.close();
  s.close();
  await assert.rejects(s.next(), (e) => e instanceof NightsideError && e.code === "handle-invalid");
  await assert.rejects(s.finish(), (e) => e.code === "handle-invalid");
  await new Promise((resolve) => setTimeout(resolve, 0));
  assert.throws(
    () => glue.stream_next(handle),
    (e) => e instanceof NightsideError && e.code === "handle-invalid",
  );
  assert.throws(
    () => glue.stream_chunk(handle, new Uint8Array(1)),
    (e) => e.code === "handle-invalid",
  );
  assert.equal(glue.free_handle(handle), false);

  const { fetch } = await fresh();
  const t = await sealStream(minimal, { message: "y" });
  await sendMessage(minimal, t, { fetch, mode: "upload", ...fast });
  const m = await readMessage(minimal, owner, t.id, keys, { fetch });
  const part = await m.readPart(1);
  part.close();
  await new Promise((resolve) => setTimeout(resolve, 0));
  await assert.rejects(part.finish(), (e) => e.code === "handle-invalid");
  m.close();
  await new Promise((resolve) => setTimeout(resolve, 0));
  await assert.rejects(m.readPart(1), (e) => e.code === "handle-invalid");
  const owners = await ownerWasm();
  assert.throws(
    () => owners.open_chunk(123_456_789, new Uint8Array(16)),
    (e) => e.code === "handle-invalid",
  );
});
