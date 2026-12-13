// SPDX-License-Identifier: Apache-2.0 OR MIT
// dist/serve.js on a real socket (127.0.0.1, a port the OS picks): a POST
// whose body is over the cap gets a 413 `too-large` answer before the body
// is read (H6 step 3), and the client must be able to read it while it is
// still uploading (RFC 9112, section 9.6). serve.js reads and drops the rest
// of the body for a bounded time and number of bytes before closing; a
// client that keeps sending past that is cut off. The child process is
// stopped by its handle, never by port.

import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { request } from "node:http";
import { connect } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { after, before, test } from "node:test";
import { serveJs, vectors } from "./helpers.js";

/** The lingering read's bounds in serve.ts. */
const LINGER_MS = 2_000;
const LINGER_MAX = 1_048_576;
/**
 * Slack on top of LINGER_MS for a loaded CI runner. Still far under what
 * the slow client would take to send LINGER_MAX (about 50 s at 1,024 bytes
 * every 50 ms), so a close inside it is the deadline's, not the byte cap's.
 */
const SLACK_MS = 5_000;
/** drop.cbor's compact limit. */
const CAP = 262_144;
const POSTS = 40;

const descriptorPath = `${vectors}/http/descriptors/drop.cbor`;
const tooLarge = new Uint8Array(readFileSync(`${vectors}/http/examples/error-too-large.cbor`));
const base = mkdtempSync(join(tmpdir(), "nightside-linger-"));
let child;
let port;
let output = "";
const exited = { done: false };

before(async () => {
  child = spawn(
    process.execPath,
    [
      serveJs,
      "--descriptor",
      descriptorPath,
      "--store",
      join(base, "store"),
      "--listen",
      "127.0.0.1:0",
    ],
    { stdio: ["ignore", "pipe", "pipe"] },
  );
  child.on("exit", () => {
    exited.done = true;
  });
  child.stderr.on("data", (chunk) => {
    output += chunk;
  });
  port = await new Promise((resolve, reject) => {
    child.stdout.on("data", (chunk) => {
      output += chunk;
      const m = output.match(/listening on http:\/\/127\.0\.0\.1:(\d+)\n/);
      if (m) {
        resolve(Number(m[1]));
      }
    });
    child.on("exit", (code) => reject(new Error(`serve.js exited with ${code}: ${output}`)));
  });
});

after(async () => {
  if (child !== undefined && !exited.done) {
    const gone = new Promise((resolve) => child.on("exit", resolve));
    child.kill("SIGTERM");
    await gone;
  }
  rmSync(base, { recursive: true, force: true });
});

function url(path) {
  return `http://127.0.0.1:${port}${path}`;
}

/** One POST with node:http and no agent; resolves the answer or the error code. */
function httpPost(path, body, contentType = "application/cbor") {
  return new Promise((resolve) => {
    const req = request(
      {
        host: "127.0.0.1",
        port,
        method: "POST",
        path,
        headers: { "Content-Type": contentType, "Content-Length": body.length },
        agent: false,
      },
      (res) => {
        const chunks = [];
        res.on("data", (c) => chunks.push(c));
        res.on("end", () =>
          resolve({
            status: res.statusCode,
            connection: res.headers.connection,
            body: new Uint8Array(Buffer.concat(chunks)),
          }),
        );
        res.on("error", (e) => resolve({ error: e.code ?? e.message }));
      },
    );
    req.on("error", (e) => resolve({ error: e.code ?? e.message }));
    req.end(body);
  });
}

async function fetchPost(path, body) {
  try {
    const res = await fetch(url(path), {
      method: "POST",
      headers: { "Content-Type": "application/cbor" },
      body,
    });
    return {
      status: res.status,
      connection: res.headers.get("connection"),
      body: new Uint8Array(await res.arrayBuffer()),
    };
  } catch (e) {
    return { error: e.cause?.code ?? e.message };
  }
}

for (const size of [1_082_697, 16 * CAP]) {
  for (const [client, post] of [
    ["fetch", fetchPost],
    ["node:http", httpPost],
  ]) {
    test(`${client}: ${POSTS} of ${POSTS} over-cap posts of ${size} bytes read the 413`, async () => {
      const body = new Uint8Array(size);
      for (let i = 0; i < POSTS; i++) {
        const got = await post("/v1/messages", body);
        assert.equal(got.error, undefined, `post ${i + 1}: no answer read (${got.error})`);
        assert.equal(got.status, 413, `post ${i + 1}`);
        assert.deepEqual(got.body, tooLarge, `post ${i + 1}`);
        assert.equal(got.connection, "close", `post ${i + 1}`);
      }
    });
  }
}

/**
 * Sends a POST head announcing far more than LINGER_MAX, then body bytes
 * until the server closes: `chunk` bytes every `everyMs` (0: as fast as the
 * socket takes them). Resolves what the client read, how many bytes it
 * handed to the socket, and the milliseconds from the first answer byte to
 * the close.
 */
function sendUntilClosed(chunk, everyMs) {
  return new Promise((resolve) => {
    // Half-open, like a client still uploading: the server's FIN alone
    // does not close it.
    const socket = connect({ port, host: "127.0.0.1", allowHalfOpen: true });
    const received = [];
    let answeredAt;
    let written = 0;
    let closed = false;
    socket.on("data", (c) => {
      answeredAt ??= Date.now();
      received.push(c);
    });
    socket.on("error", () => {});
    socket.on("close", () => {
      closed = true;
      resolve({
        answer: Buffer.concat(received).toString("latin1"),
        written,
        lingerMs: Date.now() - (answeredAt ?? Date.now()),
      });
    });
    const announced = 256 * LINGER_MAX;
    socket.write(
      `POST /v1/messages HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/cbor\r\nContent-Length: ${announced}\r\n\r\n`,
    );
    const block = Buffer.alloc(chunk);
    const pump = async () => {
      while (!closed && written < announced) {
        written += block.length;
        if (!socket.write(block)) {
          await new Promise((r) => {
            const done = () => {
              socket.off("drain", done);
              socket.off("close", done);
              r();
            };
            socket.on("drain", done);
            socket.on("close", done);
          });
        }
        if (everyMs > 0) {
          await new Promise((r) => setTimeout(r, everyMs));
        }
      }
    };
    pump();
  });
}

test("clients that keep sending past the bounds read the 413 and are disconnected at the deadline", async () => {
  // Fast: stopped after LINGER_MAX bytes. Slow: never reaches it. Both run
  // at once, so the file waits for one deadline only.
  const [fast, slow] = await Promise.all([sendUntilClosed(65_536, 0), sendUntilClosed(1_024, 50)]);
  for (const [name, got] of [
    ["fast", fast],
    ["slow", slow],
  ]) {
    assert.match(got.answer, /^HTTP\/1\.1 413 /, name);
    assert.match(got.answer, /\r\nconnection: close\r\n/i, name);
    assert.ok(got.lingerMs >= LINGER_MS - 500, `${name}: closed after ${got.lingerMs} ms`);
    assert.ok(got.lingerMs <= LINGER_MS + SLACK_MS, `${name}: closed after ${got.lingerMs} ms`);
  }
  // LINGER_MAX read by the server, plus what the two kernels buffer (about
  // 7 MiB on macOS loopback), far under the 256 MiB announced.
  assert.ok(fast.written < 32 * LINGER_MAX, `the server took ${fast.written} bytes`);
});

test("a normal POST and a normal GET still work, on a kept-alive connection", async () => {
  const envelope = new Uint8Array(readFileSync(`${vectors}/sealed/xwing-one-recipient.cbor`));
  const posted = await fetch(url("/v1/messages"), {
    method: "POST",
    headers: { "Content-Type": "application/cbor" },
    body: envelope,
  });
  assert.equal(posted.status, 204);
  assert.notEqual(posted.headers.get("connection"), "close");
  await posted.arrayBuffer();
  const got = await fetch(url("/.well-known/nightside"));
  assert.equal(got.status, 200);
  assert.deepEqual(
    new Uint8Array(await got.arrayBuffer()),
    new Uint8Array(readFileSync(descriptorPath)),
  );

  const refused = await httpPost("/v1/messages", envelope, "text/plain");
  assert.equal(refused.status, 415);
});
