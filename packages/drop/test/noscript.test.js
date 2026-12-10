// SPDX-License-Identifier: Apache-2.0 OR MIT
// The no-script paths (spec/carriers/http.md H17 to H21) through the JS
// drop, mirroring crates/nightside-drop/tests/noscript.rs: every
// noscript_requests vector of test-vectors/v1/http/index.json with its exact
// status, body and header fields; the options (noScript, onionLocation,
// formBundle); and dist/serve.js on a real socket (127.0.0.1, a port the OS
// picks) with --no-script, its larger body cap and its early 413 answer.
// The child process is stopped by its handle, never by port.

import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { request } from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { after, before, test } from "node:test";
import { createDrop, memoryStore } from "@starside-io/nightside-drop";
import { ADDR, NOW, ONION, read, readJson, serveJs, toHex, vectors } from "./helpers.js";

const index = readJson("http/index.json");
const BOUNDARY = "nightsideexample7d3f";
const FORM = `multipart/form-data; boundary=${BOUNDARY}`;
const pageFields = index.noscript_headers.map((h) => [h.name, h.value]);

/** spec/armor.md, A2, of any bytes, as test-vectors/README.md defines the forms. */
function armorText(bytes, eol) {
  const b64 = Buffer.from(bytes).toString("base64");
  const lines = b64.match(/.{1,64}/g) ?? [];
  return Buffer.from(
    `-----BEGIN NIGHTSIDE MESSAGE-----${eol}${lines.map((l) => l + eol).join("")}-----END NIGHTSIDE MESSAGE-----${eol}`,
  );
}

function formBody(form, envelope) {
  const [head, content] = {
    paste: () => ['Content-Disposition: form-data; name="armor"', armorText(envelope, "\r\n")],
    "file-binary": () => [
      'Content-Disposition: form-data; name="file"; filename="message.nightside"\r\nContent-Type: application/octet-stream',
      Buffer.from(envelope),
    ],
    "file-armor": () => [
      'Content-Disposition: form-data; name="file"; filename="message.txt"\r\nContent-Type: text/plain',
      armorText(envelope, "\n"),
    ],
  }[form]();
  return new Uint8Array(
    Buffer.concat([
      Buffer.from(`--${BOUNDARY}\r\n${head}\r\n\r\n`),
      content,
      Buffer.from(`\r\n--${BOUNDARY}--\r\n`),
    ]),
  );
}

function bodyOf(v) {
  if (v.body === null) {
    return null;
  }
  return v.form === null ? read(v.body) : formBody(v.form, read(v.body));
}

test("the vectors' form rule gives the H18 example bodies", () => {
  const xwing = read("sealed/xwing-one-recipient.cbor");
  assert.equal(
    toHex(formBody("paste", xwing)),
    toHex(read("http/noscript/requests/paste-h18-example.bin")),
  );
  assert.equal(
    toHex(formBody("file-binary", xwing)),
    toHex(read("http/noscript/requests/file-h18-example.bin")),
  );
});

test(`every noscript_requests vector (${index.noscript_requests.length})`, async () => {
  for (const v of index.noscript_requests) {
    const drop = await createDrop({
      descriptor: read(v.descriptor),
      store: memoryStore(v.room ? {} : { quota: 0 }),
      now: () => NOW,
      noScript: v.no_script,
    });
    const body = bodyOf(v);
    const out = await drop.handle({
      method: v.method,
      target: v.target,
      authorization: [],
      contentType: v.content_type === null ? [] : [v.content_type],
      ...(body === null ? {} : { contentLength: body.length }),
      body: body === null ? null : new Blob([body]).stream(),
      ...(v.via === null ? {} : { via: v.via }),
    });
    assert.equal(out.status, v.status, v.name);
    const expected = v.expected === null ? "" : toHex(read(v.expected));
    assert.equal(toHex(out.body), expected, `${v.name}: body`);
    const header = (name) => out.headers.find(([n]) => n === name)?.[1];
    assert.equal(header("Allow"), v.allow ?? undefined, v.name);
    assert.equal(header("Set-Cookie"), undefined);
    assert.equal(out.headers[0][0], "Date");
    assert.equal(out.headers[0][1], "Mon, 07 Dec 2026 10:00:42 GMT");
    if (v.answer === "page" || (v.method === "HEAD" && v.status === 200)) {
      const want = [...pageFields];
      if (v.status === 429 || v.status === 503) {
        want.push(["Retry-After", "3600"]);
      }
      assert.deepEqual(out.headers.slice(1), want, v.name);
    }
  }
});

test("a commit by paste, by file and by CBOR stores the same bytes, and a repeat gets the same page", async () => {
  const xwing = read("sealed/xwing-one-recipient.cbor");
  const sent = toHex(read("http/noscript/pages/sent.html"));
  const stores = [];
  for (const [target, body, contentType] of [
    ["/v1/paste", formBody("paste", xwing), FORM],
    ["/v1/file", formBody("file-binary", xwing), FORM],
    ["/v1/file", formBody("file-armor", xwing), FORM],
    ["/v1/messages", xwing, "application/cbor"],
  ]) {
    const store = memoryStore();
    const drop = await createDrop({
      descriptor: read("http/descriptors/drop.cbor"),
      store,
      now: () => NOW,
      noScript: true,
    });
    for (let i = 0; i < 2; i++) {
      const response = await drop.fetch(
        new Request(`${ADDR}${target.slice(3)}`, {
          method: "POST",
          headers: { "Content-Type": contentType },
          body,
        }),
      );
      const got = toHex(new Uint8Array(await response.arrayBuffer()));
      if (target === "/v1/messages") {
        assert.equal(response.status, 204);
      } else {
        assert.equal(response.status, 200);
        assert.equal(got, sent);
      }
    }
    stores.push(
      store
        .entries()
        .map((e) => `${toHex(e.key)} ${toHex(e.value)} ${e.expiry}`)
        .join("\n"),
    );
  }
  assert.equal(new Set(stores).size, 1);
  assert.equal(stores[0].split("\n").length, 2);
});

test("off by default: the three paths and the form bundle are 404", async () => {
  const drop = await createDrop({
    descriptor: read("http/descriptors/drop.cbor"),
    store: memoryStore(),
  });
  for (const [method, path] of [
    ["GET", "/v1/paste"],
    ["POST", "/v1/paste"],
    ["POST", "/v1/file"],
    ["GET", "/v1/nightside-form.js"],
    ["GET", "/v1/nightside-form.wasm"],
    ["GET", "/v1/nightside-form-reply.wasm"],
    ["GET", "/v1/nightside-form-discovery.wasm"],
  ]) {
    const response = await drop.fetch(
      new Request(`https://drop.example.com${path}`, {
        method,
        ...(method === "POST" ? { headers: { "Content-Type": FORM }, body: "x" } : {}),
      }),
    );
    assert.equal(response.status, 404, `${method} ${path}`);
    assert.equal(toHex(new Uint8Array(await response.arrayBuffer())), "a1010a");
  }
});

test("onionLocation: only through the clearnet address, only on the pages", async () => {
  const descriptor = read("http/descriptors/drop.cbor");
  await assert.rejects(
    createDrop({ descriptor, store: memoryStore(), onionLocation: ONION }),
    /onionLocation needs noScript/,
  );
  await assert.rejects(
    createDrop({ descriptor, store: memoryStore(), noScript: true, onionLocation: ADDR }),
    (e) => e.code === "address-refused",
  );
  const drop = await createDrop({
    descriptor,
    store: memoryStore(),
    now: () => NOW,
    noScript: true,
    onionLocation: ONION,
  });
  const page = (via) => drop.fetch(new Request(`${ADDR}/paste`), via === undefined ? {} : { via });
  assert.equal((await page(ADDR)).headers.get("onion-location"), `${ONION}/paste`);
  assert.equal((await page(ONION)).headers.get("onion-location"), null);
  assert.equal((await page()).headers.get("onion-location"), null);
  const xwing = read("sealed/xwing-one-recipient.cbor");
  const posted = await drop.fetch(
    new Request(`${ADDR}/file`, {
      method: "POST",
      headers: { "Content-Type": FORM },
      body: formBody("file-binary", xwing),
    }),
    { via: ADDR },
  );
  assert.equal(posted.status, 200);
  assert.equal(posted.headers.get("onion-location"), `${ONION}/file`);
  const cbor = await drop.fetch(
    new Request(`${ADDR}/messages`, {
      method: "POST",
      headers: { "Content-Type": "application/cbor" },
      body: xwing,
    }),
    { via: ADDR },
  );
  assert.equal(cbor.headers.get("onion-location"), null);
});

test("formBundle: refused unless the descriptor pins the script", async () => {
  // No http/descriptors file has a form hash, so every bundle is refused.
  await assert.rejects(
    createDrop({
      descriptor: read("http/descriptors/drop.cbor"),
      store: memoryStore(),
      formBundle: { script: new Uint8Array([1]), wasm: new Uint8Array([2]) },
    }),
    (e) => e.code === "descriptor-invalid" && /no form hash/.test(e.message),
  );
});

test("formBundle: the modules the form loads on demand (decision 78)", async () => {
  // test/fixtures/form-descriptor.cbor pins test/fixtures/form-script.txt
  // (made once with `nightside descriptor --form`, throwaway keys).
  const fixture = (name) =>
    new Uint8Array(readFileSync(new URL(`fixtures/${name}`, import.meta.url)));
  const descriptor = fixture("form-descriptor.cbor");
  const script = fixture("form-script.txt");
  const wasm = new Uint8Array([0, 0x61, 0x73, 0x6d, 1, 0, 0, 0]);
  const replyWasm = new Uint8Array([...wasm, 1]);
  const discoveryWasm = new Uint8Array([...wasm, 2]);
  const get = (drop, path, method = "GET") =>
    drop.fetch(new Request(`https://drop.example.com/v1${path}`, { method }));
  // The bundle without modules: both paths 404.
  const plain = await createDrop({
    descriptor,
    store: memoryStore(),
    formBundle: { script, wasm },
  });
  for (const path of ["/nightside-form-reply.wasm", "/nightside-form-discovery.wasm"]) {
    assert.equal((await get(plain, path)).status, 404, path);
  }
  // The reply module only.
  const one = await createDrop({
    descriptor,
    store: memoryStore(),
    formBundle: { script, wasm, replyWasm },
  });
  assert.equal((await get(one, "/nightside-form-reply.wasm")).status, 200);
  assert.equal((await get(one, "/nightside-form-discovery.wasm")).status, 404);
  // Both, served as the main module is.
  const drop = await createDrop({
    descriptor,
    store: memoryStore(),
    formBundle: { script, wasm, replyWasm, discoveryWasm },
  });
  for (const [path, bytes] of [
    ["/nightside-form.js", script],
    ["/nightside-form.wasm", wasm],
    ["/nightside-form-reply.wasm", replyWasm],
    ["/nightside-form-discovery.wasm", discoveryWasm],
  ]) {
    const got = await get(drop, path);
    assert.equal(got.status, 200, path);
    assert.equal(toHex(new Uint8Array(await got.arrayBuffer())), toHex(bytes), path);
    assert.equal(got.headers.get("cache-control"), "public, max-age=300", path);
    assert.equal(got.headers.get("access-control-allow-origin"), "*", path);
    if (path.endsWith(".wasm")) {
      assert.equal(got.headers.get("content-type"), "application/wasm", path);
      const head = await get(drop, path, "HEAD");
      assert.equal(head.status, 200);
      assert.equal(head.headers.get("content-type"), "application/wasm");
      assert.equal((await head.arrayBuffer()).byteLength, 0);
      const options = await get(drop, path, "OPTIONS");
      assert.equal(options.status, 204);
      assert.equal(options.headers.get("access-control-allow-methods"), "GET, POST, PUT");
      const del = await get(drop, path, "DELETE");
      assert.equal(del.status, 405);
      assert.equal(del.headers.get("allow"), "GET, HEAD, OPTIONS");
    }
  }
  // Without the bundle there is nowhere to give a module: formBundle needs
  // script and wasm, so a module alone cannot be configured.
  assert.equal(
    (
      await get(
        await createDrop({ descriptor, store: memoryStore() }),
        "/nightside-form-reply.wasm",
      )
    ).status,
    404,
  );
});

// ---------------------------------------------------------------- serve.js

const base = mkdtempSync(join(tmpdir(), "nightside-noscript-"));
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
      `${vectors}/http/descriptors/drop.cbor`,
      "--store",
      join(base, "store"),
      "--listen",
      "127.0.0.1:0",
      "--no-script",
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

function post(path, body, contentType = FORM) {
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
            headers: res.headers,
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

test("serve.js --no-script: the page, a paste and a file", async () => {
  const page = await fetch(`http://127.0.0.1:${port}/v1/paste`);
  assert.equal(page.status, 200);
  assert.equal(
    toHex(new Uint8Array(await page.arrayBuffer())),
    toHex(read("http/noscript/pages/paste.html")),
  );
  for (const [name, value] of pageFields) {
    assert.equal(page.headers.get(name), value, name);
  }
  const xwing = read("sealed/xwing-one-recipient.cbor");
  for (const [path, form] of [
    ["/v1/paste", "paste"],
    ["/v1/file", "file-armor"],
  ]) {
    const got = await post(path, formBody(form, xwing));
    assert.equal(got.status, 200, path);
    assert.equal(toHex(got.body), toHex(read("http/noscript/pages/sent.html")));
  }
});

test("serve.js --no-script: the cap is A(C) + 4,096, and a larger body gets the 413 page unread", async () => {
  const tooLarge = toHex(read("http/noscript/pages/error-too-large.html"));
  // 365,572 bytes is under the cap: read, and not a form.
  const atCap = await post("/v1/paste", new Uint8Array(365_572));
  assert.equal(atCap.status, 400);
  // Over it, up to 16 times the cap: answered before the body is read, and
  // the client reads the answer while it is still uploading.
  for (const size of [365_573, 16 * 365_572]) {
    for (let i = 0; i < 5; i++) {
      const got = await post("/v1/file", new Uint8Array(size));
      assert.equal(got.error, undefined, `${size}: no answer read (${got.error})`);
      assert.equal(got.status, 413);
      assert.equal(toHex(got.body), tooLarge);
      assert.equal(got.headers.connection, "close");
    }
  }
});

test("serve.js: --onion-location needs --no-script, and the form files go together", async () => {
  for (const extra of [
    ["--onion-location", ONION],
    ["--form-script", "a.js"],
    ["--form-reply-wasm", "r.wasm"],
    ["--form-discovery-wasm", "d.wasm"],
  ]) {
    const code = await new Promise((resolve) => {
      const c = spawn(
        process.execPath,
        [
          serveJs,
          "--descriptor",
          `${vectors}/http/descriptors/drop.cbor`,
          "--store",
          join(base, "other"),
          "--listen",
          "127.0.0.1:0",
          ...extra,
        ],
        { stdio: "ignore" },
      );
      c.on("exit", resolve);
    });
    assert.equal(code, 2, extra.join(" "));
  }
  // A form script the descriptor does not pin: refused at start.
  const script = join(base, "form.js");
  writeFileSync(script, "export {};");
  const code = await new Promise((resolve) => {
    const c = spawn(
      process.execPath,
      [
        serveJs,
        "--descriptor",
        `${vectors}/http/descriptors/drop.cbor`,
        "--store",
        join(base, "other"),
        "--listen",
        "127.0.0.1:0",
        "--form-script",
        script,
        "--form-wasm",
        script,
      ],
      { stdio: "ignore" },
    );
    c.on("exit", resolve);
  });
  assert.equal(code, 1);
});
