// SPDX-License-Identifier: Apache-2.0 OR MIT
// dist/serve.js on a real socket (127.0.0.1, a port the OS picks), driven
// by the @starside-io/nightside client through the onion address of
// test-vectors/v1/http/descriptors/drop.cbor. An onion address may be plain
// http (H15), so no check is weakened: a fetch wrapper only resolves the
// .onion host to the loopback port, as Tor would resolve it to the service.
// The child process is stopped by its handle, never by port.

import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { mkdtempSync, readdirSync, readFileSync, rmSync, statSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { after, before, test } from "node:test";
import {
  ack,
  CarrierError,
  fetchMessage,
  getDescriptor,
  inbox,
  open,
  seal,
  send,
} from "@starside-io/nightside";
import { dropKeys, ONION, ownerKey, serveJs, toHex, vectors } from "./helpers.js";

const base = mkdtempSync(join(tmpdir(), "nightside-serve-"));
const storeDir = join(base, "store");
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
      storeDir,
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

const ONION_ORIGIN = "http://exampleabcxyz.onion";
const authorizations = [];

/** Resolves the onion host to the loopback port; refuses every other host. */
async function onionFetch(url, init) {
  const text = String(url);
  if (!text.startsWith(`${ONION_ORIGIN}/`)) {
    throw new TypeError(`unexpected host in ${text}`);
  }
  const headers = new Headers(init.headers);
  if (headers.has("authorization")) {
    authorizations.push(headers.get("authorization"));
  }
  headers.set("User-Agent", "nightside-test-agent-7f3c");
  headers.set("X-Forwarded-For", "203.0.113.77");
  return fetch(`http://127.0.0.1:${port}${text.slice(ONION_ORIGIN.length)}`, { ...init, headers });
}

test("a whole cycle over a socket, through the onion address", async () => {
  const owner = ownerKey();
  const d = await getDescriptor(ONION, { fetch: onionFetch });
  assert.deepEqual(d.addresses, ["https://drop.example.com/v1", ONION]);
  // contact, not tip: the drop descriptor archives tip, and this ack must delete.
  const sealed = await seal(d, {
    message: "over the socket",
    type: "contact/v1",
    profile: "contact",
  });

  // The onion address is used only when given.
  await assert.rejects(send(d, sealed, { fetch: onionFetch }), /could not be reached/);

  const options = { fetch: onionFetch, address: ONION };
  const sent = await send(d, sealed, options);
  const page = await inbox(d, owner, options);
  assert.deepEqual(
    page.entries.map((e) => e.idText),
    [sent.idText],
  );
  const envelope = await fetchMessage(d, owner, sent.idText, options);
  const opened = await open(envelope, dropKeys());
  assert.equal(new TextDecoder().decode(opened.parts[0].bytes), "over the socket");
  await ack(d, owner, [sent.id], options);
  assert.equal((await inbox(d, owner, options)).entries.length, 0);

  // A request over the body limit gets 413 without being read, and the
  // server stays up.
  const huge = await fetch(`http://127.0.0.1:${port}/v1/messages`, {
    method: "POST",
    headers: { "Content-Type": "application/cbor" },
    body: new Uint8Array(300_000),
  });
  assert.equal(huge.status, 413);
  assert.equal(toHex(new Uint8Array(await huge.arrayBuffer())), "a10102");
  const unauth = await fetch(`http://127.0.0.1:${port}/v1/inbox`);
  assert.equal(unauth.status, 401);
  await assert.rejects(
    inbox(d, owner, {
      ...options,
      fetch: (url, init) =>
        onionFetch(url, { ...init, headers: [["Authorization", "Nightside x"]] }),
    }),
    (e) => e instanceof CarrierError && e.status === 401,
  );

  // H14: nothing per request in the output, and nothing forbidden on disk.
  assert.match(output, /^nightside drop listening on http:\/\/127\.0\.0\.1:\d+\n$/);
  const forbidden = [
    "exampleabcxyz",
    "drop.example.com",
    "203.0.113.77",
    "nightside-test-agent-7f3c",
    "127.0.0.1",
    ...authorizations.map((a) => a.slice(10, 74)),
    toHex(owner.ed25519Seed),
    toHex(owner.mlDsa87Seed),
    ...dropKeys().map((k) => toHex(k.privateKey)),
  ];
  const files = [];
  const walk = (path) => {
    for (const name of readdirSync(path)) {
      const full = join(path, name);
      if (statSync(full).isDirectory()) {
        walk(full);
      } else {
        files.push(full);
      }
    }
  };
  walk(storeDir);
  assert.ok(files.length > 0);
  for (const file of files) {
    const content = readFileSync(file);
    const text = `${file.slice(storeDir.length)}\n${content.toString("latin1")}\n${content.toString("hex")}`;
    for (const needle of forbidden) {
      assert.ok(!text.includes(needle), `${needle} found in ${file}`);
    }
    for (const secret of [
      owner.ed25519Seed,
      owner.mlDsa87Seed,
      ...dropKeys().map((k) => k.privateKey),
    ]) {
      assert.equal(content.indexOf(Buffer.from(secret)), -1, file);
    }
  }
});
