// SPDX-License-Identifier: Apache-2.0 OR MIT
// The HTTP carrier client against fake and loopback servers: what it sends,
// and every refusal. A full cycle against a real drop is in
// packages/drop/test.

import assert from "node:assert/strict";
import { createServer } from "node:http";
import { test } from "node:test";
import {
  CarrierError,
  fetchMessage,
  getDescriptor,
  inbox,
  NightsideError,
  readDescriptor,
  seal,
  send,
} from "@starside-io/nightside";
import { read, readJson, vectors } from "./helpers.js";

const minimal = read(`${vectors}/signed/minimal.cbor`);
const fingerprint = "rr6gbckj44s6mx7eo5bwzfzaeykj4q43q2xi5fsqnzlib3wadfhq";
const ADDR = "https://drop.example.com/v1";
const xwing = read(`${vectors}/sealed/xwing-one-recipient.cbor`);
const sidecar = readJson(`${vectors}/signed/minimal.json`);
const owner = {
  ed25519Seed: new Uint8Array(Buffer.from(sidecar.owner_ed25519_seed, "hex")),
  mlDsa87Seed: new Uint8Array(Buffer.from(sidecar.owner_ml_dsa_87_seed, "hex")),
};

/** A fetch that answers every call with `respond(url, init)` and records the calls. */
function fake(respond) {
  const calls = [];
  const f = async (url, init) => {
    calls.push({ url: String(url), init });
    return respond(String(url), init);
  };
  f.calls = calls;
  return f;
}

const cbor = (status, body, headers = {}) =>
  new Response(body, { status, headers: { "Content-Type": "application/cbor", ...headers } });

test("getDescriptor fetches the origin-rooted descriptor and verifies it", async () => {
  const f = fake(() => cbor(200, minimal));
  const d = await getDescriptor(ADDR, { fetch: f, fingerprint });
  assert.equal(f.calls[0].url, "https://drop.example.com/.well-known/nightside");
  assert.equal(f.calls[0].init.method, "GET");
  assert.equal(f.calls[0].init.redirect, "error");
  assert.equal(f.calls[0].init.credentials, "omit");
  assert.equal(f.calls[0].init.cache, "no-store");
  assert.equal(f.calls[0].init.referrerPolicy, "no-referrer");
  assert.equal(d.fingerprint, fingerprint);
  assert.deepEqual(d.addresses, [ADDR]);
  assert.deepEqual(d.carriers, [{ address: ADDR, kind: "http" }]);
  assert.deepEqual(d.limits, { compact: 262_144, message: 2_147_483_648 });
  assert.ok(Object.isFrozen(d) && Object.isFrozen(d.addresses));
  assert.ok(Object.isFrozen(d.carriers) && Object.isFrozen(d.carriers[0]));
  assert.ok(Object.isFrozen(d.limits));
  // A URL object and a bare origin work too.
  await getDescriptor(new URL("https://drop.example.com/v1"), { fetch: f });
  await getDescriptor("https://drop.example.com", { fetch: f });
  assert.equal(f.calls[2].url, "https://drop.example.com/.well-known/nightside");
  // readDescriptor gives the same shape.
  assert.deepEqual(Object.keys(await readDescriptor(minimal)), Object.keys(d));
});

test("getDescriptor refuses a tampered descriptor, a wrong pin and a bad status", async () => {
  const tampered = new Uint8Array(minimal);
  tampered[tampered.length - 1] ^= 1;
  await assert.rejects(
    getDescriptor(ADDR, { fetch: fake(() => cbor(200, tampered)) }),
    (e) => e instanceof NightsideError && e.code === "descriptor-invalid",
  );
  await assert.rejects(
    getDescriptor(ADDR, {
      fetch: fake(() => cbor(200, minimal)),
      fingerprint: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
    }),
    (e) =>
      e instanceof NightsideError && e.code === "fingerprint-mismatch" && /pinned/.test(e.message),
  );
  await assert.rejects(
    getDescriptor(ADDR, { fetch: fake(() => cbor(404, new Uint8Array([0xa1, 0x01, 0x0a]))) }),
    (e) => e instanceof CarrierError && e.status === 404 && e.code === "not-found",
  );
});

test("plain http is refused unless the host is an onion address", async () => {
  const f = fake(() => cbor(200, minimal));
  for (const where of [
    "http://drop.example.com/v1",
    "http://127.0.0.1:8787",
    "ftp://drop.example.com",
  ]) {
    await assert.rejects(
      getDescriptor(where, { fetch: f }),
      (e) => e.code === "address-refused" && /refused/.test(e.message),
      where,
    );
  }
  assert.equal(f.calls.length, 0, "nothing was fetched");
  await getDescriptor("http://exampleabcxyz.onion/v1", { fetch: f });
  assert.equal(f.calls[0].url, "http://exampleabcxyz.onion/.well-known/nightside");
});

test("send posts the envelope and takes any 2xx, ignoring its body", async () => {
  const sealed = await seal(minimal, { message: "x" });
  for (const [status, body] of [
    [204, null],
    [200, "a body a later version may send"],
    [202, new Uint8Array(5_000)],
  ]) {
    const f = fake(() => new Response(body, { status }));
    const sent = await send(minimal, sealed, { fetch: f });
    assert.deepEqual(sent.id, sealed.id);
    assert.equal(sent.idText.length, 52);
    const [{ url, init }] = f.calls;
    assert.equal(url, `${ADDR}/messages`);
    assert.equal(init.method, "POST");
    assert.deepEqual(init.headers, [["Content-Type", "application/cbor"]]);
    assert.equal(init.body, sealed.envelope);
    assert.equal(init.redirect, "error");
  }
  // Raw envelope bytes work, and give the id of the header.
  const sent = await send(minimal, xwing, {
    fetch: fake(() => new Response(null, { status: 204 })),
  });
  assert.equal(sent.idText, "frqlngvmqrkidulnlg7tvcvykyvbr6de2ginyhssmjzxj4doxosq");
});

test("send refuses before sending: over the cap, an unlisted address, a tampered descriptor", async () => {
  const f = fake(() => new Response(null, { status: 204 }));
  const dropMax = read(`${vectors}/http/descriptors/drop-max.cbor`);
  await assert.rejects(
    send(dropMax, xwing, { fetch: f }),
    (e) =>
      e instanceof NightsideError &&
      e.code === "over-compact-cap" &&
      /over the drop's compact cap of 1024/.test(e.message),
  );
  await assert.rejects(
    send(minimal, xwing, { fetch: f, address: "http://drop.example.com/v1" }),
    (e) => e.code === "address-refused" && /lists no such address/.test(e.message),
  );
  const tampered = new Uint8Array(minimal);
  tampered[tampered.length - 1] ^= 1;
  await assert.rejects(send(tampered, xwing, { fetch: f }), (e) => e.code === "descriptor-invalid");
  await assert.rejects(
    send(minimal, new Uint8Array([0xa0]), { fetch: f }),
    (e) => e.code === "envelope-invalid",
  );
  assert.equal(f.calls.length, 0);
  // The onion carrier of drop-max has no max: given explicitly, it is used.
  await send(dropMax, xwing, { fetch: f, address: "http://exampleabcxyz.onion/v1" });
  assert.equal(f.calls[0].url, "http://exampleabcxyz.onion/v1/messages");
});

test("an error status rejects with its status and code, whatever the body", async () => {
  const sealed = await seal(minimal, { message: "x" });
  const answer = (status, body) =>
    send(minimal, sealed, { fetch: fake(() => new Response(body, { status })) });
  await assert.rejects(answer(422, new Uint8Array([0xa1, 0x01, 0x04])), (e) => {
    assert.ok(e instanceof CarrierError);
    assert.equal(e.status, 422);
    assert.equal(e.code, "suite");
    return true;
  });
  for (const body of ["<html>bad gateway</html>", new Uint8Array([0xa1, 0x01, 0x04, 0x00]), null]) {
    await assert.rejects(
      answer(502, body),
      (e) => e instanceof CarrierError && e.status === 502 && e.code === undefined,
    );
  }
  // A redirect a custom fetch hands back is not a commit.
  await assert.rejects(answer(302, null), (e) => e instanceof CarrierError && e.status === 302);
});

test("a real redirect is never followed", async () => {
  let hits = 0;
  const server = createServer((_request, response) => {
    hits++;
    response.writeHead(307, { Location: "/elsewhere" }).end();
  });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const { port } = server.address();
  try {
    const sealed = await seal(minimal, { message: "x" });
    const toLoopback = (url, init) =>
      fetch(String(url).replace("https://drop.example.com", `http://127.0.0.1:${port}`), init);
    await assert.rejects(send(minimal, sealed, { fetch: toLoopback }), /redirect/);
    await assert.rejects(getDescriptor(ADDR, { fetch: toLoopback }), /redirect/);
    assert.equal(hits, 2, "the Location was never requested");
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
});

test("owner calls sign their request and check the response", async () => {
  const f = fake(() => cbor(200, read(`${vectors}/http/examples/inbox.cbor`)));
  const page = await inbox(minimal, owner, { fetch: f });
  assert.equal(page.entries.length, 2);
  assert.equal(page.entries[1].idText, "frqlngvmqrkidulnlg7tvcvykyvbr6de2ginyhssmjzxj4doxosq");
  assert.deepEqual(
    [page.entries[0].size, page.entries[0].time, page.more],
    [1_876, 1_796_634_000, false],
  );
  assert.equal(Buffer.from(page.next).toString("hex"), "000000006b1683a0");
  const [{ url, init }] = f.calls;
  assert.equal(url, `${ADDR}/inbox`);
  assert.match(init.headers[0][1], /^Nightside [A-Za-z0-9_-]+$/);
  assert.ok(init.headers[0][1].length < 7_168);

  // The fetched envelope must have the id requested.
  const other = fake(() => cbor(200, xwing));
  await assert.rejects(
    fetchMessage(minimal, owner, "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", {
      fetch: other,
    }),
    (e) => e.code === "response-invalid" && /not the id requested/.test(e.message),
  );
  assert.deepEqual(
    await fetchMessage(minimal, owner, "frqlngvmqrkidulnlg7tvcvykyvbr6de2ginyhssmjzxj4doxosq", {
      fetch: other,
    }),
    xwing,
  );

  // A 401 points at the clock, with the drop's Date.
  const date = "Mon, 07 Dec 2026 10:00:42 GMT";
  await assert.rejects(
    inbox(minimal, owner, {
      fetch: fake(() => cbor(401, new Uint8Array([0xa1, 0x01, 0x09]), { Date: date })),
    }),
    (e) =>
      e instanceof CarrierError && e.code === "auth" && e.date === date && /clock/.test(e.message),
  );
  // Keys that are not the descriptor's owner key are refused before sending.
  const wrong = { ...owner, ed25519Seed: new Uint8Array(32) };
  const none = fake(() => cbor(200, new Uint8Array()));
  await assert.rejects(
    inbox(minimal, wrong, { fetch: none }),
    (e) => e.code === "key-invalid" && /not the descriptor's owner key/.test(e.message),
  );
  await assert.rejects(
    inbox(minimal, { ...owner, mlDsa87Seed: new Uint8Array(31) }, { fetch: none }),
    (e) => e instanceof NightsideError && e.code === "key-invalid" && /32 bytes/.test(e.message),
  );
  await assert.rejects(
    fetchMessage(minimal, owner, "short", { fetch: none }),
    (e) => e.code === "request-invalid",
  );
  assert.equal(none.calls.length, 0);
});

test("owner seeds are not changed by a call", async () => {
  const copy = { ed25519Seed: owner.ed25519Seed.slice(), mlDsa87Seed: owner.mlDsa87Seed.slice() };
  await inbox(minimal, copy, {
    fetch: fake(() => cbor(200, read(`${vectors}/http/examples/inbox-empty.cbor`))),
  });
  assert.deepEqual(copy.ed25519Seed, owner.ed25519Seed);
  assert.deepEqual(copy.mlDsa87Seed, owner.mlDsa87Seed);
});

test("the Drop carries each address's kind and max, and the limits", async () => {
  const d = await readDescriptor(read(`${vectors}/http/descriptors/drop-max.cbor`));
  assert.deepEqual(d.addresses, [ADDR, "http://exampleabcxyz.onion/v1"]);
  assert.deepEqual(d.carriers, [
    { address: ADDR, kind: "http", max: 1024 },
    { address: "http://exampleabcxyz.onion/v1", kind: "onion" },
  ]);
  assert.equal("max" in d.carriers[1], false);
  assert.deepEqual(d.limits, { compact: 262_144, message: 2_147_483_648 });
});
