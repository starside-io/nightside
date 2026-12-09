// SPDX-License-Identifier: Apache-2.0 OR MIT
// The address send picks for an onion `to` (spec/carriers/onion.md, O4 and
// O7): the descriptor's first onion address, never an http one.

import assert from "node:assert/strict";
import { test } from "node:test";
import { getDescriptor, NightsideError, readDescriptor, send } from "@starside-io/nightside";
import { read, vectors } from "./helpers.js";

const ADDR = "https://drop.example.com/v1";
const ONION = "http://exampleabcxyz.onion/v1";
const ONION_TO = "http://exampleabcxyz.onion/v1/contact";
// Both list ADDR then ONION; drop-max caps the http carrier at 1024 bytes.
const drop = read(`${vectors}/http/descriptors/drop.cbor`);
const dropMax = read(`${vectors}/http/descriptors/drop-max.cbor`);
// Lists ADDR only.
const minimal = read(`${vectors}/signed/minimal.cbor`);
const xwing = read(`${vectors}/sealed/xwing-one-recipient.cbor`);

/** A fetch that answers 204 to every call and records the URLs. */
function accept() {
  const urls = [];
  const f = async (url) => {
    urls.push(String(url));
    return new Response(null, { status: 204 });
  };
  f.urls = urls;
  return f;
}

const refused = (pattern) => (e) =>
  e instanceof NightsideError && e.code === "address-refused" && pattern.test(e.message);

test("an onion to sends to the descriptor's first onion address", async () => {
  for (const to of [
    ONION_TO,
    new URL(ONION_TO),
    "https://exampleabcxyz.onion",
    "http://EXAMPLEABCXYZ.ONION/",
  ]) {
    const f = accept();
    await send(drop, xwing, { fetch: f, to });
    assert.deepEqual(f.urls, [`${ONION}/messages`], String(to));
  }
  // A Drop object works the same.
  const f = accept();
  await send(await readDescriptor(drop), xwing, { fetch: f, to: ONION_TO });
  assert.deepEqual(f.urls, [`${ONION}/messages`]);
});

test("an onion to checks the onion carrier's cap, not the http one's", async () => {
  // The envelope is over drop-max's http max of 1024, and the onion carrier has none.
  assert.ok(xwing.length > 1024);
  const f = accept();
  await send(dropMax, xwing, { fetch: f, to: ONION_TO });
  assert.deepEqual(f.urls, [`${ONION}/messages`]);
});

test("an onion to with no onion address fails and sends nothing, never http", async () => {
  const f = accept();
  await assert.rejects(
    send(minimal, xwing, { fetch: f, to: ONION_TO }),
    refused(/lists no onion address; nothing sent/),
  );
  // A Drop object whose carriers claim an onion address changes nothing:
  // the addresses are read from the verified bytes.
  const real = await readDescriptor(minimal);
  const forged = { ...real, carriers: [...real.carriers, { address: ONION, kind: "onion" }] };
  await assert.rejects(send(forged, xwing, { fetch: f, to: ONION_TO }), refused(/no onion/));
  assert.equal(f.urls.length, 0);
});

test("an address given with an onion to must be an onion address of the descriptor", async () => {
  const f = accept();
  await assert.rejects(
    send(drop, xwing, { fetch: f, to: ONION_TO, address: ADDR }),
    refused(/must be an onion address the descriptor lists/),
  );
  await assert.rejects(
    send(drop, xwing, { fetch: f, to: ONION_TO, address: "http://otheronionxyz.onion/v1" }),
    refused(/must be an onion address/),
  );
  await assert.rejects(
    send(minimal, xwing, { fetch: f, to: ONION_TO, address: ADDR }),
    refused(/must be an onion address/),
  );
  assert.equal(f.urls.length, 0);
  await send(drop, xwing, { fetch: f, to: ONION_TO, address: ONION });
  assert.deepEqual(f.urls, [`${ONION}/messages`]);
});

test("any other to changes nothing", async () => {
  for (const to of [
    ADDR,
    new URL(ADDR),
    "https://onion.example.com/v1",
    "https://drop.example.com/x.onion",
  ]) {
    const f = accept();
    await send(drop, xwing, { fetch: f, to });
    assert.deepEqual(f.urls, [`${ADDR}/messages`], String(to));
  }
  // An onion address given explicitly is still used, as without `to`.
  const f = accept();
  await send(drop, xwing, { fetch: f, to: ADDR, address: ONION });
  assert.deepEqual(f.urls, [`${ONION}/messages`]);
  // And an over-cap envelope is still refused on the http address.
  await assert.rejects(
    send(dropMax, xwing, { fetch: f, to: ADDR }),
    (e) => e.code === "over-compact-cap",
  );
  assert.equal(f.urls.length, 1);
});

test("a to that is not a URL is refused before anything is sent", async () => {
  const f = accept();
  await assert.rejects(
    send(drop, xwing, { fetch: f, to: "exampleabcxyz.onion" }),
    refused(/not a URL/),
  );
  assert.equal(f.urls.length, 0);
});

test("Onion-Location is ignored: a clearnet to still sends to the http address", async () => {
  const urls = [];
  const f = async (url) => {
    urls.push(String(url));
    const headers = { "Onion-Location": `${ONION}/.well-known/nightside` };
    return String(url).endsWith("/.well-known/nightside")
      ? new Response(drop, {
          status: 200,
          headers: { "Content-Type": "application/cbor", ...headers },
        })
      : new Response(null, { status: 204, headers });
  };
  const d = await getDescriptor(ADDR, { fetch: f });
  await send(d, xwing, { fetch: f, to: ADDR });
  assert.deepEqual(urls, ["https://drop.example.com/.well-known/nightside", `${ADDR}/messages`]);
});
