// SPDX-License-Identifier: Apache-2.0 OR MIT
import assert from "node:assert/strict";
import { test } from "node:test";

const entries = [
  "@starside-io/nightside",
  "@starside-io/nightside/seal",
  "@starside-io/nightside/open",
  "@starside-io/nightside/carrier",
  "@starside-io/nightside/upload",
  "@starside-io/nightside/armor",
  "@starside-io/nightside/discovery",
];

for (const specifier of entries) {
  test(`${specifier} resolves and imports`, async () => {
    const url = import.meta.resolve(specifier);
    assert.match(url, /\/dist\/[a-z]+\.js$/);
    const mod = await import(specifier);
    assert.equal(typeof mod, "object");
  });
}

test("@starside-io/nightside/discovery has its functions, and the root re-exports them", async () => {
  const discovery = await import("@starside-io/nightside/discovery");
  assert.deepEqual(Object.keys(discovery).sort(), [
    "CarrierError",
    "FingerprintMismatchError",
    "NightsideError",
    "parseAddress",
    "resolve",
    "setDiscoveryWasm",
  ]);
  const root = await import("@starside-io/nightside");
  for (const name of Object.keys(discovery)) {
    assert.equal(root[name], discovery[name], name);
  }
});

test("the receipt and reply functions are where the README says", async () => {
  const seal = await import("@starside-io/nightside/seal");
  const carrier = await import("@starside-io/nightside/carrier");
  const open = await import("@starside-io/nightside/open");
  assert.equal(typeof seal.parsePhrase, "function");
  // Checking a receipt is a carrier call, kept out of /seal so a page that
  // only sends does not carry it.
  assert.equal("checkReceipt" in seal, false);
  for (const name of ["checkReceipt", "postReply", "parsePhrase", "setReplyWasm"]) {
    assert.equal(typeof carrier[name], "function", `carrier ${name}`);
  }
  for (const name of ["sealReply", "postReply"]) {
    assert.equal(typeof open[name], "function", `open ${name}`);
  }
  assert.equal(seal.parsePhrase, carrier.parsePhrase);
  assert.equal(open.postReply, carrier.postReply);
  const root = await import("@starside-io/nightside");
  for (const name of ["checkReceipt", "postReply", "sealReply", "parsePhrase", "setReplyWasm"]) {
    assert.equal(typeof root[name], "function", `root ${name}`);
  }
  // The phrase class is a type only: phrases come from seal and parsePhrase.
  assert.equal("ReceiptPhrase" in seal, false);
  assert.equal("ReceiptPhrase" in carrier, false);
});
