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

test("the packed package carries NOTICE, with the wordlist's attribution", async () => {
  // The sender module compiles in the EFF large wordlist (CC BY 4.0): the
  // notice of nightside-core goes with it. `npm pack --dry-run` lists what
  // the tarball would hold and writes nothing.
  const { execFileSync } = await import("node:child_process");
  const { readFileSync } = await import("node:fs");
  const dir = new URL("../", import.meta.url);
  const out = execFileSync("npm", ["pack", "--dry-run", "--json", "--ignore-scripts"], {
    cwd: dir,
    encoding: "utf8",
    stdio: ["ignore", "pipe", "ignore"],
  });
  const files = JSON.parse(out)[0].files.map((f) => f.path);
  assert.ok(files.includes("NOTICE"), files.join(", "));
  assert.ok(files.includes("dist/wasm/sender/nightside_wasm_bg.wasm"));
  const notice = readFileSync(new URL("NOTICE", dir), "utf8");
  const core = readFileSync(new URL("../../crates/nightside-core/NOTICE", dir), "utf8");
  const attribution = core.slice(
    core.indexOf("  The EFF large wordlist"),
    core.indexOf("  The list is compiled in only"),
  );
  assert.ok(attribution.length > 0);
  assert.ok(notice.includes(attribution.trimEnd()), "the core crate's attribution, as is");
});
