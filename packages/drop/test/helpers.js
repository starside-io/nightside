// SPDX-License-Identifier: Apache-2.0 OR MIT
// Paths, vectors and keys shared by the tests. Test code only.

import assert from "node:assert/strict";
import { existsSync, readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";

export const root = fileURLToPath(new URL("../../../", import.meta.url));
export const vectors = `${root}test-vectors/v1`;
export const serveJs = fileURLToPath(new URL("../dist/serve.js", import.meta.url));

/** The clock of the HTTP vectors (crates/nightside-carriers/tests/support/http.rs, NOW). */
export const NOW = 1_796_637_642;
export const HOUR = 3_600;
export const ORIGIN = "https://drop.example.com";
export const ADDR = `${ORIGIN}/v1`;
export const ONION = "http://exampleabcxyz.onion/v1";

export function hex(text) {
  return new Uint8Array(Buffer.from(text, "hex"));
}

export function toHex(bytes) {
  return Buffer.from(bytes).toString("hex");
}

export function read(path) {
  return new Uint8Array(readFileSync(`${vectors}/${path}`));
}

export function readJson(path) {
  return JSON.parse(readFileSync(`${vectors}/${path}`, "utf8"));
}

/** The owner key of signed/minimal.cbor, which also signs every http/descriptors file. */
export function ownerKey() {
  const sidecar = readJson("signed/minimal.json");
  return {
    ed25519Seed: hex(sidecar.owner_ed25519_seed),
    mlDsa87Seed: hex(sidecar.owner_ml_dsa_87_seed),
  };
}

/** The recipient keys of signed/minimal.cbor (packages/js/test/fixtures). */
export function minimalKeys() {
  const fixture = JSON.parse(
    readFileSync(`${root}packages/js/test/fixtures/signed-recipients.json`, "utf8"),
  );
  return fixture.keys
    .filter((k) => k.descriptor === "minimal")
    .map((k) => ({ kid: hex(k.kid), suite: k.suite, privateKey: hex(k.private_key) }));
}

/** The recipient keys of http/descriptors/drop.cbor (packages/js/test/fixtures). */
export function dropKeys() {
  const fixture = JSON.parse(
    readFileSync(`${root}packages/js/test/fixtures/http-drop-recipients.json`, "utf8"),
  );
  return fixture.keys.map((k) => ({
    kid: hex(k.kid),
    suite: k.suite,
    privateKey: hex(k.private_key),
  }));
}

/**
 * A fetch that hands every request for `origin` to `drop.fetch`, with no
 * socket, and refuses any other host. `seen` collects each Request.
 */
export function routeTo(drop, origin = ORIGIN, seen = []) {
  return async (url, init) => {
    const text = String(url);
    if (!text.startsWith(`${origin}/`)) {
      throw new TypeError(`unexpected host in ${text}`);
    }
    const request = new Request(text, init);
    seen.push(request.clone());
    return drop.fetch(request);
  };
}

/** H15: every response carries these, and never a cookie or a server version. */
export function checkFixedHeaders(assert, response) {
  const h = response.headers;
  assert.match(h.get("date") ?? "", / GMT$/);
  assert.equal(h.get("access-control-allow-origin"), "*");
  assert.equal(h.get("access-control-expose-headers"), "Date, Retry-After");
  assert.equal(h.get("x-content-type-options"), "nosniff");
  assert.ok(h.get("cache-control") !== null);
  assert.equal(h.get("set-cookie"), null);
  assert.equal(h.get("server"), null);
  assert.equal(h.get("access-control-allow-credentials"), null);
}

export const nightsideDrop = `${root}target/debug/nightside-drop`;
export const nightsideDropPresent = existsSync(nightsideDrop);

/**
 * Set in CI: a test that needs a native binary fails without it instead of
 * skipping, so that a run cannot pass having run less.
 */
export const requireBinaries = process.env.NIGHTSIDE_REQUIRE_BINARIES === "1";

/**
 * The `skip` option of a test that needs a binary: false when `present`, or
 * when NIGHTSIDE_REQUIRE_BINARIES=1 (the test then fails in assertBuilt);
 * otherwise `reason`, which the run prints.
 */
export function skipUnlessBuilt(present, reason) {
  return present || requireBinaries
    ? false
    : `${reason} (with NIGHTSIDE_REQUIRE_BINARIES=1 this is a failure)`;
}

/** First thing in a test gated by skipUnlessBuilt: fails when what it needs is missing. */
export function assertBuilt(present, reason) {
  assert.ok(present, `NIGHTSIDE_REQUIRE_BINARIES=1 and ${reason}`);
}

/** A binary there that does not start as the test needs: skipped with `reason`, or failed in CI. */
export function skipOrFail(t, reason) {
  assert.ok(!requireBinaries, `NIGHTSIDE_REQUIRE_BINARIES=1 and ${reason}`);
  t.skip(`${reason} (with NIGHTSIDE_REQUIRE_BINARIES=1 this is a failure)`);
}
