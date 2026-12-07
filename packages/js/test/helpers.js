// SPDX-License-Identifier: Apache-2.0 OR MIT
// Paths and small helpers shared by the tests. Test code only: the package
// itself has no hex, no hashing and no file access of its own.

import { createHash } from "node:crypto";
import { existsSync, readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";

export const root = fileURLToPath(new URL("../../../", import.meta.url));
export const vectors = `${root}test-vectors/v1`;
export const cli = `${root}target/debug/nightside`;
export const cliPresent = existsSync(cli);

export function hex(text) {
  return new Uint8Array(Buffer.from(text, "hex"));
}

export function toHex(bytes) {
  return Buffer.from(bytes).toString("hex");
}

export function sha256(bytes) {
  return createHash("sha256").update(bytes).digest("hex");
}

export function readJson(path) {
  return JSON.parse(readFileSync(path, "utf8"));
}

export function read(path) {
  return new Uint8Array(readFileSync(path));
}

/** Byte i is i mod 251: the rule of the large sealed vector parts. */
export function ruleBytes(size) {
  const out = new Uint8Array(size);
  for (let i = 0; i < size; i++) {
    out[i] = i % 251;
  }
  return out;
}

/**
 * The recipient keys of a signed vector descriptor, from
 * test/fixtures/signed-recipients.json (derived as the signed sidecars
 * document, and checked by crates/nightside-wasm).
 */
export function signedKeys(descriptor, suite) {
  const fixture = readJson(new URL("./fixtures/signed-recipients.json", import.meta.url));
  return fixture.keys
    .filter((k) => k.descriptor === descriptor && (suite === undefined || k.suite === suite))
    .map((k) => ({ kid: hex(k.kid), suite: k.suite, privateKey: hex(k.private_key) }));
}
