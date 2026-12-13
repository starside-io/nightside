// SPDX-License-Identifier: Apache-2.0 OR MIT
// The package itself (spec/plugins.md P13, P17): build check 12.

import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import { VERSION } from "../dist/version.js";
import { root } from "./helpers.js";

const manifest = JSON.parse(readFileSync(new URL("../package.json", import.meta.url), "utf8"));
const IDS = ["@starside-io/nightside-mcp", "@starside-io/nightside-mcp/tools"];

test("check 12: no runtime dependency besides @starside-io/nightside; ESM only, no side effects, two entry points and a bin", () => {
  assert.deepEqual(manifest.dependencies, { "@starside-io/nightside": "workspace:*" });
  assert.equal(manifest.peerDependencies, undefined);
  assert.equal(manifest.optionalDependencies, undefined);
  assert.equal(manifest.private, undefined);
  assert.equal(manifest.type, "module");
  assert.equal(manifest.sideEffects, false);
  assert.deepEqual(Object.keys(manifest.exports), [".", "./tools"]);
  assert.deepEqual(manifest.bin, { "nightside-mcp": "dist/bin.js" });
  assert.equal(VERSION, manifest.version);
  const js = JSON.parse(readFileSync(new URL("../../js/package.json", import.meta.url), "utf8"));
  assert.equal(manifest.version, js.version, "the libraries share one version");
});

test("check 12: each entry point stays within its size budget", () => {
  const budgets = JSON.parse(readFileSync(`${root}size/budgets.json`, "utf8")).budgets;
  for (const id of IDS) {
    const budget = budgets.find((b) => b.id === id);
    assert.ok(budget !== undefined && Number.isInteger(budget.gzipBytes), `no budget for ${id}`);
  }
  const run = spawnSync(process.execPath, [`${root}size/measure.mjs`], { encoding: "utf8" });
  assert.equal(run.status, 0, run.stderr);
  for (const id of IDS) {
    assert.match(run.stdout, new RegExp(`^${id.replace("/", "\\/")}\\s+\\d+\\s+\\d+$`, "m"));
  }
});
