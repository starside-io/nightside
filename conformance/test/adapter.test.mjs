// SPDX-License-Identifier: Apache-2.0 OR MIT
// The suite runs with an adapter loaded by path (--adapter), and a not
// applicable case stands only with a declared reason.
//
//   node --test conformance/test/
//
// Each run is `run.mjs --adapter PATH --only NAME`: only the loaded
// adapter's cases, with owner keys from the built Rust binding. It needs
// target/debug/nightside, target/debug/nightside-drop and the built
// packages (conformance/README.md, "Running it"); without them each test is
// skipped, and with NIGHTSIDE_REQUIRE_BINARIES=1 it fails instead.

import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
const root = resolve(here, "../..");
const runner = join(root, "conformance/run.mjs");
const example = join(root, "conformance/examples/adapter.mjs");
const needed = [
  join(root, "target/debug/nightside"),
  join(root, "target/debug/nightside-drop"),
  join(root, "packages/js/dist/index.js"),
];
const missing = needed.filter((p) => !existsSync(p));
const requireBinaries = process.env.NIGHTSIDE_REQUIRE_BINARIES === "1";

/** Skips, or fails with NIGHTSIDE_REQUIRE_BINARIES=1, when a build is missing. */
function built(t) {
  if (missing.length === 0) {
    return true;
  }
  const why = `needs ${missing.join(", ")} (cargo build -p nightside-cli -p nightside-drop; pnpm build)`;
  assert.ok(!requireBinaries, `NIGHTSIDE_REQUIRE_BINARIES=1 and the suite ${why}`);
  t.skip(`${why} (with NIGHTSIDE_REQUIRE_BINARIES=1 this is a failure)`);
  return false;
}

const run = (...args) =>
  spawnSync(process.execPath, [runner, ...args], {
    cwd: root,
    encoding: "utf8",
    timeout: 120_000,
  });

/** A copy of the example adapter, changed by `edit`, in a folder outside the repository. */
function outsideAdapter(t, edit) {
  const dir = mkdtempSync(join(tmpdir(), "nightside-conformance-adapter-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const path = join(dir, "adapter.mjs");
  writeFileSync(path, edit(readFileSync(example, "utf8")));
  return path;
}

test("the example adapter, loaded with --adapter, passes with every n/a reasoned", (t) => {
  if (!built(t)) {
    return;
  }
  const out = run("--adapter", example, "--only", "example");
  assert.equal(out.status, 0, out.stdout + out.stderr);
  assert.match(out.stdout, /adapters loaded with --adapter: .*examples\/adapter\.mjs/);
  assert.match(out.stdout, /^ {2}example \| passed \d+, n\/a \d+ +\| n\/a \d+ +\| passed 10 /m);
  assert.match(out.stdout, /example: \d+ cases in \d+ checks/);
  assert.match(out.stdout, /\[adapter example, `startDrop`\]/);
  assert.match(out.stdout, /\[suite, glue-by-name\]/);
  assert.doesNotMatch(out.stdout, /FAIL/);
});

test("an adapter kept outside the repository is loaded from its path", (t) => {
  if (!built(t)) {
    return;
  }
  const path = outsideAdapter(t, (s) => s.replace('name: "example"', 'name: "outside"'));
  const out = run("--adapter", path, "--only", "outside");
  assert.equal(out.status, 0, out.stdout + out.stderr);
  assert.match(out.stdout, /^Nightside conformance: outside$/m);
});

test("a member left out declares no reason, and the run fails", (t) => {
  if (!built(t)) {
    return;
  }
  const path = outsideAdapter(t, (s) =>
    s.replace('name: "example"', 'name: "silent"').replace(/\n {4}discovery: MINIMAL,\n/, "\n"),
  );
  const out = run("--adapter", path, "--only", "silent");
  assert.equal(out.status, 1, out.stdout + out.stderr);
  assert.match(
    out.stdout,
    /FAIL {2}silent +discovery vectors: not applicable, and that is not allowed: the silent adapter declares no reason: `discovery` is missing/,
  );
});

test("a member the adapter says it supports cannot be not applicable", (t) => {
  if (!built(t)) {
    return;
  }
  const path = outsideAdapter(t, (s) =>
    s
      .replace('name: "example"', 'name: "claims"')
      .replace('supports: ["readDescriptor", "open", "seal", "armor"]', 'supports: ["readDescriptor", "open", "seal", "armor", "receipts"]'),
  );
  const out = run("--adapter", path, "--only", "claims");
  assert.equal(out.status, 1, out.stdout + out.stderr);
  assert.match(out.stdout, /FAIL {2}claims +receipt vectors: .*declares it supports `receipts`/);
});

test("two adapters with one name are refused", (t) => {
  if (!built(t)) {
    return;
  }
  const out = run("--adapter", example, "--adapter", example, "--only", "example");
  assert.equal(out.status, 1);
  assert.match(out.stderr, /another adapter is already named example/);
});
