// SPDX-License-Identifier: Apache-2.0 OR MIT
// The platform table and binary lookup of dist/launcher.js, without spawning.

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { test } from "node:test";
import { findBinary, findPlatform, PLATFORMS } from "../dist/index.js";

const ROOT = join(import.meta.dirname, "../../..");

const TABLE = [
  [
    "darwin",
    "arm64",
    "@starside-io/nightside-cli-darwin-arm64",
    "aarch64-apple-darwin",
    "nightside",
  ],
  ["darwin", "x64", "@starside-io/nightside-cli-darwin-x64", "x86_64-apple-darwin", "nightside"],
  [
    "linux",
    "arm64",
    "@starside-io/nightside-cli-linux-arm64",
    "aarch64-unknown-linux-musl",
    "nightside",
  ],
  [
    "linux",
    "x64",
    "@starside-io/nightside-cli-linux-x64",
    "x86_64-unknown-linux-musl",
    "nightside",
  ],
  [
    "win32",
    "arm64",
    "@starside-io/nightside-cli-win32-arm64",
    "aarch64-pc-windows-msvc",
    "nightside.exe",
  ],
  [
    "win32",
    "x64",
    "@starside-io/nightside-cli-win32-x64",
    "x86_64-pc-windows-msvc",
    "nightside.exe",
  ],
];

test("each supported platform maps to its package, target and binary", () => {
  assert.equal(PLATFORMS.length, TABLE.length);
  for (const [os, cpu, packageName, target, binary] of TABLE) {
    assert.deepEqual({ ...findPlatform(os, cpu) }, { os, cpu, target, packageName, binary });
  }
});

test("the table builds exactly the targets in dist-workspace.toml", () => {
  const config = readFileSync(join(ROOT, "dist-workspace.toml"), "utf8");
  const block = config.match(/^targets = \[([^\]]*)\]/m);
  assert.ok(block, "dist-workspace.toml has a targets list");
  const targets = [...block[1].matchAll(/"([^"]+)"/g)].map((m) => m[1]).sort();
  assert.deepEqual(PLATFORMS.map((p) => p.target).sort(), targets);
});

test("the binary is bin/<name> inside the resolved platform package", () => {
  const seen = [];
  const resolve = (specifier) => {
    seen.push(specifier);
    return join("/app/node_modules/@starside-io/nightside-cli-linux-x64", "package.json");
  };
  const found = findBinary("linux", "x64", resolve);
  assert.deepEqual(seen, ["@starside-io/nightside-cli-linux-x64/package.json"]);
  assert.equal(found.ok, true);
  assert.equal(
    found.path,
    join("/app/node_modules/@starside-io/nightside-cli-linux-x64", "bin", "nightside"),
  );

  const windows = findBinary("win32", "arm64", () =>
    join("C:/app/node_modules/@starside-io/nightside-cli-win32-arm64", "package.json"),
  );
  assert.equal(
    windows.path,
    join("C:/app/node_modules/@starside-io/nightside-cli-win32-arm64", "bin", "nightside.exe"),
  );
});

for (const [os, cpu] of [
  ["aix", "ppc64"],
  ["freebsd", "x64"],
  ["linux", "ia32"],
  ["linux", "riscv64"],
  ["win32", "ia32"],
  ["darwin", "ppc"],
]) {
  test(`${os}-${cpu} is unsupported, with one error naming every supported platform`, () => {
    const found = findBinary(os, cpu, () => {
      throw new Error("must not resolve");
    });
    assert.equal(found.ok, false);
    assert.doesNotMatch(found.message, /\n/);
    assert.match(found.message, new RegExp(`no prebuilt binary for ${os}-${cpu}\\.`));
    for (const [supportedOs, supportedCpu] of TABLE) {
      assert.ok(found.message.includes(`${supportedOs}-${supportedCpu}`));
    }
    assert.match(found.message, /cargo install nightside-cli/);
  });
}

test("a supported platform whose package is missing names that package", () => {
  const found = findBinary("darwin", "x64", () => {
    throw Object.assign(new Error("Cannot find module"), { code: "MODULE_NOT_FOUND" });
  });
  assert.equal(found.ok, false);
  assert.doesNotMatch(found.message, /\n/);
  assert.match(found.message, /@starside-io\/nightside-cli-darwin-x64/);
  assert.match(found.message, /--omit=optional/);
});
