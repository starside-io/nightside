// SPDX-License-Identifier: Apache-2.0 OR MIT
// The wrapper end to end: a platform package built by
// packaging/npm/build-platform-packages.mjs from the locally built
// target/release/nightside, packed with the wrapper, installed offline with
// --ignore-scripts into a directory under target/, then run through the
// `nightside` command npm linked. npm uses a cache and config inside that
// directory, never the user's.

import assert from "node:assert/strict";
import { execFileSync, spawn, spawnSync } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { after, before, test } from "node:test";
import {
  buildPlatformPackage,
  buildWrapperPackage,
} from "../../../packaging/npm/build-platform-packages.mjs";
import { findPlatform } from "../dist/index.js";

const ROOT = join(import.meta.dirname, "../../..");
const WINDOWS = process.platform === "win32";
const host = findPlatform(process.platform, process.arch);
const binary = join(ROOT, "target/release", WINDOWS ? "nightside.exe" : "nightside");
/**
 * The version the binary is built at and the packages are published at.
 * Not this package's own package.json: the repository copy stays at 0.0.0
 * (asserted below). It is the version of the libraries, which the release
 * checks against the tag and package.test.js of each library ties together,
 * so a version bump edits no test.
 */
const { version: VERSION } = JSON.parse(
  readFileSync(join(ROOT, "packages/js/package.json"), "utf8"),
);

let base;
let app;
let env;

function npm(args, cwd) {
  return execFileSync(WINDOWS ? "npm.cmd" : "npm", args, {
    cwd,
    env,
    encoding: "utf8",
    shell: WINDOWS,
  });
}

function pack(dir) {
  const [info] = JSON.parse(
    npm(["pack", "--json", "--pack-destination", join(base, "tarballs")], dir),
  );
  return join(base, "tarballs", info.filename);
}

function nightside(args, extraNode = [], dir = app) {
  const bin = join(dir, "node_modules/@starside-io/nightside-cli/dist/bin.js");
  return spawnSync(process.execPath, [...extraNode, bin, ...args], { encoding: "utf8" });
}

before(
  () => {
    if (host === undefined) {
      return;
    }
    if (!existsSync(binary)) {
      execFileSync("cargo", ["build", "--release", "-p", "nightside-cli"], {
        cwd: ROOT,
        stdio: "inherit",
      });
    }
    mkdirSync(join(ROOT, "target"), { recursive: true });
    base = mkdtempSync(join(ROOT, "target", "npm-e2e-"));
    app = join(base, "app");
    mkdirSync(join(base, "tarballs"));
    mkdirSync(app);
    writeFileSync(join(base, "npmrc"), "");
    // pnpm passes its own npm_config_* settings down; npm gets only ours.
    env = Object.fromEntries(
      Object.entries(process.env).filter(([key]) => !key.toLowerCase().startsWith("npm_config_")),
    );
    env = {
      ...env,
      npm_config_cache: join(base, "cache"),
      npm_config_userconfig: join(base, "npmrc"),
      npm_config_update_notifier: "false",
      npm_config_audit: "false",
      npm_config_fund: "false",
    };
  },
  { timeout: 900_000 },
);

after(() => {
  if (base !== undefined) {
    rmSync(base, { recursive: true, force: true });
  }
});

test("install offline with --ignore-scripts, then run the binary through the wrapper", {
  skip: host === undefined && `no binary ships for ${process.platform}-${process.arch}`,
  timeout: 120_000,
}, async () => {
  const outDir = join(base, "packages");
  const platformDir = await buildPlatformPackage({
    platform: host,
    binary,
    version: VERSION,
    outDir,
  });
  const wrapperDir = await buildWrapperPackage({ version: VERSION, platforms: [host], outDir });

  const platformManifest = JSON.parse(readFileSync(join(platformDir, "package.json"), "utf8"));
  assert.deepEqual(platformManifest.os, [host.os]);
  assert.deepEqual(platformManifest.cpu, [host.cpu]);
  assert.equal(platformManifest.scripts, undefined);
  assert.equal(platformManifest.bin, undefined);
  assert.deepEqual(platformManifest.publishConfig, { access: "public", provenance: true });

  const wrapperManifest = JSON.parse(readFileSync(join(wrapperDir, "package.json"), "utf8"));
  assert.equal(wrapperManifest.private, undefined);
  assert.equal(wrapperManifest.scripts, undefined);
  assert.equal(wrapperManifest.dependencies, undefined);
  assert.deepEqual(wrapperManifest.optionalDependencies, { [host.packageName]: VERSION });
  assert.deepEqual(wrapperManifest.bin, { nightside: "dist/bin.js" });

  // The repository copy stays private and unversioned.
  const repoManifest = JSON.parse(readFileSync(join(ROOT, "packages/cli/package.json"), "utf8"));
  assert.equal(repoManifest.private, true);
  assert.equal(repoManifest.version, "0.0.0");
  assert.equal(repoManifest.optionalDependencies, undefined);

  writeFileSync(
    join(app, "package.json"),
    `${JSON.stringify({ name: "npm-e2e", version: "0.0.0", private: true })}\n`,
  );
  npm(["install", "--offline", "--ignore-scripts", pack(platformDir), pack(wrapperDir)], app);

  // Through the linked command, as a user runs it.
  const linked = join(app, "node_modules/.bin", WINDOWS ? "nightside.cmd" : "nightside");
  const version = spawnSync(linked, ["--version"], { encoding: "utf8", shell: WINDOWS });
  assert.equal(version.status, 0, version.stderr);
  assert.equal(version.stdout, `nightside ${VERSION}\n`);
  assert.deepEqual(
    version.stdout,
    execFileSync(binary, ["--version"], { encoding: "utf8" }),
    "the wrapper prints exactly what the binary prints",
  );

  // A failing command keeps its exit status and its stderr.
  const bad = nightside(["--no-such-flag"]);
  const direct = spawnSync(binary, ["--no-such-flag"], { encoding: "utf8" });
  assert.notEqual(direct.status, 0);
  assert.equal(bad.status, direct.status);
  assert.equal(bad.stderr, direct.stderr);
  assert.equal(bad.stdout, direct.stdout);

  // On a platform with no binary: one clear line, exit status 1.
  const preload = `data:text/javascript,Object.defineProperty(process,"platform",{value:"aix"})`;
  const unsupported = nightside(["--version"], ["--import", preload]);
  assert.equal(unsupported.status, 1);
  assert.equal(unsupported.stdout, "");
  assert.match(unsupported.stderr, /^nightside: no prebuilt binary for aix-/);
  assert.match(unsupported.stderr, /Supported platforms: darwin-arm64, darwin-x64/);
  assert.equal(unsupported.stderr.trimEnd().split("\n").length, 1);
});

test("signals reach the binary, and its exit status or signal comes back", {
  skip: (host === undefined || WINDOWS) && "needs a POSIX platform with a binary",
  timeout: 120_000,
}, async () => {
  // A stand-in binary: exits 42 on SIGTERM, or kills itself with SIGKILL
  // when asked to.
  const script = join(base, "stand-in.sh");
  writeFileSync(
    script,
    '#!/bin/sh\nif [ "$1" = die ]; then kill -KILL $$; fi\n' +
      "trap 'exit 42' TERM\necho ready\nwhile :; do sleep 1; done\n",
  );
  const outDir = join(base, "signal-packages");
  const signalApp = join(base, "signal-app");
  mkdirSync(signalApp);
  writeFileSync(
    join(signalApp, "package.json"),
    `${JSON.stringify({ name: "npm-e2e-signals", version: "0.0.0", private: true })}\n`,
  );
  const platformDir = await buildPlatformPackage({
    platform: host,
    binary: script,
    version: VERSION,
    outDir,
  });
  const wrapperDir = await buildWrapperPackage({ version: VERSION, platforms: [host], outDir });
  npm(["install", "--offline", "--ignore-scripts", pack(platformDir), pack(wrapperDir)], signalApp);

  const bin = join(signalApp, "node_modules/@starside-io/nightside-cli/dist/bin.js");
  const child = spawn(process.execPath, [bin, "wait"], { stdio: ["ignore", "pipe", "inherit"] });
  await new Promise((resolve) => child.stdout.once("data", resolve));
  child.kill("SIGTERM");
  const [code, signal] = await new Promise((resolve) =>
    child.on("exit", (...result) => resolve(result)),
  );
  assert.deepEqual([code, signal], [42, null]);

  const killed = nightside(["die"], [], signalApp);
  assert.equal(killed.status, null);
  assert.equal(killed.signal, "SIGKILL");
});
