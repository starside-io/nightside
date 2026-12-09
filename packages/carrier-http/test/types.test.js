// SPDX-License-Identifier: Apache-2.0 OR MIT
// The published declarations type-check for a strict consumer that does
// not skip library checks: a throwaway project imports every entry point
// with types in package.json "exports" (resolved to dist through a link to
// this package) and the workspace's own tsc checks it. Run after the build.

import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";

const pkgDir = fileURLToPath(new URL("../", import.meta.url));
const tsc = fileURLToPath(new URL("../../../node_modules/typescript/bin/tsc", import.meta.url));
const pkg = JSON.parse(readFileSync(join(pkgDir, "package.json"), "utf8"));
const entries = Object.entries(pkg.exports)
  .filter(([, target]) => typeof target === "object" && target.types !== undefined)
  .map(([path]) => `${pkg.name}${path.slice(1)}`);

test(`${pkg.name}: every typed entry point checks with strict and skipLibCheck false`, () => {
  assert.ok(entries.length > 0);
  const dir = mkdtempSync(join(tmpdir(), "nightside-types-"));
  try {
    const scope = join(dir, "node_modules", pkg.name.split("/")[0]);
    mkdirSync(scope, { recursive: true });
    symlinkSync(pkgDir, join(dir, "node_modules", pkg.name), "dir");
    const imports = entries.map((e, i) => `import * as e${i} from "${e}";`).join("\n");
    const all = entries.map((_, i) => `e${i}`).join(", ");
    // SendOptions takes the user's `to` (spec/carriers/onion.md, O4) as a string or a URL.
    const sendOptions = [
      'import type { SendOptions } from "@starside-io/nightside-carrier-http";',
      'export const onion: SendOptions = { to: "http://exampleabcxyz.onion/v1" };',
      'export const both: SendOptions = { to: new URL("https://drop.example.com"), address: "x" };',
    ].join("\n");
    writeFileSync(
      join(dir, "check.ts"),
      `${imports}\n${sendOptions}\nexport const all = [${all}];\n`,
    );
    const compilerOptions = {
      strict: true,
      skipLibCheck: false,
      module: "nodenext",
      moduleResolution: "nodenext",
      target: "es2022",
      lib: ["es2022", "dom"],
      types: [],
      noEmit: true,
    };
    writeFileSync(
      join(dir, "tsconfig.json"),
      JSON.stringify({ compilerOptions, files: ["check.ts"] }),
    );
    const result = spawnSync(process.execPath, [tsc, "-p", dir], { encoding: "utf8" });
    assert.equal(
      result.status,
      0,
      `tsc failed for ${entries.join(", ")}:\n${result.stdout}${result.stderr}`,
    );
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
