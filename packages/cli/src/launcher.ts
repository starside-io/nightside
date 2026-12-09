// SPDX-License-Identifier: Apache-2.0 OR MIT
// Finds the platform package npm installed next to @starside-io/nightside-cli and runs
// its binary with the same arguments, stdio and exit status. Nothing runs at
// install time: this works with --ignore-scripts.

import { spawn } from "node:child_process";
import { createRequire } from "node:module";
import { dirname, join } from "node:path";
import process from "node:process";
import {
  findPlatform,
  missingPackageMessage,
  type Platform,
  unsupportedPlatformMessage,
} from "./platforms.js";

/** Resolves a module specifier to a file path, like `require.resolve`. */
export type Resolve = (specifier: string) => string;

/** Where the binary is, or the one-line error to print instead. */
export type BinaryLookup =
  | { readonly ok: true; readonly path: string; readonly platform: Platform }
  | { readonly ok: false; readonly message: string };

const require = createRequire(import.meta.url);

/** Finds the binary for `os` and `cpu` through `resolve`. */
export function findBinary(
  os: string = process.platform,
  cpu: string = process.arch,
  resolve: Resolve = require.resolve,
): BinaryLookup {
  const entry = findPlatform(os, cpu);
  if (entry === undefined) {
    return { ok: false, message: unsupportedPlatformMessage(os, cpu) };
  }
  let manifest: string;
  try {
    manifest = resolve(`${entry.packageName}/package.json`);
  } catch {
    return { ok: false, message: missingPackageMessage(entry) };
  }
  return { ok: true, path: join(dirname(manifest), "bin", entry.binary), platform: entry };
}

// Signals a terminal or a supervisor may send to the wrapper. Each is passed
// on to the binary, which decides how to stop.
const FORWARDED: readonly string[] =
  process.platform === "win32" ? ["SIGINT", "SIGTERM"] : ["SIGINT", "SIGTERM", "SIGHUP", "SIGQUIT"];

/** Runs the binary with `args` and ends this process the way the binary ended. */
export function run(args: readonly string[] = process.argv.slice(2)): void {
  const found = findBinary();
  if (!found.ok) {
    process.stderr.write(`${found.message}\n`);
    process.exit(1);
  }

  const child = spawn(found.path, args, { stdio: "inherit" });
  const forward = (signal: string): void => {
    child.kill(signal);
  };
  for (const signal of FORWARDED) {
    process.on(signal, forward);
  }

  child.on("error", (error) => {
    process.stderr.write(`nightside: could not run ${found.path}: ${error.message}\n`);
    process.exit(1);
  });

  child.on("exit", (code, signal) => {
    for (const s of FORWARDED) {
      process.off(s, forward);
    }
    if (signal !== null) {
      // End with the same signal, so the caller sees what the binary saw.
      process.kill(process.pid, signal);
      return;
    }
    process.exit(code ?? 1);
  });
}
