// SPDX-License-Identifier: Apache-2.0 OR MIT
// Builds the sender and owner WebAssembly modules into dist/wasm/<build>/:
// cargo build (release profile, wasm32), wasm-bindgen (target web), then
// wasm-opt -Oz. No dependencies beyond Node itself and the three tools.
//
// Tools:
//   cargo         rustup, which installs the toolchain rust-toolchain.toml pins
//   wasm-bindgen  target/tools/bin/wasm-bindgen, at the exact version pinned in
//                 the root Cargo.toml (see the error message for the command)
//   wasm-opt      the binaryen root devDependency (pnpm install)

import { spawnSync } from "node:child_process";
import { existsSync, mkdirSync, readFileSync, rmSync, statSync } from "node:fs";
import { dirname, join, relative } from "node:path";
import { fileURLToPath } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
const pkg = dirname(here);
const root = join(pkg, "..", "..");
const BUILDS = ["sender", "owner"];
const NAME = "nightside_wasm";
// The WebAssembly features rustc 1.89 enables by default for
// wasm32-unknown-unknown. The release profile strips the target_features
// section, so wasm-opt is told explicitly.
const FEATURES = [
  "--enable-bulk-memory",
  "--enable-multivalue",
  "--enable-mutable-globals",
  "--enable-nontrapping-float-to-int",
  "--enable-reference-types",
  "--enable-sign-ext",
];

function fail(message) {
  console.error(`build-wasm: ${message}`);
  process.exit(1);
}

function run(command, args, what) {
  const result = spawnSync(command, args, { cwd: root, stdio: "inherit" });
  if (result.error) {
    fail(`cannot run ${what}: ${result.error.message}`);
  }
  if (result.status !== 0) {
    fail(`${what} failed (exit code ${result.status})`);
  }
}

function version(command, args) {
  const result = spawnSync(command, args, { cwd: root, encoding: "utf8" });
  return result.status === 0 ? result.stdout.trim() : null;
}

// The wasm-bindgen version the crate is built against: the exact pin in the
// root Cargo.toml. The CLI must match it, or the glue is wrong.
const pin = readFileSync(join(root, "Cargo.toml"), "utf8").match(
  /^wasm-bindgen = \{ version = "=([0-9.]+)"/m,
);
if (!pin) {
  fail("no exact wasm-bindgen pin found in the root Cargo.toml");
}
const bindgenVersion = pin[1];
const installBindgen = `cargo install --locked --version ${bindgenVersion} --root target/tools wasm-bindgen-cli`;

if (version("cargo", ["--version"]) === null) {
  fail(
    "cargo not found. Install Rust with rustup (https://rustup.rs); rust-toolchain.toml selects the toolchain and the wasm32 target.",
  );
}

const bindgen = join(root, "target", "tools", "bin", "wasm-bindgen");
const found = existsSync(bindgen) ? version(bindgen, ["--version"]) : null;
if (found === null) {
  fail(
    `wasm-bindgen not found at target/tools/bin. From the repository root, run:\n  ${installBindgen}`,
  );
}
if (found !== `wasm-bindgen ${bindgenVersion}`) {
  fail(
    `${found} found, ${bindgenVersion} needed. From the repository root, run:\n  ${installBindgen}`,
  );
}

const wasmOpt = join(root, "node_modules", "binaryen", "bin", "wasm-opt");
if (!existsSync(wasmOpt)) {
  fail(
    "wasm-opt not found (the binaryen devDependency). From the repository root, run:\n  pnpm install",
  );
}

const built = join(root, "target", "wasm32-unknown-unknown", "release", `${NAME}.wasm`);
for (const build of BUILDS) {
  // Each build overwrites the same file, so wasm-bindgen reads it before
  // the next build starts.
  run(
    "cargo",
    [
      "build",
      "--locked",
      "--release",
      "-p",
      "nightside-wasm",
      "--target",
      "wasm32-unknown-unknown",
      "--features",
      build,
    ],
    `cargo build (${build})`,
  );
  const out = join(pkg, "dist", "wasm", build);
  rmSync(out, { recursive: true, force: true });
  mkdirSync(out, { recursive: true });
  run(
    bindgen,
    ["--target", "web", "--no-typescript", "--out-name", NAME, "--out-dir", out, built],
    `wasm-bindgen (${build})`,
  );
  const wasm = join(out, `${NAME}_bg.wasm`);
  const before = statSync(wasm).size;
  run(process.execPath, [wasmOpt, "-Oz", ...FEATURES, wasm, "-o", wasm], `wasm-opt (${build})`);
  const after = statSync(wasm).size;
  console.log(
    `build-wasm: ${relative(root, wasm)}: ${before} bytes after wasm-bindgen, ${after} after wasm-opt -Oz`,
  );
}
