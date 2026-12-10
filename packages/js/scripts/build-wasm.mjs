// SPDX-License-Identifier: Apache-2.0 OR MIT
// Builds WebAssembly modules of crates/nightside-wasm into <out>/<build>/:
// cargo build (release profile, wasm32), wasm-bindgen (target web), then
// wasm-opt -Oz. No dependencies beyond Node itself and the three tools.
//
//   node scripts/build-wasm.mjs [--out DIR] [BUILD...]
//
// BUILD is one of the builds below; the default is sender, owner, reply and
// discovery into packages/js/dist/wasm. @starside-io/nightside-drop runs it
// with `--out dist/wasm drop`. Builds share one cargo output file, so two runs
// must not overlap: the root `pnpm build` builds one package at a time.
//
// wasm-bindgen runs with --no-typescript: the glue's declarations are kept
// by hand in <package>/src/wasm/<build>/nightside_wasm.d.ts, where <package>
// is the folder that holds the out folder's dist/ (tsc does not copy a .d.ts
// from src). Each is copied next to the glue, so the published declaration
// files that import the glue resolve.
//
// Tools:
//   cargo         rustup, which installs the toolchain rust-toolchain.toml pins
//   wasm-bindgen  target/tools/bin/wasm-bindgen, at the exact version pinned in
//                 the root Cargo.toml (see the error message for the command)
//   wasm-opt      the binaryen root devDependency (pnpm install)

import { spawnSync } from "node:child_process";
import {
  copyFileSync,
  existsSync,
  mkdirSync,
  readdirSync,
  readFileSync,
  rmSync,
  statSync,
} from "node:fs";
import { homedir } from "node:os";
import { dirname, join, relative, resolve, sep } from "node:path";
import { fileURLToPath } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
const pkg = dirname(here);
const root = join(pkg, "..", "..");
// Each build and the features of nightside-wasm it enables. The sender
// build carries the receipt wordlist (`words`); the reply build (verifying
// and opening a reply) and the discovery build are separate modules,
// loaded only by the calls that need them (packages/js/README.md, size/README.md).
const FEATURES_OF = {
  sender: "sender,words",
  owner: "owner",
  reply: "reply-open",
  discovery: "discovery",
  drop: "drop",
};
const KNOWN = Object.keys(FEATURES_OF);
const NAME = "nightside_wasm";
// The WebAssembly features rustc 1.94 enables by default for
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
// wasm-opt passes after -Oz: --converge repeats -Oz until the module stops
// shrinking. The producers and target_features custom sections are not
// read by any engine, so they are dropped.
const OPT = ["-Oz", "--converge", "--strip-producers", "--strip-target-features"];

// Panic messages embed the source path of the code that panics. These
// stable rustc flags rewrite the machine-specific prefixes (this checkout
// and the cargo registry) to relative paths, so the module does not carry
// local directory names and does not change with them. They change no
// code. The toolchain's own std paths are already /rustc/<commit>/...
const cargoHome = process.env.CARGO_HOME ?? join(homedir(), ".cargo");
const remaps = [[root, ""]];
for (const sub of ["registry/src", "git/checkouts"]) {
  const dir = join(cargoHome, sub);
  if (existsSync(dir)) {
    for (const entry of readdirSync(dir).sort()) {
      remaps.push([join(dir, entry), ""]);
    }
  }
}
// Longest prefix first, each with a trailing separator so the rewritten
// path is relative. CARGO_ENCODED_RUSTFLAGS keeps paths with spaces whole.
const rustflags = remaps
  .map(([from, to]) => [`${resolve(from)}${sep}`, to])
  .sort((a, b) => b[0].length - a[0].length)
  .map(([from, to]) => `--remap-path-prefix=${from}=${to}`);
const cargoEnv = { ...process.env, CARGO_ENCODED_RUSTFLAGS: rustflags.join("\x1f") };
delete cargoEnv.RUSTFLAGS;

function fail(message) {
  console.error(`build-wasm: ${message}`);
  process.exit(1);
}

function run(command, args, what, env = process.env) {
  const result = spawnSync(command, args, { cwd: root, stdio: "inherit", env });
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

const args = process.argv.slice(2);
let outDir = join(pkg, "dist", "wasm");
const BUILDS = [];
for (let i = 0; i < args.length; i++) {
  if (args[i] === "--out") {
    const dir = args[++i];
    if (dir === undefined) {
      fail("--out needs a directory");
    }
    outDir = resolve(process.cwd(), dir);
  } else if (KNOWN.includes(args[i])) {
    BUILDS.push(args[i]);
  } else {
    fail(`unknown argument ${args[i]} (builds: ${KNOWN.join(", ")})`);
  }
}
if (BUILDS.length === 0) {
  BUILDS.push("sender", "owner", "reply", "discovery");
}
// <package>/dist/wasm -> <package>/src/wasm
const typesDir = join(dirname(dirname(outDir)), "src", "wasm");
for (const build of BUILDS) {
  const types = join(typesDir, build, `${NAME}.d.ts`);
  if (!existsSync(types)) {
    fail(`no declarations for the ${build} glue at ${relative(root, types)}`);
  }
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
      FEATURES_OF[build],
    ],
    `cargo build (${build})`,
    cargoEnv,
  );
  const out = join(outDir, build);
  rmSync(out, { recursive: true, force: true });
  mkdirSync(out, { recursive: true });
  run(
    bindgen,
    ["--target", "web", "--no-typescript", "--out-name", NAME, "--out-dir", out, built],
    `wasm-bindgen (${build})`,
  );
  copyFileSync(join(typesDir, build, `${NAME}.d.ts`), join(out, `${NAME}.d.ts`));
  const wasm = join(out, `${NAME}_bg.wasm`);
  const before = statSync(wasm).size;
  run(process.execPath, [wasmOpt, ...OPT, ...FEATURES, wasm, "-o", wasm], `wasm-opt (${build})`);
  const after = statSync(wasm).size;
  console.log(
    `build-wasm: ${relative(root, wasm)}: ${before} bytes after wasm-bindgen, ${after} after wasm-opt ${OPT.join(" ")}`,
  );
}
