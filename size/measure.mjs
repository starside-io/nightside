// SPDX-License-Identifier: Apache-2.0 OR MIT
// Prints the raw and gzip size of each WebAssembly build and each
// @nightside/js entry point, and fails when a non-null budget in
// budgets.json is exceeded. Run `pnpm build` first. No dependencies.
//
// - A WebAssembly build is its module after wasm-opt -Oz.
// - A JS entry point is its dist file plus every module it imports,
//   statically or dynamically (the wasm-bindgen glue included, not the
//   .wasm). raw is the sum of the file sizes; gzip is the sum of each file
//   gzipped at level 9 on its own, as an unbundled page fetches them.

import { readFileSync } from "node:fs";
import { gzipSync } from "node:zlib";

const root = new URL("../", import.meta.url);
const dist = new URL("packages/js/dist/", root);
const { budgets } = JSON.parse(readFileSync(new URL("size/budgets.json", root), "utf8"));

function file(url) {
  try {
    return readFileSync(url);
  } catch {
    console.error(`size: ${url.pathname} is missing; run "pnpm build" first`);
    process.exit(1);
  }
}

function gzip(bytes) {
  return gzipSync(bytes, { level: 9 }).length;
}

/** The entry file and every relative module it imports, once each. */
function graph(entry) {
  const seen = new Map();
  const visit = (url) => {
    if (seen.has(url.href)) {
      return;
    }
    const bytes = file(url);
    seen.set(url.href, bytes);
    for (const m of bytes.toString("utf8").matchAll(/(?:from|import\()\s*["'](\.[^"']+)["']/g)) {
      visit(new URL(m[1], url));
    }
  };
  visit(entry);
  return [...seen.values()];
}

function measure({ id, kind }) {
  if (kind === "wasm") {
    const build = id.slice("nightside-wasm/".length);
    const bytes = file(new URL(`wasm/${build}/nightside_wasm_bg.wasm`, dist));
    return { raw: bytes.length, gzip: gzip(bytes) };
  }
  const entry = id === "@nightside/js" ? "index" : id.slice("@nightside/js/".length);
  const files = graph(new URL(`${entry}.js`, dist));
  return {
    raw: files.reduce((sum, b) => sum + b.length, 0),
    gzip: files.reduce((sum, b) => sum + gzip(b), 0),
  };
}

const row = (a, b, c) => console.log(`${a.padEnd(28)} ${String(b).padStart(10)} ${String(c).padStart(10)}`);
const over = [];
row("id", "raw", "gzip");
for (const budget of budgets) {
  const size = measure(budget);
  row(budget.id, size.raw, size.gzip);
  if (budget.gzipBytes !== null && size.gzip > budget.gzipBytes) {
    over.push(`${budget.id}: ${size.gzip} bytes gzip, budget ${budget.gzipBytes}`);
  }
}
if (over.length > 0) {
  console.error(`size: over budget:\n  ${over.join("\n  ")}`);
  process.exit(1);
}
