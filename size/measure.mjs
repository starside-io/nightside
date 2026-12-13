// SPDX-License-Identifier: Apache-2.0 OR MIT
// Prints the raw and gzip size of each WebAssembly build and each
// JavaScript entry point, and fails when a non-null budget in budgets.json
// or in carriers/*.json (the 0.5 carrier packages, one file each) is
// exceeded. Run `pnpm build` first. No dependencies.
//
// - A WebAssembly build is its module after wasm-opt -Oz: sender and owner
//   in packages/js/dist/wasm, drop in packages/drop/dist/wasm, and form,
//   form-reply and form-discovery, the copies of the sender, reply and
//   discovery modules next to the one-file form script in packages/form/dist.
// - A JS entry point is its dist file plus every module it imports,
//   statically or dynamically, other Nightside packages under the @starside-io scope included (the
//   wasm-bindgen glue included, not the .wasm; node: built-ins excluded).
//   raw is the sum of the file sizes; gzip is the sum of each file gzipped
//   at level 9 on its own, as an unbundled page fetches them.

import { readFileSync } from "node:fs";
import { gzipSync } from "node:zlib";

const root = new URL("../", import.meta.url);
/** The dist directory of each measured package. */
const dists = {
  "@starside-io/nightside": new URL("packages/js/dist/", root),
  "@starside-io/nightside-drop": new URL("packages/drop/dist/", root),
  "@starside-io/nightside-carrier-http": new URL("packages/carrier-http/dist/", root),
  "@starside-io/nightside-form": new URL("packages/form/dist/", root),
  "@starside-io/nightside-carrier-file": new URL("packages/carrier-file/dist/", root),
  "@starside-io/nightside-carrier-qr": new URL("packages/carrier-qr/dist/", root),
  "@starside-io/nightside-carrier-dns": new URL("packages/carrier-dns/dist/", root),
  "@starside-io/nightside-carrier-folder": new URL("packages/carrier-folder/dist/", root),
  "@starside-io/nightside-mcp": new URL("packages/mcp/dist/", root),
};
const wasmBuilds = {
  sender: new URL("wasm/sender/nightside_wasm_bg.wasm", dists["@starside-io/nightside"]),
  owner: new URL("wasm/owner/nightside_wasm_bg.wasm", dists["@starside-io/nightside"]),
  reply: new URL("wasm/reply/nightside_wasm_bg.wasm", dists["@starside-io/nightside"]),
  discovery: new URL("wasm/discovery/nightside_wasm_bg.wasm", dists["@starside-io/nightside"]),
  drop: new URL("wasm/drop/nightside_wasm_bg.wasm", dists["@starside-io/nightside-drop"]),
  form: new URL("nightside-form.wasm", dists["@starside-io/nightside-form"]),
  "form-reply": new URL("nightside-form-reply.wasm", dists["@starside-io/nightside-form"]),
  "form-discovery": new URL("nightside-form-discovery.wasm", dists["@starside-io/nightside-form"]),
};
const readBudgets = (path) => JSON.parse(readFileSync(new URL(path, root), "utf8")).budgets;
/** The 0.5 carrier packages each keep their budgets in a file of their own. */
const CARRIERS = ["file", "qr", "dns", "folder"];
const budgets = [
  ...readBudgets("size/budgets.json"),
  ...CARRIERS.flatMap((c) => readBudgets(`size/carriers/${c}.json`)),
];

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

/** The dist file of a package entry point such as @starside-io/nightside/seal. */
function entryUrl(id) {
  const name = Object.keys(dists).find((p) => id === p || id.startsWith(`${p}/`));
  if (name === undefined) {
    console.error(`size: unknown entry point ${id}`);
    process.exit(1);
  }
  const sub = id === name ? "index" : id.slice(name.length + 1);
  return new URL(`${sub}.js`, dists[name]);
}

/** The entry file and every module it imports, once each. */
function graph(entry) {
  const seen = new Map();
  const visit = (url) => {
    if (seen.has(url.href)) {
      return;
    }
    const bytes = file(url);
    seen.set(url.href, bytes);
    for (const m of bytes.toString("utf8").matchAll(/(?:from|import\()\s*["']([^"']+)["']/g)) {
      if (m[1].startsWith(".")) {
        visit(new URL(m[1], url));
      } else if (m[1].startsWith("@starside-io/nightside")) {
        visit(entryUrl(m[1]));
      }
    }
  };
  visit(entry);
  return [...seen.values()];
}

function measure({ id, kind }) {
  if (kind === "wasm") {
    const bytes = file(wasmBuilds[id.slice("nightside-wasm/".length)]);
    return { raw: bytes.length, gzip: gzip(bytes) };
  }
  const files = graph(entryUrl(id));
  return {
    raw: files.reduce((sum, b) => sum + b.length, 0),
    gzip: files.reduce((sum, b) => sum + gzip(b), 0),
  };
}

const row = (a, b, c) => console.log(`${a.padEnd(32)} ${String(b).padStart(10)} ${String(c).padStart(10)}`);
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
