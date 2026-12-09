// SPDX-License-Identifier: Apache-2.0 OR MIT
// Builds the one-file form script (spec/carriers/http.md H16):
//
//   dist/nightside-form.js    one ES module: the form, its @starside-io/nightside code
//                             (the upload client of @starside-io/nightside/upload
//                             included, evaluated only on the first message over
//                             the compact cap) and the wasm-bindgen glue,
//                             registering <nightside-form> when it runs
//   dist/nightside-form.wasm  a copy of the @starside-io/nightside sender module, whose
//                             SHA-256 the script carries and checks
//   dist/nightside-form.json  the SHA-256 of both, in hex, and the script's
//                             Subresource Integrity value
//
// The upload client is inlined, not a second file loaded on demand: the
// descriptor pins this one script (H16, descriptor field 9), so a second
// file would need its own SHA-256 checked before it runs, which for a
// script means importing it from a blob: URL that a page's Content
// Security Policy has to allow. Inlined it costs about 3.7 KB gzip on top
// of a script that loads a 212 KB gzip module anyway (packages/form
// README, "Large files (from 0.3)"; size/README.md).
//
// Run after `tsc` (it bundles dist/index.js). Deterministic: the same tree
// gives the same bytes, wherever it is checked out. `--out DIR` writes the
// three files to DIR instead of dist/.

import { createHash } from "node:crypto";
import { copyFileSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { resolve } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { build } from "esbuild";

const dist = new URL("../dist/", import.meta.url);
const outFlag = process.argv.indexOf("--out");
const out = outFlag === -1 ? dist : pathToFileURL(`${resolve(process.argv[outFlag + 1])}/`);
mkdirSync(out, { recursive: true });

const { version } = JSON.parse(readFileSync(new URL("../package.json", import.meta.url), "utf8"));
const senderWasm = new URL(
  "wasm/sender/nightside_wasm_bg.wasm",
  import.meta.resolve("@starside-io/nightside/seal"),
);

const sha256 = (bytes) => createHash("sha256").update(bytes);

const wasmBytes = readFileSync(senderWasm);
const wasmHash = sha256(wasmBytes).digest("hex");
copyFileSync(senderWasm, new URL("nightside-form.wasm", out));

// The entry: register the element, pinned to the module next to the script.
const entry = `import { define } from "./index.js";
define({ wasm: { url: new URL("nightside-form.wasm", import.meta.url), sha256: "${wasmHash}" } });
`;

const result = await build({
  stdin: { contents: entry, resolveDir: fileURLToPath(dist), sourcefile: "nightside-form.js" },
  bundle: true,
  format: "esm",
  platform: "browser",
  target: "es2022",
  minify: true,
  legalComments: "none",
  charset: "ascii",
  sourcemap: false,
  write: false,
  logLevel: "warning",
  banner: {
    js: `// SPDX-License-Identifier: Apache-2.0 OR MIT\n// @starside-io/nightside-form ${version}: <nightside-form> in one file. Loads nightside-form.wasm (sha256 ${wasmHash}).`,
  },
});
const [file] = result.outputFiles;
const script = file.contents;
writeFileSync(new URL("nightside-form.js", out), script);

const scriptHash = sha256(script);
const hashes = {
  script: "nightside-form.js",
  sha256: scriptHash.copy().digest("hex"),
  integrity: `sha256-${scriptHash.digest("base64")}`,
  wasm: "nightside-form.wasm",
  wasmSha256: wasmHash,
};
writeFileSync(new URL("nightside-form.json", out), `${JSON.stringify(hashes, null, 2)}\n`);

console.log(`nightside-form.js    ${script.length} bytes`);
console.log(`  sha256     ${hashes.sha256}   (nightside descriptor --form)`);
console.log(`  integrity  ${hashes.integrity}`);
console.log(`nightside-form.wasm  ${wasmBytes.length} bytes`);
console.log(`  sha256     ${wasmHash}`);
