// SPDX-License-Identifier: Apache-2.0 OR MIT
// Builds the one-file form script (spec/carriers/http.md H16):
//
//   dist/nightside-form.js    one ES module: the form, the receipt checker, their
//                             @starside-io/nightside code (the upload client, the
//                             receipt check and discovery included, each evaluated
//                             only on first use) and the wasm-bindgen glue,
//                             registering <nightside-form> and <nightside-receipt>
//                             when it runs
//   dist/nightside-form.wasm  a copy of the @starside-io/nightside sender module, whose
//                             SHA-256 the script carries and checks
//   dist/nightside-form-reply.wasm
//                             a copy of the reply module (opening an owner's reply),
//                             fetched only when a receipt check meets a reply
//   dist/nightside-form-discovery.wasm
//                             a copy of the discovery module (key and name
//                             addresses), fetched only for those addresses
//   dist/nightside-form.json  the SHA-256 of the script and of each module, in
//                             hex, and the script's Subresource Integrity value
//
// The script carries the SHA-256 of all three modules and checks each one
// before it is instantiated, so the one `form` hash of the descriptor
// covers them all (H16, decision 31).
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
// five files to DIR instead of dist/.

import { createHash } from "node:crypto";
import { copyFileSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { build } from "esbuild";

const dist = new URL("../dist/", import.meta.url);
const outFlag = process.argv.indexOf("--out");
const out = outFlag === -1 ? dist : pathToFileURL(`${resolve(process.argv[outFlag + 1])}/`);
mkdirSync(out, { recursive: true });

const { version } = JSON.parse(readFileSync(new URL("../package.json", import.meta.url), "utf8"));
const library = import.meta.resolve("@starside-io/nightside/seal");
const sha256 = (bytes) => createHash("sha256").update(bytes);

/** Copies one build of @starside-io/nightside next to the script, and hashes it. */
function copyModule(build, name) {
  const from = new URL(`wasm/${build}/nightside_wasm_bg.wasm`, library);
  const bytes = readFileSync(from);
  copyFileSync(from, new URL(name, out));
  return { name, bytes, sha256: sha256(bytes).digest("hex") };
}

const sender = copyModule("sender", "nightside-form.wasm");
const reply = copyModule("reply", "nightside-form-reply.wasm");
const discovery = copyModule("discovery", "nightside-form-discovery.wasm");
const wasmHash = sender.sha256;

// The entry: register the elements, pinned to the modules next to the script.
const pin = (m) => `{ url: new URL("${m.name}", import.meta.url), sha256: "${m.sha256}" }`;
const entry = `import { define } from "./index.js";
define({ wasm: ${pin(sender)}, replyWasm: ${pin(reply)}, discoveryWasm: ${pin(discovery)} });
`;

// The library falls back to its own module files (`../wasm/<build>/...` next
// to its dist, and the glue's `nightside_wasm_bg.wasm`) when no source is set.
// The form always sets one, pinned and checked, so those URLs are dead in this
// script and would resolve to nothing next to it. The plugin replaces each
// fallback in the bundled copies (the files of @starside-io/nightside are not
// changed) with a rejection, so the script names no module it does not pin.
// Each pattern must be found exactly once, or the build fails.
const UNPINNED = "the form script loads only the modules it pins";
const fallbacks = [
  {
    file: /internal[\\/](sender|reply|discovery)-wasm\.js$/,
    from: (b) => `wasmSource(new URL("../wasm/${b}/nightside_wasm_bg.wasm", import.meta.url))`,
    to: `Promise.reject(new Error("${UNPINNED}"))`,
  },
  {
    file: /wasm[\\/](sender|reply|discovery)[\\/]nightside_wasm\.js$/,
    from: () => "module_or_path = new URL('nightside_wasm_bg.wasm', import.meta.url);",
    to: `throw new Error("${UNPINNED}");`,
  },
];
const dropFallbacks = {
  name: "drop-unpinned-fallbacks",
  setup(b) {
    for (const { file, from, to } of fallbacks) {
      b.onLoad({ filter: file }, (args) => {
        const contents = readFileSync(args.path, "utf8");
        const pattern = from(args.path.match(file)[1]);
        if (contents.split(pattern).length !== 2) {
          throw new Error(`expected exactly one default module URL in ${args.path}`);
        }
        return {
          contents: contents.replace(pattern, to),
          loader: "js",
          resolveDir: dirname(args.path),
        };
      });
    }
  },
};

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
  plugins: [dropFallbacks],
  logLevel: "warning",
  banner: {
    js: `// SPDX-License-Identifier: Apache-2.0 OR MIT\n// @starside-io/nightside-form ${version}: <nightside-form> and <nightside-receipt> in one file. Loads nightside-form.wasm (sha256 ${wasmHash}), and on demand nightside-form-reply.wasm (sha256 ${reply.sha256}) and nightside-form-discovery.wasm (sha256 ${discovery.sha256}).`,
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
  wasm: sender.name,
  wasmSha256: sender.sha256,
  replyWasm: reply.name,
  replyWasmSha256: reply.sha256,
  discoveryWasm: discovery.name,
  discoveryWasmSha256: discovery.sha256,
};
writeFileSync(new URL("nightside-form.json", out), `${JSON.stringify(hashes, null, 2)}\n`);

console.log(`nightside-form.js    ${script.length} bytes`);
console.log(`  sha256     ${hashes.sha256}   (nightside descriptor --form)`);
console.log(`  integrity  ${hashes.integrity}`);
for (const m of [sender, reply, discovery]) {
  console.log(`${m.name.padEnd(30)} ${m.bytes.length} bytes`);
  console.log(`  sha256     ${m.sha256}`);
}
