# Size budgets

`budgets.json` lists one gzip size budget, in bytes, for each JavaScript entry point and each WebAssembly build:

- `@starside-io/nightside`, `@starside-io/nightside/seal`, `@starside-io/nightside/open`, `@starside-io/nightside/carrier`, `@starside-io/nightside/armor`
- `@starside-io/nightside-carrier-http`, `@starside-io/nightside-drop`, `@starside-io/nightside-drop/file-store`
- `@starside-io/nightside-form` (the library entry, for bundlers) and `@starside-io/nightside-form/nightside-form` (the one-file form script, `dist/nightside-form.js`)
- `nightside-wasm/sender` (sealing and sending, no opening or signing), `nightside-wasm/owner` (also opens and signs owner requests), `nightside-wasm/drop` (the drop's request handler: verification only) and `nightside-wasm/form` (the copy of the sender module that the one-file form script loads, `packages/form/dist/nightside-form.wasm`)

Budgets are checked on every pull request by `measure.mjs` (run `pnpm build` first, then `node size/measure.mjs`). Going over a budget fails CI and needs a written reason.

What is measured:

- A WebAssembly build: its module after `wasm-opt -Oz`, in `packages/js/dist/wasm/<build>/` (sender, owner), `packages/drop/dist/wasm/drop/` or `packages/form/dist/` (form).
- A JavaScript entry point: its file in its package's `dist/` plus every module it imports, statically or dynamically, other Nightside packages under the `@starside-io` scope and the generated wasm-bindgen glue included (not the `.wasm`, not `node:` built-ins). `gzip` is the sum of each file gzipped at level 9 on its own.

How a budget is checked: `measure.mjs` compares each entry's gzip size with its `gzipBytes`. When one or more entries are over, it prints each of them (`size: over budget:` then the id, the measured gzip size and the budget) and exits with code 1. A budget of `null` means not budgeted: the entry is measured and printed, never checked.

How a budget is set: the measured gzip size, rounded up to the next 1,024 bytes, plus 2,048 bytes of margin. Set on 2026-12-09 from a measurement taken before the toolchain moved to Rust 1.94; every entry is still under its budget.

Measured at 0.1.0 with Rust 1.94, after the size work of phase 8 (wasm-opt `-Oz --converge`, producers and target_features sections dropped, source paths remapped), next to each budget (bytes; the one-file form script is minified, the other JavaScript is not):

| id | raw | gzip | budget |
|---|---:|---:|---:|
| `@starside-io/nightside` | 65467 | 17675 | 20480 |
| `@starside-io/nightside/seal` | 35014 | 10992 | 13312 |
| `@starside-io/nightside/open` | 41109 | 10822 | 13312 |
| `@starside-io/nightside/carrier` | 60543 | 15773 | 18432 |
| `@starside-io/nightside-carrier-http` | 61100 | 16087 | 18432 |
| `@starside-io/nightside-drop` | 31333 | 9286 | 12288 |
| `@starside-io/nightside-drop/file-store` | 12473 | 3742 | 6144 |
| `@starside-io/nightside-form` | 62293 | 20264 | 22528 |
| `@starside-io/nightside-form/nightside-form` | 24211 | 8481 | 11264 |
| `nightside-wasm/sender` | 653685 | 197978 | 203776 |
| `nightside-wasm/owner` | 901257 | 267484 | 275456 |
| `nightside-wasm/drop` | 367511 | 119844 | 122880 |
| `nightside-wasm/form` | 653685 | 197978 | 203776 |

Measured on 2026-12-09 with Rust 1.94, when the armor entry point was added, and its budget (bytes; the JavaScript is not minified; it includes the glue of both the sender and the owner build):

| id | raw | gzip | budget |
|---|---:|---:|---:|
| `@starside-io/nightside/armor` | 52457 | 10814 | 13312 |

On 2026-12-09 the `nightside-wasm/drop` budget was reset from 115,712 to 122,880 bytes for the 0.2 no-script paths (its row above is that day's measurement): the module grew from 351,992 raw and 112,333 gzip to 367,511 raw and 119,844 gzip, made of the HTML page text, the `multipart/form-data` parser, the handler's no-script and HTML page parts, the fingerprint and base32 code the page needs, and the `configure` binding.

On 2026-12-10 the `nightside-wasm/drop` budget was reset from 122,880 to 134,144 bytes for the 0.3 upload API and reading by pieces: the module grew from 367,757 raw and 119,904 gzip to 399,168 raw and 132,004 gzip, made of the handler's upload, chunk, commit, head and chunk-read flows, the sweep of dead chunks, the `upload-state` and `part-chunks` codecs, the envelope head and compact envelope length of nightside-core, the header encoder they need, and the `configure_uploads`, `sweep` and `sweep_position` bindings. `@starside-io/nightside-drop` grew from 10,025 to 11,645 gzip bytes and `@starside-io/nightside-drop/file-store` from 3,742 to 5,490, both within their budgets.

Most of each WebAssembly build is post-quantum code: ML-DSA-87 verification (descriptor signatures), ML-KEM encapsulation and SHA-3. The HPKE provider (hpke-rs-libcrux) also links P-256, AES-GCM and ML-KEM-512, which the launch suites never use: it selects algorithms at run time and its dependencies enable them unconditionally, so no Cargo feature removes them.

Measured on 2026-12-07, after the HTTP carrier (`send`, `inbox`, `fetchMessage`, `ack`) and the drop build, not a budget (bytes; the JavaScript is not minified):

| id | raw | gzip |
|---|---:|---:|
| `@starside-io/nightside` | 61939 | 16502 |
| `@starside-io/nightside/seal` | 31737 | 9698 |
| `@starside-io/nightside/open` | 39157 | 10029 |
| `@starside-io/nightside/carrier` | 57146 | 14446 |
| `@starside-io/nightside-carrier-http` | 57637 | 14754 |
| `@starside-io/nightside-drop` | 31173 | 9238 |
| `@starside-io/nightside-drop/file-store` | 12461 | 3735 |
| `nightside-wasm/sender` | 681197 | 203814 |
| `nightside-wasm/owner` | 947543 | 272808 |
| `nightside-wasm/drop` | 361017 | 113962 |

Measured on 2026-12-08, after the form, not a budget (bytes; the one-file form script is minified, the other JavaScript is not):

| id | raw | gzip |
|---|---:|---:|
| `@starside-io/nightside-form` | 56884 | 18406 |
| `@starside-io/nightside-form/nightside-form` | 22557 | 7915 |
| `nightside-wasm/form` | 681197 | 203814 |
