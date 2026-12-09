# Size budgets

`budgets.json` lists one gzip size budget, in bytes, for each JavaScript entry point and each WebAssembly build:

- `@nightside/js`, `@nightside/js/seal`, `@nightside/js/open`, `@nightside/js/carrier`, `@nightside/js/discovery`, `@nightside/js/armor`
- `@nightside/carrier-http`, `@nightside/drop`, `@nightside/drop/file-store`
- `@nightside/form` (the library entry, for bundlers) and `@nightside/form/nightside-form` (the one-file form script, `dist/nightside-form.js`)
- `nightside-wasm/sender` (sealing and sending, no opening or signing), `nightside-wasm/owner` (also opens and signs owner requests), `nightside-wasm/drop` (the drop's request handler: verification only) and `nightside-wasm/form` (the copy of the sender module that the one-file form script loads, `packages/form/dist/nightside-form.wasm`)

Budgets are checked on every pull request by `measure.mjs` (run `pnpm build` first, then `node size/measure.mjs`). Going over a budget fails CI and needs a written reason.

What is measured:

- A WebAssembly build: its module after `wasm-opt -Oz`, in `packages/js/dist/wasm/<build>/` (sender, owner), `packages/drop/dist/wasm/drop/` or `packages/form/dist/` (form).
- A JavaScript entry point: its file in its package's `dist/` plus every module it imports, statically or dynamically, other `@nightside` packages and the generated wasm-bindgen glue included (not the `.wasm`, not `node:` built-ins). `gzip` is the sum of each file gzipped at level 9 on its own.

How a budget is checked: `measure.mjs` compares each entry's gzip size with its `gzipBytes`. When one or more entries are over, it prints each of them (`size: over budget:` then the id, the measured gzip size and the budget) and exits with code 1. A budget of `null` means not budgeted: the entry is measured and printed, never checked. `@nightside/js/discovery` and `@nightside/js/armor` are empty stubs for now and stay `null`.

How a budget is set: the measured gzip size, rounded up to the next 1,024 bytes, plus 2,048 bytes of margin. Set on 2026-12-09 from the measurement below.

Measured on 2026-12-09, after the size work of phase 8 (wasm-opt `-Oz --converge`, producers and target_features sections dropped, source paths remapped), with the budget set from it (bytes; the one-file form script is minified, the other JavaScript is not):

| id | raw | gzip | budget |
|---|---:|---:|---:|
| `@nightside/js` | 65693 | 17907 | 20480 |
| `@nightside/js/seal` | 35005 | 10989 | 13312 |
| `@nightside/js/open` | 41100 | 10820 | 13312 |
| `@nightside/js/carrier` | 60504 | 15771 | 18432 |
| `@nightside/js/discovery` | 94 | 114 | `null` |
| `@nightside/js/armor` | 90 | 110 | `null` |
| `@nightside/carrier-http` | 60995 | 16079 | 18432 |
| `@nightside/drop` | 31312 | 9275 | 12288 |
| `@nightside/drop/file-store` | 12461 | 3735 | 6144 |
| `@nightside/form` | 62236 | 20249 | 22528 |
| `@nightside/form/nightside-form` | 24199 | 8477 | 11264 |
| `nightside-wasm/sender` | 678446 | 201375 | 203776 |
| `nightside-wasm/owner` | 944257 | 273177 | 275456 |
| `nightside-wasm/drop` | 359779 | 113027 | 115712 |
| `nightside-wasm/form` | 678446 | 201375 | 203776 |

Most of each WebAssembly build is post-quantum code: ML-DSA-87 verification (descriptor signatures), ML-KEM encapsulation and SHA-3. The HPKE provider (hpke-rs-libcrux) also links P-256, AES-GCM and ML-KEM-512, which the launch suites never use: it selects algorithms at run time and its dependencies enable them unconditionally, so no Cargo feature removes them.

Measured on 2026-12-07, after the HTTP carrier (`send`, `inbox`, `fetchMessage`, `ack`) and the drop build, not a budget (bytes; the JavaScript is not minified):

| id | raw | gzip |
|---|---:|---:|
| `@nightside/js` | 61939 | 16502 |
| `@nightside/js/seal` | 31737 | 9698 |
| `@nightside/js/open` | 39157 | 10029 |
| `@nightside/js/carrier` | 57146 | 14446 |
| `@nightside/js/discovery` | 94 | 114 |
| `@nightside/js/armor` | 90 | 110 |
| `@nightside/carrier-http` | 57637 | 14754 |
| `@nightside/drop` | 31173 | 9238 |
| `@nightside/drop/file-store` | 12461 | 3735 |
| `nightside-wasm/sender` | 681197 | 203814 |
| `nightside-wasm/owner` | 947543 | 272808 |
| `nightside-wasm/drop` | 361017 | 113962 |

Measured on 2026-12-08, after the form, not a budget (bytes; the one-file form script is minified, the other JavaScript is not):

| id | raw | gzip |
|---|---:|---:|
| `@nightside/form` | 56884 | 18406 |
| `@nightside/form/nightside-form` | 22557 | 7915 |
| `nightside-wasm/form` | 681197 | 203814 |
