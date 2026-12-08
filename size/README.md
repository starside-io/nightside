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

All values are `null` for now. Final budgets are set at 0.1.

First measurement on record: the sealing code is about 15 KB gzipped.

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
