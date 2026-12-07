# Size budgets

`budgets.json` lists one gzip size budget, in bytes, for each JavaScript entry point and each WebAssembly build:

- `@nightside/js`, `@nightside/js/seal`, `@nightside/js/open`, `@nightside/js/discovery`, `@nightside/js/armor`
- `nightside-wasm/sender` (sealing only) and `nightside-wasm/owner` (also opens)

Budgets are checked on every pull request by `measure.mjs` (run `pnpm build` first, then `node size/measure.mjs`). Going over a budget fails CI and needs a written reason.

What is measured:

- A WebAssembly build: its module after `wasm-opt -Oz`, in `packages/js/dist/wasm/<build>/`.
- A JavaScript entry point: its file in `packages/js/dist/` plus every module it imports, statically or dynamically, including the generated wasm-bindgen glue (not the `.wasm`). `gzip` is the sum of each file gzipped at level 9 on its own.

All values are `null` for now. Final budgets are set at 0.1.

First measurement on record: the sealing code is about 15 KB gzipped.

Measured on 2026-12-07, not a budget (bytes; the JavaScript is not minified):

| id | raw | gzip |
|---|---:|---:|
| `@nightside/js` | 30395 | 9227 |
| `@nightside/js/seal` | 17223 | 5482 |
| `@nightside/js/open` | 17484 | 5202 |
| `@nightside/js/discovery` | 94 | 114 |
| `@nightside/js/armor` | 90 | 110 |
| `nightside-wasm/sender` | 657490 | 192767 |
| `nightside-wasm/owner` | 809825 | 234918 |
