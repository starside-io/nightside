# Size budgets

`budgets.json` lists one gzip size budget, in bytes, for each JavaScript entry point and each WebAssembly build:

- `@nightside/js`, `@nightside/js/seal`, `@nightside/js/open`, `@nightside/js/discovery`, `@nightside/js/armor`
- `nightside-wasm/sender` (sealing only) and `nightside-wasm/owner` (also opens)

Budgets are checked on every pull request. Going over a budget fails CI and needs a written reason.

All values are `null` for now. Final budgets are set at 0.1.

First measurement on record: the sealing code is about 15 KB gzipped.
