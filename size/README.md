# Size budgets

Entries and sections for 0.3 and 0.4 (marked "from 0.3" or "from 0.4" where they appear) measure what ships from version 0.4.0 on, which carries the 0.3 work and the 0.4 work together (there was no 0.3.0 release).

`budgets.json` lists one gzip size budget, in bytes, for each JavaScript entry point and each WebAssembly build:

- `@starside-io/nightside`, `@starside-io/nightside/seal`, `@starside-io/nightside/open`, `@starside-io/nightside/carrier`, `@starside-io/nightside/upload`, `@starside-io/nightside/armor`
- `@starside-io/nightside-carrier-http`, `@starside-io/nightside-carrier-http/upload`, `@starside-io/nightside-drop`, `@starside-io/nightside-drop/file-store`
- `@starside-io/nightside-form` (the library entry, for bundlers) and `@starside-io/nightside-form/nightside-form` (the one-file form script, `dist/nightside-form.js`)
- From 0.7, `@starside-io/nightside-mcp` (the stdio MCP server, `serve`) and `@starside-io/nightside-mcp/tools` (the same tools without the server, for plugin-seed apps)
- `nightside-wasm/sender` (sealing and sending, no opening or signing), `nightside-wasm/owner` (also opens and signs owner requests), `nightside-wasm/drop` (the drop's request handler: verification only) and `nightside-wasm/form` (the copy of the sender module that the one-file form script loads, `packages/form/dist/nightside-form.wasm`)
- From 0.4, `nightside-wasm/form-reply` and `nightside-wasm/form-discovery`: the copies of the reply and discovery modules that the one-file form script loads on demand (`packages/form/dist/nightside-form-reply.wasm`, `packages/form/dist/nightside-form-discovery.wasm`)

The 0.5 carrier packages keep their budgets in files of their own, read after `budgets.json`, in the same format: `carriers/file.json` (`@starside-io/nightside-carrier-file`), `carriers/qr.json` (`@starside-io/nightside-carrier-qr`), `carriers/dns.json` (`@starside-io/nightside-carrier-dns` and its `/server` entry) and `carriers/folder.json` (`@starside-io/nightside-carrier-folder`). Each package is published from 0.5.0, and each budget is set; the measurements and the one reset are below.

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

On 2026-12-10 the `nightside-wasm/drop` budget was reset from 134,144 to 139,264 bytes for the 0.4 receipts and replies: the module grew from 399,312 raw and 132,090 gzip to 411,488 raw and 136,700 gzip, made of the handler's receipt and reply flows (`GET {addr}/receipts/{token}`, `POST {addr}/replies/{receipt-id}`, filing at commit and marking at ack), the reply checks with the strict `reply` object decoder and the reply signature verification of nightside-core, the receipt token text form and receipt id derivation, and the `configure_receipts` binding. `@starside-io/nightside-drop` grew from 11,645 to 11,764 gzip bytes, within its budget.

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

On 2026-12-10, for the 0.3 JavaScript library (sealing by streaming, the upload client, reading by head and chunk), with Rust 1.94: the budgets of the entries this pushed over were reset by the rule above, and the two new entry points got budgets. Bytes, before and after, gzip (raw in parentheses):

| id | before | after | budget |
|---|---:|---:|---:|
| `@starside-io/nightside` | 19813 (75770) | 35663 (151775) | 20480 to 37888 |
| `@starside-io/nightside/seal` | 11700 (38512) | 12506 (50219) | 13312, unchanged |
| `@starside-io/nightside/open` | 11090 (45001) | 17042 (78875) | 13312 to 19456 |
| `@starside-io/nightside/carrier` | 16749 (67933) | 19123 (100567) | 18432 to 21504 |
| `@starside-io/nightside/armor` | 10818 (52491) | 12534 (82483) | 13312, unchanged |
| `@starside-io/nightside/upload` | new | 21100 (79060) | 23552 |
| `@starside-io/nightside-carrier-http` | 17063 (68490) | 19437 (101124) | 18432 to 21504 |
| `@starside-io/nightside-carrier-http/upload` | new | 21345 (79420) | 23552 |
| `@starside-io/nightside-form` | 21404 (67252) | 22210 (78959) | 22528, unchanged |
| `@starside-io/nightside-form/nightside-form` | 8898 (25867) | 9209 (30023) | 11264, unchanged |
| `nightside-wasm/sender` | 199487 (656551) | 211903 (685758) | 203776 to 215040 |
| `nightside-wasm/owner` | 270703 (907952) | 289553 (950585) | 275456 to 291840 |
| `nightside-wasm/drop` | 132004 (399168) | unchanged | 134144, unchanged |
| `nightside-wasm/form` | 199487 (656551) | 211903 (685758) | 203776 to 215040 |

What grew:

- The sender module: the streaming sealer of nightside-core (`Sealer`, the running SHA-256 and UTF-8 checks, the manifest encoder used up front for the exact compact envelope length), the handle table, the envelope assembler and splitter (`compact_envelope`, `envelope_pieces`), the upload requests and the `upload-state` reader, and their bindings. The owner module: the same, plus opening by head and chunk (`open_head`, `PartOpener`), the signed head and chunk requests and their readers. The form module is the sender module, so it grew the same; the form's script grew by its glue only.
- The JavaScript: every entry that loads a module carries its larger wasm-bindgen glue (the sender glue is now 4,048 bytes gzip, the owner glue 4,931). `/open` (and the root entry, which re-exports everything) adds the streaming open (`openHead`, `readMessage`, `PartReader`, 3.6 KB gzip, and 0.6 KB for its retry helper) and `/carrier` the owner's `fetchHead` and `fetchChunk`. The upload client and the streaming seal are about 9.4 KB gzip together (`carrier/upload.js` 5.0 KB, `internal/seal-stream.js` 3.7 KB, `internal/retry.js` 0.6 KB): measured both ways, `/carrier` would weigh 28,525 bytes gzip with them and weighs 19,123 without, so they live in the new `/upload` entry, and a page that only sends small messages never loads them. The root entry re-exports `/upload` too.
- The JavaScript is not minified, and its doc comments are counted.

The `nightside-wasm/drop` module is byte for byte the same with and without this change: the two new error codes are compiled into the sender and owner builds only.

On 2026-12-10 the budgets of `@starside-io/nightside-form` and `@starside-io/nightside-form/nightside-form` were reset by the rule above for the form's 0.3 uploads (a message over the compact cap sent as an upload, with progress, cancel and continue). Bytes, before and after, gzip (raw in parentheses):

| id | before | after | budget |
|---|---:|---:|---:|
| `@starside-io/nightside-form` | 22210 (78959) | 36244 (128900) | 22528 to 38912 |
| `@starside-io/nightside-form/nightside-form` | 9208 (30023) | 14583 (47046) | 11264 to 17408 |

What grew:

- The library entry now reaches `@starside-io/nightside/upload` through a dynamic `import()` in `dist/logic.js`, and `measure.mjs` counts dynamic imports: the upload client, the streaming seal and their helpers (9,810 bytes gzip of unminified files beyond what `/seal` already brought) are loaded only on the first message over the compact cap, and a bundler can split them into their own chunk. The form's own files grew from 9,704 to 13,928 bytes gzip (unminified, doc comments counted) with the upload flow, the progress, cancel and continue controls and their strings.
- The one-file script inlines the same upload client, minified, and evaluates it only on the first message over the compact cap. Measured both ways with esbuild: inlined, 47,046 raw and 14,583 gzip; kept as a second file loaded on demand, the script would be about 36,000 raw and 10,850 gzip and the upload client file 10,368 raw and 4,035 gzip. The second file would save a small-message page about 3.7 KB gzip next to the 212 KB gzip module it loads anyway, and would need its own SHA-256 in the pinned script, checked before it runs (a `blob:` import the page's Content Security Policy would have to allow), so it is inlined and the descriptor's one `form` hash covers it.


On 2026-12-10, for the 0.4 JavaScript library (receipts and replies, and the `/discovery` entry point), with Rust 1.94: the budgets of the entries this pushed over were reset by the rule above, and the new entry point and the two new WebAssembly builds got budgets. `measure.mjs` now knows the `reply` and `discovery` builds. Bytes, before and after, gzip (raw in parentheses):

| id | before | after | budget |
|---|---:|---:|---:|
| `@starside-io/nightside` | 35663 (151775) | 52787 (226289) | 37888 to 55296 |
| `@starside-io/nightside/seal` | 12506 (50219) | 16161 (67146) | 13312 to 18432 |
| `@starside-io/nightside/open` | 17042 (78875) | 20204 (97452) | 19456 to 22528 |
| `@starside-io/nightside/carrier` | 19123 (100567) | 29021 (147928) | 21504 to 31744 |
| `@starside-io/nightside/upload` | 21100 (79060) | 24776 (95889) | 23552 to 27648 |
| `@starside-io/nightside/armor` | 12534 (82483) | 14271 (104235) | 13312 to 16384 |
| `@starside-io/nightside/discovery` | new | 18286 (80333) | 20480 |
| `@starside-io/nightside-carrier-http` | 19437 (101124) | 29335 (148485) | 21504 to 31744 |
| `@starside-io/nightside-carrier-http/upload` | 21345 (79420) | 25021 (96249) | 23552 to 27648 |
| `@starside-io/nightside-form` | 36244 (128900) | 40104 (146458) | 38912 to 43008 |
| `@starside-io/nightside-form/nightside-form` | 14583 (47046) | 15315 (51769) | 17408, unchanged |
| `nightside-wasm/sender` | 212194 (685963) | 257376 (804347) | 215040 to 260096 |
| `nightside-wasm/owner` | 289765 (950802) | 301081 (979872) | 291840 to 304128 |
| `nightside-wasm/reply` | new | 204466 (690215) | 206848 |
| `nightside-wasm/discovery` | new | 28297 (60684) | 30720 |
| `nightside-wasm/drop` | 136700 (411488) | unchanged | 139264, unchanged |
| `nightside-wasm/form` | 212194 (685963) | 257376 (804347) | 215040 to 260096 |

What grew:

- The sender module: sealing with a receipt from a phrase in canonical bytes (nightside-core's `seal_with_receipt` and `Sealer::new_with_receipt`), which derives the reply key and so links the KEMs' key generation, with the token and receipt id, the receipt request and the `receipt-state` reader: 16,063 bytes. The EFF large wordlist with drawing and parsing a phrase (feature `words`): 28,015 bytes. The owner module: the reply target of `open` and `open_head`, `seal_reply`, `sign_reply` and the signed reply request; it does not carry the wordlist. The form module is the sender module.
- Measured both ways, each as its own module and inside the sender module, with the same `wasm-opt` flags (gzip): the wordlist 107,625 alone (drawing must generate the reply key, S18, so the module repeats the key generation) or 28,015 inside; verifying and opening a reply 204,466 alone or 31,115 inside; discovery 28,297 alone or 12,394 inside. The wordlist is in the sender module, since `tip` and `contact` seal with a receipt by default and would otherwise load 80 KB more; opening a reply is its own `reply` build, loaded only when a drop returns a reply; discovery is its own `discovery` build, loaded only by `parseAddress` and `resolve`.
- The JavaScript: every entry that loads a module carries its larger glue. `/seal` adds the phrase object and drawing (`internal/phrase.js`, `internal/receipt.js`); `/carrier` adds `checkReceipt` with the reply build's glue (a dynamic import, counted) and `postReply`; `/open` adds `sealReply` and the reply target; the root and `/discovery` the discovery entry and its glue. `checkReceipt` is not in `/seal`, so a page that only sends does not carry it.
- The drop module is byte for byte the same (SHA-256 `77a1fbe9cdc7cbd887b59905ee8e5a8853c78a6f40645ef6942c926ff28ee953` before and after): the new codes and the error `reason` are compiled into the other builds only.

On 2026-12-10, for the 0.4 browser form (the receipt shown once, `<nightside-receipt>`, and key and name addresses in `to`), with Rust 1.94: the budgets of the two form entries this pushed over were reset by the rule above, and the two module copies the form script now ships got budgets. `measure.mjs` now knows `form-reply` and `form-discovery`. Bytes, before and after, gzip (raw in parentheses):

| id | before | after | budget |
|---|---:|---:|---:|
| `@starside-io/nightside-form` | 40104 (146458) | 72168 (294138) | 43008 to 74752 |
| `@starside-io/nightside-form/nightside-form` | 15315 (51769) | 22757 (83766) | 17408 to 25600 |
| `nightside-wasm/form-reply` | new | 204466 (690215) | 206848 |
| `nightside-wasm/form-discovery` | new | 28297 (60684) | 30720 |
| every other entry | unchanged | unchanged | unchanged |

What grew:

- The one-file script: `<nightside-receipt>` and its check (`dist/receipt-element.js`, `dist/check.js`), the receipt list and Done of `<nightside-form>`, address parsing and the discovery fetch guard, their strings, and from `@starside-io/nightside` the receipt check of `/carrier` with the reply build's glue, and the `/discovery` entry with the discovery build's glue. Each library part is evaluated only on first use, and each module is fetched only when needed. Measured with esbuild without the pin entry and banner: 82,879 raw and 22,191 gzip in all; 73,463 and 20,476 without discovery (so discovery costs about 1,700 gzip); 76,124 and 20,912 without the receipt check (about 1,300 gzip). Next to the 257 KB gzip sender module every page loads, neither is worth an opt-in build variant, so both are inside the one pinned script and its one `integrity` value covers them.
- The library entry for bundlers: the same form files unminified with their doc comments (`logic.js` 8,924, `element.js` 5,291, `receipt-element.js` 3,767, `check.js` 2,333, `wasm.js` 2,203 and `strings.js` 2,159 gzip), and the new imports, which `measure.mjs` follows file by file as an unbundled page would fetch them: `@starside-io/nightside/carrier` (by name, for `checkReceipt`, `parsePhrase` and `setReplyWasm`) and `@starside-io/nightside/discovery` (a dynamic import). The `/carrier` entry re-exports the owner calls too, so the graph counts the owner build's glue (5,570) and `carrier/owner.js` (2,511), 8,081 gzip together, which a bundler drops by tree shaking and the one-file script does not contain.
- The module copies are byte for byte the `reply` and `discovery` builds of `@starside-io/nightside`; the sender module and its copy are unchanged.

On 2026-12-10 the `@starside-io/nightside-drop` budget was reset by the rule above, from 12,288 to 15,360 bytes, for the commit function the DNS carrier's name server needs (`Drop.commit`, spec/carriers/dns.md N4): the entry grew from 11,965 to 12,298 bytes gzip (46,379 to 49,290 raw), made of `commit` itself (about 150 bytes gzip of unminified code driving the same store steps as `handle`) and the wasm-bindgen glue of the drop build's new `commit` binding (about 190). The `nightside-wasm/drop` module, with the new binding, measures 138,127 bytes gzip, within its budget of 139,264.

On 2026-12-10, for the 0.5 carrier packages (then built on the 0.5 branch, not yet released), every budget in `carriers/*.json` is set, and the `@starside-io/nightside-carrier-folder` budget was reset by the rule above, from 8,192 to 23,552 bytes: its envelope id now comes from the public `envelopeId` of `@starside-io/nightside/armor` instead of a dynamic import of the package's internal sender glue by file URL, which `measure.mjs` did not follow. The entry grew to 21,137 bytes gzip (122,653 raw), almost all of it the `/armor` entry and its glue (15,640 gzip), the same import `@starside-io/nightside-carrier-file` already counts. Measured that day, bytes gzip (raw in parentheses), and budget:

| id | gzip | budget |
|---|---|---|
| `@starside-io/nightside-carrier-file` | 18197 (115653) | 19456 |
| `@starside-io/nightside-carrier-qr` | 9033 (27491) | 10000 |
| `@starside-io/nightside-carrier-dns` | 11621 (33611) | 14336 |
| `@starside-io/nightside-carrier-dns/server` | 11725 (35062) | 14336 |
| `@starside-io/nightside-carrier-folder` | 21137 (122653) | 23552 |

On 2026-12-12, for 0.6 (several drops, one inbox; then built, not released yet), with Rust 1.94 and no budget changed: every entry is within its budget. The libraries gained sending to every address with a report per address, `collect`, receipts asked and replies posted at every address, and the form's partial success; no Rust crate behind the WebAssembly builds changed for 0.6. Two entries are within 100 bytes of their budgets. Measured that day, bytes gzip (raw in parentheses), budget and what is left:

| id | gzip | budget | left |
|---|---:|---:|---:|
| `@starside-io/nightside` | 55203 (234942) | 55296 | 93 |
| `@starside-io/nightside/seal` | 16718 (68550) | 18432 | 1714 |
| `@starside-io/nightside/open` | 22493 (104258) | 22528 | 35 |
| `@starside-io/nightside/carrier` | 29582 (149643) | 31744 | 2162 |
| `@starside-io/nightside/upload` | 26139 (100515) | 27648 | 1509 |
| `@starside-io/nightside/armor` | 15640 (108444) | 16384 | 744 |
| `@starside-io/nightside/discovery` | 18821 (81673) | 20480 | 1659 |
| `@starside-io/nightside-carrier-http` | 29896 (150200) | 31744 | 1848 |
| `@starside-io/nightside-carrier-http/upload` | 26384 (100875) | 27648 | 1264 |
| `@starside-io/nightside-drop` | 12301 (49290) | 15360 | 3059 |
| `@starside-io/nightside-drop/file-store` | 5490 (18798) | 6144 | 654 |
| `@starside-io/nightside-form` | 74578 (302535) | 74752 | 174 |
| `@starside-io/nightside-form/nightside-form` | 24163 (87093) | 25600 | 1437 |
| `nightside-wasm/sender` | 257404 (804423) | 260096 | 2692 |
| `nightside-wasm/owner` | 301106 (979928) | 304128 | 3022 |
| `nightside-wasm/reply` | 204467 (690215) | 206848 | 2381 |
| `nightside-wasm/discovery` | 28270 (60666) | 30720 | 2450 |
| `nightside-wasm/drop` | 138053 (414454) | 139264 | 1211 |
| `nightside-wasm/form` | 257404 (804423) | 260096 | 2692 |
| `nightside-wasm/form-reply` | 204467 (690215) | 206848 | 2381 |
| `nightside-wasm/form-discovery` | 28270 (60666) | 30720 | 2450 |

The four carrier packages measure as on 2026-12-10, within their budgets.

On 2026-12-13, for stage A of 0.7 (what `@starside-io/nightside-mcp` needs from the library, spec/plugins.md P2 and P8 to P10; built on the 0.7 branch, not released), with Rust 1.94: three budgets were raised to exactly the measured size, the least that passes, by an exception to the rule above (the 0.7 brief asks for the smallest raise). The additions: the header's `profile` on `open`, `openHead` and `readMessage`; `collect` passing the address and hour to `store` and naming the id in `errors`; and `readKeyFile`, `readReplyTo`, `replyToText` and `describeDrop`, which run the CLI's own key file and `reply-to` decoders (moved to `nightside_core::key_file` and `nightside_core::reply_file`) and a full descriptor reader in the owner build, behind one new binding, `owner_local`, so that the owner glue grows by 83 bytes gzip only. One binding instead of four keeps `@starside-io/nightside-form`, which carries the owner glue through `/carrier`, within its budget. The new JavaScript sits in `/open` and not in `/carrier`, for the same reason. Bytes, gzip:

| id | before | after | budget before | budget after |
|---|---:|---:|---:|---:|
| `@starside-io/nightside` | 55214 | 56221 | 55296 | 56221 |
| `@starside-io/nightside/open` | 22495 | 23502 | 22528 | 23502 |
| `nightside-wasm/owner` | 301087 | 309556 | 304128 | 309556 |

- `nightside-wasm/owner` grew by 8,469 bytes: the strict key file decoder (its CBOR map and array readers, about 5.1 KB of it, measured each binding alone), the `reply-to` reader and writer (about 2.5 KB and 0.6 KB), the full descriptor reader (about 1.1 KB) and the profile in the open layouts.
- `/open` and the root entry grew by 1,007 bytes: 924 of JavaScript in `open.js` and `internal/open-stream.js`, and 83 of glue. It lives in `open.js` rather than in a module of its own: a separate file, gzipped on its own, cost about 600 bytes more.
- Within their budgets, by the 83 bytes of glue: `/carrier` 29,673, `/armor` 15,728, `@starside-io/nightside-carrier-http` 29,987, `@starside-io/nightside-form` 74,672 (of 74,752), `@starside-io/nightside-carrier-file` 18,285, `@starside-io/nightside-carrier-folder` 21,225. `nightside-wasm/sender` 257,440 (+64), `nightside-wasm/discovery` 28,304 (+35) and `nightside-wasm/reply` 204,443 (-23) moved with code generation only: no code of theirs changed.

On 2026-12-13, for stage B of 0.7 (the new package `@starside-io/nightside-mcp`, spec/plugins.md P6 to P17; built on the 0.7 branch, not released), with Rust 1.94: its two entry points got budgets, each its measured size rounded up to the next 1,024 bytes, and `measure.mjs` now knows the package's `dist`. No other entry changed. Bytes, gzip (raw in parentheses):

| id | measured | budget |
|---|---:|---:|
| `@starside-io/nightside-mcp` | 70944 (268690) | 71680 |
| `@starside-io/nightside-mcp/tools` | 67505 (258654) | 67584 |

- Both graphs count the same 37,237 bytes of `@starside-io/nightside`: `/open`, `/discovery` (for `resolve`) and `/armor` (for the reply's envelope id), with their glue. The package's own files are 33,707 bytes for the root entry and 30,268 for `/tools`, unminified, doc comments counted.
- `/tools` is the root entry without the stdio transport (`server.js`, `jsonrpc.js`, `index.js`, 4,873 bytes): importing it loads none of the server. The binary's own `bin.js` and `args.js` (1,524 bytes) are in neither entry.

On 2026-12-13, for 0.8 (hardening, docs/design/hardening-0.8.md item 3 and decision 6), with Rust 1.94: four budgets were reset by the rule above (the measured gzip size, rounded up to the next 1,024 bytes, plus 2,048 bytes of margin), on the owner's word of 13 December 2026. Three were the exact budgets of stage A of 0.7, which left no headroom, so any change in rustc, wasm-opt, wasm-bindgen or gzip output failed the check with no code change; the fourth, `@starside-io/nightside-carrier-qr`, held 10,000, off the 1,024 pattern. The three were set from the measurements of stage A of 0.7; a fresh measurement on the 0.8 branch gives the same budgets by the rule. The QR budget was set from the fresh measurement. Bytes, gzip (raw in parentheses):

| id | stage A of 0.7 | measured on 0.8 | budget before | budget after |
|---|---:|---:|---:|---:|
| `@starside-io/nightside` | 56221 | 56220 (239058) | 56221 | 58368 |
| `@starside-io/nightside/open` | 23502 | 23501 (108371) | 23502 | 25600 |
| `nightside-wasm/owner` | 309556 | 309546 (999335) | 309556 | 312320 |
| `@starside-io/nightside-carrier-qr` | 9033 (0.5) | 9033 (27491) | 10000 | 11264 |

No code changed: every other entry is within its budget, as the table below shows. `node size/measure.mjs` on the 0.8 branch, the same day, bytes:

| id | raw | gzip |
|---|---:|---:|
| `@starside-io/nightside` | 239058 | 56220 |
| `@starside-io/nightside/seal` | 68550 | 16720 |
| `@starside-io/nightside/open` | 108371 | 23501 |
| `@starside-io/nightside/carrier` | 150685 | 29671 |
| `@starside-io/nightside/upload` | 100518 | 26143 |
| `@starside-io/nightside/armor` | 109486 | 15726 |
| `@starside-io/nightside/discovery` | 81673 | 18825 |
| `@starside-io/nightside-carrier-http` | 151242 | 29985 |
| `@starside-io/nightside-carrier-http/upload` | 100878 | 26388 |
| `@starside-io/nightside-drop` | 49290 | 12302 |
| `@starside-io/nightside-drop/file-store` | 18798 | 5490 |
| `@starside-io/nightside-form` | 303580 | 74671 |
| `@starside-io/nightside-form/nightside-form` | 87096 | 24161 |
| `@starside-io/nightside-mcp` | 268695 | 70946 |
| `@starside-io/nightside-mcp/tools` | 258659 | 67507 |
| `nightside-wasm/sender` | 804461 | 257479 |
| `nightside-wasm/owner` | 999335 | 309546 |
| `nightside-wasm/reply` | 690202 | 204462 |
| `nightside-wasm/discovery` | 60715 | 28304 |
| `nightside-wasm/drop` | 414416 | 138059 |
| `nightside-wasm/form` | 804461 | 257479 |
| `nightside-wasm/form-reply` | 690202 | 204462 |
| `nightside-wasm/form-discovery` | 60715 | 28304 |
| `@starside-io/nightside-carrier-file` | 116695 | 18283 |
| `@starside-io/nightside-carrier-qr` | 27491 | 9033 |
| `@starside-io/nightside-carrier-dns` | 33611 | 11621 |
| `@starside-io/nightside-carrier-dns/server` | 35566 | 11881 |
| `@starside-io/nightside-carrier-folder` | 123695 | 21223 |
