# 0.8: hardening for 1.0

Planned on 13 December 2026, then built on the 0.8 branch: what each item came to is under [Status](#status), and the plan below is kept as written, its findings as of commit `00b758a`. The owner set the scope of 0.8 on 13 December 2026: "Hardening for 1.0": no new feature, close what is open. This document is the plan: what is open today, what 0.8 does about each item, how each is shown done, the order of work, and what stays for 1.0. Every finding below was checked in the repository at commit `00b758a` (the tip of `main` on 13 December 2026); file and line references are to that commit.

No wire change is planned, and none is needed: no new field in any object, no new endpoint, no new error code, no new answer text. The only behaviour changes are the DNS drop's abuse limits ([spec/carriers/dns.md, N12](../../spec/carriers/dns.md#abuse-limits-n12)) and the way two writers share one messages folder ([spec/plugins.md, P10](../../spec/plugins.md#the-messages-folder-p10), "Two writers on one folder"), both specified for 0.8 and built in it.

## Contents

- [Status](#status): what each item came to, done, partly done or left
- [Items](#items): the twelve items, each with what is true today, what 0.8 does, how it is shown done, and its size
- [Decisions](#decisions): the plan's own decisions, numbered from 1
- [Needs the owner's word](#needs-the-owners-word): every decision that is security or dependency policy
- [Work packages and build order](#work-packages-and-build-order)
- [After 1.0](#after-10)
- [Sources](#sources)

Sizes: small is a day or less of one agent's work, medium a few days, large a week or more or work in more than one language.

## Status

What each item came to on the 0.8 branch (`phase-20-0.8`), checked against the commits and files named. Done: what the item says 0.8 does is in the repository, with its proof. Partly done: some of it is. Left: none of it; what is left of each item is also under [After 1.0](#after-10).

| Item | Status | Shown by |
|---|---|---|
| 1. DNS drop limits | Partly done | Built in both drops: `92c88cb` (Rust: `crates/nightside-carriers/src/dns/limit.rs`, `server.rs`, `crates/nightside-drop/src/dns.rs`), `4afac0c` and `5a32aba` (JavaScript: `packages/carrier-dns/src/limit.ts`, `server.ts`). Tests with a given clock and given addresses (`packages/carrier-dns/test/limit.test.js`, the unit tests of `nightside_carriers::dns`), and over loopback with a flood, a second source and a scan that finds no address in the drop's output (`crates/nightside-drop/tests/dns_server.rs`, `packages/carrier-dns/test/server.test.js`). N4 step 1 and N11 reworded (`97172fa`); the THREAT_MODEL.md DNS row. Left: conformance check 14 runs no N12 case (`conformance/carriers/dns.mjs`) |
| 2. The messages folder | Done | `88a1908`, `21b28ba`, `7e5d2f2`: `crates/nightside-cli/src/cmd_inbox.rs` (`settle`), `crates/nightside-cli/src/carrier_folder/inbox.rs`, `packages/mcp/src/folder.ts`; the three P10 tests in `crates/nightside-cli/tests/folder_writers.rs` and `packages/mcp/test/folder.test.js`; the H39 pointer of spec/carriers/http.md |
| 3. Size budgets | Done | `8845909`: `size/budgets.json`, `size/carriers/qr.json`, and the dated entry of 13 December 2026 in `size/README.md` |
| 4. Flaky tests | Partly done | Rust harnesses `c4af90c`, `410c8a3`; JavaScript harnesses `3f8d8eb`, `7e5d2f2`, `da325da`, `58f78f3`, `66b2465` (with a hyphenated word case in `packages/form/test/leak.test.js`); conformance harness `bc39cde`; `NIGHTSIDE_REQUIRE_BINARIES=1` in `ci.yml` and `conformance.yml` (`1a855c0`). Left: the twenty runs in a row on CI are not recorded |
| 5. Stale documentation | Partly done | The docs commits of WP8: `docs/design/`, `README.md`, `CHANGELOG.md`, `THREAT_MODEL.md`, `SECURITY.md`, the spec status lines, the Cargo.toml descriptions, the drop and Docker READMEs, and the pre-tag search in RELEASING.md. `conformance/README.md` corrected in `bc39cde`. Left, outside WP8's files: the napi-rs, UniFFI and PyO3 rows of RELEASING.md ("What gets built"), and the "not released" log entries of `size/README.md`. The "0.7.0 released" lines were rewritten for 0.8.0 at its release candidate: there was no 0.7.0 release, and 0.8.0 carries the 0.7 work |
| 6. CI on phase branches | Done | `1a855c0`: `ci.yml`, `conformance.yml` and `size.yml` run on `phase-*` and `workflow_dispatch`; they ran on the pushes to `phase-20-0.8` |
| 7. Version in tests | Done | `83a922d` (`packages/mcp/test/protocol.test.js`), `24fa0cb` (`packages/cli/test/e2e.test.js`) |
| 8. npm trusted publishing | Left | Tried in 0.8.0-rc.1: `b96fe70` removed the `NPM_TOKEN` path from `.github/workflows/release.yml`, and that release failed in both npm jobs with `ENEEDAUTH`, because no trusted publisher was configured on npmjs.com. 0.8.0-rc.2 restores the token flow: both npm jobs publish with the `NPM_TOKEN` secret again (RELEASING.md step 7, `packaging/README.md`, "npm token"). What `b96fe70` added that is not about authentication stays: the libraries packed by pnpm, checked, and published by npm |
| 9. Several drops under Docker | Done | `7831b31`, `ea1db08`: `examples/several-drops/run.mjs --docker` and `.github/workflows/examples.yml`, which passed on the push of `ea1db08` to `phase-20-0.8`. It found the image's store directory fault, fixed in `f65ad08` (`deploy/docker/Dockerfile`) |
| 10. Proofs against published packages | Left | Nothing in this repository. `starside-io/nightside-proofs` records the 0.3 (`flaky`) and 0.4 (`reply`) proofs passing against published 0.4.0 on one Mac on 12 December 2026, now in the roadmap's proofs table; the 0.5, 0.6 and 0.7 proofs are not written |
| 11. What 1.0 needs that 0.8 can prepare | Partly done | Spec status lines (WP8); the vector coverage table and the sources of file.md, folder.md and qr.md fetched again (`8b4ddbc`); `--adapter PATH` and the not-applicable count, with check 2's second part running (`bc39cde`); the threat model rows (WP8). Left: the sources of spec/carriers/dns.md other than those of N12 are not fetched again |
| 12. Other things of the same kind | Done | The HTTP rate limiter: THREAT_MODEL.md now says no reference HTTP drop has one (not built, decision 11). The CLI's compact messages, skipped tests, conformance "not applicable", the QR budget, the e2e version, the SECURITY.md supported versions line and the 0.1.0 and 0.2.0 changelog sections: done, as above. The bound of 64 answers in flight in the UDP handler of `/server`: `00634d1` (`packages/carrier-dns/src/server.ts`, its test in `packages/carrier-dns/test/server.test.js`, spec/carriers/dns.md decision 23) |

## Items

### 1. The DNS drop has no rate limiter

**True today.** Both reference DNS drops bound memory and connections but not rates:

- `crates/nightside-carriers/src/dns/assembly.rs:35-37`: at most 64 open and 4,096 done assemblies per zone (`DEFAULT_MAX_OPEN`, `DEFAULT_MAX_DONE`), each at most the zone's cap `C`, each living 600 seconds.
- `crates/nightside-drop/src/dns.rs:14-27` and `:44-58`: one UDP thread, queries of at most 4,096 bytes; at most 16 TCP connections, each with a 10 second read and write timeout, a 30 second life and at most 64 queries.
- `packages/carrier-dns/src/server.ts:312-320` and `:358-407`: the same TCP limits in JavaScript. Its UDP handler (`:439-447`) starts an answer for every datagram without a bound on answers in flight.
- Nothing bounds how fast either server answers one address, or how many of the 64 open assemblies one source holds. The spec says so twice: [spec/carriers/dns.md](../../spec/carriers/dns.md) N4 step 1 ("have no rate limiter yet, so this step never fires") and N11 ("Busy by first frames").
- What the spec already says about abuse: N4 step 1 (a rate limit answers `busy`), N4 step 4 (`busy` when the assembly bound is reached), N5 (`busy` and `full` make a sender wait at least 60 seconds, at most 5 times), N6 (the H14 logging rules, no resolver address logged), N11 (the busy-by-first-frames attack). It says nothing about reflection.
- Amplification today is small: answers use name compression (`crates/nightside-discovery/src/dns.rs`, `encode_response`) and carry one short TXT record, or the zone's `SOA` or `NS`, so an answer is about twice its query at most; an answer over the query's UDP limit is already sent as the question alone with TC set (`dns.rs:845-851`). But the rate is unbounded, so the drop is a free (if weak) reflector, and one source can hold all 64 open assemblies.
- Store filling is already bounded: a DNS commit goes through the H6 checks and the storage quota (`crates/nightside-drop/src/dns.rs:79-87`, `HttpDrop::commit_envelope_sync`).

**0.8 does.** Builds N12 of spec/carriers/dns.md in both reference drops: a source key per /24 or /56 kept in memory only; a per-source response rate over UDP, answered over the limit with TC (every other query) or nothing, the query not processed; at most 8 open assemblies per source key per zone, `busy` beyond; UDP answers at most 4 times their query. The limiter sits in the no-I/O `NameServer` of `nightside-carriers` and in the `NameServer` class of `/server`, given the source key and the clock by the listener. The numbers are the owner's to set (decisions 21 and 22 of dns.md, below under "Needs the owner's word").

**Shown done.** The tests of N12 ("How it is shown"): crate and package tests with a given clock and given source addresses; conformance check 14 extended to run the flood and the opening limit against both drops and compare answers; a log scan that finds no address. The N4 step 1 and N11 text lose "no rate limiter yet", and THREAT_MODEL.md gets a DNS row (item 5).

**Size.** Large: two implementations, the conformance check, a new crate module.

### 2. `nightside.collect` throws away the CLI's resume cache

**True today.** As described, and worse:

- `packages/mcp/src/folder.ts:301-325` (`store`): removes `{id}.partial` before it starts (`:309`), and again on any failure (`:314`, `:324`). [spec/plugins.md, P10](../../spec/plugins.md#the-messages-folder-p10) says the same ("An `{id}.partial` already there is removed first").
- `crates/nightside-cli/src/cmd_inbox.rs:762`: the CLI keeps its sealed chunk cache for a large message in that same `{id}.partial` between runs. So a `nightside.collect` while `nightside inbox --out-dir` runs on the same folder, or after an interrupted run, deletes the downloaded chunks, and a CLI run still writing into the directory fails.
- Found while checking: the CLI writes a message that fits the compact cap straight into `{id}`, not through `.partial` (`cmd_inbox.rs:491-493`, `cmd_open.rs:137-160`: every part file is created empty first, then written). An in-process error removes them, but a CLI killed between two writes leaves an `{id}` holding files. `already_stored` (`cmd_inbox.rs:405`) takes any `{id}` with an entry as a message taken, so the next run acknowledges it at every drop: a message with missing parts and no copy left. The same window lets `nightside.collect` take a half-written `{id}` as stored.

**0.8 does.** Builds "Two writers on one folder" (P10, decisions 30 to 32 of spec/plugins.md): `{id}.partial` stays the CLI's; the server writes into `{id}.collect-{r}`; every message, compact ones included, reaches `{id}` by one rename once whole; the first rename wins and the other writer counts the id as taken; stale `{id}.collect-{r}` swept after 24 hours; no lock. The pointer in spec/carriers/http.md H39 says the same for the record of ids taken.

**Shown done.** The three tests in P10 ("How it is shown"), added to P17's build checks: interrupted CLI, then the tools, then the CLI resuming only the missing chunks; both writers at once, compact and large; the CLI killed between two part writes.

**Size.** Medium.

### 3. Three size budgets have no headroom

**True today.** As described. `size/budgets.json:4` (`@starside-io/nightside`, 56,221), `:6` (`/open`, 23,502) and `:21` (`nightside-wasm/owner`, 309,556) equal the measured sizes of 13 December 2026, by an exception to the documented rule recorded in `size/README.md` (the "stage A of 0.7" entry, lines 207 to 213 of that file). The rule (`size/README.md`, "How a budget is set") is the measured size rounded up to the next 1,024 bytes plus 2,048 of margin. A fourth budget also breaks the 1,024 pattern: `size/carriers/qr.json` holds 10,000. `measure.mjs` fails CI on one byte over, so any change in rustc, wasm-opt, wasm-bindgen or gzip output fails the size check with no code change.

**0.8 does.** Resets the three budgets, and the QR budget, by the documented rule from a fresh measurement, and writes the measurement and the reset into `size/README.md`. Changing a budget is the owner's word (decision 6 below).

**Shown done.** `node size/measure.mjs` passes with headroom recorded; `size/README.md` has the dated entry.

**Size.** Small.

### 4. Flaky tests

**True today.** The four faults named in the brief are fixed and stay fixed: `crates/nightside-cli/tests/qr.rs:69` accepts a broken pipe; `conformance/drops/several.mjs:275` matches `[a-z -]+`; `crates/nightside-drop/tests/dns_server.rs:436` retries the probe after the flood; `serveDns` (`packages/carrier-dns/src/server.ts:409-436`) and `crates/nightside-drop/src/dns.rs:154-172` pick again when TCP holds the port. An audit of every test and harness file for the same classes found:

| Class | Where (file:line) | Risk |
|---|---|---|
| Pick then bind | `packages/mcp/test/helpers.js:126` then `:111` (three proxy ports picked, bound seconds later; `listen` has no error handler, so a taken port hangs); `helpers.js:164`; `packages/mcp/test/security.test.js:132`; `conformance/run.mjs:1481` and `:1701` through `conformance/lib/util.mjs:78` (no retry); `run.mjs:490` and `:1107` (one retry); `packages/drop/test/cross.test.js:131`; bind and drop to make a dead port: `crates/nightside-cli/tests/several.rs:160`, `drop.rs:1301` | Likely in mcp, possible elsewhere |
| One-shot datagrams | `packages/carrier-dns/test/server.test.js:118-126` (2,000 datagrams, 200 ms, then one probe with no retry: the fault fixed in Rust, still in JavaScript); `server.test.js:94-99`, `:140`; `crates/nightside-drop/tests/dns_server.rs:139` (`txt_udp`, one shot, used about ten times, also after 40 TCP connections at `:488`); `crates/nightside-cli/tests/dns_send.rs:351-360`, `:587-591` | One likely, five possible |
| Sleep as synchronisation | `crates/nightside-drop/tests/support/mod.rs:126` (200 ms before reading the log); `crates/nightside-cli/tests/drop.rs:183`, `:1245`; `receipts.rs:186`; `dns_send.rs:165`; `large.rs:631`, `:762`; `crates/nightside-drop/tests/dns_server.rs:475-478`; `noscript.rs:424`, `:444`, `:446` | Possible, nine sites |
| Pipe to a child that may exit | `crates/nightside-cli/tests/receipts.rs:121`; `several.rs:142`; `packages/mcp/test/helpers.js:56` (no `error` listener: an EPIPE ends the test process), `:245`, `:266` | Possible |
| Words that miss hyphens | `packages/form/test/leak.js:22`: `wordsOf` uses `/[a-z]+/g`, so a one-word leak of a hyphenated EFF word (`t-shirt`, `yo-yo`) is never found. A check that passes when it should fail, not a flake | Correctness gap |
| Silent skips | `packages/mcp/test/flow.test.js` (8 of 8), `processors.test.js` (4 of 4), `security.test.js` (2 of 4), `packages/js/test/cli.test.js` (3 of 3), `packages/drop/test/cross.test.js` (2 of 2, and at run time on a failed start, `:72`, or a failed bind, `:178`): 19 tests skip without `target/debug/nightside` and `nightside-drop`. CI builds them first (`.github/workflows/ci.yml:201-205`, `conformance.yml:50`), but `node --test` exits 0 on skips and nothing counts them; the root `pnpm test` (`package.json:10`) builds no Rust binary | A local run passes having run less |
| Tight wall clock | `packages/drop/test/linger.test.js:214-215` (1.5 s of slack); `crates/nightside-drop/tests/noscript.rs:409`, `:430`; `packages/js/test/several.test.js:189`; `crates/nightside-cli/tests/drop.rs:573`, `:416` (fail if an hour boundary falls inside the test); `dns_send.rs:146`, `conformance/carriers/dns.mjs:271` (2 s to see `dns listening`) | Possible |
| Shared load | root `pnpm -r test` runs up to four packages at once, each starting servers, which widens every race above | Possible |

The conformance suite itself records a binding that is not built as a failure (`conformance/run.mjs:1914`), which is right.

**0.8 does.** Fixes every row by class, the same way each time (decision 3): bind port 0 and read the bound port back (a child prints its listening address; the drops already print one); retry a datagram probe up to five times; poll for the condition a sleep waits for, with a deadline; treat a broken pipe to a child as the child's answer and assert on its exit status; match EFF words with `[a-z]+(-[a-z]+)*`; give wall clock checks at least 5 seconds of slack and take the hour from the drop's answer rather than from the test's clock. Silent skips become failures in CI (decision 2).

**Shown done.** Every row fixed, each in the file named; `NIGHTSIDE_REQUIRE_BINARIES=1` set in CI and a gated test failing there when a binary is missing; a leak test case with a hyphenated word that fails before the fix and passes after; twenty runs in a row of the Rust and JavaScript suites on CI with no failure, recorded in the 0.8 changelog.

**Size.** Large, split across three work packages by language and directory.

### 5. Stale documentation

**True today.** As described, and more. The list, by file:

| File:line | Stale text | True now |
|---|---|---|
| `docs/design/compare.md:11`, `:33` | "Planned for 0.6, as several drops"; "(planned for 0.6, not built)" | Built in 0.6 (H36 to H43, `examples/several-drops`, conformance check 16) |
| `docs/design/nightside-protocol.html:192`, `:282`, `:497`, `:666`, `:719`, `:783`, `:880`, `:887`, `:1280` | Several drops "planned for 0.6", "not built", "not specified yet" | Specified and built in 0.6 |
| `nightside-protocol.html:899-905` | Roadmap with no shipped status | `roadmap.md:13-19` has one |
| `nightside-protocol.html:1230`, `:1274-1313` | Repository tree: no QR carrier, no `schema.md`, `sealing.md`, `plugins.md`, no `carrier-file`, `-qr`, `-folder`; shows `ffi`, `bindings/python`, `deploy/workers`, `lambda`, `static`, `fuzz/` as present | QR, the three specs and the three carrier packages exist; the others do not (`docs/design/repo-layout.md` marks them planned) |
| `nightside-protocol.html:1065` | Drop server "Rust (axum) with SQLite" | Standard library server with a folder store |
| `nightside-protocol.html:1083` | "Tests, fuzzing of every parser" with no caveat | No fuzzing (RELEASING.md step 2 says so) |
| `nightside-protocol.html:626`, `:1088`, `:1095`, `:1103`, `:1125`, `:1139`, `:1160`, `:1303` | The onion mirror and a CLI signature as working | No mirror (packaging/README.md); no signature (minisign dropped) |
| `nightside-protocol.html:656` | Owner's machine: "sealed by the owner's service on arrival" | Service sealing: not built, not scheduled (THREAT_MODEL.md) |
| `nightside-protocol.html:1334` | "Version 0.7.0 released" | Only `v0.7.0-rc.1` is tagged |
| `spec/nightside.md:5` | The DNS carrier as design intent, not built | Built in 0.5; several drops built in 0.6 |
| `spec/carriers/http.md:1180`, `:1403`, `:1420` | "Specified for 0.6" with no "built" | Built in 0.6 |
| `spec/carriers/README.md:3-5` | No mention of several drops | Built in 0.6 |
| `spec/armor.md:3-5` | Key addresses and receipts "are 0.4" | Built in 0.4 |
| `docs/design/repo-layout.md:13`, `:150-152` | Native Node module and generated bindings; `deploy/static` described as present | None built; line 121 of the same file says planned |
| `docs/design/use-cases.md:21-31`, `:45-49`, `:57-61` | `secret`, `hook` and `report` use cases as working | A drop refuses those profiles (spec/carriers/http.md H11); line 79 of the same file has the caveat for `agent` only |
| `docs/design/roadmap.md:17-19` | 0.5, 0.6, 0.7 "shipped as version" with no date; 0.7 as shipped | Tags: `v0.5.0` and `v0.6.0` on 13 December 2026; 0.7 has only `v0.7.0-rc.1`, 13 December 2026 |
| `docs/design/roadmap.md:37-41` | Proof rows | Current as far as this repository knows; 0.8 updates them when the proofs run (item 10) |
| `README.md:34` | CLI commands without `receipt`, `reply`, `qr` | All three exist (`crates/nightside-cli/src/cmd_receipt.rs`, `cmd_reply.rs`, `cmd_qr.rs`) |
| `README.md:44-65` | "New in" sections for 0.7, 0.5, 0.4, none for 0.6 | CHANGELOG.md has 0.6.0 |
| `README.md:5`, `:17`, `SECURITY.md:3`, `docs/install.md:9`, `deploy/docker/README.md:42`, `:50`, `crates/nightside-wasm/README.md` | 0.7.0 released | Only `v0.7.0-rc.1` is tagged (true once 0.7.0 ships; check at 0.8) |
| `THREAT_MODEL.md:49` | "A 0.1 drop has a size cap, an optional rate limit" | No reference drop limits rates (`crates/nightside-drop/src/server.rs:23`); no DNS row at all |
| `RELEASING.md:19-21` | napi-rs, UniFFI, PyO3 targets | None built; only the preamble hedges |
| `crates/nightside-ffi/Cargo.toml:3`, `nightside-wasm/Cargo.toml:3`, `nightside-drop/Cargo.toml:3`, `nightside-cli/Cargo.toml:3` | Descriptions | ffi is an empty stub; wasm also has reply and discovery builds; the drop also serves DNS, uploads and receipts; the CLI also has `qr` and the 0.5 carriers |
| `size/README.md:169`, `:179`, `:207`, `:219` | "not yet released", "not released" | Dated log entries; 0.5 and 0.6 are released |
| `CHANGELOG.md` | No 0.1.0 or 0.2.0 section | Both shipped |
| `conformance/README.md`, "What it does not cover" and check 11 | Receipts through `receipt-tool` "until the CLI has receipt commands" | The CLI has `receipt` and `reply`; whether it can seal with a receipt for the harness is to be checked in 0.8 |
| `spec/carriers/dns.md:223` (before this change), `file.md:148`, `folder.md:154`, `qr.md:166` | "Not re-fetched for this draft" | Sources to check before 1.0 (item 11) |

**0.8 does.** Fixes every line above (decision 7), and adds one line to RELEASING.md step 1: before tagging, search the docs for "planned", "not built" and "not yet" and check each against what the release ships.

**Shown done.** The table above, each row closed in one docs commit; the RELEASING.md line.

**Size.** Medium (the HTML page is most of it).

### 6. CI does not run on phase branches

**True today.** Partly as described. `ci.yml:8-11`, `conformance.yml:9-12` and `size.yml:9-12` run on `pull_request` (any branch) and on `push` to `main`. A phase branch would get CI through a pull request, but phases are merged locally (`git log --merges` shows `🔀` merge commits, no pull request merges), so in practice a phase branch gets no CI until it reaches `main`.

**0.8 does.** Adds `push` on `phase-*` branches and `workflow_dispatch` to the three workflows (decision 1). These workflows hold no secret (`permissions: contents: read`), so this changes nothing about credentials.

**Shown done.** A push of the 0.8 branch runs ci, conformance and size.

**Size.** Small.

### 7. A test hard-codes the version

**True today.** As described, and in two places: `packages/mcp/test/protocol.test.js:33` (`version: "0.7.0-rc.1"`) and `packages/cli/test/e2e.test.js:24` (`const VERSION = "0.7.0-rc.1"`). The MCP version also lives in `packages/mcp/src/version.ts:5`, checked against `package.json` by `packages/mcp/test/package.test.js:23`, but not by the release workflow's tag check (`release.yml:71-100`, which reads `package.json` only).

**0.8 does.** Both tests read the version from their package's `package.json` (decision 4). `version.ts` stays (the server cannot read its own `package.json` after bundling without a file read), and the package test that ties it to `package.json` stays.

**Shown done.** A version bump that edits only `Cargo.toml`, the `package.json` files and `version.ts` passes every test.

**Size.** Small.

### 8. npm publishing with a long-lived token

**True today.** Partly prepared already: `release.yml:22-25`, `:345-349`, `:396-416` and `:436-440`, `:504-527` publish with the `NPM_TOKEN` secret of the `release` environment when it is set, and with trusted publishing (OIDC) when it is not; both jobs have `id-token: write` and run in the `release` environment. What is not ready:

- The `npm-libs` job publishes with `pnpm --filter ... publish` (`release.yml:542`) under pnpm 10.32.1 (`package.json:5`). npm's trusted publishing page names npm 11.5.1 or later and does not mention pnpm; pnpm's current publish page documents trusted publishing for pnpm 12, and no source found says which pnpm 10 release, if any, supports it. Relying on it is untested.
- Nothing checks that the npm on the runner is 11.5.1 or later (`node-version: 26`, `release.yml:363`; the job prints `npm --version` and goes on).
- The token path is still there, so a leaked or forgotten `NPM_TOKEN` keeps publishing rights outside OIDC.

**What the workflow must change** (decision 8, waits for the owner's word):

1. In both `npm` and `npm-libs`: remove the `NPM_TOKEN` branch and the `secrets.NPM_TOKEN` reference; keep `id-token: write`, `contents: read` and `environment: release`.
2. Before publishing, fail the job unless `npm --version` is 11.5.1 or later and `node --version` is 22.14.0 or later. No step installs another npm: if Node 26's own npm is too old, that is a finding for the owner, not something the job fixes by downloading a tool.
3. In `npm-libs`: for each library, `pnpm --filter "$name" pack --pack-destination "$RUNNER_TEMP/libs"` (pnpm still rewrites `workspace:*` to the exact version), then `npm publish "$tarball" --provenance --access public --tag "$dist_tag"`, so that npm itself, the documented client, does the OIDC exchange.
4. Keep `--provenance` (npm adds provenance on its own for a public package from a public repository under trusted publishing, so the flag is harmless) and keep the skip of versions already published.
5. Keep the workflow started by the tag push (`on: push: tags`): npm's page warns that `workflow_call` and `workflow_dispatch` can make the check use the calling workflow's name.
6. Update `RELEASING.md` step 7 and `packaging/README.md` to say npm publishes through trusted publishing only.

**What the owner clicks on npmjs.com**, for each of the 16 packages: the nine libraries (`@starside-io/nightside`, `-carrier-http`, `-drop`, `-form`, `-carrier-file`, `-carrier-qr`, `-carrier-dns`, `-carrier-folder`, `-mcp`), the CLI wrapper `@starside-io/nightside-cli`, and the six platform packages `@starside-io/nightside-cli-darwin-arm64`, `-darwin-x64`, `-linux-arm64`, `-linux-x64`, `-win32-arm64`, `-win32-x64`:

1. Package page, Settings, Trusted Publisher, GitHub Actions.
2. Organization or user: `starside-io`. Repository: `nightside`. Workflow filename: `release.yml` (the file name only). Environment name: `release`.
3. Allowed actions: `npm publish`. "Allow npm dist-tag" is not needed: the workflow sets the tag at publish time with `--tag`. (Whether `--tag next` at publish needs the dist-tag permission is not stated on npm's page; the first release candidate published this way shows it.)
4. Save. npm does not check the configuration when it is saved, and a new configuration expires if it has no successful publish within 2 days: configure the 16 packages no more than a day before the first release published this way (a release candidate is enough).
5. After that release has published every package through OIDC: on each package, Settings, Publishing access, "Require two-factor authentication and disallow tokens", which leaves trusted publishers working.
6. Delete the `NPM_TOKEN` secret from the `release` environment on GitHub, and revoke the token on npmjs.com.

crates.io has the same token fallback (`CARGO_REGISTRY_TOKEN`, `release.yml:557`, `:582`); moving it is not in this item.

**Shown done.** The first release after the change publishes all 16 packages with no `NPM_TOKEN` set, each with provenance; `npm view <package> --json` shows the trusted publisher on the provenance.

**Size.** Small in this repository; the owner's part is 16 times the same form.

### 9. The several-drops compose file has never run under Docker

**True today.** As described. `examples/several-drops/compose.yaml` builds the drop image from `deploy/docker/Dockerfile` and runs three drops; the README walks through it (`README.md:62-68`, `:104`, `:141`, `:211`). CI builds and starts the image once (`ci.yml:157-173`, `docker run --rm nightside-drop:ci --version`) but never runs the compose file; `run.mjs` runs the walkthrough without Docker.

**0.8 does.** A `--docker` mode of `examples/several-drops/run.mjs` that makes the descriptor with the CLI, runs `docker compose up -d --build`, sends, stops `drop-b` and `drop-c`, reads, starts them, reads again, and runs `docker compose down -v`, with the same checks as the plain mode; and a CI workflow of its own that runs it on `ubuntu-24.04` (decision 5). It uses the image the Dockerfile builds; it pulls nothing the Dockerfile does not already pull.

**Shown done.** The workflow passing on the 0.8 branch.

**Size.** Medium.

### 10. Proofs against published packages

This repository does not hold the proofs; `starside-io/nightside-proofs` does, against published packages only. What each needs, and whether anything here blocks it:

| Proof | Needs | Blocked by this repository |
|---|---|---|
| 0.1: the form reaches a drop on a real domain with real TLS | A domain, a certificate from a public CA, a drop on a public host, the form on a page | No |
| 0.1 and 0.2: Tor Browser itself (the form, and the no-script page at its safest setting) | A person, or an automation of Tor Browser, which the proofs repository has as a manual checklist | No |
| 0.2: the drop's Docker image behind an onion service | The image `ghcr.io/starside-io/nightside-drop` public | Not by code: the image package is private until the owner sets it public (`deploy/docker/README.md`) |
| 0.3: a 1 GB tip over a flaky connection | Written and rehearsed; to run against published 0.4.0 or later | No |
| 0.4: send to `tips@domain` with no website and get a reply | A local authoritative DNS server and a DNS over HTTPS front in the rig | Yes, for the CLI half: `--doh` must be `https` (or `http` to an onion, `crates/nightside-cli/src/remote.rs:172`), and the CLI trusts only the bundled webpki roots (`crates/nightside-cli/src/net.rs:8`), so the rig's DoH server needs a certificate from a public CA, which needs a real domain. The JavaScript half (`/discovery` with `fetch`) can trust a rig CA through Node's `NODE_EXTRA_CA_CERTS`. See decision 10 |
| 0.5: the same message by any medium | The file, QR, DNS and folder carrier packages; for DNS, a DNS drop on port 53 or reached with `--dns-server` | No |
| 0.6: a tip survives losing all but one drop | Three drops, published 0.6.0 or later | No |
| 0.7: Fellowship and Reverie context sorts real messages | Published `@starside-io/nightside-mcp` 0.7.0, an agent, the Fellowship and Reverie modules | Yes: 0.7.0 is not released (only `v0.7.0-rc.1` is tagged; a release candidate goes to npm under the `next` tag, `release.yml`); a proof against the release candidate shows the candidate, and the roadmap row asks for the release |

0.8 writes the 0.4 to 0.7 proofs there, runs every one against the latest published release, and updates the proofs table of the roadmap with the dates. This repository's part is the table rows and decision 10.

**Size.** Small here; large in the proofs repository.

### 11. What 1.0 needs that 0.8 can prepare

| 1.0 needs | Today | Gap | In 0.8? |
|---|---|---|---|
| A spec that reads as one set | Each spec file opens with a status line; none calls itself a draft (the word names the source artifact, "draft 2", and the decision tables' "Draft proposes" column) | `spec/nightside.md`, `spec/carriers/README.md`, `http.md` H36 and its Deferred list, `armor.md` lag behind what shipped (item 5); `http.md` (1,488 lines) reads as a history of versions ("Specified for 0.3, and so no longer deferred") | Yes: the status lines (item 5). Rewriting http.md into one present-tense text is for 1.0 |
| Sources checked | `dns.md`, `file.md`, `folder.md`, `qr.md` say their sources were not re-fetched and section numbers should be checked before 1.0 | Fetch each source and check each section number | Yes (decision 9) |
| Complete test vectors | Every carrier spec has a "Test vectors" list of what the vectors MUST cover; conformance check 1 ties index files to files on disk | Nothing maps each "MUST cover" bullet to an index entry, so a missing case is invisible | Yes: a coverage table in `test-vectors/README.md`, one row per bullet, with the index entries or "missing" (decision 9) |
| A conformance suite another implementation can run | The adapter contract is documented (`conformance/README.md`, "Adapters"): one `.mjs` per binding in `conformance/adapters/`, operations it lacks given as reason strings | A third implementation must add a file inside this repository (`run.mjs` takes only `--vectors` and `--only`, `:38-58`); "not applicable" never fails, so an adapter that declares nothing passes; check 2 (byte-identical sealing) cannot run for any binding, because no binding takes caller entropy | Yes: `--adapter PATH` (repeatable) to load an adapter from outside the repository, and a summary line per binding counting its not-applicable checks (decision 9). Entropy for check 2 is for 1.0 |
| A threat model with no stale rows | `THREAT_MODEL.md` | "optional rate limit" in Spam and floods (`:49`) while no drop has one; no row for the DNS carrier (what resolvers see, reflection, busy by first frames); rows still say "Not built in 0.1" for things that are still not built, which reads as if later versions built them | Yes (item 5, decision 7) |
| An outside audit | None | An auditor | No: 1.0 |

**Size.** Medium.

### 12. Other things of the same kind

Listed, not fixed here:

- The HTTP drops have no request rate limiter: `crates/nightside-drop/src/server.rs:23` ("Rate limiting (429) is not implemented"), and `@starside-io/nightside-drop` has none. H14 makes it a MAY, so no rule is broken, but THREAT_MODEL.md:49 reads as if it exists. 0.8 fixes the wording (item 5); building one is decision 11.
- The CLI's compact messages are written straight into `{id}` (item 2, folded into its fix).
- `node --test` passes with skipped tests and nothing counts them (item 4, decision 2).
- Conformance "not applicable" can never fail, and check 2 is a reason string for every binding (item 11).
- The UDP handler of `/server` (`packages/carrier-dns/src/server.ts:439-447`) starts an answer per datagram with no bound on answers in flight; N12's response rate bounds it per source, not in total. 0.8 adds a bound of 64 answers in flight, beyond which a datagram is dropped, as the Rust drop's one-thread loop already does in effect.
- `size/carriers/qr.json` holds 10,000, not a multiple of 1,024 (item 3).
- `packages/cli/test/e2e.test.js:24` hard-codes the version (item 7).
- `SECURITY.md` has no supported versions section: which releases get fixes is not said. 0.8 adds one line (decision 7).
- `CHANGELOG.md` has no 0.1.0 and 0.2.0 sections (item 5).

## Decisions

The plan's own decisions, numbered from 1. Decisions about protocol behaviour live in the spec file they change: spec/carriers/dns.md decisions 17 to 22 (N12) and spec/plugins.md decisions 30 to 32 (P10). Decisions 6, 8, 10 and 11 below, and dns.md 21 and 22, are listed again under "Needs the owner's word" and are not defaults.

| # | Decision | Draft proposes | Alternatives | Why |
|---|---|---|---|---|
| 1 | CI on phase branches | `push` on `phase-*` and `workflow_dispatch` in ci, conformance and size | Every branch; open a pull request for each phase | Matches how phases are named and merged; no secret is in those workflows; every branch would also run on scratch branches |
| 2 | Skipped tests | `NIGHTSIDE_REQUIRE_BINARIES=1`, set in CI, turns each "skip without binaries" into a failure; a local run still skips and prints how many it skipped | Fail always without the binaries; make the root `pnpm test` run `cargo build` | CI can never pass having run less; a JavaScript-only contributor can still run the JavaScript tests |
| 3 | How flakes are fixed | By class: port 0 read back, retried probes, polling with a deadline, broken pipe tolerated, hyphen-aware word match, wider clock slack | Retry failed tests automatically; mark flaky tests and skip them | A retried or skipped test hides the next real fault; each class has one cure |
| 4 | Version in tests | Read from the package's `package.json` | A generated constant; drop the assertion | Nothing to edit at a bump, and the assertion still checks the server reports its package's version |
| 5 | Docker example | `run.mjs --docker` and a workflow of its own on every push the other workflows run on | Only `docker compose config` in CI; leave it manual | `config` checks syntax, not that three drops start, take a message and survive losing two |
| 6 | Size budgets | Reset the three exact budgets and the QR budget by the documented rule (measured, rounded up to 1,024, plus 2,048) | Round up to 1,024 only; keep exact budgets and accept jitter failures | Owner's word: a budget is the owner's footprint promise. The rule is the one every other budget follows |
| 7 | Stale docs | Fix every line of item 5; add a pre-tag search to RELEASING.md step 1; add a supported versions line to SECURITY.md (the latest release only) | A script in CI that greps for "planned for 0.N" | A grep cannot tell a stale "not built" from a true one; a person at release time can |
| 8 | npm publishing | Trusted publishing only: the token path removed, npm and Node versions checked, libraries packed by pnpm and published by npm, the 16 packages configured by the owner, tokens disallowed after | Keep the token as a fallback; keep `pnpm publish` under OIDC | Owner's word: it changes what the release may do with credentials. npm documents OIDC for its own client; a fallback token is a standing credential |
| 9 | 1.0 preparation in 0.8 | Spec status lines, sources re-fetched, a vector coverage table, `--adapter PATH` and a not-applicable count in the conformance summary | Leave all of it for 1.0; also rewrite http.md into one text | Each is checkable work an auditor would ask for first; the http.md rewrite is large and touches every section an audit reads |
| 10 | The 0.4 proof's DNS over HTTPS | The rig puts its DoH front behind a certificate from a public CA on a real test domain; the CLI keeps trusting the bundled roots only | A CLI option or variable for extra trust anchors; the CLI reading the system store | Owner's word: it changes what the CLI trusts. An extra trust anchor option is a lever a hostile setup can use on a source's machine |
| 11 | HTTP rate limiting | Not in 0.8: no feature is added; the threat model says plainly that no reference drop limits HTTP request rates | Build an H14 limiter in both HTTP drops in 0.8 | Owner's word: security policy. The scope of 0.8 is "no new feature"; quota and expiry bound what a flood can do, a loss of availability only (H12) |

## Needs the owner's word

None of these is a default. Each waited for the owner's answer by number. The recommended option is first; the cost of each other option follows it.

**The owner's answers.** On 13 December 2026 the owner took all six as recommended: dns.md decisions 21 and 22, and plan decisions 6, 8, 10 and 11. On 14 December 2026 the owner declined raising the size budgets of `@starside-io/nightside-mcp` and `@starside-io/nightside-carrier-dns/server`, and asked for the two packages to be simplified instead (`bd785cc`, `67371d0`).

**dns.md decision 21: the DNS limit numbers.** Recommended: 50 answers per second, bursts of 200, per source key over UDP; 8 open assemblies per source key per zone; source keys IPv4 /24 and IPv6 /56 (decision 20, a default, listed here because it decides who shares a limit).
- No limits (today): the drop is a reflector with an unbounded rate, and one source can hold all 64 open assemblies for 600 seconds.
- 10 answers per second: one resolver serving a few senders at once gets TC often and falls back to TCP, where 16 connections at once are the ceiling; slower sends for real users on busy resolvers.
- 4 open assemblies per source: a resolver carrying several real senders turns some away with `busy`.
- 16 open assemblies per source: four sources hold every slot.

**dns.md decision 22: what a refused sender gets.** Recommended: over the response rate, every other query answered with TC and no records and the rest dropped, the query not processed; over the opening limit, `busy`; no ban list; nothing kept past 600 seconds; no answer says which limit was hit.
- Drop every query over the rate: real resolvers behind a flooded prefix get no answer and retry blindly, so real senders give up.
- REFUSED: a resolver may mark the server as broken for a while and stop asking it for the zone.
- `busy` for every refused frame: an answer to a forged source for every query, so reflection stays at full rate.

**Plan decision 6: size budgets.** Recommended: reset `@starside-io/nightside` from 56,221 to 58,368, `/open` from 23,502 to 25,600, `nightside-wasm/owner` from 309,556 to 312,320, from the measurements of 13 December 2026 by the documented rule, and `@starside-io/nightside-carrier-qr` from 10,000 to the rule's value from a fresh measurement; the 0.8 build measures again and uses its own numbers if they differ.
- Round up to the next 1,024 only (56,320, 23,552, 310,272): 99, 50 and 716 bytes of headroom, so a toolchain update can still fail the check.
- Keep the exact budgets: every rustc, wasm-opt or wasm-bindgen change fails the size check with no code change, and each failure needs a written reason.

**Plan decision 8: npm trusted publishing.** Recommended: the six workflow changes and the six owner steps of item 8.
- Keep the token as a fallback: a long-lived publishing credential stays in the release environment, and after January 2027 the owner's 2FA-bypass tokens are revoked anyway, so the fallback stops working.
- Keep `pnpm publish` under OIDC with pnpm 10.32.1: not documented by npm or by pnpm for that version; the first release may fail at publish, halfway through the libraries.
- Upgrade pnpm to a release that documents trusted publishing: a dependency change for the whole workspace (its lockfile and its behaviour), for one step npm already does.
- If Node 26's npm is older than 11.5.1 when the change is built: installing a newer npm in the job is a tool download in the release job, which needs its own word.

**Plan decision 10: DNS over HTTPS in the 0.4 proof.** Recommended: a real test domain with a public certificate for the rig's DoH front, no CLI change.
- A CLI option for extra trust anchors: one more way to make the CLI trust a hostile server, on the machine of a source who was told to add a certificate.
- The system trust store: the CLI's trust then depends on whatever the machine trusts, which on a managed or seized machine is not the source's choice.

**Plan decision 11: HTTP rate limiting.** Recommended: not in 0.8; the threat model says plainly that no reference drop limits HTTP request rates.
- Build it in 0.8: a new feature in a hardening release, in two drops, with its own numbers to decide; and an address kept in memory per request, which H14 allows but which is one more thing a seized running drop holds.

## Work packages and build order

Each package owns its files; no two packages touch the same file. Packages in one step can run at the same time.

| Package | Items | Owns | Size | Waits for |
|---|---|---|---|---|
| WP1 DNS limits, Rust | 1, the Rust half of 4 for DNS | `crates/nightside-carriers/src/dns/*.rs` (a new `limit.rs` included), `crates/nightside-carriers/tests/` files for DNS, `crates/nightside-drop/src/dns.rs`, `crates/nightside-drop/src/main.rs`, `crates/nightside-drop/tests/dns_server.rs`, `crates/nightside-drop/README.md`, `spec/carriers/dns.md` (status lines once built, the Sources check of item 11) | Large | Owner's word on dns.md 21 and 22 for the defaults; the code can be built with the proposed numbers as settings first |
| WP2 DNS limits, JavaScript | 1, 12 (answers in flight), the DNS rows of 4 | `packages/carrier-dns/src/server.ts`, `packages/carrier-dns/test/server.test.js`, `packages/carrier-dns/README.md` | Medium | As WP1 |
| WP3 messages folder | 2 | `packages/mcp/src/folder.ts`, `packages/mcp/src/tools/collect.ts`, a new `packages/mcp/test/folder.test.js`, `crates/nightside-cli/src/cmd_inbox.rs`, `crates/nightside-cli/src/cmd_open.rs`, a new `crates/nightside-cli/tests/folder_writers.rs`, `spec/plugins.md` (status lines once built) | Medium | Nothing |
| WP4 Rust test harnesses | 4 | `crates/nightside-cli/tests/` (all but `folder_writers.rs`), `crates/nightside-drop/tests/support/`, `crates/nightside-drop/tests/noscript.rs`, `crates/nightside-drop/tests/server.rs`, `crates/nightside-drop/tests/receipts.rs`, `crates/nightside-drop/tests/uploads.rs` | Large | Nothing |
| WP5 JavaScript test harnesses | 4, 7 | `packages/mcp/test/` (all but `folder.test.js`), `packages/drop/test/`, `packages/js/test/`, `packages/form/test/`, `packages/cli/test/` | Medium | Nothing |
| WP6 conformance | 4 (conformance rows), 11 (`--adapter`, not-applicable count) | `conformance/**` | Medium | WP1 and WP2 for the check 14 cases of N12, which it adds last |
| WP7 CI | 6, 2's CI side | `.github/workflows/ci.yml`, `conformance.yml`, `size.yml` | Small | Nothing; first, so that every other package gets CI on its branch |
| WP8 docs | 5, 11 (spec status lines, threat model), 12 (SECURITY.md) | `docs/design/compare.md`, `nightside-protocol.html`, `repo-layout.md`, `use-cases.md`, `roadmap.md`, `README.md`, `CHANGELOG.md` (0.1.0, 0.2.0 and 0.8.0 sections), `THREAT_MODEL.md`, `SECURITY.md`, `spec/nightside.md`, `spec/carriers/README.md`, `spec/armor.md`, `spec/carriers/http.md` (status lines, the Deferred list, and the H39 pointer to P10 once WP3 has built it), `docs/install.md`, `deploy/docker/README.md`, `crates/nightside-wasm/README.md`, `crates/*/Cargo.toml` (descriptions only) | Medium | WP1 and WP3 for the status lines of what they built |
| WP9 size budgets | 3 | `size/budgets.json`, `size/carriers/qr.json`, `size/README.md` | Small | Owner's word on decision 6 |
| WP10 Docker example | 9 | `examples/several-drops/run.mjs`, `examples/several-drops/README.md`, a new `.github/workflows/examples.yml` | Medium | Nothing |
| WP11 release | 8 | `.github/workflows/release.yml`, `RELEASING.md`, `packaging/README.md` | Small | Owner's word on decision 8; then the owner's clicks, timed with the next release candidate |
| WP12 vectors and sources | 11 (coverage table, sources of file, folder and QR) | `test-vectors/README.md`, `spec/carriers/file.md`, `spec/carriers/folder.md`, `spec/carriers/qr.md` (Sources sections) | Medium | Nothing |

Build order:

1. WP7.
2. At the same time: WP1, WP2, WP3, WP4, WP5, WP10, WP12. WP1 and WP2 build N12 with the proposed numbers as settings and change the defaults if the owner chooses others.
3. WP6, once WP1 and WP2 have landed.
4. WP8, once WP1 and WP3 have landed (the status lines say "built in 0.8" only for what is built).
5. WP9 and WP11 whenever the owner has answered; WP11's owner steps right before the 0.8 release candidate.
6. The proofs of item 10 in `starside-io/nightside-proofs`, against the latest published release, then the roadmap's proofs table (in WP8, or a last docs commit).

## After 1.0

This section was "Left for 1.0". The 0.8 work shipped in 1.0.0 (there was no 0.8.0 release, only release candidates), and 1.0.0 shipped without any of the items below: none of them is done, and all of them are left for after 1.0. The roadmap lists them too ([docs/design/roadmap.md, After 1.0](roadmap.md#after-10)).

- An outside security audit, with its report published in full.
- Byte-identical sealing across implementations (conformance check 2): an entropy input for test builds only, in the bindings or in the example tools, without letting a release build take caller entropy.
- `spec/carriers/http.md` as one present-tense text, with the version history moved to the changelog.
- Others building compatible carriers and clients (the 1.0 proof), with the `--adapter` path of 0.8.
- What RELEASING.md lists as not built: fuzzing of every parser, the SBOM, pinned build containers, the onion mirror.
- Tor Browser in the proofs, if 0.8 does not get to it.
- Whatever the owner decides about HTTP rate limiting (decision 11, not in 0.8 by the owner's word of 13 December 2026) and sender gates (spec/carriers/http.md H12).

Left from 0.8 (see [Status](#status)):

- Conformance check 14 running the N12 flood and opening limit against both drops and comparing their answers (item 1), as spec/carriers/dns.md, N12, "How it is shown" says.
- Twenty runs in a row of the Rust and JavaScript suites on CI with no failure, recorded (item 4).
- The napi-rs, UniFFI and PyO3 rows of RELEASING.md, "What gets built", which read as if built, and the "not released" log entries of `size/README.md` (item 5).
- npm trusted publishing (item 8): tried in 0.8.0-rc.1 and failed with `ENEEDAUTH`; 0.8.0-rc.2 publishes with the `NPM_TOKEN` secret again. Trusted publishing needs a trusted publisher configured on each of the 16 packages before the workflow drops the token.
- The proofs of 0.5, 0.6 and 0.7, and every proof against a release after 0.4.0, in `starside-io/nightside-proofs` (item 10).
- The sources of spec/carriers/dns.md other than those of N12, fetched again and their section numbers checked (item 11).

## Sources

| What | Document | Link | Read on |
|---|---|---|---|
| npm trusted publishing: npm 11.5.1 or later, Node 22.14.0 or later, GitHub-hosted runners, `id-token: write`, the fields per package (organization or user, repository, workflow filename, environment), allowed actions and the dist-tag permission, the 2 day expiry, no check on save, up to 10 publishers per package, provenance by default, "Require two-factor authentication and disallow tokens", the `workflow_call` and `workflow_dispatch` caveat | npm Docs, "Trusted publishing for npm packages" | [docs.npmjs.com/trusted-publishers](https://docs.npmjs.com/trusted-publishers) | 13 December 2026, through a summary of the page, not word for word |
| pnpm publish: trusted publishing and provenance documented for pnpm 12 (the page cites features added in 12.7.0 and 12.27.0); no version given for when trusted publishing was added | pnpm docs, `pnpm publish` | [pnpm.io/cli/publish](https://pnpm.io/cli/publish) | 13 December 2026, through a summary of the page |
| No source found stating pnpm 10 support for trusted publishing | Web search | none | 13 December 2026 |
