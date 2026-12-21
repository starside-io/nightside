# Changelog

## Unreleased

- The CLI's DNS over HTTPS lookups (`--doh`, for a name address and for `send --via dns`) now speak HTTP/2. Over `https` the TLS handshake offers HTTP/2 first and HTTP/1.1 second (ALPN `h2`, then `http/1.1`); when the server picks HTTP/2 the query goes over it, and when it picks HTTP/1.1 or nothing the query goes over HTTP/1.1 as before, so every server that worked still works. RFC 8484, section 5.2, makes HTTP/2 the minimum recommended version, and several public servers now refuse HTTP/1.1: `https://dns.quad9.net/dns-query` reset the connection or answered 505, and `https://dns11.quad9.net/dns-query`, `https://dns.digitale-gesellschaft.ch/dns-query`, `https://doh.applied-privacy.net/query` and `https://doh.dns4all.eu/dns-query` answered 505. The request, the size limits, the timeouts, the certificate checks (rustls with ring and the bundled webpki-roots) and the response checks are the same in both versions. With `--tor-proxy` the HTTP/2 connection goes through the same SOCKS tunnel, with the run's username and password, and the proxy resolves the host. Every other request of the CLI stays HTTP/1.1. spec/discovery.md documents the HTTP version (D5, decision 8); nothing on the wire of Nightside changes.
- New dependencies of nightside-cli only, pinned exactly: `h2` 0.4.21 (the HTTP/2 client), `tokio` 1.55.0 with `rt`, `net` and `time` only (a current-thread runtime made for one lookup), `tokio-rustls` 0.26.6 with `ring` and `tls12` (TLS for the HTTP/2 connection over the rustls already used by ureq) and `webpki-roots` 1.0.12 (the trust anchors ureq already bundles, named directly to build the same TLS configuration).

## 1.0.0

The code of 0.8.0-rc.2 with the version set to 1.0.0: no feature, no wire change, no behaviour change and no dependency change since that release candidate. This release ships the 0.7 work and the 0.8 work (the two sections below) together: there was no 0.7.0 or 0.8.0 release, only release candidates, 0.7.0-rc.1, 0.8.0-rc.1 (whose npm jobs failed) and 0.8.0-rc.2.

- Wire version 1 is stable from 1.0.0: a breaking change to it needs a new wire version.
- The public API of the crates, the npm packages and the CLI is stable from 1.0.0: a breaking change needs a 2.0.
- Nothing has been audited by an outside party. There was no outside audit before 1.0, and 1.0.0 shipped without one.

What the roadmap and docs/design/hardening-0.8.md had left for 1.0 and is not done is listed under "After 1.0" in docs/design/roadmap.md. spec/schema.md decision 43 keeps a descriptor serial or expiry out of wire version 1, for a later wire version; spec/carriers/http.md decision 29 records that nothing is registered at 1.0.0.

## 0.8.0 (not released on its own: shipped in 1.0.0)

There was no 0.8.0 release, only release candidates, 0.8.0-rc.1 and 0.8.0-rc.2. The 0.8 work below ships in 1.0.0, together with the 0.7 work (the section below).

Hardening for 1.0: no new feature, close what is open (docs/design/hardening-0.8.md). Wire version 1 is unchanged: no field is added, no endpoint, no error code and no answer text. The only behaviour changes are the DNS drop's abuse limits (spec/carriers/dns.md, N12, decisions 17 to 23) and how two writers share one messages folder (spec/plugins.md, P10, decisions 30 to 32).

### Fixes

- A message could be lost. Up to 0.7 `nightside inbox` wrote a message that fits the compact cap straight into `DIR/<id>`, part by part, so a CLI killed between two part writes left a half-written `DIR/<id>`, which the next run took as a message taken (H39) and acknowledged at every drop. Every stored message now reaches `DIR/<id>` by one rename of a whole working directory, in `nightside inbox --at`, `nightside inbox --folder` (which writes into `.<id>.opening`) and `nightside_collect` (which writes into `<id>.collect-<r>`). The first rename wins and the other writer counts the id as taken (P10, rules 1 to 3).
- `nightside_collect` no longer removes the CLI's `<id>.partial`, the resume cache of a large message, and removes its own `<id>.collect-<r>` directories after 24 hours (P10, rule 4).
- The drop's Docker image now has a store directory the drop accepts, owned by the drop's user with mode 0700. Before, the directory came out with mode 0755, so every published image failed to start on a new named volume. A volume first created from an image up to 0.7.0-rc.1 must be removed and created again (deploy/docker/README.md).
- `serveDns` with port 0 picks again, up to 16 times, when TCP holds the port the system gave UDP, as the Rust drop does. A named port still fails at once.
- `nightside-drop` stops on `SIGINT` even when it was started with `SIGINT` ignored, as a background job of a non-interactive shell is: it sets `SIGTERM` and `SIGINT` back to their default action before it blocks them, since an ignored signal is discarded and never reaches its waiting thread.

### DNS drop limits

- Both DNS drops build N12 of spec/carriers/dns.md, with the owner's numbers of 13 December 2026 (decisions 21 and 22). A source key is the query's address cut to an IPv4 /24 or an IPv6 /56, kept in memory only for at most 600 seconds, at most 4,096 of them, never logged or stored.
- Over UDP, each source key gets at most 50 answers a second, in bursts of up to 200. A query over that is not processed: in turn, one gets the question back with TC set and no records, the next gets nothing. TCP queries are not counted.
- Each source key holds at most 8 unfinished messages per zone, over UDP and TCP together; a first frame beyond that gets `busy`.
- Over UDP no answer is more than 4 times its query; a longer one is sent as the question with TC set.
- `nightside-drop`: `--dns-rate PER_SECOND`, `--dns-burst COUNT` and `--dns-open-per-source COUNT` (50, 200 and 8; `0` turns that limit off).
- `@starside-io/nightside-carrier-dns/server`: `rate`, `burst` and `maxOpenPerSource` in `serveDns` and `NameServer` (the same defaults), the new `Limits` type, and `sourceKey`, which cuts an address to its key for a caller of `NameServer.answer`.
- `@starside-io/nightside-carrier-dns/server` answers at most 64 UDP queries at once; a datagram beyond that is dropped unprocessed, with no answer, as one over the rate is (decision 23). A fixed bound, not a setting. The slot is freed whatever the answer does, a clock that throws or a send on a closed socket included. `nightside-drop` answers UDP one datagram at a time and needs none.

### Changed

- `@starside-io/nightside-carrier-dns` is simplified and lighter: each entry point loads only its side, with no change to any frame, query or answer.
- `@starside-io/nightside-carrier-dns/server` no longer exports `LIFETIME`, `DEFAULT_MAX_OPEN`, `DEFAULT_MAX_DONE`, `MAX_CONNECTIONS`, `MAX_QUERIES`, `QUERY_MAX`, `IO_TIMEOUT_MS` and `CONNECTION_DEADLINE_MS`, and its `Assembler` no longer has the `openCount` and `doneCount` accessors. The values stay the same (64 open and 4,096 done assemblies per zone, each living 600 seconds; 16 TCP connections, 64 queries each, queries of at most 4,096 bytes, a 10 second idle timeout and a 30 second life). `Assembler` takes a fourth argument, the opening limit per source key.
- `@starside-io/nightside-mcp` is simplified and lighter, with no change to any tool, schema, result, error code or sentence.
- `nightside-cli`: no change in commands or output besides the folder rules above. `nightside-drop`: the DNS limits above, nothing else.

### Tests and CI

- The test harnesses of both languages bind port 0 and read the bound port back, retry DNS probes within a deadline, wait for a log line or a condition with a deadline in place of a sleep, take a closed pipe to a child as its answer, and give wall clock checks more slack. The leak check of `@starside-io/nightside-form` finds hyphenated receipt words.
- `NIGHTSIDE_REQUIRE_BINARIES=1`, set in CI, makes a test that needs the built `nightside` and `nightside-drop` fail when they are missing, where it used to skip.
- The MCP protocol test and the CLI end-to-end test read the release version from `package.json` instead of a written constant.
- The `ci`, `conformance` and `size` workflows also run on pushes to `phase-*` branches and on demand.
- New `examples` workflow: `examples/several-drops/run.mjs --docker` builds the drop image and runs the several-drops walkthrough under Docker Compose on `ubuntu-24.04`.
- New tests for P10: the CLI interrupted in the middle of a large message, then `nightside_collect`, then the CLI resuming only the chunks it lacked; both writers at once; the CLI killed between two part writes.

### Conformance

- `--adapter PATH`, repeatable, loads an adapter from a file outside the repository; an example adapter is in `conformance/examples/`.
- Every case that does not apply carries a reason and who declared it, and the summary counts them per binding. A case with no declared reason, or one an adapter says it supports, fails; a binding that is not built fails every check.
- Check 2 now runs its second part: both bindings seal one message with a receipt from given entropy and must agree byte for byte. Reproducing the sealed vectors stays not applicable.
- New QR reader vectors: `xwing-one-recipient-f2667-interleaved`, `base32-remainder-0-interleaved`, `-2-`, `-4-`, `-5-` and `-7-interleaved`, and `max-payload-f2667-interleaved`, each writer vector interleaved with another set. The file and folder name lists gain `xwing-three-chunk-part`, whose envelope is `streamed:xwing-three-chunk-part`, built again by rule. Existing entries are unchanged.
- spec/carriers/qr.md, "Test vectors", asks for repeats only for a writer vector of more than one frame (decision 9): a one-frame set completes on its first scan, so no vector can pin what a repeat does.
- `test-vectors/README.md` maps every case the armor, file, folder, QR and DNS specs say the vectors must cover to the vectors that cover it, and names the cases with no vector. The sources of spec/carriers/file.md, folder.md and qr.md were fetched again and recorded.

### Sizes

- Four budgets reset by the documented rule (the measured gzip size rounded up to the next 1,024 bytes, plus 2,048), on the owner's word of 13 December 2026: `@starside-io/nightside` 58,368 bytes gzip, `@starside-io/nightside/open` 25,600, `nightside-wasm/owner` 312,320 and `@starside-io/nightside-carrier-qr` 11,264 (size/README.md). The budgets of `@starside-io/nightside-mcp` and `@starside-io/nightside-carrier-dns/server` are unchanged: the owner declined raising them on 14 December 2026, and the two packages were simplified instead.

### Specification

- spec/carriers/file.md, Threat notes, "Platform metadata": FAT32 and exFAT hold neither the macOS extended attributes nor the Windows zone identifier stream; a copy from Windows loses the stream, a copy from a Mac keeps the attributes in `._` files. The note says how a sender on a Mac avoids them (`xattr`, `cp -X`, `ditto --norsrc`, `dot_clean -m`), that the provenance attribute is reported to be protected, and no longer says that an attachment drops the metadata.

### Release

- The libraries are packed by pnpm, checked, and published by npm, with provenance. npm publishes with the `NPM_TOKEN` secret, as before: 0.8.0-rc.1 tried trusted publishing (OIDC) only and failed with `ENEEDAUTH`, since no trusted publisher is configured on npmjs.com, and 0.8.0-rc.2 restores the token (RELEASING.md, step 7; packaging/README.md). crates.io is unchanged.

## 0.7.0 (not released on its own: shipped in 1.0.0)

There was no 0.7.0 release, only a release candidate, 0.7.0-rc.1. The 0.7 work below ships in 1.0.0, together with the 0.8 work above.

The owner's operations as tools for an agent, on the owner's own machine: a new package, `@starside-io/nightside-mcp`, with a stdio MCP server of nine tools, processors the owner's own program passes in, and the same tools for a plugin-seed app (spec/plugins.md, P1 to P17, decisions 1 to 29). Everything runs after a message is opened, where the owner's key is. Wire version 1 is unchanged: no field is added, no endpoint, no error code, and no drop changes.

### Specification

- New spec/plugins.md. The six plugin points, and which of them exist as interfaces (P1). The processor, the one point 0.7 defines: a function the owner's own program passes in, given the checked facts and the sender data of a stored message, with a closed result of labels, a note and `keep` or `discard` advice; it runs after the message is stored and never causes it to be lost, deleted or acknowledged (P2 to P5).
- The MCP server: MCP revision `2026-07-28` and the `initialize` handshake of `2025-11-25`, over stdio only (P6); settings given at start, never by a tool (P7); the key file read per call and wiped after (P8); nine tools (P9); a messages folder shared with `nightside inbox --out-dir` (P10); results and errors (P11, P12).
- The same tools for a plugin-seed app (P13); message references, labels and events for other modules such as Fellowship and Reverie (P14); the security rules (P15); and what reading tips with a hosted model discloses (P16).

### Rust

- `nightside-core`: the key file codec (`key_file`, feature `open`) and the text form of the `reply-to` file (`reply_file`) move here from the CLI, with no I/O, so the owner WebAssembly build uses the same code.
- `nightside-cli`: no change in behaviour or output; it reads and writes the key file and `reply-to` through `nightside-core`.
- `nightside-drop`: no change.

### JavaScript

- New package, published for the first time: `@starside-io/nightside-mcp`, released at the same version as the other libraries, with `@starside-io/nightside` pinned to it exactly as its only runtime dependency. Node only, ESM only.
  - The `nightside-mcp` binary: a stdio MCP server with no MCP SDK and no listening socket. Settings `--key`, `--at`, `--doh`, `--dir`, `--allow-profile`, `--enable` (and `NIGHTSIDE_KEY`, `NIGHTSIDE_AT`, `NIGHTSIDE_DOH`, `NIGHTSIDE_DIR`, `NIGHTSIDE_ALLOW_PROFILE`, `NIGHTSIDE_ENABLE`).
  - Nine tools: `nightside_status`, `nightside_descriptor`, `nightside_inbox`, `nightside_collect`, `nightside_messages`, `nightside_read`, `nightside_label`, `nightside_ack` and `nightside_reply`. Collecting stores messages in the folder and acknowledges nothing. `nightside_ack` and `nightside_reply` are listed only with `--enable ack` or `--enable reply`, and change nothing without `confirmedByUser: true`. Sender data comes back only inside a member named `untrusted`. Tools show sender data for every profile but `tip`, unless the server is started with `--allow-profile tip`.
  - The server reaches the `http` addresses of the descriptor only: onion addresses are skipped and reported. `nightside inbox --out-dir` with the same folder covers onion drops and folders.
  - `serve(config)` starts the same server from the owner's own program, with processors (`processors`, `processorTimeout`, 30 seconds each by default).
  - The `/tools` entry point: `nightsideTools`, `NightsideToolError`, `resolveRef` and `moduleFragment`, for a plugin-seed app, which loads none of the stdio server.
- `@starside-io/nightside` (`/open`):
  - New `readKeyFile(bytes)`: decodes the key file `nightside init` writes, with the CLI's own decoder, into the fingerprint, the owner seeds, the device keys and `wipe()`. It reads no file.
  - New `readReplyTo(bytes)` and `replyToText(target)`: read and write the `reply-to` file byte for byte as the CLI does.
  - New `describeDrop(drop)`: verifies a descriptor and returns every carrier, profile and recipient, the suites and the limits.
  - `open`, `openHead` and `readMessage` also give `profile`, the header's profile by name.
  - `collect` passes `store` the address the opened copy came from and the latest commit hour any address listed for it, and an entry of `errors` for a fetch, an open or a `store` names the envelope `id`. Existing callers keep working.
- `@starside-io/nightside-carrier-http`, `-drop`, `-form`, `-carrier-file`, `-carrier-qr`, `-carrier-dns` and `-carrier-folder`: no change besides the version.

### Tests

- `packages/mcp` covers the build checks of P17 (1 to 12) against drops of both bindings, JavaScript and Rust, over loopback.

### Packaging

- The release publishes nine JavaScript libraries, `@starside-io/nightside-mcp` last, and checks each one's version against the tag.

### Sizes

- Three budgets were raised to exactly their measured size for the new owner calls: `@starside-io/nightside` (56,221 bytes gzip), `@starside-io/nightside/open` (23,502) and `nightside-wasm/owner` (309,556). The two entry points of `@starside-io/nightside-mcp` got budgets of 71,680 and 67,584 bytes gzip (size/README.md).

## 0.6.0

Several drops, one inbox: one sealed message is held by several independent drops, so it survives the loss of all but one (spec/carriers/http.md, H36 to H43, decisions 79 to 93). Wire version 1 is unchanged: no field is added, no endpoint, no error code and no carrier kind. The drops do not change and do not talk to each other; the clients do the work. With one drop address, everything behaves as in 0.5.

### Specification

- A sender seals once and sends the same envelope to every drop address its route allows (every `http` and `onion` address, under the route rules of spec/carriers/onion.md, O4), where 0.5 used the first one (H37, H38).
- A send succeeds when at least one address commits the envelope; the sender may require more as a local setting, and is told which addresses failed and why (H38).
- A large message is uploaded to each address on its own (H38).
- The owner reads from every reachable drop, keeps one copy per envelope id, fetches another drop's copy when one fails to open, and keeps a record of the ids it has taken (H39).
- The owner acknowledges a message it has opened and stored at every drop that listed it, and a copy that failed to open, if at all, only at the drop that served it; a copy on a drop it never reaches again goes when that drop's retention ends (H40).
- Receipts are asked, and a reply posted, at every address (H41).
- Adding or removing a drop is an ordinary descriptor update (H42).

### Rust

- `nightside-cli`:
  - `send` seals once and sends to every drop address the route allows, at once for whole envelopes and in turn for uploads. Each address that did not commit is printed on standard error with its reason, then `N of M addresses committed`; the envelope id goes to standard output once at least one address committed. With one address the output is as in 0.5.
  - New flag `send --min-drops N` (1 by default): with fewer committed addresses the command exits with 1 and its last line names the addresses that hold the copy.
  - The receipt words are shown once, after the last outcome when at least one address committed, even when the send fails for want of `--min-drops`; with an upload to any address, before the uploads start.
  - `send --resume` goes only to the addresses still pending; `send --pending` lists one line per pending address; the state file keeps one `addr` line per pending address and still reads a file 0.5 wrote.
  - `inbox` lists every address, reports and skips the ones that do not answer, keeps one copy per envelope id, tries the next address's copy when one fails its id check or does not open, and acknowledges at every address that listed a stored message (`acknowledged N message(s) at ADDRESS`). `DIR/<id>` is the record of ids taken: a copy found later is acknowledged, not delivered again. `--ack-failed` acknowledges a failed copy only where it failed. The run exits with 0 when at least one address was listed and every message was written.
  - `receipt` asks every address and reads the answers together; `reply` posts the same reply bytes to every address.
- `nightside-drop`: no change.

### JavaScript

- `@starside-io/nightside`:
  - `send` and `sendMessage` send to every `http` address (every `onion` address for an onion `to`), at once, and resolve with `committed`, `tried` and `addresses` (one `{ address, outcome, error?, mode? }` per address). New options `minDrops` (default 1) and `timeout`. New `SendError` (code `min-drops`) with the same report, new `dropAddresses`, and new `createUploads` (one upload per address, the message sealed once).
  - New `collect(drop, owner, keys, store, options)`: lists every address, keeps one copy per envelope id, tries another address's copy when one fails, and acknowledges at every address that listed a stored message. The record of ids taken is the caller's (`taken`, with `has` and `add(id, hour)`); `ack: false` and `ackFailed` (off by default). Wrong keys, and transport or status errors, are reported and never acknowledged.
  - `checkReceipt` asks every address and reads the answers together; `postReply` posts to every address and resolves with the report.
  - `inbox`, `fetchMessage`, `fetchHead`, `fetchChunk` and `ack` stay one address per call.
- Upgrading from 0.5, a caller must change:
  - `send` and `sendMessage` now go to every `http` address where 0.5 used the first: pass `address` to keep one. A failure at one of several addresses no longer rejects: check `committed`, or set `minDrops`. When none commits, the rejection is a `SendError` (with one address, its own error, as before). `id` and `idText` are unchanged.
  - `postReply` resolves to the report in place of `undefined`, and a 404 or 409 at one of several addresses no longer rejects. `checkReceipt` asks at every address.
  - `createUpload` still uses the first address; use `createUploads` or `sendMessage` for every address.
  - `SendOptions.address`, `CheckReceiptOptions.address` and `UploadOptions.address` also take a list. `Upload.send()` resolves to `{ id, idText }` (the new type `EnvelopeId`).
- `@starside-io/nightside-carrier-http`: re-exports the same, `createUploads` from `/upload`.
- `@starside-io/nightside-form`: seals once and sends to every `http` address, or every onion address for an onion `to`. When some addresses did not take the message, it says so with the new string `sentSome` ("Your message was sent to {committed} of {tried} drop addresses.") in place of `sent`; when none did, it fails with the first address's cause. A large message goes as one upload per address. One request may take 120 seconds by default, 300 seconds through an onion address, so a hung address never holds the form. `<nightside-receipt>` asks every address.
- `@starside-io/nightside-drop`: no change.

### Example and conformance

- `examples/several-drops/`: a compose file running three drops on loopback and nothing else, and a walkthrough (send, stop two drops, read from the one left, start them again, a send with `--min-drops 2`), with `run.mjs` running the same walkthrough without Docker. A local demo over plain HTTP, not a deployment.
- Conformance check 16: the H43 checks, for each client binding against three drops of each drop binding, over loopback, with a test double in front of each drop that can be down, hang, cut uploads or serve changed chunks under the true header.

### Sizes

- Every JavaScript entry point and WebAssembly build is within its budget, with no budget changed. `@starside-io/nightside` (55,203 of 55,296 bytes gzip) and `@starside-io/nightside/open` (22,493 of 22,528) are within 100 bytes of theirs (size/README.md).

## 0.5.0

Four new carriers move the same sealed envelope by other media: a file, QR codes, DNS queries and a shared folder (spec/carriers/file.md, qr.md, dns.md and folder.md). Wire version 1 is unchanged: no field is added, and no byte of the envelope or the descriptor changes.

### Carriers

- File carrier (spec/carriers/file.md): a message or a descriptor as a file, told apart by its first byte, named `{id}.nightside`, written by temporary name and rename.
- QR carrier (spec/carriers/qr.md): a message or a descriptor as numbered QR codes (`NS1M/...`, `NS1D/...`), read back in any order, with the project's own QR encoder in Rust and in JavaScript.
- DNS carrier (spec/carriers/dns.md): a small message (at most 4,096 bytes) sent as DNS queries under a zone delegated to the drop, which answers as the zone's name server and commits into its store. Only when the person asks for it.
- Folder carrier (spec/carriers/folder.md): senders write `{id}.nightside` into a shared or synced folder; the owner reads, stores and removes.

### Rust

- `nightside-carriers`: new features `file`, `qr`, `dns` and `folder`, each with no I/O; `HttpDrop::commit_envelope_sync`, which commits a whole envelope with the checks of `POST {addr}/messages`, for the DNS name server.
- `nightside-discovery`: its DNS message codec reads and writes TXT answers and the `SOA` and `NS` records an authoritative server needs.
- `nightside-drop`: a `dns` feature (off by default, no new crate) with `--dns-listen ADDR:PORT`, which answers DNS for the zones of the descriptor's dns carriers over UDP and TCP.
- `nightside-cli`:
  - `seal --out DIR` writes `DIR/{id}.nightside`.
  - New command `qr`: shows a message or a descriptor as QR codes on the terminal, as SVG files (`--svg DIR`) or as frame texts (`--text`), with `--frame-bytes` and `--level`; `qr --read --out FILE` reads frames as lines of text.
  - `send --via dns`, with `--dns-server ADDR:PORT` or `--doh URL`.
  - `send --folder DIR` and `inbox --folder DIR --out-dir DIR [--no-ack]`.
  - `open` refuses a descriptor file, and `seal --to` and a descriptor file given to `send`, `inbox`, `receipt` or `reply` refuse a message file, with an error that names what was found.
  - `descriptor` refuses to sign a dns carrier without an http or onion carrier.

### JavaScript

- New packages, published for the first time: `@starside-io/nightside-carrier-file`, `@starside-io/nightside-carrier-qr`, `@starside-io/nightside-carrier-dns` (with a `/server` entry point) and `@starside-io/nightside-carrier-folder` (Node only). They are released at the same version as the four existing libraries, and `-carrier-file` and `-carrier-folder` pin `@starside-io/nightside` to it exactly.
- `@starside-io/nightside-drop`: `Drop.commit(envelope, {cap})`, which commits a whole envelope with the checks of `POST {addr}/messages`, for the DNS name server.
- `@starside-io/nightside/armor`: `envelopeId(envelope)`, the 32-byte envelope id of a compact envelope.

### Packaging

- The drop's Docker image (`ghcr.io/starside-io/nightside-drop`) is built with the drop's `dns` feature and exposes 53/udp and 53/tcp next to 8787. DNS stays off unless `--dns-listen` is given. The `nightside-drop` crate on crates.io and the CLI archives keep the default features.
- The release publishes the eight JavaScript libraries in dependency order, and checks each one's version against the tag.

## 0.4.0

Everything built since 0.2.0. The 0.3 work (multi-part messages) and the 0.4 work (receipts, replies and discovery) ship together in this release: there is no 0.3.0 release. Wire version 1 is unchanged: receipts and replies use the header and manifest fields it already reserved, and add no field. The pieces below are tested by this repository's checks: 594 Rust tests and 523 JavaScript tests passing at the last full run, and the conformance suite, with both implementations agreeing on uploads, receipts, replies and discovery.

### Large messages and resumable uploads (the 0.3 work)

- `nightside-core`: a streaming sealer and opener, so a message is sealed and opened chunk by chunk (1 MiB chunks), with no I/O.
- Both drops (`nightside-drop` and `@starside-io/nightside-drop`): the upload API (`POST {addr}/uploads`, `PUT {addr}/uploads/{id}/{part}/{n}`, `POST {addr}/uploads/{id}/commit`) with resume, expiry and sweep, and reading a message by pieces (`GET {addr}/messages/{id}/head`, `GET {addr}/messages/{id}/{part}/{n}`).
- `nightside-carriers` and `@starside-io/nightside-carrier-http`: the upload client and the head and chunk reads.
- CLI: `send` uploads large messages and resumes them (`--resume`, `--pending`, `--discard`, `--state-dir`); `inbox`, `open` and `inspect` stream large messages chunk by chunk.
- `@starside-io/nightside`: streaming seal, the upload client in the new `/upload` entry point (`sealStream`, `sendMessage`, `createUpload`), and chunked reading in `/open`.
- `@starside-io/nightside-form`: files above the compact cap are sent as uploads, with progress, cancel and continue.

### Receipts and replies (the 0.4 work)

- `nightside-core`: receipt phrase, receipt token and receipt id derivations, the reply key and the reply signature (feature `receipt`).
- Both drops: `GET {addr}/receipts/{token}` and `POST {addr}/replies/{receipt-id}`, with their storage; the Rust drop turns them off with `--no-receipts`.
- CLI: receipts by default on the `tip` and `contact` profiles (`--no-receipt`), and the new `receipt` and `reply` commands.
- `@starside-io/nightside`: `seal`'s `receipt` option, `ReceiptPhrase`, `checkReceipt`, `sealReply` and `postReply`.
- `@starside-io/nightside-form`: shows the ten receipt words once, and adds the `<nightside-receipt>` element to check a receipt and read a reply.

### Addresses and DNS discovery (the 0.4 work)

- New crate `nightside-discovery`, published for the first time: key addresses and name addresses, the DNS TXT record, the DNS over HTTPS message codec and verification, with no I/O.
- `@starside-io/nightside`: the new `/discovery` entry point (`parseAddress`, `resolve`), with DNS over HTTPS through `fetch`.
- CLI: `send` to key and name addresses with `--doh URL` (no default server), and `descriptor --print-dns`.
- `@starside-io/nightside-form`: key and name addresses in `to`, with a `doh` attribute.
- Both drops can serve the form's on-demand reply and discovery modules next to the form bundle.

### Packaging

- NOTICE for the EFF large wordlist (CC BY 4.0), which the `receipt` feature embeds: shipped with `nightside-core`, `nightside-cli` (crate, release archives and npm platform packages), `@starside-io/nightside` and `@starside-io/nightside-form`.
- The release checks every publishable crate's version against the tag, and the crates publish order against the dependency graph (`packaging/crates.sh`).
- Removed the private, unused `carrier-relay` and `owner-web` package stubs. They were never published.
- Toolchain unchanged: Rust 1.94.0.

## 0.2.0

The first release for senders whose browser runs no script, and for onion addresses. Wire version 1 is unchanged. No package embeds Tor.

### Specification

- The armor text block (spec/armor.md, A1 to A6), the no-script paths `POST {addr}/paste` and `POST {addr}/file`, the no-script page, a drop serving the form bundle itself, and the client rules for onion addresses (spec/carriers/onion.md), each normative and built in this release.

### Rust

- New crate `nightside-armor`, published for the first time: the armor text block with a strict standard base64 codec, and its test vectors.
- `nightside-cli`: `seal --armor` writes the text block, and `open` and `inspect` read either form. `send` and `inbox` reach onion addresses through the SOCKS port of a Tor the user runs, with `--tor-proxy` and `--via`: SOCKS5 with remote name resolution, no DNS for onion names, fail closed without a proxy, a fresh circuit label per operation, never a clearnet fallback. No Tor library and no new third-party dependency.
- `nightside-drop`: the no-script paste and file paths, the no-script page and the optional form bundle, off by default, from one multipart parser and one set of HTML pages shared with the JavaScript drop. It stops cleanly on SIGTERM and SIGINT.

### JavaScript

- `@starside-io/nightside`: the `/armor` entry point, and the onion address rule in the sender: an onion `to` posts only to the descriptor's onion address and is refused when none is listed.
- `@starside-io/nightside-drop`: the same no-script paths, page and form bundle as the Rust drop.
- `@starside-io/nightside-form`: sends to the onion address for an onion `to`, and links the no-script page as the fallback when scripts are off.

### Tests

- HTTP vectors for the no-script paths and a conformance check that both drops answer them byte for byte the same; a conformance check that the Rust and JavaScript armor agree.

### Packaging

- The drop's Docker image, holding the drop binary only, with Tor run as its own container, a compose example with Tor beside it, and its release job.
- The drop WebAssembly size budget reset for the new code.

## 0.1.0

The first release, built on specification draft 2: the wire version 1 schema, sealing and the HTTP carrier, one compact envelope per message. Nothing has been audited.

### Rust

- `nightside-core`: deterministic CBOR and the wire objects, seal and open on libcrux and hpke-rs, signed descriptors and the owner fingerprint, and signed owner requests, with no I/O. Text parts must be valid UTF-8, and `archive` is refused on profiles other than `tip`.
- `nightside-carriers`: the HTTP drop handler and client, with no I/O.
- `nightside-drop`: the drop server, with a folder store.
- `nightside-cli`: `init`, `descriptor`, `seal`, `open`, `send`, `inbox`, `inspect` and `fingerprint`, with `--from` for sender details; `--profile-archive` only on the `tip` profile.
- `nightside-protocol`: the public crate.
- `nightside-wasm`: the sender, owner and drop WebAssembly builds behind the npm packages.

### JavaScript

- `@starside-io/nightside`: `readDescriptor`, `seal` and `open` through WebAssembly, the HTTP carrier client, sender details, drop limits and `NightsideError` codes, and `setSenderWasm` to supply verified module bytes.
- `@starside-io/nightside-carrier-http`, `@starside-io/nightside-drop` (a request handler and stores) and `@starside-io/nightside-form` (a web component and a one-file build, with a contact details field and an early size check).
- `@starside-io/nightside-cli`: an npm launcher that runs the platform binary, with no install script.

### Tests

- Test vectors for encoding, sealing, signed descriptors and the HTTP carrier, and a cross-implementation conformance suite.
- CI: feature set checks, a lockfile diff, the `forbid(unsafe_code)` check, `cargo deny`, and size budgets for the WebAssembly builds and the form.

### Packaging

- One release workflow started by the tag: the CLI archives built with dist, `SHA256SUMS` and GitHub build attestations, npm with provenance, crates.io, and a Homebrew formula. Signing with minisign was dropped before the release.
- Rust 1.94.0, pinned.
- A contact form demo in `examples/contact-form`.
