# Changelog

## 0.7.0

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

Everything built since 0.2.0. The 0.3 work (multi-part messages) and the 0.4 work (receipts, replies and discovery) ship together in this release: there is no 0.3.0 release. Wire version 1 is unchanged: receipts and replies use the header and manifest fields it already reserved, and add no field.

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
