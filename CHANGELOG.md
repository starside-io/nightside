# Changelog

## 0.6.0

Not released. This is a draft for 0.6.0, written with the specification; nothing below is built yet, and the build phase will complete it.

Several drops, one inbox: one sealed message is held by several independent drops, so it survives the loss of all but one (spec/carriers/http.md, H36 to H43, decisions 79 to 93). Wire version 1 is unchanged: no field is added, no endpoint, no error code and no carrier kind.

### Specification

- A sender seals once and sends the same envelope to every drop address its route allows (every `http` and `onion` address, under the route rules of spec/carriers/onion.md, O4), where 0.5 used the first one (H37, H38).
- A send succeeds when at least one address commits the envelope; the sender may require more as a local setting, and is told which addresses failed and why (H38).
- A large message is uploaded to each address on its own (H38).
- The owner reads from every reachable drop, keeps one copy per envelope id, fetches another drop's copy when one fails to open, and keeps a record of the ids it has taken (H39).
- The owner acknowledges a message it has opened and stored at every drop that listed it, and a copy that failed to open only at the drop that served it; a copy on a drop it never reaches again goes when that drop's retention ends (H40).
- Receipts are asked, and a reply posted, at every address (H41).
- Adding or removing a drop is an ordinary descriptor update (H42).
- Drops do not change, and do not talk to each other.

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
