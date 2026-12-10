# Changelog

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
