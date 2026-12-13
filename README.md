# Nightside

A protocol for sealed drops: a sender encrypts a message to an owner's keys before it leaves the device, any carrier moves the sealed bytes (HTTP drops, onion services, DNS, a file, a QR code), and only the owner opens it.

Status: version 0.7.0, built on specification draft 2. It adds tools for an agent on the owner's machine (`@starside-io/nightside-mcp`) to 0.6.0, which added several drops for one inbox to 0.5.0, which added the file, QR, DNS and folder carriers to 0.4.0, which carried the 0.3 work (multi-part messages) and the 0.4 work (receipts, replies and discovery) together: there was no 0.3.0 release. Nothing has been audited: do not rely on it to protect sources yet ([SECURITY.md](SECURITY.md)).

## Install

```
brew install starside-io/tap/nightside
npm install -g @starside-io/nightside-cli
cargo install nightside-cli        # needs Rust 1.94 or newer
```

Every channel, what each one checks, and the GitHub release archives: [docs/install.md](docs/install.md).

Libraries on npm, version 0.7.0:

- `@starside-io/nightside`: seal, send, list, fetch, open and acknowledge from a browser or Node, through WebAssembly, and the armor text block (`@starside-io/nightside/armor`).
- `@starside-io/nightside-carrier-http`: the HTTP carrier on its own (`getDescriptor`, `send`, `inbox`, `fetchMessage`, `ack`).
- `@starside-io/nightside-drop`: a drop as one web-standard request handler over a store you choose, with optional no-script paths.
- `@starside-io/nightside-form`: a web component that seals in the sender's browser and posts to a drop.
- `@starside-io/nightside-carrier-file`: a sealed message or a descriptor as a `.nightside` file (from 0.5).
- `@starside-io/nightside-carrier-qr`: a sealed message or a descriptor as numbered QR codes, with its own QR encoder (from 0.5).
- `@starside-io/nightside-carrier-dns`: a small sealed message sent as DNS queries, and the name server for a drop at `/server` (from 0.5).
- `@starside-io/nightside-carrier-folder`: a shared or synced folder as a drop, in Node (from 0.5).
- `@starside-io/nightside-mcp`: the owner's operations as tools for an agent, a stdio MCP server on the owner's machine, and the same tools for a plugin-seed app at `/tools` (from 0.7).

Rust crates on crates.io: `nightside-protocol` (the public crate), `nightside-core`, `nightside-armor`, `nightside-discovery`, `nightside-carriers`, `nightside-drop` and `nightside-cli`. The drop also ships as a Docker image, `ghcr.io/starside-io/nightside-drop` ([deploy/docker](deploy/docker/README.md)), holding the drop only, built with its DNS name server (off unless `--dns-listen` is given).

## What works today

- Rust core (`crates/nightside-core`): sealing, opening, descriptors and deterministic CBOR, with no I/O.
- CLI (`crates/nightside-cli`): `init`, `descriptor`, `seal`, `open`, `send`, `inbox`, `inspect`, `fingerprint`. `seal --armor` writes the armor text block, and `open` and `inspect` read either form. `send` and `inbox` reach onion addresses through a Tor you run, with `--tor-proxy socks5h://HOST:PORT` and `--via onion|http`: no Tor inside, loopback proxy only, and no fallback to the clearnet. See [its README](crates/nightside-cli/README.md).
- HTTP carrier (`crates/nightside-carriers`) and drop: the self-hosted `nightside-drop` binary ([crates/nightside-drop](crates/nightside-drop/)) and the `@starside-io/nightside-drop` request handler ([packages/drop](packages/drop/)). Both can offer the no-script paths (a page at `{addr}/paste`, paste and file upload), off by default, and can serve the form bundle; the binary stops cleanly on SIGTERM.
- Armor (`crates/nightside-armor`, `@starside-io/nightside/armor`): one envelope as a text block to paste ([spec/armor.md](spec/armor.md)).
- [`@starside-io/nightside`](packages/js/): seal, send, list, fetch, open and acknowledge from a browser or Node, through WebAssembly.
- [`@starside-io/nightside-form`](packages/form/): a web component that seals in the sender's browser and posts to a drop, onion addresses included.
- A contact form demo: `node examples/contact-form/run.mjs` ([examples/contact-form](examples/contact-form/)).
- Several drops, one inbox (from 0.6): the CLI and the libraries send one sealed message to every drop a descriptor lists and read it back from whichever drops answer ([spec/carriers/http.md, H36 to H43](spec/carriers/http.md#several-drops-h36)). A local example with three drops: `node examples/several-drops/run.mjs` ([examples/several-drops](examples/several-drops/)).
- Tools for an agent (from 0.7): [`@starside-io/nightside-mcp`](packages/mcp/), a stdio MCP server that lists, collects, reads and labels messages on the owner's machine, and acknowledges and answers them only when the owner turns that on ([spec/plugins.md](spec/plugins.md)).
- Test vectors ([test-vectors/](test-vectors/)) and a cross-implementation conformance suite: `node conformance/run.mjs` ([conformance/](conformance/)).

## New in 0.7.0

The owner's operations as tools for an agent, all on the owner's own machine, after a message is opened, with no change to wire version 1 or to any drop ([spec/plugins.md](spec/plugins.md)):

- `@starside-io/nightside-mcp`, a new package: the `nightside-mcp` binary, a stdio MCP server (revision `2026-07-28`, and the `initialize` handshake of `2025-11-25`) with nine tools: `nightside_status`, `nightside_descriptor`, `nightside_inbox`, `nightside_collect`, `nightside_messages`, `nightside_read`, `nightside_label`, `nightside_ack` and `nightside_reply`. Where the key file, the drop and the messages folder are is set when it starts, never by a tool. See [its README](packages/mcp/README.md).
- Collecting stores messages in a folder shared with `nightside inbox --out-dir` and acknowledges nothing. Acknowledging and replying are listed only when the owner starts the server with `--enable ack` or `--enable reply`, and each call needs `confirmedByUser: true`.
- Sender data comes back only inside a member named `untrusted`. Tips are not shown to tools unless the owner starts the server with `--allow-profile tip`: a tip read by a hosted model is disclosed to that model's provider.
- The server reaches `http` drop addresses only; for onion drops and folders, `nightside inbox` fills the same folder.
- Processors: functions the owner's own program passes to `serve`, run after a message is stored, which label it, note it and advise keeping or discarding it, and never delete or acknowledge it.
- `@starside-io/nightside-mcp/tools`: the same tools as plain data and handlers for a plugin-seed app such as Emissary, with message references, labels and events.
- `@starside-io/nightside/open`: `readKeyFile`, `readReplyTo`, `replyToText` and `describeDrop`, the header's `profile` from `open`, `openHead` and `readMessage`, and `collect`'s `store` given the address and the hour.

## New in 0.5.0

Four carriers move the same sealed envelope by other media, with no change to wire version 1 ([spec/carriers/](spec/carriers/)):

- File: a message or a descriptor as a file, told apart by its first byte, named `{id}.nightside`. CLI `seal --out DIR`; `@starside-io/nightside-carrier-file`.
- QR: a message or a descriptor as numbered QR codes, read back in any order. CLI `qr`; `@starside-io/nightside-carrier-qr`.
- DNS: a small message (at most 4,096 bytes) sent as DNS queries under a zone delegated to the drop, which answers as its name server. Only when the person asks for it. CLI `send --via dns`; `nightside-drop --dns-listen` (feature `dns`, in the Docker image, not in the default crate build); `@starside-io/nightside-carrier-dns`. Neither DNS drop has a rate limiter.
- Folder: senders write `{id}.nightside` into a shared or synced folder; the owner reads, stores and removes. CLI `send --folder` and `inbox --folder`; `@starside-io/nightside-carrier-folder`.

## New in 0.4.0

Version 0.4.0 ships the 0.3 work and the 0.4 work together; there was no 0.3.0 release. The pieces below are tested by this repository's checks (594 Rust tests and 523 JavaScript tests passing at the last full run, and the conformance suite, with both implementations agreeing on uploads, receipts, replies and discovery).

Multi-part messages (the 0.3 work):

- `nightside-core`: a streaming sealer and opener.
- Both drops: the upload API (`POST {addr}/uploads`, `PUT {addr}/uploads/{id}/{part}/{n}`, `POST {addr}/uploads/{id}/commit`) with resume, expiry and sweep, and reading by pieces (`GET {addr}/messages/{id}/head`, `GET {addr}/messages/{id}/{part}/{n}`). The Rust drop gives a request 60 seconds in total, so a 1 MiB chunk needs about 18 KB/s.
- CLI: large `send` with `--resume`, `--pending`, `--discard` and `--state-dir`, and streaming `inbox`, `open` and `inspect`. A pending upload leaves the sealed file, the drop address (from 0.6, each drop address still pending) and the owner fingerprint in the sender's state directory until it completes. `inbox` reads chunks one at a time, so reading a large message over a bad link is slower than sending it.
- `@starside-io/nightside/upload` (`sealStream`, `sendMessage`, `createUpload`) and chunked reading in `/open`; the form uploads files above the compact cap, with progress, cancel and continue.

Receipts, replies and discovery (the 0.4 work):

- The `nightside-discovery` crate and the `@starside-io/nightside/discovery` entry point (`parseAddress`, `resolve`): key addresses and name addresses, looked up over DNS over HTTPS. The CLI's `--doh URL` has no default server; the server learns the name looked up. Without DNSSEC a name address is only as trustworthy as the path to the resolver: the record's fingerprint guards against a hostile web host, not a hostile DNS provider.
- Receipts and replies in `nightside-core` (feature `receipt`, which embeds the EFF large wordlist, CC BY 4.0, attributed in [crates/nightside-core/NOTICE](crates/nightside-core/NOTICE)), and `GET {addr}/receipts/{token}` and `POST {addr}/replies/{receipt-id}` on both drops (`--no-receipts` turns them off).
- CLI: receipts by default on `tip` and `contact` (`--no-receipt`), the `receipt` and `reply` commands, and `descriptor --print-dns`. The ten words are shown on screen when typed into `nightside receipt`.
- `@starside-io/nightside`: `seal`'s `receipt` option, `ReceiptPhrase`, `checkReceipt`, `sealReply` and `postReply`. The form shows the ten words once, offers a `<nightside-receipt>` element, and takes key and name addresses in `to`, with a `doh` attribute.

Not built yet: an embedded Tor (it would be its own package), the service sealed form, proof of work, multi-part on the no-script paths, rate limiting on the drops (neither drop has a limiter on any path), and IDN conversion (name addresses take A-labels only). See [docs/design/roadmap.md](docs/design/roadmap.md).

## Proofs

Proofs live in their own repository, [starside-io/nightside-proofs](https://github.com/starside-io/nightside-proofs), and use published packages only. Against 0.1.0 they installed the CLI through npm, Cargo, Homebrew and the release archive on Linux x64 and arm64, macOS on Apple Silicon and Intel, and Windows x64 and arm64 (Homebrew on macOS and Linux x64), ran the four libraries on Node 22 and 26 on those six systems, and ran the form in Chromium, Firefox and WebKit. Against 0.2.0-rc.1 the libraries and browsers passed again, and so did the onion proof: a client with no JavaScript reaches a drop only through a real Tor onion service, submits by paste, by file and by the CLI through Tor, and the owner reads all three back through Tor, while the drop never holds plaintext. The four proofs pass against the published 0.2.0. For 0.3 a `flaky` proof is written (1 GiB through a seeded fault-injecting proxy, the sender killed and resumed, read back chunk by chunk); it was rehearsed against a local 0.3 build on an Apple Silicon Mac, where it passed, but a rehearsal proves nothing about published packages, and the proof has not yet run against published packages, which carry the 0.3 work from 0.4.0 on. For the 0.4 work no proof exists yet. Not shown by any proof yet: Tor Browser itself (the proofs README has a manual checklist), a real domain with real TLS on the open internet, and the Docker image in the onion proof (it used the crate).

## Read first

| File | What it covers |
|---|---|
| [spec/nightside.md](spec/nightside.md) | Principles, roles, objects, CBOR encoding, descriptor, HTTP API, profiles, multi-part messages |
| [spec/schema.md](spec/schema.md) | Wire schema for version 1: objects, fields, CBOR rules |
| [spec/sealing.md](spec/sealing.md) | How a message is sealed and opened |
| [spec/suites.md](spec/suites.md) | Launch suites, measurements, libraries, crypto check |
| [spec/armor.md](spec/armor.md) | Sealing locally with the CLI, the text block and the `.nightside` file |
| [spec/discovery.md](spec/discovery.md) | From an address to a drop: key address, DNS TXT, well-known |
| [spec/carriers/](spec/carriers/) | Carriers, onion services and other networks |
| [spec/carriers/http.md](spec/carriers/http.md) | The HTTP carrier: drop API and browser form |
| [spec/carriers/file.md](spec/carriers/file.md) | The file carrier: a sealed message or a descriptor as a file (from 0.5) |
| [spec/carriers/qr.md](spec/carriers/qr.md) | The QR carrier: a sealed message or a descriptor as numbered QR codes (from 0.5) |
| [spec/carriers/dns.md](spec/carriers/dns.md) | The DNS carrier: a small sealed message sent as DNS queries to a drop's name server (from 0.5) |
| [spec/carriers/folder.md](spec/carriers/folder.md) | The folder carrier: a drop that is a shared or synced directory (from 0.5) |
| [spec/archive.md](spec/archive.md) | Archive on the `tip` profile, and several drops for one message (0.6, specified in spec/carriers/http.md) |
| [spec/plugins.md](spec/plugins.md) | Plugin points, the processor, the MCP tools and the plugin-seed module, on the owner's machine (from 0.7) |
| [THREAT_MODEL.md](THREAT_MODEL.md) | Privacy, sealing modes, threats |
| [RELEASING.md](RELEASING.md) | Build targets, versions, release steps, signing |
| [docs/install.md](docs/install.md) | CLI install channels at launch and later |
| [docs/design/](docs/design/) | Repo layout, comparison, use cases, roadmap, and the original design page |
| [research/](research/) | Benches behind the crypto and encoding picks |
| [test-vectors/](test-vectors/) | Byte-exact vectors every implementation must match |
| [conformance/](conformance/) | The suite that runs every binding against the vectors and each other |

## Decided

| Item | Decision |
|---|---|
| Home | `github.com/starside-io/nightside`, Homebrew tap in `starside-io/homebrew-tap` |
| Rust crates | `nightside-protocol` plus `nightside-core`, `-cli`, `-wasm` and the rest |
| npm | `@starside-io` scope, package names prefixed `nightside-` |
| PyPI | `nightside` |
| Encoding | Deterministic CBOR (RFC 8949) on the wire, readable text through `nightside inspect` |
| Crypto | HPKE (RFC 9180) on libcrux and hpke-rs, suites `mlkem1024-p384` and `xwing` |
| Signing | Sigstore at launch: GitHub build attestations and npm provenance |

## License

Code: Apache-2.0 OR MIT, at your option ([LICENSE-APACHE](LICENSE-APACHE), [LICENSE-MIT](LICENSE-MIT)).
Specification in `spec/`: CC BY 4.0 ([spec/LICENSE](spec/LICENSE)).
