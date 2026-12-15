# Nightside

**Sealed drops: a message is encrypted to its owner before it leaves the sender's device.**

Built by [starside.io](https://starside.io). A protocol, a CLI and a set of libraries for sealed drops: a sender encrypts a message to an owner's keys on their own device, any carrier moves the sealed bytes (HTTP drops, onion services, DNS, a file, a QR code, a shared folder), and only the owner opens it.

Version 1.0.0, built on specification draft 2. Wire version 1 and the public API (the crates, the npm packages and the CLI) are stable: a breaking change needs a new wire version or a 2.0.

---

### Why *Nightside*?

Encryption hides what is said. Anonymity also hides who said it, when, from where, and that they said anything at all. Nightside treats each layer separately ([THREAT_MODEL.md](THREAT_MODEL.md)): no accounts, a fresh one-time key per message, the sender's name only inside the sealed manifest and only if they type it, coarse timestamps, and carriers that must not log addresses.

The drop that holds a message never holds its plaintext. The same sealed envelope travels over whatever medium reaches the owner, and the owner reads it on their own machine.

## Features

| | |
| --- | --- |
| **Sealing** | HPKE (RFC 9180) on libcrux and hpke-rs, with the launch suites `mlkem1024-p384` and `xwing`. Signed descriptors pin the owner's keys by a fingerprint. |
| **Wire format** | Deterministic CBOR (RFC 8949), readable through `nightside inspect`. Byte-exact [test vectors](test-vectors/) every implementation must match. |
| **Carriers** | HTTP drops, onion services through a Tor you run, a `.nightside` file, numbered QR codes, DNS queries for small messages, and a shared or synced folder ([spec/carriers/](spec/carriers/)). |
| **Drops** | The self-hosted `nightside-drop` binary, a Docker image, and `@starside-io/nightside-drop`, a web-standard request handler over a store you choose. Optional no-script paths to paste or upload. |
| **Several drops** | One sealed message sent to every drop a descriptor lists and read back from whichever drops answer, so it survives losing all but one. |
| **Large messages** | Streaming seal and open in 1 MiB chunks, with resumable uploads. |
| **Receipts and replies** | Ten words shown once to the sender, who comes back to check on the message and read the owner's signed reply. |
| **Addresses** | Key addresses and name addresses (`tips@example.com`), looked up over DNS over HTTPS. |
| **Armor** | One envelope as a text block to paste into a page, an email or a chat. |
| **Tools for an agent** | `@starside-io/nightside-mcp`, a stdio MCP server on the owner's machine that lists, collects, reads and labels messages, and acknowledges or answers only when the owner turns that on. |
| **Conformance** | A suite that runs the Rust and JavaScript bindings against the vectors and against each other. |

## Use cases

| You want to | Nightside gives you |
| --- | --- |
| Run a tip line | The `tip` profile, onion first, with receipts, and archive as an option |
| Put a contact form on a website | `<nightside-form>`, which seals in the sender's browser and posts to your drop |
| Receive large files | Resumable uploads, read back chunk by chunk |
| Get a message out of a restricted network | The DNS carrier, for a small message, only when the sender asks for it |
| Hand a message over offline | A `.nightside` file or a set of QR codes |
| Let an assistant sort what arrives | The MCP tools, on your own machine, after a message is opened |

More in [docs/design/use-cases.md](docs/design/use-cases.md).

## Installation

### The CLI

```bash
brew install starside-io/tap/nightside
npm install -g @starside-io/nightside-cli
cargo install nightside-cli        # needs Rust 1.94 or newer
```

Every channel, what each one checks, and the GitHub release archives: [docs/install.md](docs/install.md).

### Libraries

On npm, ESM only, version 1.0.0:

| Package | Does |
| --- | --- |
| [`@starside-io/nightside`](packages/js/) | Seal, send, list, fetch, open and acknowledge from a browser or Node, through WebAssembly; the armor text block at `/armor` |
| [`@starside-io/nightside-carrier-http`](packages/carrier-http/) | The HTTP carrier on its own |
| [`@starside-io/nightside-drop`](packages/drop/) | A drop as one web-standard request handler over a store you choose |
| [`@starside-io/nightside-form`](packages/form/) | A web component that seals in the sender's browser and posts to a drop |
| [`@starside-io/nightside-carrier-file`](packages/carrier-file/) | A sealed message or a descriptor as a `.nightside` file |
| [`@starside-io/nightside-carrier-qr`](packages/carrier-qr/) | A sealed message or a descriptor as numbered QR codes |
| [`@starside-io/nightside-carrier-dns`](packages/carrier-dns/) | A small sealed message sent as DNS queries, and a drop's name server at `/server` |
| [`@starside-io/nightside-carrier-folder`](packages/carrier-folder/) | A shared or synced folder as a drop, in Node |
| [`@starside-io/nightside-mcp`](packages/mcp/) | The owner's operations as tools for an agent, and the same tools for a plugin-seed app at `/tools` |

### Crates and the drop

On crates.io: `nightside-protocol` (the public crate), `nightside-core`, `nightside-armor`, `nightside-discovery`, `nightside-carriers`, `nightside-drop` and `nightside-cli`. `nightside-core` does no I/O.

The drop also ships as a Docker image, `ghcr.io/starside-io/nightside-drop`, holding the drop only ([deploy/docker](deploy/docker/README.md)).

## Quick start

```bash
# The owner: keys, then a signed descriptor that says where to send
nightside init
nightside descriptor --out descriptor.cbor \
    --carrier http=https://drop.example.net/v1 \
    --limit-compact 262144 --limit-message 104857600 \
    --accept contact/v1 --profile contact

# The sender: seal a note to that descriptor as an armor block to paste anywhere
nightside seal --to descriptor.cbor --fingerprint <52 characters> \
    --message note.txt --armor --out message.txt

# The owner: open it
nightside open message.txt --out-dir opened
```

With a drop in between:

1. **Run the drop.** `nightside-drop --descriptor descriptor.cbor --store /var/lib/nightside --listen 127.0.0.1:8787`, behind a proxy or an onion service ([crates/nightside-drop](crates/nightside-drop/)).
2. **Send to it.** `nightside send --to https://drop.example.net/v1 --fingerprint <52 characters> --message note.txt` fetches and verifies the descriptor, seals, and posts.
3. **Read the inbox.** `nightside inbox --at https://drop.example.net/v1 --out-dir inbox` lists, fetches, opens and acknowledges.
4. **Try it end to end.** `node examples/contact-form/run.mjs` runs a contact form, a drop and the CLI on this machine ([examples/contact-form](examples/contact-form/)). `node examples/several-drops/run.mjs` runs three drops on loopback, stops two, and reads from the one left ([examples/several-drops](examples/several-drops/)).

`nightside <command> --help` lists every option. The full CLI reference is in [crates/nightside-cli/README.md](crates/nightside-cli/README.md).

## Before you rely on it

1. **Nothing has been audited by an outside party.** Version 1.0.0 shipped without an outside audit. Do not rely on it to protect sources yet ([SECURITY.md](SECURITY.md)).
2. **The HTTP drops have no request rate limiter.** The DNS drops have the limits of [spec/carriers/dns.md, N12](spec/carriers/dns.md#abuse-limits-n12).
3. **A name address is only as trustworthy as the path to the resolver.** Without DNSSEC, the record's fingerprint guards against a hostile web host, not a hostile DNS provider ([spec/discovery.md](spec/discovery.md)).
4. **Not built yet:** an embedded Tor, the service sealed form, proof of work, multi-part messages on the no-script paths, and IDN conversion (name addresses take A-labels only). What is left after 1.0 is in [docs/design/roadmap.md](docs/design/roadmap.md#after-10).
5. **Report a vulnerability privately**, as [SECURITY.md](SECURITY.md) describes, never in a public issue.

## Proofs

Proofs live in their own repository, [starside-io/nightside-proofs](https://github.com/starside-io/nightside-proofs), and use published packages only.

- **Install.** Against 0.1.0, the CLI installed through npm, Cargo, Homebrew and the release archive on Linux x64 and arm64, macOS on Apple Silicon and Intel, and Windows x64 and arm64 (Homebrew on macOS and Linux x64).
- **Libraries and browsers.** The libraries ran on Node 22 and 26 on those six systems, and the form in Chromium, Firefox and WebKit, against 0.1.0 and again against 0.2.0-rc.1.
- **Onion.** A client with no JavaScript reaches a drop only through a real Tor onion service, submits by paste, by file and by the CLI through Tor, and the owner reads all three back through Tor, while the drop never holds plaintext. The four proofs pass against the published 0.2.0.
- **Flaky link.** 1 GiB through a seeded fault-injecting proxy, the sender killed and resumed, read back chunk by chunk: passed against the published 0.4.0 on one Apple Silicon Mac, not yet in CI.
- **Reply.** A name address with no website, a reply read back with the ten words: passed against the published 0.4.0 on the same Mac, except its key address case, which needs a port below 1024.

Not shown by any proof yet: Tor Browser itself (the proofs repository has a manual checklist), a real domain with real TLS on the open internet, and the Docker image in the onion proof.

## Design decisions

| Item | Decision |
| --- | --- |
| Home | `github.com/starside-io/nightside`, Homebrew tap in `starside-io/homebrew-tap` |
| Rust crates | `nightside-protocol` plus `nightside-core`, `-cli`, `-wasm` and the rest |
| npm | `@starside-io` scope, package names prefixed `nightside-` |
| PyPI | `nightside` |
| Encoding | Deterministic CBOR (RFC 8949) on the wire, readable text through `nightside inspect` |
| Crypto | HPKE (RFC 9180) on libcrux and hpke-rs, suites `mlkem1024-p384` and `xwing` |
| Signing | Sigstore at launch: GitHub build attestations and npm provenance |

## Documentation

| | |
| --- | --- |
| [`spec/nightside.md`](spec/nightside.md) | Principles, roles, objects, CBOR encoding, descriptor, HTTP API, profiles, multi-part messages |
| [`spec/schema.md`](spec/schema.md) | Wire schema for version 1: objects, fields, CBOR rules |
| [`spec/sealing.md`](spec/sealing.md) | How a message is sealed and opened |
| [`spec/suites.md`](spec/suites.md) | Launch suites, measurements, libraries, crypto check |
| [`spec/armor.md`](spec/armor.md) | Sealing locally with the CLI, the text block and the `.nightside` file |
| [`spec/discovery.md`](spec/discovery.md) | From an address to a drop: key address, DNS TXT, well-known |
| [`spec/carriers/`](spec/carriers/) | Carriers: HTTP, onion, file, QR, DNS and folder |
| [`spec/archive.md`](spec/archive.md) | Archive on the `tip` profile |
| [`spec/plugins.md`](spec/plugins.md) | Plugin points, the processor, the MCP tools and the plugin-seed module |
| [`THREAT_MODEL.md`](THREAT_MODEL.md) | Privacy, sealing modes, threats |
| [`SECURITY.md`](SECURITY.md) | Supported versions and how to report a vulnerability |
| [`RELEASING.md`](RELEASING.md) | Build targets, versions, release steps, signing |
| [`docs/install.md`](docs/install.md) | CLI install channels |
| [`docs/design/`](docs/design/) | Repo layout, comparison, use cases, roadmap, and the original design page |
| [`test-vectors/`](test-vectors/) | Byte-exact vectors every implementation must match |
| [`conformance/`](conformance/) | The suite that runs every binding against the vectors and each other: `node conformance/run.mjs` |
| [`CHANGELOG.md`](CHANGELOG.md) | Release history |

## License

Code: Apache-2.0 OR MIT, at your option ([LICENSE-APACHE](LICENSE-APACHE), [LICENSE-MIT](LICENSE-MIT)).
Specification in `spec/`: CC BY 4.0 ([spec/LICENSE](spec/LICENSE)).
