# Nightside

A protocol for sealed drops: a sender encrypts a message to an owner's keys before it leaves the device, any carrier moves the sealed bytes (HTTP, onion services, DNS, relays, a file, a QR code), and only the owner opens it.

Status: version 0.2.0, released on 9 December 2026, built on specification draft 2. Nothing has been audited: do not rely on it to protect sources yet ([SECURITY.md](SECURITY.md)).

## Install

```
brew install starside-io/tap/nightside
npm install -g @starside-io/nightside-cli
cargo install nightside-cli        # needs Rust 1.94 or newer
```

Every channel, what each one checks, and the GitHub release archives: [docs/install.md](docs/install.md).

Libraries on npm, version 0.2.0:

- `@starside-io/nightside`: seal, send, list, fetch, open and acknowledge from a browser or Node, through WebAssembly, and the armor text block (`@starside-io/nightside/armor`).
- `@starside-io/nightside-carrier-http`: the HTTP carrier on its own (`getDescriptor`, `send`, `inbox`, `fetchMessage`, `ack`).
- `@starside-io/nightside-drop`: a drop as one web-standard request handler over a store you choose, with optional no-script paths.
- `@starside-io/nightside-form`: a web component that seals in the sender's browser and posts to a drop.

Rust crates on crates.io: `nightside-protocol` (the public crate), `nightside-core`, `nightside-armor`, `nightside-carriers`, `nightside-drop` and `nightside-cli`. The drop also ships as a Docker image, `ghcr.io/starside-io/nightside-drop` ([deploy/docker](deploy/docker/README.md)), holding the drop only.

## What works today

- Rust core (`crates/nightside-core`): sealing, opening, descriptors and deterministic CBOR, with no I/O.
- CLI (`crates/nightside-cli`): `init`, `descriptor`, `seal`, `open`, `send`, `inbox`, `inspect`, `fingerprint`. `seal --armor` writes the armor text block, and `open` and `inspect` read either form. `send` and `inbox` reach onion addresses through a Tor you run, with `--tor-proxy socks5h://HOST:PORT` and `--via onion|http`: no Tor inside, loopback proxy only, and no fallback to the clearnet. See [its README](crates/nightside-cli/README.md).
- HTTP carrier (`crates/nightside-carriers`) and drop: the self-hosted `nightside-drop` binary ([crates/nightside-drop](crates/nightside-drop/)) and the `@starside-io/nightside-drop` request handler ([packages/drop](packages/drop/)). Both can offer the no-script paths (a page at `{addr}/paste`, paste and file upload), off by default, and can serve the form bundle; the binary stops cleanly on SIGTERM.
- Armor (`crates/nightside-armor`, `@starside-io/nightside/armor`): one envelope as a text block to paste ([spec/armor.md](spec/armor.md)).
- [`@starside-io/nightside`](packages/js/): seal, send, list, fetch, open and acknowledge from a browser or Node, through WebAssembly.
- [`@starside-io/nightside-form`](packages/form/): a web component that seals in the sender's browser and posts to a drop, onion addresses included.
- A contact form demo: `node examples/contact-form/run.mjs` ([examples/contact-form](examples/contact-form/)).
- Test vectors ([test-vectors/](test-vectors/)) and a cross-implementation conformance suite: `node conformance/run.mjs` ([conformance/](conformance/)).

Not built yet: an embedded Tor (it would be its own package), the service sealed form, proof of work, receipts, multi-part upload and chunk fetch (only compact envelopes move today), DNS, relays, and discovery beyond the well-known location. See [docs/design/roadmap.md](docs/design/roadmap.md).

## Proofs

Proofs live in their own repository, [starside-io/nightside-proofs](https://github.com/starside-io/nightside-proofs), and use published packages only. Against 0.1.0 they installed the CLI through npm, Cargo, Homebrew and the release archive on Linux x64 and arm64, macOS on Apple Silicon and Intel, and Windows x64 and arm64 (Homebrew on macOS and Linux x64), ran the four libraries on Node 22 and 26 on those six systems, and ran the form in Chromium, Firefox and WebKit. Against 0.2.0-rc.1 the libraries and browsers passed again, and so did the onion proof: a client with no JavaScript reaches a drop only through a real Tor onion service, submits by paste, by file and by the CLI through Tor, and the owner reads all three back through Tor, while the drop never holds plaintext. Not shown by any proof yet: Tor Browser itself (the proofs README has a manual checklist), a real domain with real TLS on the open internet, and the Docker image in the onion proof (it used the crate).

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
| [spec/archive.md](spec/archive.md) | Relays, erasure coding, witness logs |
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
