# Repository layout

Source: Nightside Protocol design artifact, draft 2, December 2026 (`docs/design/nightside-protocol.html`).

## Repository layout

One repository holds the spec, the reference implementation and every binding, so a change to the envelope, its test vectors and every target land in one pull request. Emissary, the app built on top, lives in its own repository on plugin-seed.

### Rust underneath, JavaScript on top

All the cryptography and the envelope format are written once, in Rust, and audited once. Every other language gets a thin wrapper around that same core, with no crypto of its own. Someone building a UI in JavaScript installs an npm package and never sees Rust.

> Diagram: The Rust core is built three ways: to WebAssembly for browsers and serverless JavaScript, to a native module for Node, and linked directly into Rust apps such as the CLI, the drop server and Tauri apps. Swift, Kotlin and Python use generated bindings to the same core. Built today: the WebAssembly builds and the Rust crates. Not built: the native Node module and the generated bindings (`nightside-ffi` is an empty stub, `bindings/` does not exist).

```
// A UI in any framework. No Rust toolchain, no build config.
import { resolve, seal, send } from "@starside-io/nightside";

const drop = await resolve("tips@example.com");
const sealed = await seal(drop, { message: text, files: [file] });
const { receipt } = await send(drop, sealed);
```

#### Tauri apps skip the wrapper

Fellowship and Reverie style desktop apps call the Rust crate straight from their Rust side. No WebAssembly, smallest build.

#### Browsers can seal, not route

A browser can seal and send, but it cannot run Tor itself. Senders who need Tor use Tor Browser, the CLI or a desktop app.

#### Large files stream

The JS API takes a `File` or a stream and seals chunk by chunk, so a 2 GB upload never sits in memory.

### Only what you use

Every package is split by job, and every job is opt-in. A contact form that only seals never downloads the code that opens, archives or speaks DNS.

| Where | How it stays small |
|---|---|
| **JavaScript entry points** | `@starside-io/nightside/seal`, `/open`, `/carrier`, `/armor` (from 0.2), `/upload` (from 0.3) and `/discovery` (from 0.4) as separate exports. `/upload` and `/discovery` ship from 0.4.0 on, which carries the 0.3 work and the 0.4 work together (there was no 0.3.0 release); the 0.2.0 package has the first four. ESM only, `"sideEffects": false`, so bundlers drop what isn't imported. The bare `@starside-io/nightside` import is a convenience that re-exports them. |
| **WebAssembly** | A sender build with sealing only, an owner build that also opens, and the drop's build; from 0.4 also a reply build and a discovery build. Each is loaded lazily on the first call, compiled with size settings (`opt-level = "z"`, LTO, one codegen unit, `panic = "abort"`, stripped) and shrunk again with `wasm-opt -Oz`. |
| **JS dependencies** | None at runtime. The glue code is generated, the rest is ours, minified in the published build with source maps alongside. |
| **Carriers** | Their own packages: `@starside-io/nightside-carrier-http`, and from 0.5 `-file`, `-qr`, `-dns` and `-folder`. HTTP is the default inside `send`; the others are installed only by apps that need them. |
| **Rust features** | `nightside-core` builds with `default-features = false` to the bare envelope. Features add `seal`, `open`, `archive-suites` and `std`, and from 0.4 `receipt`, which embeds the EFF large wordlist. The HTTP server and DNS live in other crates, so a library user never compiles them by accident. No package embeds Tor; an embedded Tor (Arti), if ever built, is its own transport package. |
| **Suites** | Both launch suites are built in. Reserved suites like FrodoKEM become features and separate lazy WASM modules, fetched only when a descriptor asks for them. |
| **Size budgets** | Each entry point and WASM build has a gzip budget checked on every pull request. Going over fails CI and needs a written reason. Gzip sizes measured at 0.1.0 with Rust 1.94: sender WebAssembly module 198 KB (197,978 bytes), owner module 267 KB (267,484 bytes), drop module 110 KB (109,929 bytes), and the one-file form script 8 KB (8,481 bytes), which loads the sender module. Most of each module is post-quantum signature verification and key encapsulation. The budgets live in `size/budgets.json`. |
| **Dependency review** | `cargo deny` and a lockfile diff on every change. A new dependency in the core needs two approvals. |

### Simple to use

| You are building | You install | You write |
|---|---|---|
| A form on a website | `@starside-io/nightside-form` | `<nightside-form to="tips@example.com">`, a web component that works in any framework, with the no-script paste page built in |
| Your own sending UI | `@starside-io/nightside` | `resolve`, `seal`, `send` |
| An owner inbox in JS | `@starside-io/nightside` | `inbox`, `open`, `ack`, `reply` |
| A drop on serverless | `@starside-io/nightside-drop` | One handler and a store adapter, such as R2 or S3 |
| A Rust or Tauri app | `nightside-protocol` crate | `nightside::seal(&drop, msg)`, imported under the short name |
| Scripts or a terminal | The CLI | `nightside send`, `nightside inbox` |

In 0.1 the form's `to` is a drop URL, and from 0.2 the no-script paste page is served by the drop, as an option that is off by default ([spec/carriers/http.md, H16](../../spec/carriers/http.md#browser-form-in-01-h16)).

### Decided

| Item | Decision |
|---|---|
| Home | `github.com/starside-io/nightside`, Homebrew tap in `starside-io/homebrew-tap` (both free, checked 2 December 2026) |
| Rust crates | `nightside-protocol` plus `nightside-core`, `-cli`, `-wasm` and the rest (free). Published at 1.0.0: `nightside-core`, `nightside-discovery`, `nightside-armor`, `nightside-protocol`, `nightside-carriers`, `nightside-drop` and `nightside-cli`. `nightside-discovery` is published for the first time at 0.4.0. Rust 1.94 or newer. The plain `nightside` name is held by an abandoned 2022 placeholder whose owner offers to hand it over; if it transfers, it becomes an alias. |
| npm | `@starside-io` scope (the owner's existing scope), package names prefixed `nightside-` (`@starside-io/nightside`, `@starside-io/nightside-cli`, ...). Published at 1.0.0: the CLI and the nine libraries `@starside-io/nightside`, `-carrier-http`, `-drop`, `-form`, `-carrier-file`, `-carrier-qr`, `-carrier-dns`, `-carrier-folder` and `-mcp` (first released at 1.0.0, which carries the 0.7 work and the 0.8 work; there was no 0.7.0 or 0.8.0 release, and the 0.7.0 release candidate put it on npm under the `next` tag) |
| PyPI | `nightside` (free) |
| License | Code under Apache-2.0 OR MIT, the Rust convention, so GPLv2 projects can use it too. Spec under CC BY 4.0. |
| Encoding | Deterministic CBOR on the wire, readable text through `nightside inspect` |
| Crypto | libcrux and hpke-rs, suites `mlkem1024-p384` and `xwing` |
| Signing | Sigstore only: GitHub build attestations and npm provenance, plus `SHA256SUMS` on the release. No offline signing key |

### The tree

```
nightside/
├── spec/                      the protocol, in plain prose
│   ├── nightside.md           objects, sealing, profiles
│   ├── schema.md              wire schema for version 1
│   ├── sealing.md             how a message is sealed and opened
│   ├── suites.md              suite ids and their status
│   ├── armor.md               text block and .nightside file
│   ├── discovery.md           key address, DNS, well-known
│   ├── carriers/              http and onion; file, qr, dns, folder from 0.5; relay a reserved kind
│   ├── archive.md             archive on tip, several drops for one message (from 0.6)
│   ├── plugins.md             plugin points, the MCP tools, the plugin-seed module (from 0.7)
│   └── LICENSE                spec: CC BY 4.0
├── test-vectors/              CBOR vectors every implementation must match byte for byte
├── crates/
│   ├── nightside-protocol/    the public Rust crate, features pick the parts
│   ├── nightside-core/        seal, open, chunks, streaming, descriptor, receipts and replies. No I/O
│   ├── nightside-armor/       armor text block and .nightside file, no I/O
│   ├── nightside-discovery/   key and name addresses, DNS TXT record, DNS over HTTPS codec, no I/O (from 0.4)
│   ├── nightside-carriers/    http, onion addresses included; file, qr, dns, folder from 0.5
│   ├── nightside-drop/        the drop server, its folder store, the optional no-script paths, uploads, receipts
│   ├── nightside-cli/         the nightside binary, onion addresses through a Tor the user runs
│   ├── nightside-wasm/        sender, owner, drop, reply and discovery WebAssembly builds
│   └── nightside-ffi/         UniFFI for Swift and Kotlin, C ABI (planned: empty, not published)
├── packages/                  pnpm workspace, ESM, no runtime dependencies
│   ├── js/                    @starside-io/nightside: seal, open, carrier, armor, upload, discovery entry points
│   ├── carrier-http/          @starside-io/nightside-carrier-http
│   ├── carrier-file/          @starside-io/nightside-carrier-file (from 0.5)
│   ├── carrier-qr/            @starside-io/nightside-carrier-qr (from 0.5)
│   ├── carrier-dns/           @starside-io/nightside-carrier-dns (from 0.5)
│   ├── carrier-folder/        @starside-io/nightside-carrier-folder (from 0.5)
│   ├── form/                  @starside-io/nightside-form: web components for sending and receipts (the paste page is on the drop)
│   ├── drop/                  @starside-io/nightside-drop: web-standard handler, stores, no-script paths, uploads, receipts
│   ├── cli/                   @starside-io/nightside-cli: npm wrapper for the native binary
│   └── mcp/                   @starside-io/nightside-mcp: stdio MCP server and tools for Emissary and agents (from 0.7)
├── bindings/                  planned, not in the repository yet
│   └── python/                PyO3 wheel
├── packaging/                 build and release scripts, Homebrew formula template, npm platform packages
├── deploy/                    deployment examples
│   ├── docker/                the drop image (drop only, no Tor) and a compose example with Tor next to it
│   ├── workers/               Cloudflare Worker + R2 (planned)
│   ├── lambda/                AWS Lambda + S3 (planned)
│   └── static/                a paste-only page any static host can serve (planned; a drop serves its own from 0.2)
├── conformance/               runs every binding against the vectors
├── size/                      size budgets per entry point and WASM build
├── fuzz/                      cargo-fuzz targets for every parser (planned, not in the repository yet)
├── examples/                  contact-form and several-drops today; tip line, secret request, webhook inbox, file transfer planned
├── docs/                      install.md and design/; guides for owners, senders and drop operators planned
├── research/                  benches behind the crypto and encoding picks
├── scripts/
│   └── publish.sh             fallback publish of the nine JavaScript libraries
├── THREAT_MODEL.md
├── SECURITY.md                disclosure policy and advisory process
├── RELEASING.md
├── LICENSE-APACHE             code: Apache-2.0 OR MIT
├── LICENSE-MIT
├── Cargo.toml                 Rust workspace, rust-version 1.94, release profile tuned for size
├── rust-toolchain.toml        pinned toolchain, 1.94.0
├── dist-workspace.toml        dist (cargo-dist) config: the six CLI targets
├── pnpm-workspace.yaml
└── .github/workflows/         ci, size, conformance, examples, release, reproduce
```

#### The core does no I/O

`nightside-core` takes bytes and returns bytes. No network, no files, no clock it doesn't receive. That keeps it small to audit and lets it run anywhere WebAssembly does.

#### Carriers are separate

A new carrier, if one is ever added (IPFS, say), means a new carrier crate and package, never a change to the core. Third-party carriers pass the same conformance suite.

#### The paste page is static

Planned, not built: `deploy/static` would be a single HTML file with a textarea and a file input, so anyone could host a no-script entry point on any static host, onion included, with the drop behind it doing the checking. Today a drop serves its own no-script page (from 0.2, off by default).

#### Emissary sits outside

Emissary is a plugin-seed app that uses the Rust crate through Tauri and `@starside-io/nightside-mcp`. The protocol never depends on it, so anyone can build their own owner app. What `@starside-io/nightside-mcp` gives it, the MCP tools and the same tools for a plugin-seed app, is specified in [spec/plugins.md](../../spec/plugins.md) and built from 0.7.
