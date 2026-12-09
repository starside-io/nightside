# Releasing

Source: Nightside Protocol design artifact, draft 2, December 2026 (`docs/design/nightside-protocol.html`).

## Release process

Nightside has to run in browsers, phones, servers, serverless functions and a CLI on Tails. Writing the cryptography once in Rust and building it for every target keeps one implementation to audit. So yes, there is a build, and it is the most important part of a release.

> Diagram: Release pipeline: spec and test vectors, then the Rust core, then builds for every target, then the conformance suite, then a second reproducible build and signatures, then publishing.

### What gets built

| Target | Built with | Ships as | Who uses it |
|---|---|---|---|
| **CLI** | Rust, with Arti (Tor in Rust) embedded | Static binaries for macOS, Linux and Windows, x64 and arm64 | Sources with scripts off, owners, scripts and servers |
| **Browser** | WebAssembly | `@starside-io/nightside` and the drop form, with a pinned hash | Senders with scripts on, the browser-only owner |
| **Node and serverless** | napi-rs, or the WASM build where native code can't load | npm packages | Drops on Workers, Lambda, Vercel, Deno |
| **Apple and Android** | UniFFI | Swift package, Kotlin library | Mobile apps, the Emissary desktop app |
| **Python, Go and C** | PyO3, a C ABI | PyPI wheels, a C header for Go and anything else | Newsroom tooling, scripts, other servers |
| **Drop server** | Rust (axum) with SQLite and Arti | One Docker image and one binary | Self-hosted and onion drops |

### Versions

#### Wire version

`ns1` changes only when old clients could no longer read new messages. Rare, announced a year ahead, and both are accepted during the overlap.

#### Suites

New suites are added without a wire change. Deprecated ones stay readable but can no longer seal.

#### Packages

Semantic versions, all built from one tag so every target ships the same core.

### Steps for one release

| Step | What happens | Stops the release if |
|---|---|---|
| **1. Freeze** | Changelog, spec diff and new test vectors reviewed together. | A wire change without a version bump |
| **2. Checks** | Tests, fuzzing of every parser, `cargo deny` and `cargo audit`, no `unsafe` in the core, dependency review. | Any finding not triaged |
| **3. Build** | CI builds every target from the tag in pinned containers. | A target fails |
| **4. Conformance** | Every binding seals and opens every vector, and opens what every other binding sealed. | One byte differs |
| **5. Reproduce** | Optional, after publishing: a maintainer rebuilds on separate hardware and compares hashes with the release's `SHA256SUMS`. | Nothing: it runs after the release |
| **6. Sign** | Sigstore adds npm provenance and build attestations. SBOM published with it. | A build attestation that does not verify |
| **7. Publish** | GitHub release, npm, crates.io, the Homebrew tap and the onion mirror. Other channels come later; the Install tab lists them. | The mirror and the clearnet hashes differ |
| **8. Announce** | Release notes, plus a security advisory when a suite or default changes. |  |

#### The CLI download is part of the threat model

A source with scripts off needs the CLI first. It has to be downloadable over the onion mirror, verifiable against the release's `SHA256SUMS` and its GitHub build attestation (`gh attestation verify`), and small enough to carry on a USB stick. A source should never need the clearnet to get it.

#### Audits

An outside audit before 1.0, and again whenever the core cryptography or a default suite changes. Reports are published in full.
