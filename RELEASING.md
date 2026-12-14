# Releasing

Source: Nightside Protocol design artifact, draft 2, December 2026 (`docs/design/nightside-protocol.html`).

## Release process

Nightside has to run in browsers, phones, servers, serverless functions and a CLI on Tails. Writing the cryptography once in Rust and building it for every target keeps one implementation to audit. So yes, there is a build, and it is the most important part of a release.

> Diagram: Release pipeline: spec and test vectors, then the Rust core, then builds for every target, then the conformance suite, then a second reproducible build and signatures, then publishing.

### What gets built

0.1, 0.2, 0.4, 0.5, 0.6 and 1.0 (there was no 0.3.0, 0.7.0 or 0.8.0 release: the 0.3 work ships in 0.4.0, the 0.7 work and the 0.8 work in 1.0.0) ship part of this table: the CLI binaries (six targets); the browser and Node through the WebAssembly npm packages (`@starside-io/nightside`, `@starside-io/nightside-carrier-http`, `@starside-io/nightside-drop`, `@starside-io/nightside-form`, and from 0.5 `@starside-io/nightside-carrier-file`, `-carrier-qr`, `-carrier-dns` and `-carrier-folder`, and from 1.0 `@starside-io/nightside-mcp`, the stdio MCP server and its tools); and the drop as the `nightside-drop` binary (no SQLite, no Docker image) and the `@starside-io/nightside-drop` request handler. 0.2 adds the drop's Docker image, `ghcr.io/starside-io/nightside-drop`, which from 0.5 is built with the drop's `dns` feature. No package embeds Tor, in 0.1, 0.2, 0.4, 0.5, 0.6 or 1.0: a client reaches onion addresses through a Tor the user already runs, and a drop runs Tor next to it (spec/carriers/onion.md, O1). The rest of the table (napi-rs, UniFFI, PyO3 and the C ABI) is planned.

| Target | Built with | Ships as | Who uses it |
|---|---|---|---|
| **CLI** | Rust, with no Tor inside: from 0.2 it reaches onion addresses through the SOCKS port of a Tor the user runs | Static binaries for macOS, Linux and Windows, x64 and arm64 | Sources with scripts off, owners, scripts and servers |
| **Browser** | WebAssembly | `@starside-io/nightside` and the drop form, with a pinned hash | Senders with scripts on; the owner opens only on their own machine (Node or a local app), never in a browser |
| **Node and serverless** | napi-rs, or the WASM build where native code can't load | npm packages | Drops on Workers, Lambda, Vercel, Deno |
| **Apple and Android** | UniFFI | Swift package, Kotlin library | Mobile apps, the Emissary desktop app |
| **Python, Go and C** | PyO3, a C ABI | PyPI wheels, a C header for Go and anything else | Newsroom tooling, scripts, other servers |
| **Drop server** | Rust | One binary; from 0.2 also one Docker image, `ghcr.io/starside-io/nightside-drop`, holding the drop only, with Tor run next to it, never inside it | Self-hosted and onion drops |

### Versions

#### Wire version

`ns1` changes only when old clients could no longer read new messages. Rare, announced a year ahead, and both are accepted during the overlap. Wire version 1 is stable from 1.0.0: a breaking change to it needs a new wire version.

#### Suites

New suites are added without a wire change. Deprecated ones stay readable but can no longer seal.

#### Packages

Semantic versions, all built from one tag so every target ships the same core. The public API of the crates, the npm packages and the CLI is stable from 1.0.0: a breaking change needs a 2.0. The tag must match the version of every publishable crate and of the JavaScript libraries (eight, and nine from 1.0 with `@starside-io/nightside-mcp`), or the release stops before it builds.

### Steps for one release

| Step | What happens | Stops the release if |
|---|---|---|
| **1. Freeze** | Changelog, spec diff and new test vectors reviewed together, then a `vX.Y.Z` tag on `main`. In 0.1, 0.2, 0.4, 0.5, 0.6 and 1.0 the review is by hand; the release workflow only checks that the tag matches every version and, from 0.4, that the crates are listed in dependency order for publishing (`packaging/crates.sh check`). | A wire change without a version bump; a tag that does not match the versions |
| **2. Checks** | Tests, fuzzing of every parser, `cargo deny` and `cargo audit`, no `unsafe` in the core, dependency review. In 0.1, 0.2, 0.4, 0.5, 0.6 and 1.0 these run in the `ci` workflow on every pull request and push (tests, Clippy, `cargo deny` with the RustSec advisories, the `forbid(unsafe_code)` check, a lockfile diff), not in the release workflow; the release job tests the JavaScript libraries (nine from 1.0) and checks their sizes before publishing them. Fuzzing is not built yet. | Any finding not triaged |
| **3. Build** | CI builds every target from the tag in pinned containers. In 0.1, 0.2, 0.4, 0.5, 0.6 and 1.0 the release workflow builds six CLI archives with dist on GitHub-hosted runners, with the toolchain pinned in `rust-toolchain.toml` and `cargo fetch --locked`, and from 0.2 the drop image for `linux/amd64` and `linux/arm64` from `deploy/docker/Dockerfile`; pinned containers for the CLI build are not built yet. | A target fails |
| **4. Conformance** | Every binding seals and opens every vector, and opens what every other binding sealed. In 0.1, 0.2, 0.4, 0.5, 0.6 and 1.0 it runs in the `conformance` workflow on every pull request and push, not in the release workflow. | One byte differs |
| **5. Reproduce** | Optional, after publishing: a maintainer rebuilds on separate hardware and compares hashes with the release's `SHA256SUMS`. | Nothing: it runs after the release |
| **6. Sign** | Sigstore adds npm provenance and build attestations. SBOM published with it. In 0.1, 0.2, 0.4, 0.5, 0.6 and 1.0: `SHA256SUMS` is written, the archives and `SHA256SUMS` get GitHub build attestations, and an integrity gate rebuilds `SHA256SUMS` and runs `gh attestation verify` on every file before anything publishes. From 0.2 the drop image gets a build attestation for its digest. The SBOM is not built yet. | A build attestation that does not verify; `SHA256SUMS` that does not match the archives |
| **7. Publish** | GitHub release, npm, crates.io, the Homebrew tap and the onion mirror. Other channels come later; the Install tab lists them. In 0.1, 0.2, 0.4, 0.5, 0.6 and 1.0 every publishing job runs in the `release` GitHub environment, waits for its approval when a reviewer is required, and publishes with its token secrets: the GitHub release, npm with provenance, crates.io and the Homebrew formula, and from 0.2 the drop image to `ghcr.io/starside-io/nightside-drop` (its package stays private until the owner sets it public, once). From the 0.8.0 release candidates, the libraries are packed by pnpm, checked, then published by `npm publish`, with provenance. npm publishes with the `NPM_TOKEN` secret of the `release` environment, an access token that can publish without a one-time code. 0.8.0-rc.1 tried npm trusted publishing (OIDC) only, with no token, and both npm jobs failed with `ENEEDAUTH`, because no trusted publisher is configured on npmjs.com; 0.8.0-rc.2 restores the token. The token, and what to do if a publish fails half way, are in `packaging/README.md`, "npm token". The onion mirror is not built yet. | The mirror and the clearnet hashes differ (no mirror yet) |
| **8. Announce** | Release notes, plus a security advisory when a suite or default changes. |  |

#### Before tagging

Part of step 1, by hand:

- Search the docs (`README.md`, `docs/`, `spec/`, the crate and package READMEs, `THREAT_MODEL.md`, `SECURITY.md`) for "planned", "not built", "not yet", "not released" and "specified for", and check each against what the release ships.
- `CHANGELOG.md` has a section for the version.
- Every version constant matches the tag: the workspace version and the path dependency versions in `Cargo.toml`, the `package.json` of each JavaScript library, and `packages/mcp/src/version.ts`.

#### The CLI download is part of the threat model

A source with scripts off needs the CLI first. It has to be downloadable over the onion mirror (not built yet), verifiable against the release's `SHA256SUMS` and its GitHub build attestation (`gh attestation verify`), and small enough to carry on a USB stick. A source should never need the clearnet to get it.

#### Audits

Nothing has been audited by an outside party. There was no outside audit before 1.0, and 1.0.0 shipped without one. An outside audit is still wanted, and again whenever the core cryptography or a default suite changes. Reports are published in full when there are any.
