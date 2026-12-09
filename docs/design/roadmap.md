# Roadmap and open questions

Source: Nightside Protocol design artifact, draft 2, December 2026 (`docs/design/nightside-protocol.html`).

## Roadmap and open questions

Each carrier and each transport is its own package, and an application installs only the packages it uses: nothing compiles everything in. Proofs, which show that a set of published packages works in a real situation, are tracked apart from the packages and live in their own repository, `starside-io/nightside-proofs`, which uses published packages only; checks that need this repository's source (the conformance suite) run in this repository's CI.

### Packages per version

| Step | Packages |
|---|---|
| **0.1**, shipped on 9 December 2026 as version 0.1.0 | Rust crates `nightside-core` (envelope, descriptor, seal and open, no I/O), `nightside-protocol`, `nightside-carriers` (HTTP carrier), `nightside-drop` (drop server binary) and `nightside-cli`. npm: `@starside-io/nightside` (WebAssembly seal and open), `@starside-io/nightside-carrier-http`, `@starside-io/nightside-drop` (request handler), `@starside-io/nightside-form` (web component) and `@starside-io/nightside-cli`. The Homebrew formula. Test vectors |
| **0.2** | Armor: the `nightside-armor` crate and an `@starside-io/nightside/armor` entry point (text block encoder and decoder, no I/O; [spec/armor.md](../../spec/armor.md)). Drop (`nightside-drop`, `@starside-io/nightside-drop`): the no-script page and the paste and file upload paths, and serving the form bundle as an option that is off by default ([spec/carriers/http.md, H17 to H21](../../spec/carriers/http.md#no-script-paths-h17)). Form (`@starside-io/nightside-form`): the scripts-off link to the no-script page, onion `to` addresses (H22). CLI: `--armor` output and armored input. Onion: a SOCKS5 client transport for onion addresses through a Tor the user already runs, as its own package ([spec/carriers/onion.md](../../spec/carriers/onion.md)). One Docker image holding the drop only, with Tor run next to it. No package embeds Tor |
| **0.3** | Multi-part: chunks, manifest, lazy download, resume, in the HTTP carrier and the drop packages |
| **0.4** | `nightside-discovery` and an `@starside-io/nightside/discovery` entry point (DNS discovery record, key addresses); receipts and replies in the core, the carrier and the drop |
| **0.5** | Carriers, each its own package: file envelope, QR, DNS (`@starside-io/nightside-carrier-dns`), folders; the browser owner (`@starside-io/nightside-owner-web`) |
| **0.6** | Relays (`@starside-io/nightside-carrier-relay`), Nostr bridge, erasure coding, witness logs |
| **0.7** | Plugin points, plugin-seed module, MCP tools (`@starside-io/nightside-mcp`), Emissary on top |
| **1.0** | Written spec, test vectors, conformance suite, an outside audit |

### Proofs

| Step | Proof | Packages it needs | Where it runs | Done |
|---|---|---|---|---|
| **0.1** | The form reaches a Mac sealed end to end, on loopback | `@starside-io/nightside-form`, `nightside-drop`, `nightside-cli` (owner side) | This repository (`examples/contact-form`) | Yes |
| **0.1** | Two implementations (Rust and JavaScript) agree byte for byte | `nightside-cli` and `nightside-drop` (on `nightside-core`) against `@starside-io/nightside`, `@starside-io/nightside-carrier-http` and `@starside-io/nightside-drop` | This repository's CI (`conformance`) | Yes |
| **0.1** | The CLI installs from Homebrew, npm and Cargo on an Apple Silicon Mac | `nightside-cli`, `@starside-io/nightside-cli`, the Homebrew formula | By hand, then `starside-io/nightside-proofs` | Yes, by hand |
| **0.1** | The form reaches a drop on a real domain with real TLS | `@starside-io/nightside-form`, a drop package | `starside-io/nightside-proofs` | No |
| **0.1** | The form works in Firefox, Safari and Tor Browser | `@starside-io/nightside-form`, a drop package | `starside-io/nightside-proofs` | No |
| **0.1** | The CLI installs on Linux, Windows and an Intel Mac | `nightside-cli`, `@starside-io/nightside-cli`, the Homebrew formula | `starside-io/nightside-proofs` | No |
| **0.2** | Tor Browser at its safest setting can submit through a relay it does not trust: a message sealed with the CLI, pasted and uploaded on the drop's no-script page at an onion address, reaches the owner and opens | `nightside-cli`, `nightside-drop` (in the Docker image), with Tor run next to it | `starside-io/nightside-proofs` | No |
| **0.2** | The CLI sends to an onion drop through a running Tor, and fails closed without one | `nightside-cli`, the onion transport package | `starside-io/nightside-proofs` | No |
| **0.2** | Armor encodes and decodes byte for byte the same in Rust and JavaScript | `nightside-armor`, `@starside-io/nightside/armor` | This repository's CI (`conformance`) | No |
| **0.3** | A 1 GB tip over a flaky connection | The 0.3 carrier and drop packages | `starside-io/nightside-proofs` | No |
| **0.4** | Send to `tips@domain` with no website, and get an answer back | `nightside-discovery`, the 0.4 carrier, drop and CLI | `starside-io/nightside-proofs` | No |
| **0.5** | The same message moves by any medium | The 0.5 carrier packages | `starside-io/nightside-proofs` | No |
| **0.6** | A tip survives losing all but one relay, with proof of receipt | The relay carrier, witness logs | `starside-io/nightside-proofs` | No |
| **0.7** | Fellowship and Reverie context sorts real messages | `@starside-io/nightside-mcp`, plugin points | `starside-io/nightside-proofs` | No |
| **1.0** | Others build compatible carriers and clients | The conformance suite, test vectors | This repository's CI, and other implementations | No |

### Open questions

- Is the receipt a passphrase of words, and how many, for sources who can't keep files?
- How long should relays promise to keep archive messages, and who pays for that?
- Which Nostr event kind and wrapping to use, and whether to propose it as a NIP.
- Should the clearnet form refuse tip submissions and send people to the onion address instead?
- Is a desktop app with a drag and drop window worth shipping next to the CLI for sources who never open a terminal?
- Who runs default public relays and witness logs at the start?

### What it needs to be trusted

- A short written spec with test vectors
- A conformance suite every carrier and client runs
- A threat model that says plainly what it does not protect
- An outside security audit before it is offered to sources
- Partnerships with press freedom groups for review and early use
