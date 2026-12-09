# Roadmap and open questions

Source: Nightside Protocol design artifact, draft 2, December 2026 (`docs/design/nightside-protocol.html`).

## Roadmap and open questions

Each carrier and each transport is its own package, and an application installs only the packages it uses: nothing compiles everything in. Proofs, which show that a set of published packages works in a real situation, are tracked apart from the packages and live in their own repository, `starside-io/nightside-proofs`, which uses published packages only; checks that need this repository's source (the conformance suite) run in this repository's CI.

### Packages per version

| Step | Packages |
|---|---|
| **0.1**, shipped on 9 December 2026 as version 0.1.0 | Rust crates `nightside-core` (envelope, descriptor, seal and open, no I/O), `nightside-protocol`, `nightside-carriers` (HTTP carrier), `nightside-drop` (drop server binary) and `nightside-cli`. npm: `@starside-io/nightside` (WebAssembly seal and open), `@starside-io/nightside-carrier-http`, `@starside-io/nightside-drop` (request handler), `@starside-io/nightside-form` (web component) and `@starside-io/nightside-cli`. The Homebrew formula. Test vectors |
| **0.2**, shipped on 9 December 2026 as version 0.2.0 | Armor: the `nightside-armor` crate and an `@starside-io/nightside/armor` entry point (text block encoder and decoder, no I/O; [spec/armor.md](../../spec/armor.md)). Drop (`nightside-drop`, `@starside-io/nightside-drop`): the no-script page and the paste and file upload paths, and serving the form bundle as an option that is off by default ([spec/carriers/http.md, H17 to H21](../../spec/carriers/http.md#no-script-paths-h17)). Form (`@starside-io/nightside-form`): the scripts-off link to the no-script page, onion `to` addresses (H22). CLI: `--armor` output and armored input. Onion: the CLI reaches onion addresses through the SOCKS port of a Tor the user already runs, with a small SOCKS5 client inside `nightside-cli` (no Tor library, about 17 KB added to the binary; [spec/carriers/onion.md](../../spec/carriers/onion.md)). An embedded Tor transport, if ever built, would be its own package. One Docker image holding the drop only, with Tor run next to it. No package embeds Tor |
| **0.3** | Multi-part messages, in existing packages only ([spec/carriers/http.md, H23 to H31](../../spec/carriers/http.md#multi-part-messages-h23)). `nightside-core`: sealing and opening a message chunk by chunk (no I/O, features `seal` and `open` as today). `nightside-carriers`: the upload client and the upload, head and chunk handlers, and the store contract for chunks. `nightside-drop`: uploads in its folder store, with the sweep. `@starside-io/nightside`: chunk by chunk sealing and opening in the existing `/seal` and `/open` entry points. `@starside-io/nightside-carrier-http`: the upload client in a new `/upload` entry point, so a compact-only sender never loads it, and head and chunk reads for the owner. `@starside-io/nightside-drop`: uploads in its handler and its memory and file stores. `@starside-io/nightside-form`: uploads for messages over the compact cap. CLI: `send` uploads and resumes a large message from its sealed file, `inbox` reads large messages lazily and resumes. No new package |
| **0.4** | Discovery ([spec/discovery.md](../../spec/discovery.md)): the `nightside-discovery` crate becomes real (address and record parsing, the DNS over HTTPS message codec, verification, no I/O), and the `@starside-io/nightside/discovery` entry point gets the same in JavaScript with DNS over HTTPS through `fetch`; the DNS query itself is made by the CLI, never by `nightside-core`. Receipts and replies ([spec/sealing.md, S17 to S19](../../spec/sealing.md#receipt-phrase-receipt-token-and-receipt-id-s17); [spec/carriers/http.md, H32 to H35](../../spec/carriers/http.md#receipts-get-addrreceiptstoken-h32)): `nightside-core` gains the receipt derivations, the reply key and the reply signature (features `seal` and `open`); `nightside-carriers` the receipt and reply endpoints and client; `nightside-drop` and `@starside-io/nightside-drop` receipt storage; `@starside-io/nightside` the same derivations in WebAssembly; `@starside-io/nightside-carrier-http` the receipt and reply calls; `@starside-io/nightside-form` the receipt shown once and an element to check it; the CLI `send` to key and name addresses, printing the receipt, `receipt` to check one, and `reply` for the owner. No new package |
| **0.5** | Carriers, each its own package: file envelope, QR, DNS (`@starside-io/nightside-carrier-dns`), folders; the browser owner (`@starside-io/nightside-owner-web`) |
| **0.6** | Relays (`@starside-io/nightside-carrier-relay`), Nostr bridge, erasure coding, witness logs |
| **0.7** | Plugin points, plugin-seed module, MCP tools (`@starside-io/nightside-mcp`), Emissary on top |
| **1.0** | Written spec, test vectors, conformance suite, an outside audit |

### Proofs

| Step | Proof | Packages it needs | Where it runs | Done |
|---|---|---|---|---|
| **0.1** | The form reaches a Mac sealed end to end, on loopback | `@starside-io/nightside-form`, `nightside-drop`, `nightside-cli` (owner side) | This repository (`examples/contact-form`) | Yes |
| **0.1** | Two implementations (Rust and JavaScript) agree byte for byte | `nightside-cli` and `nightside-drop` (on `nightside-core`) against `@starside-io/nightside`, `@starside-io/nightside-carrier-http` and `@starside-io/nightside-drop` | This repository's CI (`conformance`) | Yes |
| **0.1** | The CLI installs from Homebrew, npm and Cargo on an Apple Silicon Mac | `nightside-cli`, `@starside-io/nightside-cli`, the Homebrew formula | By hand, then `starside-io/nightside-proofs` | Yes, by hand, then in `starside-io/nightside-proofs` against 0.1.0, and again against published 0.2.0 on 9 and 10 December 2026 (the install proof, 21 of 21 cells) |
| **0.1** | The form reaches a drop on a real domain with real TLS | `@starside-io/nightside-form`, a drop package | `starside-io/nightside-proofs` | No: still not shown by any proof, against 0.2.0 either |
| **0.1** | The form works in Firefox, Safari and Tor Browser | `@starside-io/nightside-form`, a drop package | `starside-io/nightside-proofs` | In part: Chromium, Firefox and WebKit against 0.1.0, 0.2.0-rc.1 and published 0.2.0 (the browser proof, 3 of 3 on 9 and 10 December 2026); Tor Browser itself not shown (the proofs README has a manual checklist) |
| **0.1** | The CLI installs on Linux, Windows and an Intel Mac | `nightside-cli`, `@starside-io/nightside-cli`, the Homebrew formula | `starside-io/nightside-proofs` | Yes, against 0.1.0: npm, Cargo and the release archive on Linux x64 and arm64, macOS Intel, Windows x64 and arm64; Homebrew on macOS and Linux x64. The four libraries also ran on Node 22 and 26 on those systems. Against published 0.2.0 on 9 and 10 December 2026: the install proof passed 21 of 21 cells and the library proof 12 of 12 |
| **0.2** | Tor Browser at its safest setting can submit through a relay it does not trust: a message sealed with the CLI, pasted and uploaded on the drop's no-script page at an onion address, reaches the owner and opens | `nightside-cli`, `nightside-drop` (in the Docker image), with Tor run next to it | `starside-io/nightside-proofs` | In part: the onion proof passed against published 0.2.0 on 9 and 10 December 2026, as it did against 0.2.0-rc.1: a client with no JavaScript reaches the drop only through a real Tor onion service, submits by paste and by file, and the owner reads both back through Tor; the drop never holds plaintext. Not shown: Tor Browser itself, and the Docker image (the proof used the drop from the crate, because the image package is still private) |
| **0.2** | The CLI sends to an onion drop through a running Tor, and fails closed without one | `nightside-cli` (its SOCKS5 client), with a Tor the user runs | `starside-io/nightside-proofs` | Yes for sending, against 0.2.0-rc.1: the CLI submits through Tor and the owner reads it back through Tor |
| **0.2** | Armor encodes and decodes byte for byte the same in Rust and JavaScript | `nightside-armor`, `@starside-io/nightside/armor` | This repository's CI (`conformance`) | Yes: the conformance suite checks that the Rust and JavaScript armor agree on 118 cases, and that both drops answer the no-script vectors byte for byte the same (154 cases) |
| **0.3** | A 1 GB tip over a flaky connection: the CLI uploads 1 GB through a proxy that drops connections, stalls and cuts responses at random between sender and drop, resumes after its own restart, and the owner reads it back lazily through the same kind of proxy between drop and owner; the message opens and every byte matches | `nightside-cli`, `nightside-drop`, `@starside-io/nightside-drop`, and `@starside-io/nightside-form` for the same in a browser; published packages only | `starside-io/nightside-proofs`, with a fault-injecting proxy | No |
| **0.4** | Send to `tips@domain` with no website, and get an answer back: a test domain served by a local authoritative DNS server in the rig has only a TXT record pointing at a drop on another host; the CLI sends to `tips@` that domain, the owner replies, and the sender reads the verified reply with nothing but its ten words and the address. Plus a manual checklist for a real domain with real DNS | `nightside-cli`, `nightside-drop`, `@starside-io/nightside-drop`, `@starside-io/nightside` (`/discovery`), `@starside-io/nightside-form`; published packages only | `starside-io/nightside-proofs`, with a local authoritative DNS server | No |
| **0.5** | The same message moves by any medium | The 0.5 carrier packages | `starside-io/nightside-proofs` | No |
| **0.6** | A tip survives losing all but one relay, with proof of receipt | The relay carrier, witness logs | `starside-io/nightside-proofs` | No |
| **0.7** | Fellowship and Reverie context sorts real messages | `@starside-io/nightside-mcp`, plugin points | `starside-io/nightside-proofs` | No |
| **1.0** | Others build compatible carriers and clients | The conformance suite, test vectors | This repository's CI, and other implementations | No |

### Open questions

- Is the receipt a passphrase of words, and how many, for sources who can't keep files? Answered for 0.4 by default: ten words from the EFF large wordlist, about 129 bits, because no slow password hash is in the tree ([spec/sealing.md, S17](../../spec/sealing.md#receipt-phrase-receipt-token-and-receipt-id-s17)). Fewer words would need such a hash, which is an owner decision.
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
