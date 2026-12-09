# Roadmap and open questions

Source: Nightside Protocol design artifact, draft 2, December 2026 (`docs/design/nightside-protocol.html`).

## Roadmap and open questions

| Step | Scope | Proves |
|---|---|---|
| **0.1** | Rust core, test vectors, envelope, descriptor, compact messages, HTTP carrier, CLI | A form reaches a Mac sealed end to end |
| **0.2** | Onion carrier, CLI with embedded Tor, paste and file upload paths, one Docker image | Tor Browser at its safest setting can submit through a relay it does not trust |
| **0.3** | Multi-part: chunks, manifest, lazy download, resume | A 1 GB tip over a flaky connection |
| **0.4** | DNS discovery record, key addresses, receipts and replies | Send to `tips@domain` with no website, and get an answer back |
| **0.5** | Carriers: file envelope, QR, DNS, folders, browser owner | The same message moves by any medium |
| **0.6** | Relays, Nostr bridge, erasure coding, witness logs | A tip survives losing all but one relay, with proof of receipt |
| **0.7** | Plugin points, plugin-seed module, MCP tools, Emissary on top | Fellowship and Reverie context sorts real messages |
| **1.0** | Written spec, test vectors, conformance suite, an outside audit | Others build compatible carriers and clients |

0.1 shipped on 9 December 2026, as version 0.1.0.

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
