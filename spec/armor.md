# Armor: text block and .nightside file

Source: Nightside Protocol design artifact, draft 2, December 2026 (`docs/design/nightside-protocol.html`).

The `.nightside` file is built in 0.1: it is exactly the bytes of a compact envelope ([spec/schema.md, Compact envelope](schema.md#compact-envelope), decision 33). The rest of this document is not built in 0.1: the armor text block and its header lines are deferred to 0.2, key addresses and receipts to 0.4 ([spec/schema.md, Deferred](schema.md#deferred)), and the CLI has no embedded Tor. It is design intent and may change.

## Without JavaScript: seal locally

Most Tor users won't run an onion service. They use Tor to reach sites run by someone else: a newsroom's relay, a shared community relay, a public archive. Those relays may serve a script that seals in the browser. For people with scripts off, the work moves to a small program on their own machine.

> Diagram: Sealing decision. If scripts are on, the browser seals and any relay site works. If not, and the sender can run the CLI, the CLI seals offline and the sender pastes, uploads or sends over Tor. If not, only an onion service on the owner's own machine may seal for them. Any other site refuses plaintext and shows the CLI steps.

*A shared or third-party relay never receives plaintext. Only an onion service on the owner's own machine may seal for a sender.*

### What the sender does

```
# 1. Get the CLI from the onion mirror and check its signature (once)
nightside verify nightside-0.2.0-linux-x64

# 2. Seal. The CLI fetches the descriptor over its own embedded Tor,
#    or reads a descriptor file saved from the page, and checks the owner key.
nightside send ns1:4fqk…@exam…xyz.onion --file report.pdf --message note.txt --armor

# 3a. Paste the printed block into the page's plain textarea
-----BEGIN NIGHTSIDE MESSAGE-----
to: ns1:4fqk…  suite: mlkem1024-p384  pow: 18
bWVzc2FnZSBzZWFsZWQgb24gdGhlIHNlbmRlcidzIG1hY2hpbmU…
-----END NIGHTSIDE MESSAGE-----

# 3b. Or skip the browser: the CLI sends it over Tor and prints the receipt
nightside send ns1:4fqk…@exam…xyz.onion --file report.pdf --via tor
receipt: anchor-velvet-orbit-mango-tidal-crane
```

#### What the relay checks

That the block is well formed, addressed to a key it serves, and under the size limit. It cannot check more, because it cannot read it. There is no proof of work check until a gate specification exists ([spec/carriers/http.md, H12](carriers/http.md#sender-gate-in-01-h12), decision 19).

#### Getting the descriptor

The recipient keys are too long for a link (an ML-KEM-1024 with P-384 key is 1,665 bytes), so the CLI fetches the descriptor over Tor or reads a descriptor file the page offers as a plain download. Either way it verifies both owner signatures and checks the owner fingerprint against the one in the key address ([spec/schema.md, Owner key, signature and fingerprint](schema.md#owner-key-signature-and-fingerprint)).

#### Leaving no trace

One static binary that runs from a USB stick or Tails, works in memory, writes nothing but its output, and keeps no history. The receipt is printed once, to write down.

### Who runs the onion

| Setup | Scripts on | Scripts off |
|---|---|---|
| **Shared or third-party relay** | Browser seals | CLI seals, paste or upload. No service-sealed form, ever. |
| **Newsroom relay on rented servers** | Browser seals | CLI seals, paste or upload. Same rule: the server is not the owner's machine. |
| **Owner's own machine as an onion service** | Browser seals | Plain form, sealed by the owner's service on arrival, or CLI as above |
| **No website at all** | Not needed | CLI sends straight to relays from the key address or DNS record |

### Deploying on hidden networks

- One Docker image or binary with the drop, an embedded Tor, and SQLite. Start it, and it prints the onion address and the DNS record to publish.
- Runs on a VPS, a home server, a Raspberry Pi or Tails with persistence. The machine never needs a public IP.
- Several onion drops can share a relay set, so a seized server loses no messages.
