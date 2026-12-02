# Threat model

Source: Nightside Protocol design artifact, draft 2, December 2026 (`docs/design/nightside-protocol.html`).

## Privacy and anonymity

Encryption hides what is said. Anonymity also hides who said it, when, from where, and that they said anything at all. Nightside treats each layer separately, because a leak in any one of them can unmask a sender.

| Layer | What could leak | What the protocol does |
|---|---|---|
| **Content** | The message, files, secrets | Sealed on the sender's device with the owner's keys. Hybrid post-quantum keys for tip and archive profiles, so ciphertext stored today can't be opened by a future quantum computer. |
| **Identity** | Who the sender is | No accounts. A fresh one-time key per message. The sender's name exists only inside the sealed manifest, and only if they type it. |
| **Network** | IP address, location | Carriers must not log IPs. Onion, I2P and other overlay carriers are first-class. Tip profiles warn senders who arrive over the clearnet. |
| **Third parties** | Calls to CDNs, font hosts, captcha vendors, analytics | Privacy profiles forbid them. The form script, fonts and proof of work ship from the drop itself. No Cloudflare Turnstile, no reCAPTCHA in tip or secret profiles. |
| **Size** | The size of a document can identify it | Fixed-size chunks and part sizes rounded up to buckets. Optional cover padding to a fixed message size. |
| **Timing** | When it was sent, matched to who was online | Coarse timestamps. Relays and drops can hold messages for a random delay. Owners pull on a schedule, not on push. |
| **Device** | Traces left on the sender's computer | The form keeps nothing in browser storage. The receipt is a passphrase to memorise or write down, not a cookie. Works in Tor Browser at its safest setting. |
| **Files themselves** | Author names, GPS, printer dots inside documents | Owner-side scrubbing plugins, and a sender-side warning with a scrub option for common formats before sealing. |

### Four sealing modes

#### Browser sealed

The default when scripts run. The drop page seals in the browser, so any relay site, shared or third party, can host the form and still never hold plaintext.

#### Locally sealed

For Tor users with JavaScript off, and anyone who won't trust a page's script. The `nightside` CLI or desktop app seals on the sender's own machine, offline. The sender pastes the sealed text block into a plain form, uploads the `.nightside` file, or lets the CLI send it over Tor itself.

#### Service sealed

Only for an onion service the owner runs on their own machine. The onion connection is end to end to that machine, so the owner is the one sealing. A shared or third-party relay must never offer this: it would receive plaintext.

#### Edge sealed

For machines that only speak plain HTTP, such as webhooks or email gateways. The drop seals on arrival. The header says so, and privacy profiles refuse it.

#### Fixed in draft 2

Draft 1 sent no-JavaScript senders to a service-sealed form. That only works when the owner runs their own onion service, and most won't. Most Tor users just use Tor: they reach relay sites run by someone else. Those relays now accept sealed bytes only, and a sender without scripts seals locally with the CLI. The Onion tab walks through the decision.

### Threats

| Threat | Mitigation |
|---|---|
| A host or relay is seized | It holds ciphertext and public keys only. No tokens, no passwords, no IP logs. |
| A hostile host swaps in its own keys | The descriptor is signed by the owner key, which senders pin from DNS, a QR code, a printed fingerprint or a self-authenticating onion address. |
| A hostile host serves a modified form | The form is versioned and its hash is pinned in the signed descriptor. Senders who distrust any page script seal with the CLI, which they verify once against a signed release, and paste the result. |
| Spam and floods | Proof of work computed on the sender's device, Tor's own onion proof of work, invite tokens, quotas. All checked without reading content and without third parties. |
| Replay of owner requests | Signatures cover method, path, body hash and a timestamp, with a nonce. |
| A device key leaks | Revoke and rotate in the descriptor. Secret profiles use one-time keys, so a leak can't open older secrets. |
| Correlating relays | Random delays per relay, the same padded envelope everywhere, and no sender key reused across messages. |

#### Rule zero

No new cryptography. HPKE (RFC 9180) with standardized post-quantum hybrids only: ML-KEM-1024 with P-384 for privacy profiles, X-Wing (ML-KEM-768 with X25519) for light ones. ChaCha20-Poly1305 with 256-bit keys for parts, Ed25519 plus ML-DSA-87 for owner signatures, SHA-256 for hashes. Every header names its suite, so any piece can be swapped. Built on libcrux and hpke-rs. The Crypto tab checks this against the CIRG statement of 30 November 2026.
