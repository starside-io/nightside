# Threat model

Source: Nightside Protocol design artifact, draft 2, December 2026 (`docs/design/nightside-protocol.html`).

## Privacy and anonymity

Encryption hides what is said. Anonymity also hides who said it, when, from where, and that they said anything at all. Nightside treats each layer separately, because a leak in any one of them can unmask a sender.

| Layer | What could leak | What the protocol does |
|---|---|---|
| **Content** | The message, files, secrets | Sealed on the sender's device with the owner's keys. Hybrid post-quantum keys for tip and archive profiles, so ciphertext stored today can't be opened by a future quantum computer. |
| **Identity** | Who the sender is | No accounts. A fresh one-time key per message. The sender's name exists only inside the sealed manifest, and only if they type it. |
| **Network** | IP address, location | Carriers must not log IPs ([spec/carriers/http.md, H14](spec/carriers/http.md#what-a-drop-stores-and-logs-h14)). Onion, I2P and other overlay carriers are first-class. Tip profiles warn senders who arrive over the clearnet. Not built in 0.1: I2P and other overlay carriers, and the clearnet warning. |
| **Third parties** | Calls to CDNs, font hosts, captcha vendors, analytics | Privacy profiles forbid them. In 0.1 the website that embeds the form serves the form script from the npm package, and the form contacts no origin but the drop's, the addresses in its verified descriptor and the script's own ([spec/carriers/http.md, H16](spec/carriers/http.md#browser-form-in-01-h16), decision 34). A drop serving the form itself is built in 0.2, off by default ([H21](spec/carriers/http.md#form-bundle-on-the-drop-h21)), and there is no proof of work in 0.1 (decision 19). No Cloudflare Turnstile, no reCAPTCHA in tip or secret profiles. |
| **Size** | The size of a document can identify it | Fixed-size chunks, and each part padded to Padme of its size ([spec/sealing.md, S6](spec/sealing.md#padding-s6)). Optional cover padding to a fixed message size. Not in wire version 1: cover padding (S14). |
| **Timing** | When it was sent, matched to who was online | Coarse timestamps: a drop keeps only the commit hour ([spec/carriers/http.md, H14](spec/carriers/http.md#what-a-drop-stores-and-logs-h14)), and, for a message sent as an upload (built in 0.3, released in 0.4.0), the hour the upload was opened, until the upload expires about a day later ([H29](spec/carriers/http.md#storage-for-uploads-h29)). Drops can hold messages for a random delay. Owners pull on a schedule, not on push. Not built: the random delay on a drop (H14 sets no number). |
| **Device** | Traces left on the sender's computer | The form keeps nothing in browser storage (H16). The receipt is a passphrase to memorise or write down, not a cookie: ten words, shown once and never stored by the client (built in 0.4: [spec/sealing.md, S17](spec/sealing.md#receipt-phrase-receipt-token-and-receipt-id-s17), [spec/carriers/http.md, H35](spec/carriers/http.md#receipts-and-replies-in-clients-h35)). Works in Tor Browser at its safest setting: with scripts off the form shows a note to seal with the `nightside` CLI (H16, decision 33). Built in 0.2, off by default: a no-script page on the drop to paste or upload what the CLI sealed, which keeps nothing in the browser's cache ([H20](spec/carriers/http.md#the-no-script-page-get-addrpaste-h20)). |
| **Files themselves** | Author names, GPS, printer dots inside documents | Owner-side scrubbing plugins, and a sender-side warning with a scrub option for common formats before sealing. Not built in 0.1. |

### Four sealing modes

#### Browser sealed

The default when scripts run. The drop page seals in the browser, so any drop site, shared or third party, can host the form and still never hold plaintext.

#### Locally sealed

For Tor users with JavaScript off, and anyone who won't trust a page's script. The `nightside` CLI or desktop app seals on the sender's own machine, offline. The sender pastes the sealed text block into a plain form, uploads the `.nightside` file, or lets the CLI send it through Tor. In 0.1 the CLI seals and posts to the drop or writes a `.nightside` file. Built in 0.2: the text block ([spec/armor.md](spec/armor.md)), the paste and file upload paths ([spec/carriers/http.md, H17 to H19](spec/carriers/http.md#no-script-paths-h17)), and the CLI sending through a Tor the sender already runs ([spec/carriers/onion.md](spec/carriers/onion.md)). No Nightside package has a Tor of its own.

#### Service sealed

Only for an onion service the owner runs on their own machine. The onion connection is end to end to that machine, so the owner is the one sealing. A shared or third-party drop must never offer this: it would receive plaintext. Not built, and not scheduled ([spec/carriers/http.md, Deferred](spec/carriers/http.md#deferred), decision 50).

#### Edge sealed

For machines that only speak plain HTTP, such as webhooks or email gateways. The drop seals on arrival. The header says so, and privacy profiles refuse it. Not built in 0.1: a 0.1 drop has no edge sealing and refuses any message with the sealing marker ([spec/carriers/http.md, H6](spec/carriers/http.md#sending-post-addrmessages-h6), decision 21).

#### Fixed in draft 2

Draft 1 sent no-JavaScript senders to a service-sealed form. That only works when the owner runs their own onion service, and most won't. Most Tor users just use Tor: they reach drop sites run by someone else. Those drops now accept sealed bytes only, and a sender without scripts seals locally with the CLI. The Onion tab walks through the decision.

### Threats

| Threat | Mitigation |
|---|---|
| A host or drop is seized | It holds ciphertext and public keys only. No tokens, no passwords, no IP logs. |
| A hostile host swaps in its own keys | The descriptor is signed by both owner keys, whose fingerprint senders pin from DNS, a QR code, a printed fingerprint or a self-authenticating onion address. In 0.1 the pin is the 52-character fingerprint given to the form's `fingerprint` attribute or the CLI's `--fingerprint` ([spec/carriers/http.md, H16](spec/carriers/http.md#browser-form-in-01-h16)); pinning from a key address and from the DNS record is built in 0.4 ([spec/discovery.md](spec/discovery.md)): the record's pin stops a hostile host but not a hostile DNS provider unless the zone is signed with DNSSEC ([D6](spec/discovery.md#what-the-record-can-and-cannot-be-trusted-for-d6)), and a key address carries its own pin. QR codes are specified for 0.5 and not built ([spec/carriers/qr.md, Q5](spec/carriers/qr.md#what-the-payload-is-used-for-q5)): the client checks the descriptor's fingerprint against one it has from elsewhere. An onion address authenticates the host, not the owner keys ([H5](spec/carriers/http.md#descriptor-get-well-knownnightside-h5), [H15](spec/carriers/http.md#transport-h15)). |
| A hostile host serves a modified form | The form is versioned and its hash is pinned in the signed descriptor ([spec/schema.md, field 9](spec/schema.md#descriptor); H16). Senders who distrust any page script seal with the CLI, which they verify once against a signed release, and paste the result. Built in 0.2: the paste path ([spec/carriers/http.md, H18](spec/carriers/http.md#paste-and-file-post-addrpaste-and-post-addrfile-h18)); in 0.1 the CLI posts the envelope itself or writes a `.nightside` file. |
| Spam and floods | Proof of work computed on the sender's device, Tor's own onion proof of work, invite tokens, quotas. All checked without reading content and without third parties. Not built in 0.1: proof of work and invite tokens. Tor's onion proof of work is a setting of the operator's Tor, not of Nightside ([spec/carriers/onion.md, O8](spec/carriers/onion.md#running-a-drop-as-an-onion-service-o8)). A 0.1 drop has a size cap, an optional rate limit, a storage quota and expiry ([spec/carriers/http.md, H12](spec/carriers/http.md#sender-gate-in-01-h12), decision 19). The reference drops have no rate limiter yet, so on the DNS carrier (0.5) an attacker sending first frames can fill the default bound of 64 open assemblies and make the DNS drop answer `busy` to real senders for up to 600 seconds ([spec/carriers/dns.md, N4 and N11](spec/carriers/dns.md#the-dns-drop-n4)). |
| Replay of owner requests | Signatures cover the carrier address, method, path and query, body hash and a timestamp, with a nonce ([spec/carriers/http.md, H7](spec/carriers/http.md#owner-request-authentication-h7)). |
| A device key leaks | Revoke and rotate in the descriptor. Secret profiles use one-time keys, so a leak can't open older secrets. Not built in 0.1: the `secret` profile. In 0.1 the content key is wrapped to long-term recipient keys with no forward secrecy ([spec/sealing.md, S9](spec/sealing.md#what-this-does-not-give-s9)), and the descriptor has no serial or expiry, so a hostile host can serve an older signed descriptor that still lists a revoked key ([spec/schema.md, decision 19](spec/schema.md#open-decisions)). |
| Correlating copies across drops | Planned for 0.6, not built ([spec/archive.md](spec/archive.md#several-drops-one-inbox-06)): when a sender posts the same envelope to several drops, every copy is the same bytes with the same envelope id, so anyone who sees two of them, or watches traffic at several drops, can tell they are one message and line up when each arrived. Each drop host sees what any drop sees ([spec/carriers/http.md, H14](spec/carriers/http.md#what-a-drop-stores-and-logs-h14)): the sealed envelope, its size and the time it came, and more drops means more hosts that see it. Sending through Tor hides the sender's address from every drop; nothing in the protocol hides that the copies belong together. |

#### Rule zero

No new cryptography. HPKE (RFC 9180) with standardized post-quantum hybrids only: ML-KEM-1024 with P-384 for privacy profiles, X-Wing (ML-KEM-768 with X25519) for light ones. ChaCha20-Poly1305 with 256-bit keys for parts, Ed25519 plus ML-DSA-87 for owner signatures, SHA-256 for hashes. Every header names its suite, so any piece can be swapped. Built on libcrux and hpke-rs. The Crypto tab checks this against the CIRG statement of 30 November 2026.
