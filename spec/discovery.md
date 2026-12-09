# Discovery

Source: Nightside Protocol design artifact, draft 2, December 2026 (`docs/design/nightside-protocol.html`).

Not built in 0.1, apart from the well-known location: in 0.1 a client takes a drop URL and fetches the signed descriptor from `/.well-known/nightside` on its origin ([spec/carriers/http.md, H2 and H5](carriers/http.md#addresses-and-versioning-h2)). The DNS record grammar beyond `k=`, key addresses and the six words are deferred to 0.4 ([spec/schema.md, Fingerprint and DNS](schema.md#fingerprint-and-dns)); the rest of this document is design intent and may change.

## Discovery: from an address to a drop

People should be able to send to an address as easy to share as an email: `tips@example.com`. Behind it, discovery finds the owner key and the carriers, with or without a website.

> Diagram: Resolution order: a key address needs no lookup; otherwise a DNS TXT record; otherwise the well-known file; otherwise a direct descriptor link or QR code. Every path ends with a signed descriptor checked against the owner key.

*Clients try each step in order and stop at the first that answers. Every path must end at a descriptor signed by the owner key.*

### Setting it up: one record

`nightside init` makes the keys and prints the one line to paste into your DNS provider. That's the whole setup for discovery. No website needed.

`k=` is the owner fingerprint: SHA-256 over the deterministic CBOR of both owner keys, as 52 characters of lowercase base32 ([spec/schema.md, Fingerprint and DNS](schema.md#fingerprint-and-dns), decisions 10 and 11).

```
; the short form: points at the descriptor and pins the owner key
_nightside.tips.example.com.  TXT  "v=ns1; k=abcdefghijklmnopqrstuvwxyz234567abcdefghijklmnopqrst; d=https://drop.example.com/v1"

; add an onion carrier and relays, still one record
_nightside.tips.example.com.  TXT  "v=ns1; k=abcdefghijklmnopqrstuvwxyz234567abcdefghijklmnopqrst; o=exam…xyz.onion; r=wss://relay-one.example,wss://relay-two.example"

; a catch-all for every address at the domain
_nightside.example.com.       TXT  "v=ns1; k=abcdefghijklmnopqrstuvwxyz234567abcdefghijklmnopqrst; d=https://drop.example.com/v1"
```

#### No website at all

A domain with one TXT record plus a relay set is a working drop. Nothing to host.

#### No domain at all

A key address like `ns1:4fqk…@exam…xyz.onion` or a QR code carries everything. Good for individuals and sources.

#### Checking the key by eye

The owner key also shows as six words, like a safety number, to read over the phone or print on a card.

DNSSEC, where the zone has it, makes the TXT record tamper-evident. Without it, the key pin plus the descriptor signatures still stop a hostile web host; a hostile DNS provider is the remaining risk, so tip lines should also publish the key fingerprint somewhere independent.
