# Discovery

Source: Nightside Protocol design artifact, draft 2, December 2026 (`docs/design/nightside-protocol.html`).

In 0.1 to 0.3 a client takes a drop URL and fetches the signed descriptor from `/.well-known/nightside` on its origin ([spec/carriers/http.md, H2 and H5](carriers/http.md#addresses-and-versioning-h2)). Sections D1 to D8 below are normative for wire version 1 and built in 0.4: the two address forms a person can share instead of a URL, the DNS record behind the `name@domain` form, how a client looks it up and what it must verify. The sections under [Design intent](#design-intent) (sending without a website, the six words) are not specified and may change.

## Notation

- MUST, MUST NOT, SHOULD, SHOULD NOT and MAY are used as in RFC 2119 and RFC 8174 when in capitals.
- ABNF is RFC 5234, with its core rules (`ALPHA`, `DIGIT`, `WSP`).
- The owner fingerprint is SHA-256 over the deterministic CBOR of the descriptor's `owner` map, written as 52 characters of lowercase base32 without padding ([spec/schema.md, Fingerprint and DNS](schema.md#fingerprint-and-dns), decisions 10 and 11).
- "Verify a descriptor" means: decode it strictly, verify both owner signatures (spec/schema.md, "Owner key, signature and fingerprint"), and compute its fingerprint, exactly as [H5](carriers/http.md#descriptor-get-well-knownnightside-h5) requires of every client.

## Addresses a person shares (D1)

A client takes one of three forms wherever it takes a drop (the CLI's `--to`, the form's `to`). It tells them apart by their first characters, before anything else (decision 1):

| Form | Starts with | Example | Resolves to |
|---|---|---|---|
| Drop URL | `https://` or `http://` | `https://drop.example.com/v1` | The descriptor on that URL's origin (H2, H5), as in 0.1 |
| Key address | `ns1:` | `ns1:rr6gbckj44s6mx7eo5bwzfzaeykj4q43q2xi5fsqnzlib3wadfhq@exampleabcxyz.onion` | The descriptor on the host's origin, pinned to the fingerprint (D2) |
| Name address | anything else that has exactly one `@` | `tips@example.com` | The DNS record `tips._nightside.example.com` (D3), then the descriptor it points to, pinned to its `k` |

Anything else is not an address, and the client says so. A form that matches one row but breaks its grammar is an error, never tried as another form.

## Key address (D2)

```abnf
key-address = "ns1:" fingerprint "@" host
fingerprint = 52b32char
b32char     = %x61-7A / %x32-37          ; a to z, 2 to 7
host        = label 1*("." label)        ; a DNS name in A-label form, lowercase
label       = let-dig [*61(let-dig / "-") let-dig]
let-dig     = %x61-7A / DIGIT
```

- A client folds ASCII letters to lowercase in the whole address before parsing, so `NS1:` and an upper-case fingerprint are accepted; the canonical form, which a client prints, is all lowercase.
- `host` is a DNS name of at most 253 characters, in A-label form (D4). There is no port, no path and no user information (decision 2).
- The descriptor is fetched from `https://{host}/.well-known/nightside`, or from `http://{host}/.well-known/nightside` when `host` ends in `.onion`, which a client reaches only as [spec/carriers/onion.md, O2](carriers/onion.md#reaching-an-onion-address-o2) says.
- The client MUST verify the descriptor and MUST refuse to use it, sealing nothing, unless its fingerprint is exactly `fingerprint`. It then uses the carriers the descriptor lists, as for a drop URL.
- A key address needs no DNS record and no website beyond the drop: everything a sender needs to check the owner is in the address. It is the form to use when the DNS of a domain is not trusted (D6).

## Name address and the DNS record (D3)

```abnf
name-address = local "@" domain
local        = label                     ; 1 to 63 characters, lowercase letters, digits, hyphens
domain       = label 1*("." label)       ; A-label form
```

- A client folds ASCII letters to lowercase, and converts the domain's U-labels to A-labels (D4). The local part is ASCII only: a local part with any other character is not a name address.
- **Record name.** The client looks up the TXT records at `{local}._nightside.{domain}`, for `tips@example.com` the name `tips._nightside.example.com` (decision 3). The underscored label keeps the record out of the host name space (RFC 8552, section 1.1), as DKIM's `{selector}._domainkey.{domain}` does (RFC 6376, section 3.6.2.1). An owner who wants every local part of a domain to reach one drop publishes a DNS wildcard, `*._nightside.example.com`, which answers for any name below `_nightside.example.com` that has no record of its own (RFC 4592, section 2.2.1). A client makes exactly one lookup per name address: there is no second, catch-all query.
- **Record selection.** Of the TXT records at that name, those whose text does not begin with `v=ns1` are discarded. If exactly one is left, it is the record; if none or more than one is left, the name address does not resolve and the client says so (as MTA-STS does with `v=STSv1`, RFC 8461, section 3.1).
- **Strings.** A TXT record holds one or more character-strings of at most 255 bytes each (RFC 1035, sections 3.3 and 3.3.14). A client concatenates them in order with nothing in between before parsing (as DKIM does, RFC 6376, section 3.6.2.2). The text after concatenation is at most 1,024 bytes of ASCII; a longer record, or one with a byte outside 0x20 to 0x7E, is invalid.

**Grammar** (decision 4), a tag list in the style of DKIM (RFC 6376, section 3.2):

```abnf
ns-record = "v" *WSP "=" *WSP "ns1" *WSP *( ";" *WSP tag *WSP ) [";" *WSP]
tag       = tag-name *WSP "=" *WSP tag-value
tag-name  = ALPHA *(ALPHA / DIGIT / "_")
tag-value = 1*(%x21-3A / %x3C-7E)        ; printable, no space, no ";"
```

- `v=ns1` MUST be the first tag. The tag names are compared exactly, in lowercase.
- A tag that appears twice makes the record invalid (RFC 6376, section 3.2). A tag this document does not define is ignored, so a later version can add one.

| Tag | Required | Value | Meaning in 0.4 |
|---|---|---|---|
| `v` | yes, first | `ns1` | Wire version 1 |
| `k` | yes | 52 characters of lowercase base32 | The owner fingerprint. Pins the descriptor |
| `d` | one of `d` and `o` | An `https` URL with no query, fragment or user information | Where to fetch the descriptor: `/.well-known/nightside` on this URL's origin. It may be an origin or a carrier address |
| `o` | one of `d` and `o` | An `http` or `https` URL whose host ends in `.onion`, same rules | The same, on an onion address |
| `r` | no | Relay URLs, comma separated | Reserved and ignored: no relay network is planned. A 0.4 client MUST accept a record that has `r`, and MUST NOT use it |

The record only says where the descriptor is and which owner key to expect. The addresses a sender sends to come from the verified descriptor, never from the record.

**Example.**

```
tips._nightside.example.com.  3600  IN  TXT  "v=ns1; k=rr6gbckj44s6mx7eo5bwzfzaeykj4q43q2xi5fsqnzlib3wadfhq; d=https://drop.example.net/v1; o=http://exampleabcxyz.onion/v1"
```

**Resolving.** The client:

1. Looks up the record as D5 says, and parses it. An invalid record is an error.
2. Picks `o` or `d` by the rule of [spec/carriers/onion.md, O4](carriers/onion.md#choosing-an-address-o4) (`o` when the user asked for onion or a Tor proxy is configured and `o` is present; `d` otherwise; an error when the one it needs is absent), and fetches the descriptor from that origin.
3. MUST verify the descriptor and MUST refuse to use it, sealing nothing, unless its fingerprint is exactly `k`.
4. If the user also gave a fingerprint (the CLI's `--fingerprint`, the form's `fingerprint`), MUST check that `k` equals it, before fetching anything else. If they differ, the client MUST stop, send nothing, and show both values: one of the two sources is wrong or hostile, and the client cannot tell which (decision 6).

## Internationalised names (D4)

A domain or host given with non-ASCII characters (U-labels) is converted to A-labels (`xn--`) with IDNA2008 before lookup, comparison or display in a canonical form: "IDNs actually appearing in DNS queries or responses MUST be A-labels" (RFC 5891, section 3.2; the conversion is section 5.5). A label that IDNA2008 rejects makes the address invalid. A client MAY show the U-label form to a person, next to the A-label form. Local parts are ASCII (D3).

## Looking up the record (D5)

A DNS query for `tips._nightside.example.com` tells whoever answers it, and anyone on the path, that someone is about to write to `tips@example.com`. A client therefore:

- **Through Tor.** When a Tor proxy is configured, or the user asked for onion (spec/carriers/onion.md, O4), the lookup MUST go through Tor too, and MUST NOT go to the system resolver. A SOCKS proxy relays connections, not DNS queries, so the client sends the query as DNS over HTTPS (RFC 8484: the DNS message in `application/dns-message`, by `GET` with the `dns` parameter or by `POST`, section 4.1) to a DNS over HTTPS server, over a connection through the Tor proxy with its own stream isolation credentials (O3). The server is one the user configured (decision 7): this document names none. With no server configured, the client MUST fail closed with an error that says so, and suggests a key address or a drop URL instead.
- **Without Tor.** The client MAY use the system resolver, or DNS over HTTPS to a server the user configured. It SHOULD say, the first time, that the lookup is visible to the resolver.
- **In a browser.** A page cannot make a TXT query, so the JavaScript library uses DNS over HTTPS with `fetch`, to a server the page's author configured. A DNS over HTTPS server sees every name it is asked (RFC 8484, section 8 asks implementations to expose the minimal data); that is a choice for whoever configures it.
- With DNS over HTTPS a client sets the DNS message ID to 0 (RFC 8484, section 4.1), asks for TXT only, and sets the DNSSEC OK bit so a validating server can report a bogus answer.
- **HTTP version.** Over `https`, a client offers HTTP/2 in the TLS handshake (ALPN `h2`, then `http/1.1`): RFC 8484, section 5.2, makes HTTP/2 the minimum recommended version, and some public DNS over HTTPS servers refuse HTTP/1.1. When the server picks `http/1.1`, or no protocol, the client sends the same request over HTTP/1.1. The request, the response checks and the route (through Tor or not) are the same in both versions (decision 8). A browser leaves the version to `fetch`.
- **Caching.** A client MAY reuse an answer for no longer than its TTL, and MUST NOT keep it after the command or the page ends (the CLI keeps no history). An owner SHOULD publish the record with a TTL of at most 3,600 seconds, so a change reaches senders within the hour, as the descriptor's own caching does (H5, decision 28).

## What the record can and cannot be trusted for (D6)

- **Without DNSSEC, the record is only as trustworthy as the path to the resolver and the DNS provider.** Whoever controls the answer (the domain's DNS provider, a hostile resolver, or anyone on an unprotected path to it) can publish their own `k` and their own `d`, and the client will then verify a descriptor signed by their key. The fingerprint in the record protects against a hostile host of the drop or of a website: such a host can change the descriptor but cannot sign it with the owner's keys. It does not protect against a hostile DNS provider (decision 5).
- **DNSSEC.** A client SHOULD use a validating resolver, or a DNS over HTTPS server that validates. When the answer is reported bogus (a validating resolver's SERVFAIL, or a DNSSEC failure), the client MUST NOT use it. A client does not require DNSSEC: most domains do not sign their zones, and OPENPGPKEY and DANE, which do require it (RFC 7929, section 5; RFC 6698, section 4.1), are rarely deployed for that reason. A client SHOULD show whether the answer was validated.
- **Stronger pins.** A tip line SHOULD also publish its fingerprint somewhere independent of its DNS (printed, on a separate site, read aloud), and senders who can SHOULD use the key address, or pass the fingerprint they got elsewhere (D3 step 4).

## The minimum an owner publishes, with no website (D7)

To be reached at `tips@example.com` with no website of its own, an owner needs:

1. A drop, run by anyone (a host, a newsroom, a serverless function), serving the owner's signed descriptor at `/.well-known/nightside` on the drop's own origin (H5). The drop may be on another domain than the address.
2. One TXT record, `tips._nightside.example.com`, with `v=ns1`, `k` (the owner fingerprint) and `d` (and `o` if the drop has an onion address).

Nothing at `example.com` itself: no web server, no certificate. A sender's client finds the drop from the record and checks the owner from `k` and the descriptor's signatures. `nightside descriptor` prints the record line for the owner to paste into its DNS provider.

## Comparable systems (D8)

| System | Where the data is | Name | Trust | What Nightside takes |
|---|---|---|---|---|
| DKIM | TXT, tag=value list | `{selector}._domainkey.{domain}` (RFC 6376, 3.6.2.1) | DNS, optionally DNSSEC | The tag list, ignoring unknown tags and rejecting duplicates (3.2), and joining split strings (3.6.2.2) |
| MTA-STS | TXT at `_mta-sts.{domain}` that signals a policy, the policy itself over HTTPS at a well-known path | `_mta-sts` (RFC 8461, 3.1 to 3.3) | HTTPS certificate of the policy host | Discard records not starting with the version tag; not exactly one left means none (3.1); the real data is fetched over HTTPS |
| OPENPGPKEY (Experimental) | The OpenPGP key in DNS | `{SHA-256 of the local part, 28 octets}._openpgpkey.{domain}` (RFC 7929, 3) | DNSSEC required (5) | The per-address underscored name |
| WKD (Internet-Draft) | The key over HTTPS | `https://openpgpkey.{domain}/.well-known/openpgpkey/{domain}/hu/{hash}` or the domain's own well-known path (draft-koch-openpgp-webkey-service-22, 3.1) | HTTPS certificate | Nothing: it needs a web server at the domain, which "no website" avoids |
| DANE TLSA | Certificate associations | `_{port}._{protocol}.{host}` (RFC 6698, 3) | DNSSEC required (4.1) | Nothing beyond the warning that DNS without DNSSEC is not a trust anchor |
| Well-known URIs | A file at `/.well-known/{name}` | RFC 8615 | HTTPS | Already used for the descriptor (H5) |

OPENPGPKEY hashes the local part so any email local part fits a DNS label; Nightside chooses its own local parts and keeps them to letters, digits and hyphens instead, so the record name stays readable and an owner can type it into any DNS provider (decision 3). The underscored label `_nightside` is a global underscored name, which RFC 8552, section 2, says a public specification must register; registration waits with the other registrations until 1.0 (spec/carriers/http.md, decision 29).

## Decisions

The owner answers by number. Taken as defaults for 0.4 under the owner's standing instruction; each can be overturned by number.

| # | Decision | Draft proposes | Alternatives | Why |
|---|---|---|---|---|
| 1 | Address forms | A drop URL, a key address `ns1:{fingerprint}@{host}`, or a name address `{local}@{domain}`, told apart by the first characters | A URL scheme for every form (`nightside:`) | Each form is what a person already writes; a prefix or a scheme settles which one it is |
| 2 | Key address host | A DNS name or onion host, no port, no path | Allow a port and a path | The descriptor is origin-rooted on the default port; one less thing to type and to get wrong |
| 3 | Record name | `{local}._nightside.{domain}`, one lookup; a catch-all through a DNS wildcard `*._nightside.{domain}`; local parts of letters, digits and hyphens | The sketch's `_nightside.{local}.{domain}` with a second lookup at `_nightside.{domain}`; a hashed local part as OPENPGPKEY | One query per address leaks less and fails faster; wildcards only work on the leftmost label, which this name allows; readable names |
| 4 | Record grammar | DKIM style tag list, `v=ns1` first; `k` required; `d` and/or `o`; `r` accepted and unused; unknown tags ignored; duplicates invalid; exactly one `v=ns1` record | Reject unknown tags; JSON or CBOR in the record | The record is not signed, so ignoring a new tag is safe and lets a later version add one; the conventions DNS operators already know |
| 5 | DNSSEC | Used when available, a bogus answer refused, not required | Require DNSSEC, as OPENPGPKEY and DANE do | Most zones are unsigned, so requiring it would remove the "no website" path for most owners; the trust limit is stated plainly instead (D6) |
| 6 | Conflicting pins | A fingerprint from the user that differs from `k` stops the client, which shows both | Prefer the user's; prefer the record's | The client cannot know which source is lying |
| 7 | Lookup privacy | Through Tor when Tor is in use, as DNS over HTTPS to a server the user configured; fail closed without one; no built-in server | The system resolver always; a default DNS over HTTPS provider | A lookup outside Tor would undo the onion path; choosing a provider for every user is a policy decision, not a protocol one |
| 8 | DNS over HTTPS HTTP version | Offer HTTP/2 (ALPN `h2`), fall back to HTTP/1.1 when the server does not pick it | HTTP/1.1 only; HTTP/2 only | Servers such as `dns.quad9.net` refuse HTTP/1.1 (status 505 or a reset), and RFC 8484 recommends HTTP/2 as the minimum; servers that speak only HTTP/1.1 keep working. Nothing on the wire of Nightside changes: only the HTTP version of the lookup |

## Sources

| What | Document | Section | Link |
|---|---|---|---|
| ABNF | RFC 5234 | whole | [rfc5234](https://www.rfc-editor.org/rfc/rfc5234.html) |
| TXT RDATA, character-strings of at most 255 bytes after the length octet | RFC 1035 | 3.3, 3.3.14 | [rfc1035](https://www.rfc-editor.org/rfc/rfc1035.html) |
| Tag=value lists: unknown tags ignored, duplicates invalid; `_domainkey`; TXT strings joined with nothing between | RFC 6376 (DKIM) | 3.2, 3.6.2.1, 3.6.2.2 | [rfc6376](https://www.rfc-editor.org/rfc/rfc6376.html) |
| MTA-STS: `_mta-sts` TXT, records not starting with `v=STSv1` discarded, not exactly one means none, policy over HTTPS | RFC 8461 | 3.1, 3.2, 3.3 | [rfc8461](https://www.rfc-editor.org/rfc/rfc8461.html) |
| OPENPGPKEY: hashed local part under `_openpgpkey`, DNSSEC required, Experimental | RFC 7929 | 3, 5 | [rfc7929](https://www.rfc-editor.org/rfc/rfc7929.html) |
| Web Key Directory | draft-koch-openpgp-webkey-service-22 | 3.1 | [datatracker](https://datatracker.ietf.org/doc/html/draft-koch-openpgp-webkey-service) |
| TLSA names and DNSSEC | RFC 6698 | 3, 4.1 | [rfc6698](https://www.rfc-editor.org/rfc/rfc6698.html) |
| Underscored names, global names registered | RFC 8552 | 1.1, 1.4, 2 | [rfc8552](https://www.rfc-editor.org/rfc/rfc8552.html) |
| Wildcards | RFC 4592 | 2.1.1, 2.2.1 | [rfc4592](https://www.rfc-editor.org/rfc/rfc4592.html) |
| IDNA2008 lookup: A-labels in queries, Punycode conversion | RFC 5891 | 3.2, 5.5 | [rfc5891](https://www.rfc-editor.org/rfc/rfc5891.html) |
| DNS over HTTPS: `GET` and `POST`, DNS ID 0, `application/dns-message`, privacy; HTTP/2 the minimum recommended version | RFC 8484 | 4.1, 5.2, 6, 8 | [rfc8484](https://www.rfc-editor.org/rfc/rfc8484.html) |
| Well-known URIs | RFC 8615 | 3 | [rfc8615](https://www.rfc-editor.org/rfc/rfc8615.html) |

Fetched and checked on 10 December 2026: RFC 1035 sections 3.3 and 3.3.14, RFC 6376 sections 3.2 and 3.6.2, RFC 8461 sections 3.1 to 3.3, RFC 7929 sections 3 and 5, draft-koch-openpgp-webkey-service-22 section 3.1, RFC 6698 sections 3 and 4.1, RFC 8552, RFC 4592 sections 2.1.1, 2.2.1 and 3.3.1, RFC 5891 sections 3.2 and 5.5, RFC 8484 sections 4.1, 6 and 8. RFC 8484 section 5.2 was fetched and checked on 21 December 2026. RFC 5234 and RFC 8615 were not re-fetched.

## Design intent

Not specified. What follows is the design artifact's sketch and may change. Where it differs from D1 to D8, those win.

People should be able to send to an address as easy to share as an email: `tips@example.com`. Behind it, discovery finds the owner key and the carriers, with or without a website.

> Diagram: Resolution order: a key address needs no lookup; otherwise a DNS TXT record; otherwise the well-known file; otherwise a direct descriptor link or QR code. Every path ends with a signed descriptor checked against the owner key.

#### No website of your own

A domain with one TXT record and a drop hosted anywhere is a working drop, with no website of its own: the record points at the drop (D7). The record's `r` tag stays reserved and ignored; no relay network is planned.

#### No domain at all

A key address like `ns1:…@exam…xyz.onion` (D2), or a QR code that carries one, is all a sender needs. Good for individuals and sources.

#### Checking the key by eye

The owner key could also show as six words, like a safety number, to read over the phone or print on a card. Not in 0.4: six words from any list carry far fewer bits than the 256-bit fingerprint, so they would be a weaker check than the 52 characters, and they need a wordlist (spec/schema.md, Deferred).
