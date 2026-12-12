# Onion services and other networks

Source: Nightside Protocol design artifact, draft 2, December 2026 (`docs/design/nightside-protocol.html`).

The onion carrier (carrier kind 2) is the HTTP API of [spec/carriers/http.md](http.md), served at an `http` or `https` address on a `.onion` host ([H15](http.md#transport-h15)). That part is built in 0.1. Sections O1 to O8 below are normative for wire version 1 and built in 0.2: how a client reaches an onion address, which address it picks, and what a drop may send to point to its onion address. The sections under [Design intent](#design-intent) (I2P and other networks) are not specified and may change.

## Notation

- MUST, MUST NOT, SHOULD, SHOULD NOT and MAY are used as in RFC 2119 and RFC 8174 when in capitals.
- An onion address is a carrier address whose host ends in `.onion`. A client is anything that fetches a descriptor or sends to, or calls, a drop: the CLI, a library, an owner app. A Tor proxy is a SOCKS5 proxy offered by a running Tor (the `tor` daemon, Tor Browser, Tails).
- An operation is one thing a user asked for: one message sent (its descriptor fetch, its post and any retry), or one owner run (listing, fetching and acknowledging).

## What 0.2 ships (O1)

0.2 ships no Tor of its own. A client reaches onion addresses through a Tor the user already runs, over that Tor's SOCKS port, and is told where that port is. No Nightside package compiles Tor in: not the CLI, not the drop, not any library (decision 1). If an embedded Tor (Arti or any other) is ever built, it is a separate transport package that only an application that asks for it installs ([docs/design/roadmap.md](../../docs/design/roadmap.md)).

A drop needs nothing new for onion either: the operator runs Tor next to it and points an onion service at the drop's port (O8).

In a browser, Tor Browser routes every request through Tor itself. Nothing here asks a browser client to choose a proxy; O4 says which address the form picks.

## Reaching an onion address (O2)

- **Only through Tor.** A client MUST reach an onion address only through a Tor proxy, with SOCKS version 5 (RFC 1928) and the host sent to the proxy as a name: address type `X'03'` (DOMAINNAME), the name as given, not resolved first (RFC 1928, sections 4 and 5). This is what the `socks5h` proxy scheme means to curl and other tools ("sends the hostname to the proxy so there is no name resolving done by curl locally", everything curl, "SOCKS"), as opposed to `socks5`, where the client resolves the name itself. A client MUST NOT use SOCKS4, or SOCKS5 with an IP address, for an onion address.
- **Never through DNS.** A client MUST NOT look up an onion name in DNS or through the system resolver, not even to check it. RFC 7686, section 2, says software that does not implement Tor "SHOULD generate an error upon the use of .onion" and "SHOULD NOT perform a DNS lookup"; a lookup would tell a resolver, and anyone watching it, which onion service the user is about to reach.
- **Fail closed.** A client with no Tor proxy configured MUST NOT send any request toward an onion address, and MUST fail before any network request of the operation with an error that says a Tor proxy is needed and how to give one (decision 2). It MUST NOT guess a proxy (try a well-known port) without being told.
- **The proxy is given explicitly.** A client takes the proxy from an explicit setting for that run (for the CLI, an option), not from environment variables such as `ALL_PROXY` that other programs set for their own reasons (decision 3). The proxy MUST be on a loopback address or a Unix socket unless the user explicitly allows another host; a proxy on another machine sees every destination in the clear. (Informative: the reference CLI offers no way to allow another host in 0.2, and always refuses a proxy that is not on loopback; see O8.)
- **TLS on onion.** An onion address MAY be plain `http` (H15). When it is `https`, the client validates the certificate as for any other `https` address and MUST NOT skip validation because the host is an onion address.

## Stream isolation (O3)

Tor keeps streams with different SOCKS authentication on different circuits: `IsolateSOCKSAuth` is a `SocksPort` flag that is on by default ("On by default; you can disable it with NoIsolateSOCKSAuth", tor(1), `SocksPort`). So:

- A client MUST offer SOCKS5 username and password authentication (RFC 1929) on every connection through the Tor proxy and, when the proxy selects it, send a username and a password that are each 32 lowercase hexadecimal characters taken from 16 fresh random bytes, new for each operation (decision 4). Every connection of one operation uses the same pair, so a message's descriptor fetch and its post share a circuit; no two operations share a pair, so two messages from the same sender do not share a circuit, and an owner's inbox run never shares one with a message the same machine sends.
- A retry of the same operation MAY use a new pair, for example after a timeout on a bad circuit. Posting the same envelope again is safe (H6, "Duplicates").
- The pair is not a secret and proves nothing to Tor; it is a label for the circuit. A client MUST NOT derive it from anything that identifies the user or the message.
- A Tor proxy that refuses username and password authentication (it offers only "no authentication", method `X'00'`) still works, without isolation. The client SHOULD warn once that messages may share a circuit.

## Choosing an address (O4)

A descriptor can list `http` and `onion` carriers together. A client picks the address for an operation like this (decision 5):

1. **The user asked for onion** when the `to` the user gave is an onion address, or the user asked for it explicitly (the CLI's `--via onion`). The client then fetches the descriptor through Tor and sends to the first onion address of the descriptor's first `onion` carrier. If the descriptor lists none, or no Tor proxy is configured, the operation fails. It MUST NOT fall back to an `http` address of the same descriptor, silently or with a warning: the user asked not to touch the clearnet.
2. **A Tor proxy is configured and the user asked for nothing else.** The client sends every request of the operation through Tor, the descriptor fetch included, and sends to the first onion address if the descriptor lists one, else to the first `http` address (over Tor, through an exit).
3. **No Tor proxy is configured** (and the user did not ask for onion). The client sends to the first `http` address, as in 0.1, and skips onion addresses with a note. If the descriptor lists only onion addresses, it fails as O2 says.
4. **The user asked for http** explicitly (the CLI's `--via http`): the first `http` address, through Tor when a proxy is configured.

In every case, once a Tor proxy is configured, no request of the operation goes around it.

**In a browser.** The form (H16) sends to the first onion address of the descriptor when its `to` is an onion address, and fails when the descriptor lists none; otherwise it sends to the first `http` address, as in 0.1. Without Tor (any browser other than Tor Browser) an onion `to` fails when the descriptor fetch fails, which is the fail closed of O2.

**Several drops (0.6).** From 0.6 a client uses every address its route allows where the rules above say "the first", in the browser too: [spec/carriers/http.md, H37](http.md#which-addresses-h37). The routes themselves, the fail closed of O2 and the one SOCKS pair per operation of O3 are unchanged.

## Timeouts (O5)

Reaching an onion service takes longer than a clearnet host: Tor builds a circuit to a rendezvous point before the first byte moves. Tor's own default for how long a SOCKS request may wait for a circuit is two minutes (`SocksTimeout`, "Default: 2 minutes", tor(1)). So a client SHOULD allow at least 120 seconds for a connection through a Tor proxy to be established, and at least 300 seconds for one whole request on it, before it gives up (decision 6). On a timeout it MAY retry the operation as O3 allows.

## Transport for the drop (O6)

Nothing changes for a drop behind an onion service: it serves the HTTP API of [spec/carriers/http.md](http.md) on a local port, and Tor forwards the onion service to it. H14 already says a drop behind Tor sees no client address and limits rates per circuit, globally, or not at all.

## Onion-Location (O7)

A drop that has both a clearnet `https` address and an onion address MAY point Tor Browser to the onion address with an `Onion-Location` header field, which makes Tor Browser offer the onion version of the page (decision 7):

- Only on the HTML responses of the no-script paths ([spec/carriers/http.md, H19 and H20](http.md#html-responses-h19)). The CBOR API responses carry none: their clients take addresses from the signed descriptor, not from a header.
- Only on responses served over `https` on a clearnet address, never from the onion address itself. These are the conditions the Tor Project gives for the header to be valid: the page "must be served over HTTPS" and "must not be an onion site" (Tor Project, "Onion-Location").
- Its value is an onion address of the drop's own descriptor followed by the same path, for example `Onion-Location: http://exampleabcxyz.onion/v1/paste` for a request to `https://drop.example.com/v1/paste`.

A client other than a browser MUST ignore `Onion-Location`: the descriptor, verified by both owner signatures, is the only source of addresses (H5).

## Running a drop as an onion service (O8)

Informative. The operator runs Tor next to the drop, as its own process or container, and configures an onion service (`HiddenServiceDir` and `HiddenServicePort` in torrc) that forwards port 80 of the onion address to the drop's local port. The drop listens on a loopback or a private address only. The operator then lists the onion address as an `onion` carrier in the descriptor and signs it.

Tor's onion service proof of work is a setting of that Tor, not of Nightside: `HiddenServicePoWDefensesEnabled 1` makes Tor put a client puzzle in the onion service's descriptor and prioritize rendezvous requests by the effort a client spent, and turns the puzzle off when the service is not overloaded (tor(1), "Denial of service mitigation options"; default 0). It needs nothing from the drop or the protocol, and an operator SHOULD consider turning it on for a `tip` drop. It is not message proof of work, which stays deferred until a gate specification exists ([spec/carriers/http.md, H12](http.md#sender-gate-in-01-h12)).

### The reference CLI (informative)

`nightside send` and `nightside inbox` take, for 0.2:

- `--tor-proxy socks5h://HOST:PORT`: the Tor proxy. Only the `socks5h` scheme is taken, so the name is always resolved by Tor. HOST is on this computer: `127.0.0.1` (any `127.0.0.0/8` address), `[::1]` or `localhost`; any other host is refused, and the CLI has no option to allow one. The `tor` daemon's default SOCKS port is 9050 (tor(1), `SocksPort`); Tor Browser and Tails use their own, so there is no default.
- `--via onion` or `--via http`: the user's explicit choice of O4.

Without `--tor-proxy`, an onion address given to `--to` (or to `inbox --at`) fails with an error naming `--tor-proxy`.

## Decisions

The owner answers by number. Taken as defaults for 0.2 under the owner's standing instruction; each can be overturned by number.

| # | Decision | Draft proposes | Alternatives | Why |
|---|---|---|---|---|
| 1 | Tor in 0.2 | None embedded; a client uses a Tor the user runs, through its SOCKS port; an embedded Tor, if ever, is its own package | Arti in the CLI, as the design artifact and the old roadmap said | The owner's packaging rule: nothing compiles everything in; Tor Browser, the tor daemon and Tails already give a SOCKS port |
| 2 | No proxy, onion address | Fail before any request, with an error that names the missing proxy | Probe 9050 and 9150; fall back to clearnet | A guessed proxy or a clearnet fallback is a silent leak when the user believes they are on Tor |
| 3 | Where the proxy comes from | An explicit setting per run; loopback only unless allowed | `ALL_PROXY` and other environment variables | Environment proxies are set by other programs for other reasons, and 0.1's client already ignores them |
| 4 | Stream isolation | A fresh random SOCKS5 username and password per operation, 16 random bytes each in hex | One circuit for everything; a pair per connection | Separate circuits per message and from owner traffic, using Tor's default `IsolateSOCKSAuth`; one operation keeps one circuit so its fetch and post are not split across exits |
| 5 | Address choice | Onion when asked (no fallback); with a proxy and no choice, onion first, else http over Tor; without a proxy, http as in 0.1; `--via` to override | Always the descriptor's first carrier; always http unless asked | Use the most private path the user has set up, never leave it once asked, and keep 0.1 behavior when there is no Tor |
| 6 | Timeouts | At least 120 seconds to connect, 300 seconds per request | The 0.1 clearnet timeouts | Matches Tor's own `SocksTimeout` default; onion rendezvous is slow |
| 7 | `Onion-Location` | MAY, on the no-script HTML responses of a clearnet `https` drop only; ignored by non-browser clients | On every response; never | That is where a Tor Browser user lands; the API's clients trust only the signed descriptor |

## Sources

| What | Document | Section | Link |
|---|---|---|---|
| SOCKS5 request, address type `X'03'` DOMAINNAME, name length octet, username and password method `X'02'` | RFC 1928 | 3, 4, 5 | [rfc1928](https://www.rfc-editor.org/rfc/rfc1928.html) |
| SOCKS5 username and password: version `X'01'`, 1 to 255 octets each | RFC 1929 | 2 | [rfc1929](https://www.rfc-editor.org/rfc/rfc1929.html) |
| `.onion` names: software without Tor should error and should not look them up in DNS | RFC 7686 | 2 | [rfc7686](https://www.rfc-editor.org/rfc/rfc7686.html) |
| `socks5h` sends the host name to the proxy | everything curl | Proxies, SOCKS | [everything.curl.dev](https://everything.curl.dev/usingcurl/proxies/socks.html) |
| `SocksPort` (default 9050), `IsolateSOCKSAuth` (on by default), `SocksTimeout` (default 2 minutes), `HiddenServicePoWDefensesEnabled` (default 0) | tor(1) manual page, tor 0.4.9 (Debian testing) | `SocksPort`, `SocksTimeout`, Denial of service mitigation options | [manpages.debian.org](https://manpages.debian.org/testing/tor/tor.1.en.html) |
| `Onion-Location`: served over HTTPS, not from an onion site, value an `http` or `https` `.onion` URL | Tor Project, "Onion-Location" | whole | [community.torproject.org](https://community.torproject.org/onion-services/advanced/onion-location/) |

Fetched and checked in December 2026: every row. Not verified: the SOCKS ports Tor Browser and Tails use by default (no primary source was read), which is why the CLI has no default proxy.

## Design intent

Not specified. What follows is the design artifact's sketch and may change. Where it differs from O1 to O8, those win.

A drop is just an HTTP API, so it runs as a Tor onion service, an I2P site or on any overlay network with no code changes. For tip lines, the onion address should be the primary door, and the clearnet a signpost to it.

> Diagram: One drop reachable on several networks at once: the clearnet through HTTPS, Tor through an onion address, I2P, and the local network. All of them share the same storage and the same owner.

### What onion compatibility requires

#### Works with JavaScript off

Tor Browser's safest setting disables scripts. The page then shows three steps instead of a form: get the CLI, seal locally, paste or upload the result. The drop never receives plaintext, whoever runs it. In 0.1 the form with scripts off shows only a note to seal with the `nightside` CLI ([spec/carriers/http.md, H16](http.md#browser-form-in-01-h16), decision 33). The no-script page and the paste and file paths are built in 0.2 ([H17 to H20](http.md#no-script-paths-h17)).

#### Nothing from anywhere else

No CDN, web fonts, captcha or analytics. Every byte the page needs is served by the onion service itself, so nothing leaks to the clearnet. The no-script page loads nothing at all ([H20](http.md#the-no-script-page-get-addrpaste-h20)), and from 0.2 a drop may serve the form bundle itself ([H21](http.md#form-bundle-on-the-drop-h21)).

#### Self-authenticating address

A v3 onion address is a public key, so the onion service authenticates the host by its address ([spec/carriers/http.md, H15](http.md#transport-h15)). It does not stand in for the owner keys: a client still verifies both owner signatures on the descriptor, and the owner fingerprint when it has one pinned ([H5](http.md#descriptor-get-well-knownnightside-h5)).

#### Abuse control native to Tor

Tor's onion service proof of work protects against floods; it is a setting of the operator's Tor, not protocol (O8). On top of that, message proof of work runs in the browser when scripts are on, and in the CLI when they are off, so a pasted block carries its own proof. There is no message proof of work until a gate specification exists ([spec/carriers/http.md, H12](http.md#sender-gate-in-01-h12), decision 19).

#### Signposted from the clearnet

The clearnet site sends an `Onion-Location` header (O7) and lists the onion carrier in its descriptor, so Tor Browser offers the onion version automatically.

#### Other networks

I2P, Lokinet, Yggdrasil and plain local networks with mDNS all work the same way. The descriptor lists every address and senders pick the most private one they can reach. None of them has a carrier kind or client rules yet ([spec/schema.md, Deferred](../schema.md#deferred)).
