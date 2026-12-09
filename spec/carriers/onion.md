# Onion services and other networks

Source: Nightside Protocol design artifact, draft 2, December 2026 (`docs/design/nightside-protocol.html`).

In 0.1 the onion carrier is the HTTP API of [spec/carriers/http.md](http.md), served at an `http` or `https` address on a `.onion` host ([H15](http.md#transport-h15)). Onion-specific behavior beyond that (embedded Tor, Tor's onion proof of work, the no-JavaScript paths) and the I2P and other network carriers are not built in 0.1; what this document says about them is design intent and may change.

## Onion services and other networks

A drop is just an HTTP API, so it runs as a Tor onion service, an I2P site or on any overlay network with no code changes. For tip lines, the onion address should be the primary door, and the clearnet a signpost to it.

> Diagram: One drop reachable on several networks at once: the clearnet through HTTPS, Tor through an onion address, I2P, and the local network. All of them share the same storage and the same owner.

### What onion compatibility requires

#### Works with JavaScript off

Tor Browser's safest setting disables scripts. The page then shows three steps instead of a form: get the CLI, seal locally, paste or upload the result. The relay never receives plaintext, whoever runs it. In 0.1 the form with scripts off shows only a note to seal with the `nightside` CLI; the paste page arrives at 0.2 ([spec/carriers/http.md, H16](http.md#browser-form-in-01-h16), decision 33).

#### Nothing from anywhere else

No CDN, web fonts, captcha or analytics. Every byte the page needs is served by the onion service itself, so nothing leaks to the clearnet.

#### Self-authenticating address

A v3 onion address is a public key, so the onion service authenticates the host by its address ([spec/carriers/http.md, H15](http.md#transport-h15)). It does not stand in for the owner keys: a client still verifies both owner signatures on the descriptor, and the owner fingerprint when it has one pinned ([H5](http.md#descriptor-get-well-knownnightside-h5)).

#### Abuse control native to Tor

Tor's onion service proof of work protects against floods. On top of that, message proof of work runs in the browser when scripts are on, and in the CLI when they are off, so a pasted block carries its own proof. Neither is in 0.1: there is no message proof of work until a gate specification exists, and Tor's onion proof of work is 0.2 ([spec/carriers/http.md, H12](http.md#sender-gate-in-01-h12), decision 19, and [Deferred](http.md#deferred)).

#### Signposted from the clearnet

The clearnet site sends an `Onion-Location` header and lists the onion carrier in its descriptor, so Tor Browser offers the onion version automatically.

#### Other networks

I2P, Lokinet, Yggdrasil and plain local networks with mDNS all work the same way. The descriptor lists every address and senders pick the most private one they can reach.
