# Onion services and other networks

Source: Nightside Protocol design artifact, draft 2, December 2026 (`docs/design/nightside-protocol.html`).

## Onion services and other networks

A drop is just an HTTP API, so it runs as a Tor onion service, an I2P site or on any overlay network with no code changes. For tip lines, the onion address should be the primary door, and the clearnet a signpost to it.

> Diagram: One drop reachable on several networks at once: the clearnet through HTTPS, Tor through an onion address, I2P, and the local network. All of them share the same storage and the same owner.

### What onion compatibility requires

#### Works with JavaScript off

Tor Browser's safest setting disables scripts. The page then shows three steps instead of a form: get the CLI, seal locally, paste or upload the result. The relay never receives plaintext, whoever runs it.

#### Nothing from anywhere else

No CDN, web fonts, captcha or analytics. Every byte the page needs is served by the onion service itself, so nothing leaks to the clearnet.

#### Self-authenticating address

A v3 onion address is a public key. The descriptor's owner signature can be checked against it, so a sender who has the address needs nothing else.

#### Abuse control native to Tor

Tor's onion service proof of work protects against floods. On top of that, message proof of work runs in the browser when scripts are on, and in the CLI when they are off, so a pasted block carries its own proof.

#### Signposted from the clearnet

The clearnet site sends an `Onion-Location` header and lists the onion carrier in its descriptor, so Tor Browser offers the onion version automatically.

#### Other networks

I2P, Lokinet, Yggdrasil and plain local networks with mDNS all work the same way. The descriptor lists every address and senders pick the most private one they can reach.
