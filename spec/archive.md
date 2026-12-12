# Archive and several drops

Source: Nightside Protocol design artifact, draft 2, December 2026 (`docs/design/nightside-protocol.html`), rewritten after the owner's decision of 10 December 2026 on the scope of 0.6.

This document specifies nothing new. It gathers what is built about keeping a message, with links to the normative rules, and says what 0.6 adds and what is not planned.

## What is built

**Archive only on `tip`.** A descriptor may set `archive` in its `tip` entry only; a decoder rejects it on any other profile, and a signer refuses to sign it ([spec/schema.md, decision 37](schema.md#open-decisions)).

**How long a drop keeps a message.** Each message expires after the `ttl` of its profile, 90 days by default for `tip`, computed from its commit hour; from then on the drop lists and serves it no more and removes it from storage ([spec/carriers/http.md, H11](carriers/http.md#profiles-expiry-and-archive-h11)). An owner who wants longer sets a larger `ttl` in the descriptor. For a profile that does not archive, an ack deletes the message ([H10](carriers/http.md#ack-post-addrinboxack-h10)).

### Ack doesn't delete (item 6)

[H11](carriers/http.md#profiles-expiry-and-archive-h11) refers to this rule as item 6 of this document. When the `tip` profile sets archive, an ack changes nothing on the drop: the message stays listed and fetchable until it expires (spec/carriers/http.md, decision 16). The owner's client keeps its own record of what it has acknowledged.

## Several drops, one inbox (0.6)

Specified and built for 0.6, not released yet: [spec/carriers/http.md, H36 to H43](carriers/http.md#several-drops-h36), with a reference example in [examples/several-drops](../examples/several-drops/README.md). In the terms of [docs/design/roadmap.md](../docs/design/roadmap.md): a sealed message is held by several independent drops, so it survives losing all but one, and a single drop stays the one to one case. The sender posts the same sealed message to every drop the descriptor lists, and the owner collects from whichever drops are reachable and discards duplicates by envelope id. Drops copying messages to each other is a possible later option, not part of 0.6.

How many drops must take a message before it counts as sent is answered by H38 (decision 83), and how an owner acknowledges a message that several drops hold, and what happens to the copies on drops it cannot reach, by H39 and H40 (decisions 88 and 89). The project does not deploy or operate a relay network, and does not bridge to one.

## Not planned

The original design sketch also had a Nostr bridge (envelopes posted as Nostr events), erasure coding of large parts across relays, and witness logs that record envelope hashes and give the sender a proof of receipt. All three are out of scope by the owner's decision of 10 December 2026.
