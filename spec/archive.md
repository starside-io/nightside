# Archive: relays and witness logs

Source: Nightside Protocol design artifact, draft 2, December 2026 (`docs/design/nightside-protocol.html`).

Not built in 0.1. Relays, relay retention promises, erasure coding, witness logs and Nostr wrapping are deferred to 0.6 ([spec/schema.md, Deferred](schema.md#deferred)); this document is design intent and may change. The one archive rule a 0.1 drop keeps is item 6: when the `tip` profile sets archive, an ack deletes nothing and the message stays until it expires ([spec/carriers/http.md, H11](carriers/http.md#profiles-expiry-and-archive-h11), decision 16).

## Relays and the public archive

An optional extension, inspired by Nostr, for cases where losing a message is worse than revealing that one was sent. A company or newsroom publishes a tip line on the public internet and guarantees that tips survive a takedown, a raid, a hostile hosting provider, or its own staff deleting them.

> Diagram: Archive mode. The sender publishes the same sealed envelope to several independent relays on different networks. Witness logs record the envelope hash. The owner can collect from any relay, and the sender's receipt includes proof from the witness log.

*Any one surviving relay is enough to deliver. The witness logs prove the tip existed and when.*

### How it works

1. **Same envelope everywhere.** The sender publishes the identical sealed envelope, or its chunks, to every relay the descriptor lists. Its id is the SHA-256 of the header, so copies dedupe. The id does not cover the chunks: a relay can serve a bad chunk under a good id, and the owner detects it through the AEAD on each chunk and the part hashes in the manifest ([spec/schema.md, Header](schema.md#header), decision 20).
2. **Independent relays.** Different operators, countries and networks. The descriptor says how long each one promises to keep messages, from 90 days to forever.
3. **Erasure coding for large files.** Big parts are split so that any k of n relays can rebuild them. No relay needs the whole file, and losing a few relays loses nothing.
4. **Witness logs.** Append-only logs, like Certificate Transparency, record the envelope hash and time. They never hold content.
5. **Proof for the sender.** The receipt carries a log inclusion proof. The sender can later prove the organisation received the tip on that date, and the organisation can't quietly deny it.
6. **Ack doesn't delete.** When a profile archives (only `tip` may, [spec/schema.md](schema.md#descriptor), decision 37), acknowledging only updates the owner's own state. Retention is the relays' promise, not the owner's choice.
7. **Nostr as a ready-made network.** Envelopes can be posted as Nostr events of a dedicated kind, wrapped with a one-time key so no two messages share a sender identity. Thousands of existing relays become carriers on day one.

### What it costs in privacy

| Trade-off | Answer |
|---|---|
| Ciphertext becomes public, possibly forever | Every suite is a post-quantum hybrid ([spec/suites.md](suites.md#suites-at-launch)), and every part is padded to Padme of its size ([spec/sealing.md, S6](sealing.md#padding-s6)). Content stays sealed, but treat the existence of a message as public. |
| Relays can line up timings | Random publish delays per relay, and senders can post through Tor. |
| "Someone sent this newsroom a tip" is visible | That is the point for public-interest lines. Senders who don't want it choose the private path; the form asks, with archive off by default. |
| Relays may refuse or drop messages | Many relays, erasure coding, and witness logs that make missing copies detectable. |

#### Newsrooms

Tips survive a raid on the office or a court order against one host.

#### Regulated whistleblowing

Companies that must run a reporting channel, as under the EU Whistleblower Directive, can prove every report was received.

#### Human rights evidence

Footage and documents from the field stay retrievable even if an organisation is shut down.
