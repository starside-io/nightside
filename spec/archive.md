# Archive: relays and witness logs

Source: Nightside Protocol design artifact, draft 2, December 2026 (`docs/design/nightside-protocol.html`).

## Relays and the public archive

An optional extension, inspired by Nostr, for cases where losing a message is worse than revealing that one was sent. A company or newsroom publishes a tip line on the public internet and guarantees that tips survive a takedown, a raid, a hostile hosting provider, or its own staff deleting them.

> Diagram: Archive mode. The sender publishes the same sealed envelope to several independent relays on different networks. Witness logs record the envelope hash. The owner can collect from any relay, and the sender's receipt includes proof from the witness log.

*Any one surviving relay is enough to deliver. The witness logs prove the tip existed and when.*

### How it works

1. **Same envelope everywhere.** The sender publishes the identical sealed envelope, or its chunks, to every relay the descriptor lists. Its id is the hash of the ciphertext, so copies dedupe and can't be altered.
2. **Independent relays.** Different operators, countries and networks. The descriptor says how long each one promises to keep messages, from 90 days to forever.
3. **Erasure coding for large files.** Big parts are split so that any k of n relays can rebuild them. No relay needs the whole file, and losing a few relays loses nothing.
4. **Witness logs.** Append-only logs, like Certificate Transparency, record the envelope hash and time. They never hold content.
5. **Proof for the sender.** The receipt carries a log inclusion proof. The sender can later prove the organisation received the tip on that date, and the organisation can't quietly deny it.
6. **Ack doesn't delete.** In archive profiles, acknowledging only updates the owner's own state. Retention is the relays' promise, not the owner's choice.
7. **Nostr as a ready-made network.** Envelopes can be posted as Nostr events of a dedicated kind, wrapped with a one-time key so no two messages share a sender identity. Thousands of existing relays become carriers on day one.

### What it costs in privacy

| Trade-off | Answer |
|---|---|
| Ciphertext becomes public, possibly forever | Archive profiles require hybrid post-quantum keys and fixed padding. Content stays sealed, but treat the existence of a message as public. |
| Relays can line up timings | Random publish delays per relay, and senders can post through Tor. |
| "Someone sent this newsroom a tip" is visible | That is the point for public-interest lines. Senders who don't want it choose the private path; the form asks, with archive off by default. |
| Relays may refuse or drop messages | Many relays, erasure coding, and witness logs that make missing copies detectable. |

#### Newsrooms

Tips survive a raid on the office or a court order against one host.

#### Regulated whistleblowing

Companies that must run a reporting channel, as under the EU Whistleblower Directive, can prove every report was received.

#### Human rights evidence

Footage and documents from the field stay retrievable even if an organisation is shut down.
