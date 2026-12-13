# Use cases

Source: Nightside Protocol design artifact, draft 2, December 2026 (`docs/design/nightside-protocol.html`).

## Use cases

Same envelope, different type, profile and carrier.

### Journalist tip line

*tip/v1 · onion first · archive optional*

**Sender**Anonymous, Tor Browser, scripts off works with the CLI

**Parts**A message plus documents of any size

**Recipients**Two editors and an offline backup key

> Diagram: An anonymous source seals a tip in Tor Browser, or with the CLI when scripts are off, and sends it to the newsroom's onion drop. The tip is sealed to two editors and a backup key. The source later returns with a receipt passphrase to read a sealed reply.

### API key and password handoff

*secret/v1 · read once · 24 hours*

**Sender**Only the holder of the invite link

**Parts**One secret, plus a note

**Carrier**HTTP, DNS or QR for tiny secrets

> Diagram: You create an invite link with a one-time key. Your colleague pastes the secret, which is sealed in their browser. You collect it once and it is deleted.

Not built: the `secret` profile needs an invite token a drop cannot check yet, so a drop refuses it ([spec/carriers/http.md, H11](../../spec/carriers/http.md#profiles-expiry-and-archive-h11)).

### Contact form for Emissary

*contact/v1*

A visitor writes from your site. Emissary on your Mac collects it and sorts it with Fellowship and Reverie: known people, work, spam. What Nightside gives for this (message references, labels, events and the tools) is built in 0.7, in `@starside-io/nightside-mcp` ([spec/plugins.md, P13 and P14](../../spec/plugins.md#context-from-other-modules-p14)); the sorting is Emissary's.

### Regulated whistleblowing channel

*tip/v1 · archive*

A company runs its legally required reporting channel on several independent drops (from 0.6), so a report survives losing all but one of them.

### Webhook inbox for local apps

*hook/v1 · edge sealed*

GitHub or Stripe posts while your laptop sleeps. The drop seals each body; your app collects the backlog when it wakes.

Not built: edge sealing; a drop refuses the `hook` profile ([spec/carriers/http.md, H11](../../spec/carriers/http.md#profiles-expiry-and-archive-h11)) and any message with the sealing marker ([H6](../../spec/carriers/http.md#sending-post-addrmessages-h6)).

### Large file transfer

*file/v1 · resumable*

Footage or archives in chunks, resumable, readable by nobody in between. A private alternative to WeTransfer built on the same envelope.

### Crash and feedback reports

*report/v1*

Desktop apps send logs and screenshots as parts, signed with the app's key, with no analytics vendor in the loop.

Not built: signed app keys and the `report` profile; a drop refuses that profile ([spec/carriers/http.md, H11](../../spec/carriers/http.md#profiles-expiry-and-archive-h11)).

### Client document collection

*docs/v1*

Accountants and lawyers send one link; clients drop passports and contracts as parts of one message.

### Messages out of restricted networks

*note/v1 · DNS carrier*

A short sealed note leaves a network that blocks everything but name lookups.

### Agent to agent mail

*agent/v1 · signed sender*

Another person's agent drops a signed proposal; your Emissary answers through the reply channel. An agent's reply tool is built in 0.7 ([spec/plugins.md, P9](../../spec/plugins.md#nightsidereply)), off unless the owner turns it on; the `agent` profile and signed sender keys are not built ([spec/carriers/http.md, Deferred](../../spec/carriers/http.md#deferred)).

### Human rights documentation

*evidence/v1 · archive*

Field teams upload footage over Tor to several independent drops (from 0.6), so evidence survives a shutdown of all but one.

### Offline handoff

*any type · file or QR*

A sealed file on a USB stick or a sheet of QR codes, opened only by the owner's key. No network involved.
