# Compared with what exists

Source: Nightside Protocol design artifact, draft 2, December 2026 (`docs/design/nightside-protocol.html`).

## Compared with what exists

Based on each project's public documentation as of 2026. Details change; check before quoting.

| System | Open protocol | Sealed before upload | Anonymous sender | Works with JS off | Large files | Reply to anonymous | Runs serverless | Copies on several servers | Many uses |
|---|---|---|---|---|---|---|---|---|---|
| Nightside | Yes | Yes | Yes | Yes, CLI paste | Yes | Yes | Yes | Planned for 0.6, as several drops | Yes |
| SecureDrop | No, an app | On the server | Yes | Yes | Yes | Yes | No | No | Tips only |
| Hush Line | No, an app | In browser or server | Yes | Partly | Limited | Limited | No | No | Tips only |
| GlobaLeaks | No, an app | On the server | Yes | Partly | Yes | Yes | No | No | Reports |
| OnionShare | No, an app | Tor only | Yes | Yes | Yes | No | Your PC must be on | No | Files, chat |
| Nostr | Yes | Yes | Pseudonymous | No | Add-ons | Yes | Relays | Yes | Yes |
| Signal | No | Yes | Account | No | 100 MB | Yes | No | No | Chat |
| Bitwarden Send | No | Yes | Push only | No | Plan limits | No | No | No | Secrets |
| WeTransfer | No | No | Email needed | No | Yes | No | No | No | Files |

### Where they still beat us

- **SecureDrop:** years of audits, an air-gapped reading workflow, trained newsrooms. Nightside would need its own audit and a reading workflow before anyone trusts it with sources.
- **Hush Line:** a finished product with onboarding, verified accounts and a directory of tip lines.
- **GlobaLeaks:** case management, questionnaires, multilingual forms.
- **Nostr:** a living network with clients, relays and users today.

### What none of them do

- One open envelope format across HTTP, onion, DNS and files
- Serverless deployment for a full tip line
- Lazy multi-part downloads from untrusted senders
- One message held by several independent drops at once (planned for 0.6, not built)
- One protocol for tips, secrets, files, forms, reports and agents

## Gaps that become plugins

The protocol stays small. Everything else plugs in at one of six points. Which of them exist as interfaces today, and the processor, which 0.7 defines, are in [spec/plugins.md, P1 to P5](../../spec/plugins.md#plugin-points-p1): built in 0.7, where `@starside-io/nightside-mcp` runs the owner's processors.

| Plugin point | Runs where | Fills the gap | Examples |
|---|---|---|---|
| **Carrier** | Sender and owner | New ways to move envelopes | HTTP, onion, I2P, DNS, IPFS, Git, email, QR, USB |
| **Store** | Drop | New places to keep them | R2, S3, KV, SQLite, folder, IndexedDB |
| **Gate** | Drop | Abuse control without reading content | Proof of work, Privacy Pass tokens, invite tokens, quotas |
| **Processor** | Owner, after decrypting | What SecureDrop and GlobaLeaks build in | Metadata scrubbing, safe document conversion in a sandbox (Dangerzone style), malware scan, transcription, translation, classification with Fellowship and Reverie |
| **Workflow** | Owner | Case handling for teams | Assign to an editor, notes, status, export a legal bundle, retention rules |
| **Witness** | Anywhere | Proof and permanence | None planned: witness logs are out of scope by the owner's decision of 10 December 2026; a third party could build one on the envelope id |
