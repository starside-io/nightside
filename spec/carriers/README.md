# Carriers

Source: Nightside Protocol design artifact, draft 2, December 2026 (`docs/design/nightside-protocol.html`).

In 0.1 only the `http` and `onion` carriers are built, as one HTTP API carrying one compact envelope per message ([http.md](http.md)), and a `.nightside` file holds the same bytes ([spec/schema.md, Compact envelope](../schema.md#compact-envelope)). The text block ([spec/armor.md](../armor.md)) is built in 0.2. The multi-part upload API is built in 0.3 and released in 0.4.0 ([http.md, H23 to H31](http.md#multi-part-messages-h23)). The file, QR, DNS and folder carriers are built in 0.5: [file.md](file.md), [qr.md](qr.md), [dns.md](dns.md) and [folder.md](folder.md). One message sent to several drops and collected from them is built in 0.6 ([http.md, H36 to H43](http.md#several-drops-h36)), and the DNS drop's abuse limits in 0.8 ([dns.md, N12](dns.md#abuse-limits-n12)). Where this document says otherwise about them, those win; what it says about them is design intent.

## Carriers: anything that can hold bytes

The protocol is the sealed envelope. How it moves is a separate choice, and a message can use several carriers at once. Pick by size and risk.

### Size ladder

| Carrier | Practical size | Needs a server | Best for |
|---|---|---|---|
| **DNS queries and TXT** | up to 4 KiB ([dns.md, N7](dns.md#size-n7)) | An authoritative name server | Tiny secrets, signals, restricted networks where only DNS gets out |
| **QR codes** | 1,000 bytes per code by default, 32 KiB in all ([qr.md, Q6](qr.md#size-q6)) | None | Handing a key or password across a table, offline |
| **HTTP compact** | The smaller of the descriptor's `limits.compact` and the carrier's `max` ([http.md, H6](http.md#sending-post-addrmessages-h6)); 256 KiB in the schema example | Any function | Forms, reports, webhooks |
| **Several drops** (from 0.6) | As HTTP or onion | Several independent drops | A message that survives losing all but one drop ([http.md, H36 to H43](http.md#several-drops-h36)) |
| **HTTP or onion multi-part** | GiB | A function or server plus storage | Documents, footage, tips |
| **File envelope** | any | None | USB, email attachment, AirDrop, any chat app |

### HTTP drops: functions and storage

The HTTP API that `http` and `onion` drops serve is specified in [http.md](http.md).

The drop needs only five storage operations: put, get, list, delete, expire, with the contract in [http.md, H13](http.md#storage-h13) (put creates if absent, expiry is absolute, list is ordered). Anything that can do that works.

| Where it runs | Where it stores | Notes |
|---|---|---|
| Cloudflare Workers | R2, D1 or KV | Cheap and global. Native expiry in KV. |
| AWS Lambda | S3, DynamoDB, or the Lambda's own temp disk for a tiny drop | S3 lifecycle rules handle expiry. A KV-only drop works for small messages with no S3 at all. |
| Vercel, Netlify | Their blob and KV stores | Function bodies cap at a few MB, so chunks stay at 1 MiB. |
| Deno Deploy, Supabase, Fly | Deno KV, Postgres, volumes | Same adapter shape. |
| A VPS, Docker, a Raspberry Pi | SQLite and a folder | One binary. The reference for self-hosters and newsrooms. |
| A static site with no backend | None: the form produces a file envelope | The sender downloads the sealed file and sends it any way they like. |
| A Git repository | Commits of sealed files | Free history and mirroring. Every clone is a backup. Metadata in commits must be stripped. |
| IPFS or other content stores | Content-addressed blobs | The envelope id is already a hash, so it maps cleanly. |

### The browser as owner and store

Not planned, by the owner's decision of 10 December 2026. Sending happens anywhere, a browser included; reading and decrypting happen only where the owner's key is, on the owner's own machine (the CLI, the owner's own application, or tools running locally). No package holds owner keys in a browser. Whether a page that only generates an owner key and hands it over as a downloaded file is worth offering is an open question ([docs/design/roadmap.md](../../docs/design/roadmap.md#open-questions)).

### The owner as its own drop

While the owner app is running it can serve the drop itself, over an onion address or the local network, with no host at all. When it goes offline, senders fall back to the next carrier in the descriptor, such as another drop.

### File envelopes

One `.nightside` file holds the header, manifest and chunks. Small messages also come as a text block to paste anywhere. Either travels by email, USB, Signal, AirDrop, a paste form or a printed QR sheet. Same crypto, no network.

### Folders

A drop can be a shared folder, a Syncthing directory or a mounted drive: senders write sealed files, the owner reads and removes them. Useful inside companies and labs.

### DNS as a carrier

> Diagram: DNS carrier. The sender splits a small sealed message into labels and sends them as DNS queries to the owner's name server. The owner reads, and the sender checks a receipt or fetches a reply, over the drop's HTTP or onion address ([dns.md, N8 and N9](dns.md#reading-n8)).

DNS is slow and tiny, and resolvers can log queries, which are ciphertext but still a signal that something was sent. It shines where nothing else gets out: hotel and airport networks, restrictive countries, devices that can only resolve names.
