# Carriers

Source: Nightside Protocol design artifact, draft 2, December 2026 (`docs/design/nightside-protocol.html`).

## Carriers: anything that can hold bytes

The protocol is the sealed envelope. How it moves is a separate choice, and a message can use several carriers at once. Pick by size and risk.

### Size ladder

| Carrier | Practical size | Needs a server | Best for |
|---|---|---|---|
| **DNS queries and TXT** | up to ~2 KiB | An authoritative name server | Tiny secrets, signals, restricted networks where only DNS gets out |
| **QR codes** | ~2 KiB per code | None | Handing a key or password across a table, offline |
| **HTTP compact** | 256 KiB | Any function | Forms, reports, webhooks |
| **Relays** | 64 KiB per event, chunked | Someone else's relays | Resilience, no host of your own |
| **HTTP or onion multi-part** | GiB | A function or server plus storage | Documents, footage, tips |
| **File envelope** | any | None | USB, email attachment, AirDrop, any chat app |

### HTTP drops: functions and storage

The HTTP API that `http` and `onion` drops serve is specified in [http.md](http.md).

The drop needs only five storage operations: put, get, list, delete, expire. Anything that can do that works.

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

An owner app can run entirely in a browser tab: keys as non-extractable WebCrypto keys, the inbox in IndexedDB or the browser's private file system. No install, nothing on a server. Good for a journalist on a borrowed laptop with Tails, or a one-off secret request.

### The owner as its own drop

While the owner app is running it can serve the drop itself, over an onion address or the local network, with no host at all. When it goes offline, senders fall back to the next carrier in the descriptor, such as relays.

### File envelopes

One `.nightside` file holds the header, manifest and chunks. Small messages also come as a text block to paste anywhere. Either travels by email, USB, Signal, AirDrop, a paste form or a printed QR sheet. Same crypto, no network.

### Folders

A drop can be a shared folder, a Syncthing directory or a mounted drive: senders write sealed files, the owner reads and removes them. Useful inside companies and labs.

### DNS as a carrier

> Diagram: DNS carrier. The sender splits a small sealed message into labels and sends them as DNS queries to the owner's name server. Replies and descriptors come back as TXT records.

DNS is slow and tiny, and resolvers can log queries, which are ciphertext but still a signal that something was sent. It shines where nothing else gets out: hotel and airport networks, restrictive countries, devices that can only resolve names.
