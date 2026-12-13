# Nightside protocol

Source: Nightside Protocol design artifact, draft 2, December 2026 (`docs/design/nightside-protocol.html`).

This is the overview. The normative wire version 1 rules are in [spec/schema.md](schema.md), [spec/sealing.md](sealing.md), [spec/carriers/http.md](carriers/http.md) and [spec/suites.md](suites.md); where this page and those differ, they win. Receipts, replies, the multi-part upload API, the armor text block, the DNS carrier and the no-JavaScript paths are not built in 0.1: what this page says about them is design intent and may change. The armor text block ([spec/armor.md](armor.md)), the no-JavaScript paths ([spec/carriers/http.md, H17 to H22](carriers/http.md#no-script-paths-h17)) and the client rules for onion addresses ([spec/carriers/onion.md](carriers/onion.md)) are built in 0.2. Receipts and replies ([spec/carriers/http.md, H32 to H35](carriers/http.md#receipts-get-addrreceiptstoken-h32)) and key addresses and the DNS record ([spec/discovery.md](discovery.md)) are built in 0.4. The multi-part upload API and reading a message by part and chunk are built in 0.3 and released in 0.4.0 ([spec/carriers/http.md, H23 to H31](carriers/http.md#multi-part-messages-h23)). The DNS carrier is built in 0.5 ([spec/carriers/dns.md](carriers/dns.md)), with the abuse limits of its drop (N12) built in 0.8. One message sent to several drops and collected from them is built in 0.6 ([spec/carriers/http.md, H36 to H43](carriers/http.md#several-drops-h36)). The owner side plugin points, the MCP tools and the plugin-seed module, all after opening and with no wire change, are built in 0.7 ([spec/plugins.md](plugins.md)), and the rules for two writers on one messages folder in 0.8 ([spec/plugins.md, P10](plugins.md#the-messages-folder-p10)).

## Principles, in order of priority

When two of these conflict, the higher one wins.

1. **Privacy and anonymity come first**: No accounts, no IP logs, no third-party requests, no sender identity unless the sender chooses to give one. Metadata is treated as content.
2. **Every carrier is untrusted**: Hosts, drops, DNS servers and networks only ever touch sealed bytes. Losing or seizing one reveals nothing readable.
3. **Works where people are**: Onion services, Tor Browser with JavaScript off, restricted networks, offline handoffs. The safest path must also be a working path.
4. **Any medium that can hold bytes**: A function and a bucket, a folder, a browser, DNS records, a file, a QR code. The envelope is the protocol, not the server.
5. **Nothing gets lost when it matters**: Built in 0.6: a message held by several independent drops survives losing all but one ([spec/carriers/http.md, H36 to H43](carriers/http.md#several-drops-h36)).
6. **No new cryptography**: Standard, audited building blocks only.

## The idea in one picture

> Diagram: A sender seals a message to the owner's keys. Any carrier moves the sealed bytes: HTTP drop, onion service, DNS, or a file. The owner collects from the carrier, decrypts locally, and acknowledges.

#### Sealed at the source

The sender encrypts to the owner's public keys before anything leaves the device: in the browser, or with the CLI when scripts are off. Drop sites only ever see sealed bytes.

#### Carrier agnostic

The same sealed envelope travels over HTTP, Tor, DNS or as a file. Pick the carrier that fits the risk and the size.

#### Multi-part by design

A message is a manifest plus parts: text, JSON, files of any size, secrets. Parts move in chunks and download on demand.

#### Typed payloads and profiles

Every message names its type, like `tip/v1`, and a profile that sets its rules. One protocol for many jobs.

#### Replies without accounts

A receipt passphrase lets an anonymous sender come back and read a sealed reply. No logins on either side.

#### Nothing to steal on a host

The owner proves itself with signatures. Carriers store public keys and ciphertext only.

## Roles and objects

### Sender

Anyone or anything that can read a descriptor and encrypt: a browser, the CLI, an app or an agent. Without scripts, the sender pastes a block the CLI sealed.

### Carrier

Moves or holds sealed bytes: a drop, a DNS server, a file. Can be one or many at once.

### Owner

Holds device keys and the owner signing keys (Ed25519 and ML-DSA-87, both required: [spec/schema.md, decision 7](schema.md#owner-key-signature-and-fingerprint)). Collects, decrypts, acknowledges, replies.

| Object | Who can read it | What it carries |
|---|---|---|
| **Descriptor** | Public | Version, owner signing keys, suites, recipient keys, carriers with addresses, limits, accepted types, profiles, optional form hash. Signed by the owner with both owner keys. |
| **Header** | Carrier and owner | Version, suite id, optional receipt id, profile, content key wrapped per recipient, padded part sizes, optional proof of work or invite token, optional sealing marker. The envelope id is never carried: it is SHA-256 of the header ([spec/schema.md, Header](schema.md#header), decision 20). |
| **Manifest** | Owner only | Type, optional sender details, body, reply key, and the list of parts with name, media type, size and hash. |
| **Part** | Owner only | One piece of the message: text, JSON, file, secret or a reference. Split into fixed-size chunks. |
| **Receipt** | Sender only | Ten words that let the sender check delivery and read a reply. The header carries only a receipt id derived from them ([spec/sealing.md, S17](sealing.md#receipt-phrase-receipt-token-and-receipt-id-s17); [spec/schema.md, Receipt](schema.md#receipt)). Built in 0.4. |

### Encoding: CBOR

Every object travels as deterministic CBOR (RFC 8949): the same maps, lists, strings and numbers as JSON, but binary, with raw bytes kept raw instead of base64. Deterministic means one value has exactly one encoding, which signatures and test vectors need. `nightside inspect` prints any object as readable text. The examples on this page are shown that way.

| A real header, 3 recipients, 10 parts | Size | Decode | Verdict |
|---|---|---|---|
| Raw fields alone | 4,960 B |  | The floor |
| JSON with base64 | 6,902 B (+39%) | 3.6 µs | Too big |
| YAML with base64 | 6,889 B (+39%) | 58 µs | Slow, and many spellings of one value break signatures |
| **CBOR** | **5,166 B (+4%)** | 1.6 µs | **Chosen:** a standard with libraries in every language, used by WebAuthn, COSE and C2PA |
| MessagePack | 5,079 B | 0.6 µs | No deterministic form |
| postcard | 5,050 B | 0.6 µs | Rust only |

Measured on an Apple Silicon Mac, Rust release build, December 2026. The DNS TXT record stays plain `key=value` text.

### Descriptor

The descriptor is a CBOR map with integer keys, public keys and signatures as raw bytes, two independent owner signatures (Ed25519 and ML-DSA-87), and sizes and durations as plain integers; its fields and a full example are in [spec/schema.md, Descriptor](schema.md#descriptor).

### API over HTTP-like carriers

HTTP and onion carriers share this API ([spec/carriers/http.md](carriers/http.md)); I2P is a later carrier kind. DNS carries only sending, files and folders carry the sealed envelope with no API ([spec/carriers/](carriers/)); the `relay` kind is reserved, and no relay carrier is planned.

`{addr}` is one carrier address from the descriptor, which by convention ends in `/v1`; the descriptor sits at `/.well-known/nightside` on its origin ([spec/carriers/http.md, H2](carriers/http.md#addresses-and-versioning-h2)). Only the descriptor, `POST {addr}/messages`, `GET {addr}/inbox`, `GET {addr}/messages/{id}` and `POST {addr}/inbox/ack` are built in 0.1, as [spec/carriers/http.md, H1](carriers/http.md#endpoints-h1) specifies them. `POST {addr}/paste` and `POST {addr}/file` are built in 0.2, as optional paths ([H17 to H19](carriers/http.md#no-script-paths-h17)). The upload rows and the head and chunk reads are built in 0.3 and released in 0.4.0 ([H23 to H28](carriers/http.md#multi-part-messages-h23)); the other rows are design intent and may change ([spec/carriers/http.md, Deferred](carriers/http.md#deferred)).

| Call | Who | Does |
|---|---|---|
| `GET /.well-known/nightside` | Anyone | The signed descriptor. |
| `POST {addr}/messages` | Sender | Compact mode: the whole sealed message in one request. |
| `POST {addr}/paste` | Sender | No-JavaScript path: a plain textarea that takes a sealed text block from the CLI. The drop de-armors it and makes the checks of `POST {addr}/messages`, never reading the content. |
| `POST {addr}/file` | Sender | No-JavaScript path: a plain file input that takes a `.nightside` file, binary or armored. |
| `POST {addr}/form` | Sender | Service sealed form. Only allowed on an onion service running on the owner's own machine. Not scheduled. |
| `POST {addr}/uploads` | Sender | Opens a multi-part upload with the header. Returns which chunks the drop already holds. |
| `PUT {addr}/uploads/{id}/{part}/{n}` | Sender | One sealed chunk. Safe to retry. |
| `POST {addr}/uploads/{id}/commit` | Sender | Adds the sealed manifest and commits. Only now is the message visible. |
| `GET {addr}/inbox?after={cursor}` | Owner, signed | Lists committed messages. |
| `GET {addr}/messages/{id}` | Owner, signed | The whole compact envelope. |
| `GET {addr}/messages/{id}/head` | Owner, signed | The header and the sealed manifest (part 0). |
| `GET {addr}/messages/{id}/{part}/{n}` | Owner, signed | Any chunk of parts 1 to N, on demand. |
| `POST {addr}/inbox/ack` | Owner, signed | Confirms receipt. Deletes, unless the profile archives. |
| `POST {addr}/replies/{receipt-id}` | Owner, signed | Leaves a signed reply sealed to the sender's one-time reply key. |
| `GET {addr}/receipts/{token}` | Sender, receipt | Delivery status and any sealed reply. |

### Profiles

| Profile | Sender | Keeps for | Read once | Replies | Archive | Third parties |
|---|---|---|---|---|---|---|
| `tip` | Anyone, onion first, scripts or CLI | 90 days | No | Yes | Optional | Forbidden |
| `secret` | Invite token only | 24 hours | Yes | No | Never | Forbidden |
| `contact` | Anyone, proof of work | 30 days | No | Yes | No | Allowed |
| `file` | Invite or anyone | 7 days | Optional | No | No | Allowed |
| `report` | Signed app key | 14 days | No | No | No | Allowed |
| `hook` | Known service, edge sealed | 7 days | No | No | No | Allowed |
| `agent` | Signed agent key | 7 days | No | Yes | No | Allowed |

In 0.1 a drop takes `tip`, `contact` and `file` only, and refuses `secret`, `report`, `hook` and `agent` ([spec/carriers/http.md, H11](carriers/http.md#profiles-expiry-and-archive-h11), decision 18). `contact` is taken without proof of work ([H12](carriers/http.md#sender-gate-in-01-h12), decision 19). Only the `tip` entry of a descriptor may set archive ([spec/schema.md](schema.md#descriptor), decision 37). Read once for `file` has no wire field yet ([spec/schema.md](schema.md#open-decisions), decision 36). Replies are not built in 0.1.

## Multi-part messages

The message shape (header, manifest as part 0, numbered parts 1 to N, 1 MiB chunks) is normative in [spec/schema.md, Part and chunks](schema.md#part-and-chunks). The multi-part upload API, part and chunk fetch and resuming are built in 0.3 and released in 0.4.0 ([spec/carriers/http.md, H23 to H31](carriers/http.md#multi-part-messages-h23)); with the 0.2.0 packages every message travels whole as one compact envelope. Splitting one message across several carriers is not specified.

Every message has the same shape, whether it is one line or a tip with forty documents. Small messages travel whole. Large ones move in chunks and resume after a dropped connection.

> Diagram: Anatomy of a message: a header with the content key wrapped per recipient, a sealed manifest, and parts split into chunks, each sealed with a key derived from the content key.

*One random content key (CEK) per message, wrapped once per recipient. The manifest and every part use keys derived from it.*

### How sealing works

- The sender makes a random 32-byte content key for the message.
- It wraps that key once for each recipient key with HPKE. Two editors, two devices and an offline backup all work the same way.
- Each part gets a key derived from the content key, the envelope id and its part number ([spec/sealing.md, S4](sealing.md#part-keys-s4)). Each chunk is sealed with that key and its index, and the final chunk is marked, so chunks can't be reordered, swapped or truncated.
- The manifest is part 0 and lists the SHA-256 of every part, so the whole message is checked after reassembly. It can be sealed any time after the part keys exist ([spec/sealing.md, S7](sealing.md#sealing-a-message-s7)).

### Part kinds

| Kind | Used for |
|---|---|
| `text` | Message bodies, notes, Markdown |
| `json` | Form fields, reports, webhook bodies |
| `file` | Documents, images, logs, video, any size |
| `secret` | Keys, passwords, tokens. Shown once, never written to disk in the clear |
| `ref` | A part from an earlier message, for follow-ups |

### A manifest, decrypted

The manifest is a CBOR map with integer keys: parts are numbered by position, absent fields are left out rather than null, and every part entry carries its kind, size and SHA-256; its fields and a full example are in [spec/schema.md, Manifest](schema.md#manifest).

#### Lazy download

The owner reads the manifest first and pulls only what it wants. A suspected spam message never downloads its 400 MB attachment.

#### Resumable

Chunks are idempotent by message, part and index. A source on a bad connection picks up where it stopped. Nothing is visible until the upload is committed.

#### Split across carriers

Not specified: every carrier moves a whole message. Each chunk is self-contained ciphertext, so a later version could send the manifest by one carrier and big chunks by another.

#### Fixed sizes

Chunks are one fixed size, and each part is padded to Padme of its plaintext size, the size the header lists ([spec/sealing.md, S6](sealing.md#padding-s6)), so size reveals as little as possible.
