# HTTP carrier

HTTP carrier for wire version 1. The owner accepted every decision under [Decisions](#decisions) as proposed for wire version 1. Normative together with [spec/schema.md](../schema.md) and [spec/sealing.md](../sealing.md).

## Scope

The HTTP API that the `http` carrier (carrier kind 1) and the `onion` carrier (kind 2) share, for the 0.1 roadmap step: a sender drops one whole sealed envelope, the owner lists, fetches and acknowledges. This document covers:

- `GET /.well-known/nightside`, the signed descriptor (H5).
- `POST {addr}/messages`, one compact envelope per request, and every check a drop makes on it without any key (H6).
- `GET {addr}/inbox`, `GET {addr}/messages/{id}` and `POST {addr}/inbox/ack`, the owner calls (H8 to H10), and how the owner authenticates them (H7).
- Expiry, profiles and archive on a 0.1 drop (H11), the sender gate question (H12), the storage contract (H13), what a drop may store and log (H14), and transport rules (H15).
- The 0.1 browser form (H16).
- Built in 0.2: the no-JavaScript paths, `POST {addr}/paste` and `POST {addr}/file`, their HTML responses and the no-script page at `GET {addr}/paste` (H17 to H20); a drop serving the form bundle itself (H21); and the browser form with scripts off (H22). The armor text block they carry is in [spec/armor.md](../armor.md), and the client rules for onion addresses are in [spec/carriers/onion.md](onion.md).
- Built in 0.3, released in 0.4.0: multi-part messages (H23), the upload API (`POST {addr}/uploads`, `PUT {addr}/uploads/{id}/{part}/{n}`, `POST {addr}/uploads/{id}/commit`, H24 to H27), reading a message by head and chunk (H28), storage for uploads (H29), streaming (H30), and the no-script paths and the browser form with uploads (H31).

- Built in 0.4: receipts (`GET {addr}/receipts/{token}`, H32), replies (`POST {addr}/replies/{receipt-id}`, H33), their storage (H34) and their clients (H35). Key addresses and the DNS record that lead a client to a drop are in [spec/discovery.md](../discovery.md).
- Built in 0.6: one message sent to several drops and collected from them (H36 to H43), with no new endpoint and no change on the drop.

Out of scope, and listed under [Deferred](#deferred): the service sealed form, the DNS carrier, and any proof of work algorithm.

A drop is the server side of this API. It holds the owner's signed descriptor (public keys only) and sealed envelopes. It never holds a private key and never reads a plaintext.

## Notation

- MUST, MUST NOT, SHOULD, SHOULD NOT and MAY are used as in RFC 2119 and RFC 8174 when in capitals.
- `{addr}` is one entry of a carrier's `addrs` list in the descriptor (H2). `{addr}/inbox` is that string followed by `/inbox`.
- `{id}` is an envelope id, 32 bytes, in its text form (H3).
- Byte strings are hex in CBOR diagnostic notation (`h'...'`). Every CBOR body below is deterministic CBOR as spec/schema.md "Encoding rules" defines it, and a decoder rejects anything else, including unknown map keys (schema decision 35).
- Times are Unix time in seconds (seconds since 1970-01-01T00:00:00Z, leap seconds ignored), as unsigned integers. Durations are seconds, sizes are bytes, as in spec/schema.md.
- `HOUR` is 3,600. `WINDOW` is 300. `PAGE` is 256.
- The CDDL blocks below form one file when read in order, together with spec/schema.md, whose types (`sha256`, `owner-sig`, `profile-id`) they reuse.

```cddl
envelope-id = sha256          ; SHA-256 of the header bytes (spec/sealing.md, S3)
unix-time = uint              ; seconds since 1970-01-01T00:00:00Z
cursor = bstr .size (1..64)   ; opaque to the owner, chosen by the drop
```

## Endpoints (H1)

| Method and path | Who | Request body | Success | Section |
|---|---|---|---|---|
| `GET /.well-known/nightside` | Anyone | none | 200, the signed descriptor | H5 |
| `POST {addr}/messages` | Sender | `envelope` | 204, no body | H6 |
| `GET {addr}/inbox` and `GET {addr}/inbox?after={cursor}` | Owner, signed | none | 200, `inbox` | H8 |
| `GET {addr}/messages/{id}` | Owner, signed | none | 200, `envelope` | H9 |
| `POST {addr}/inbox/ack` | Owner, signed | `ack` | 204, no body | H10 |
| `GET {addr}/paste` (0.2, optional) | Sender's browser | none | 200, the no-script page, HTML | H20 |
| `POST {addr}/paste` (0.2, optional) | Sender's browser | `multipart/form-data`, field `armor` | 200, an HTML page | H18, H19 |
| `POST {addr}/file` (0.2, optional) | Sender's browser | `multipart/form-data`, field `file` | 200, an HTML page | H18, H19 |
| `GET {addr}/nightside-form.js` and `GET {addr}/nightside-form.wasm` (0.2, optional) | Sender's browser | none | 200, the form script or its module | H21 |
| `POST {addr}/uploads` (0.3, optional) | Sender | `header` | 200, `upload-state` | H24 |
| `PUT {addr}/uploads/{id}/{part}/{n}` (0.3, optional) | Sender | one chunk, `application/octet-stream` | 204, no body | H25 |
| `POST {addr}/uploads/{id}/commit` (0.3, optional) | Sender | `part-chunks` (part 0) | 204, no body | H26 |
| `GET {addr}/messages/{id}/head` (0.3) | Owner, signed | none | 200, `envelope-head` | H28 |
| `GET {addr}/messages/{id}/{part}/{n}` (0.3) | Owner, signed | none | 200, one chunk, `application/octet-stream` | H28 |
| `GET {addr}/receipts/{token}` (0.4, optional) | Sender, with the receipt token | none | 200, `receipt-state` | H32 |
| `POST {addr}/replies/{receipt-id}` (0.4, optional) | Owner, signed | `reply` | 204, no body | H33 |
| `OPTIONS` on any path above | Browser preflight | none | 204 | H15 |

- A request to any other path under `{addr}`, or to `/.well-known/nightside` with any method but GET, HEAD or OPTIONS, gets the error of H4: 404 `not-found` for an unknown path, 405 `method` for a known path with another method.
- The only query parameter defined is `after` on `GET {addr}/inbox`. Any other query parameter, or a query on any other endpoint, gets 400 `malformed`. A preflight `OPTIONS` (H15) is answered whatever its query, because a browser sends it to the URL of the request it precedes, query included.
- On the owner endpoints (three in 0.1, five from 0.3, six from 0.4) the drop checks owner authentication (H7) before anything else that depends on the path, the query or the body. An unauthenticated request gets 401 `auth` whether or not the id, the cursor or the body is valid, so a caller without the owner keys cannot tell whether a message id exists (decision 22).

## Addresses and versioning (H2)

**The address is the API base.** For carrier kinds `http` and `onion`, each entry of `addrs` is the base address of this API (decision 1):

- An absolute URL with scheme `https`, or scheme `http` only when the host is an onion address (`.onion`) (H15).
- No query, no fragment, no user information, and no trailing `/`. The path MAY be empty or any path, and by convention ends in `/v1` (decision 2).
- A client builds every endpoint by appending a fixed path to the address string, with no normalization: `https://drop.example.com/v1` gives `https://drop.example.com/v1/messages`.

**The descriptor is origin-rooted.** The descriptor lives at `/.well-known/nightside` on the origin (scheme, host and port) of the address, whatever the address's path (RFC 8615, section 3): for `https://drop.example.com/v1` it is `https://drop.example.com/.well-known/nightside`; for `http://exampleabcxyz.onion/v1` it is `http://exampleabcxyz.onion/.well-known/nightside`.

**One owner per origin.** An origin serves exactly one descriptor and so one owner. A host that serves several owners gives each its own origin: its own host name or its own onion address (decision 3). Nothing in the API depends on the path of `{addr}`, so a later version can add a per-address descriptor location for hosts that put several owners under one origin, without changing any endpoint here.

**Versioning.** The wire version is the `v` field of the descriptor and of every header, 1 here. The `/v1` at the end of an address is a convention that tells a person which version an address serves; a client takes the version from the descriptor, never from the path. A drop that later serves wire version 2 publishes a second address for it (for example ending in `/v2`) in a version 2 descriptor. A drop serving wire version 1 rejects any envelope or body that is not version 1 with 400 `malformed`, because the strict decoder of spec/schema.md rejects it.

## Encodings and media types (H3)

**Bodies.** Every request and response body is either absent or exactly one CBOR value in deterministic encoding: the descriptor, the envelope, `inbox`, `ack` or `error`. Everything else is plain HTTP: the method, the path, the status code and a few header fields (decision 4). There is no JSON anywhere in this API. The paths for browsers without scripts (0.2) are the one exception: `POST {addr}/paste` and `POST {addr}/file` take `multipart/form-data` and answer with HTML (H17 to H19), `GET {addr}/paste` returns HTML (H20), and the form bundle is JavaScript and WebAssembly (H21). From 0.3 a chunk travels bare, as `application/octet-stream`, in `PUT {addr}/uploads/{id}/{part}/{n}` and in the response to `GET {addr}/messages/{id}/{part}/{n}` (H25, H28).

**Media type.** Every body is sent with `Content-Type: application/cbor`, registered by RFC 8949, section 9.3. The endpoint says which object a body is. This document registers nothing and defines no new media type (decision 5). A drop rejects a `POST` whose `Content-Type` is not `application/cbor` (parameters are not allowed) with 415 `media-type`, except on `POST {addr}/paste` and `POST {addr}/file`, which take `multipart/form-data` instead (H17). A `PUT` of a chunk (0.3) takes exactly `application/octet-stream`, or 415 `media-type` (H25).

**Text forms.** An envelope id in a path, and a cursor in a query, is written as lowercase base32 (RFC 4648, section 6, the standard alphabet in lower case) without padding, the same text form as the owner fingerprint (schema decision 11): an envelope id is always 52 characters (decision 12). A drop compares these strings exactly; uppercase or padded forms are not the same id and get 404 `not-found` (for an id) or 400 `malformed` (for a cursor).

## Errors (H4)

Every error response has a status code from the table and the body `error`, except a 5xx other than 503, which MAY have no body, and except the answers to `POST {addr}/paste` and `POST {addr}/file`, which carry the same status codes with an HTML page as the body (H19). A client acts on the status code; the error code says which check failed, for a person or a log on the client side. Error responses never echo any part of the request and never say anything about stored messages.

```cddl
error = {
  1 => error-code,          ; code
}

error-code = &(
  malformed: 1, too-large: 2, media-type: 3, suite: 4, profile: 5,
  recipient: 6, layout: 7, sealed: 8, auth: 9, not-found: 10,
  method: 11, busy: 12, full: 13, conflict: 14, incomplete: 15,
)
```

| Status | Code | When |
|---|---|---|
| 400 | `malformed` (1) | A body that fails strict decode, a header of another wire version, a query parameter that is not allowed, or a cursor that the drop did not issue |
| 401 | `auth` (9) | Owner authentication fails or is missing, for any reason (H7). Sent with `WWW-Authenticate: Nightside` |
| 404 | `not-found` (10) | An unknown path, or (owner authenticated) an envelope id the drop does not hold |
| 405 | `method` (11) | A known path with a method it does not take. Sent with `Allow` |
| 409 | `conflict` (14) | A chunk slot of an upload already holds other bytes (H25, 0.3) |
| 409 | `incomplete` (15) | A commit before every chunk of the upload is stored (H26, 0.3) |
| 413 | `too-large` (2) | A body over the cap for the endpoint (H6, H15) |
| 415 | `media-type` (3) | A `POST` body without `Content-Type: application/cbor`, or a chunk `PUT` without `application/octet-stream` |
| 422 | `suite` (4), `profile` (5), `recipient` (6), `layout` (7), `sealed` (8) | An envelope that decodes but that this drop does not take (H6) |
| 429 | `busy` (12) | The drop limits the request rate. Sent with `Retry-After` |
| 503 | `full` (13) | The drop has no room for the message. Sent with `Retry-After` |

The codes about an envelope tell a sender which of the descriptor's public rules its envelope broke. They reveal nothing a sender cannot read in the descriptor.

Example, an envelope sealed with a suite the descriptor does not list:

```
HTTP/1.1 422 Unprocessable Content
Content-Type: application/cbor
Content-Length: 3

{1: 4}                                / suite /
```

Hex `a10104`. The other codes encode the same way: `{1: 9}` is `a10109`, `{1: 10}` is `a1010a`.

## Descriptor: GET /.well-known/nightside (H5)

- A drop is configured with the owner's signed descriptor as bytes. It MUST decode them strictly and verify both owner signatures (spec/schema.md, "Owner key, signature and fingerprint") before serving anything, and MUST refuse to start if either fails. It never signs: the owner signs offline and hands the drop the result.
- The response is 200 with the exact descriptor bytes as the body, unchanged, with `Content-Type: application/cbor` and `Cache-Control: public, max-age=300` (decision 28). It MAY carry a strong `ETag` and answer `If-None-Match` with 304.
- Anyone may fetch it, with no authentication and no rate limit beyond what H14 allows.
- A client MUST verify the descriptor's signatures, and its owner fingerprint when it has one pinned, before it uses any address, key or limit in it. The transport (TLS or an onion service) is not what makes a descriptor trustworthy; the signatures are.

```
GET /.well-known/nightside HTTP/1.1
Host: drop.example.com

HTTP/1.1 200 OK
Content-Type: application/cbor
Cache-Control: public, max-age=300
Access-Control-Allow-Origin: *
Content-Length: 8637

<the signed descriptor, for example the 8,637 bytes of test-vectors/v1/signed/minimal.cbor>
```

## Sending: POST {addr}/messages (H6)

The body is one compact envelope (spec/schema.md, "Compact envelope"), the same bytes as a `.nightside` file. A drop holds only the descriptor and ciphertext, so every check below uses the header, the chunk lengths and the descriptor, and nothing else.

### Checks, in order

A drop MUST make these checks in this order and answer with the first that fails. The order is fixed so that every drop gives the same answer to the same request.

1. **Rate.** If the drop limits the request rate (H14), a request over the limit gets 429 `busy` before its body is read.
2. **Media type.** `Content-Type` is exactly `application/cbor`, or 415 `media-type`.
3. **Size.** The body is at most the compact cap: the smaller of the descriptor's `limits.compact` and the `max` of the carrier entry through which the request arrived, if that entry has one (decision 23). A drop that cannot tell which carrier entry a request came through uses the smallest `max` of its `http` and `onion` entries. A larger `Content-Length` gets 413 `too-large` without reading the body; a body without `Content-Length` is read only up to the cap plus one byte, and 413 if it goes over.
4. **Decode.** The body decodes as an `envelope` under spec/schema.md, strictly: deterministic form, no trailing bytes, no unknown keys, version 1, unique kids in the header (spec/sealing.md, S13), at least one part, at least one chunk per part. Otherwise 400 `malformed`.
5. **Suite.** The header's `suite` is in the descriptor's `suites`, or 422 `suite`.
6. **Profile.** The header's `profile` is a key of the descriptor's `profiles` and is one of the profiles a 0.1 drop takes (H11), or 422 `profile`.
7. **Sealing marker.** The header has no `sealed` field, or 422 `sealed`. Only a drop's own edge sealing path sets that marker, and a 0.1 drop has none (decision 21).
8. **Recipients.** Every wrap's `kid` is the kid of a descriptor recipient that has a key for the header's suite; every wrap's `enc` is exactly the suite's Nenc (1,120 bytes for `xwing`, 1,665 for `mlkem1024-p384`) and every `key` is exactly 48 bytes (spec/sealing.md, S2). Otherwise 422 `recipient`.
9. **Layout.** The chunk lengths match the header (decision 20). Otherwise 422 `layout`. With `CHUNK` = 1,048,576 and `FULL` = 1,048,592 (spec/sealing.md):
   - The envelope has exactly `2 + len(sizes)` elements: the header, part 0, and one element per entry of `sizes`.
   - For each part n from 1 to N with padded size `P = sizes[n-1]`: it has exactly `k = max(1, ceil(P / CHUNK))` chunks, chunks 0 to `k-2` are exactly `FULL` bytes, and chunk `k-1` is exactly `P - (k-1) * CHUNK + 16` bytes.
   - For part 0: every chunk but the last is exactly `FULL` bytes, and the last is from 17 to `FULL` bytes.
10. **Room.** If storing the envelope would take the drop over its storage quota, 503 `full`. This check comes before the duplicate check, so a full drop answers the same for a new envelope and for one it already holds.
11. **Commit.** The drop computes the envelope id (SHA-256 of the exact header bytes as received, spec/sealing.md S3) and commits the envelope (H13). If it already holds an unexpired envelope with that id, it stores no second copy, only makes sure the index entry of the stored commit hour exists (H13), and answers exactly as for a new commit (decision 10).

### What a drop MUST NOT check or do

- It MUST NOT try to open, decrypt or parse any chunk, the manifest included. It cannot, and trying would mean holding keys.
- It MUST NOT check the message type against `accepts`: the type is inside the sealed manifest. `accepts` guides senders only.
- It MUST NOT require that every descriptor recipient has a wrap. A sender may seal to some recipients only.
- It MUST NOT check the `gate` or the `receipt` field. Both are stored as part of the header and ignored in 0.1 (H12). From 0.4 a drop that offers receipts files a 32-byte `receipt` at commit (H32), and still never refuses a message because of the field.
- It MUST NOT change a byte of the envelope. What it stores and later serves is exactly the body it received, so the owner computes the same envelope id.
- It MUST NOT look for, record or act on anything that identifies the sender (H14).

### Reject table

| Check | Status | Code | Step |
|---|---|---|---|
| Over the drop's request rate limit | 429 | `busy` | 1 |
| `Content-Type` is not `application/cbor` | 415 | `media-type` | 2 |
| Body larger than the smaller of `limits.compact` and the carrier's `max` | 413 | `too-large` | 3 |
| Not deterministic CBOR, trailing bytes, unknown key, wrong type, missing field | 400 | `malformed` | 4 |
| Header `v` is not 1 | 400 | `malformed` | 4 |
| Two wraps with the same kid | 400 | `malformed` | 4 |
| No part, or a part with no chunk | 400 | `malformed` | 4 |
| Suite not in the descriptor's `suites` | 422 | `suite` | 5 |
| Profile not offered by the descriptor, or not taken by a 0.1 drop | 422 | `profile` | 6 |
| Header has the `sealed` marker | 422 | `sealed` | 7 |
| A wrap's kid is unknown, or its recipient has no key for the suite | 422 | `recipient` | 8 |
| A wrap's `enc` is not the suite's Nenc, or its `key` is not 48 bytes | 422 | `recipient` | 8 |
| Number of parts is not `1 + len(sizes)` | 422 | `layout` | 9 |
| A part's chunk count or a chunk's length does not match its padded size | 422 | `layout` | 9 |
| A non-final chunk of part 0 is not 1,048,592 bytes, or its final chunk is under 17 bytes | 422 | `layout` | 9 |
| Storing it would exceed the drop's quota | 503 | `full` | 10 |

Everything else about the message (tags, the manifest, padding bytes, part hashes) is the owner's to check (spec/sealing.md, S8). A drop that passes the checks above can still hold a message that fails to open. The owner acknowledges it like any other (H10).

### Response

On commit, 204 No Content, with no body (decision 9). The sender already has the envelope id: `seal` returns it, and anyone with the envelope can compute it.

- 2xx means the envelope is committed: durably stored and visible to the owner's next inbox listing, subject to H14's optional delay. A drop MUST NOT answer 2xx earlier.
- A sender MUST treat any 2xx status as committed and MUST ignore any response body. That is what lets 0.4 add a response body for receipts (for example a status for the header's `receipt` id) without breaking a 0.1 sender.
- A sender that gets no response (a dropped connection) MAY send the same envelope again. The drop commits it at most once.

### Duplicates and why they are not an oracle

The envelope id is a hash of the header, and the header contains fresh HPKE encapsulations, so only someone who holds the exact header bytes can post an envelope with a given id: the sender, or a party that copied the envelope on its way. If a drop answered a repeat differently (409 Conflict, say), that party could ask the drop whether that message was ever delivered, and a network observer could learn whether a retry was a retry. So:

- A repeat of an id the drop holds gets the same status and the same (empty) body as a first commit.
- The first stored copy is kept. A repeat MUST NOT replace it and MUST NOT extend its expiry, so no one can keep a message alive by posting it again.
- The check for room (step 10) comes first, so a full drop does not answer a repeat differently from a new message.
- After an ack deletes a message, the drop keeps no record of its id (decision 10). A later repeat is committed again as new. The owner's client keeps the ids it has opened and drops a repeat (spec/sealing.md, S9, "Replay").
- A repeat that stores nothing may answer faster than a first commit. A drop SHOULD NOT add work to hide that; the timing only tells the same party that already holds the header.

Two envelopes with the same header and different chunks share an id (spec/schema.md, "Envelope id"). The drop keeps whichever it committed first. A party that sees a header before the drop commits it could race a copy with bad chunks; the owner's opener rejects that copy (S8) and the message is lost, which that party could achieve by dropping it anyway.

### Example

The body is the 1,332 bytes of `test-vectors/v1/sealed/xwing-one-recipient.cbor`: suite `xwing` (25722), profile `tip` (1), one wrap with kid `h'6b31'`, `enc` 1,120 bytes and `key` 48 bytes, `sizes: [32]`; part 0 is one chunk of 82 bytes (a 66-byte manifest and its tag) and part 1 is one chunk of 48 bytes (32 padded bytes and the tag). Its envelope id is `h'2c60b69aac845481d16d59bf3a8ab8562a18f864d190dc1e52627374f06ebba5'`. Against a descriptor that lists `xwing`, offers `tip` and has a recipient `h'6b31'` with an `xwing` key, every check passes.

```
POST /v1/messages HTTP/1.1
Host: drop.example.com
Content-Type: application/cbor
Content-Length: 1332

/ the body in diagnostic notation, byte strings abbreviated /
[{1: 1, 2: 25722, 4: 1, 5: [{1: h'6b31', 2: h'f00de2ea...' / 1,120 bytes /, 3: h'...' / 48 bytes /}],
  6: [32]},
 [h'...' / 82 bytes /],
 [h'...' / 48 bytes /]]

HTTP/1.1 204 No Content
Cache-Control: no-store
Access-Control-Allow-Origin: *
```

The same body against a descriptor whose `suites` is `[81]` gets 422 with body `{1: 4}` (`a10104`).

## Owner request authentication (H7)

The owner proves itself on every inbox, fetch and ack call with its two owner signatures, the same keys that sign the descriptor. The drop verifies them with the `owner` keys of the descriptor it serves. There is no account, no password and no token on the drop.

### What comparable systems do

| System | How the owner or client is authenticated | Freshness and replay | What it binds |
|---|---|---|---|
| RFC 9421, HTTP Message Signatures | Signatures over a text "signature base" built from chosen request components, in `Signature-Input` and `Signature` fields (Structured Fields, base64 byte sequences). Several signatures per message are allowed (section 4.3). `ed25519` is registered, and `ml-dsa-87` too, by the C2SP `httpsig-pq` v1.0.1 specification (pure ML-DSA, empty context) | `created`, `expires` and `nonce` parameters; window left to the application; a verifier can demand a fresh nonce through `Accept-Signature` (sections 3.1, 5, 7.2.2) | `@method`, `@target-uri` or `@authority`, `@path`, `@query`; the body only through a signed `Content-Digest` field (RFC 9530), which the verifier must check against the body (7.2.8) |
| RFC 9449, DPoP | A signed JWT proof per request, from a key bound to an OAuth access token | `iat` within a window "on the order of seconds or minutes", a `jti` replay cache, optional server nonce (`DPoP-Nonce`, error `use_dpop_nonce`) (sections 4.3, 8, 11.1) | `htm` method, `htu` URL without query, `ath` hash of the access token |
| Nostr NIP-98 | A signed Nostr event of kind 27235 in `Authorization: Nostr <base64>` | `created_at` within a window, 60 seconds suggested; no nonce | `u` absolute URL with query, `method`, `payload` SHA-256 of the body |
| Matrix server-server API | A signature over a JSON object in `Authorization: X-Matrix origin=..., destination=..., key=..., sig=...` | None found in the signed object in the part of the specification read | `method`, `uri` with query, `origin`, `destination` (the receiver's name, checked, 401 if wrong), `content` |
| SecureDrop journalist API | `POST /api/v1/token` with username, passphrase and one-time code returns a bearer token, `Authorization: Token <token>`, expiring after 8 hours; logout revokes it. The journalist interface is also behind a client-authorized v3 onion service | Token expiry | Nothing per request |
| Signal sealed sender | Senders are anonymous to the service and prove only knowledge of the recipient's 96-bit delivery token. The recipient's own retrieval uses its account credentials (HTTP Basic, not confirmed from a primary source) | Not described in the post | Not applicable |
| Magic Wormhole mailbox server | No client authentication: a mailbox is named by a large random string, contents are end-to-end encrypted, a mailbox is deleted once closed or idle | None | Nothing |
| COSE_Sign1 (RFC 9052, section 4.4) | A signature over `Sig_structure`: a context string, protected headers, external data and the payload | Left to the application | Whatever the payload holds |

Lessons: every request signing scheme binds the method, the target (path and query), the body or a hash of it, and a time; DPoP and RFC 9421 add a nonce and a replay cache; Matrix adds the receiver's identity so a signed request cannot be replayed to another server. The systems closest to Nightside's shape (an owner and a blind store) use bearer tokens, SecureDrop and Signal, which puts a credential on the host. THREAT_MODEL.md says a seized host holds "No tokens, no passwords, no IP logs", and its Threats table already says "Signatures cover method, path, body hash and a timestamp, with a nonce".

### Constraints

- The drop holds public keys only, and must verify with what its descriptor carries: the `owner` map, Ed25519 (-19) and ML-DSA-87 (-50).
- An Ed25519 signature is 64 bytes and an ML-DSA-87 signature is 4,627 bytes. Both together are 4,691 bytes per signed request.
- No new primitive: Ed25519, ML-DSA-87 and SHA-256 through libcrux.
- `nightside-core` reads no clock. Signing takes the time as an input, and so does verifying.

### Options

Bytes are for the authentication data of one request, before base64. "Broken Ed25519" is an attacker who can forge Ed25519 signatures at the time of the request (a cryptographically relevant quantum computer, or a flaw), and still cannot forge ML-DSA-87.

| Option | Bytes per request | Drop state | Both signatures on every call | What a broken Ed25519 gives | Needs |
|---|---|---|---|---|---|
| A. Every owner request carries a CBOR request description and both owner signatures over it, in `Authorization: Nightside` | About 4,830 (4,825 in the inbox example), about 6,450 characters as a header | A replay cache of request hashes for 300 seconds | Yes | Nothing | Nothing new: the descriptor's signature code over other bytes |
| B. RFC 9421 with two signatures (`ed25519` and `ml-dsa-87`) and a signed `Content-Digest` | About 4,691 of signatures, about 6,260 characters in `Signature`, plus `Signature-Input` and `Content-Digest` | A nonce cache | Yes | Nothing | A Structured Fields parser and serializer and the RFC 9421 signature base rules (component canonicalization, `@target-uri` normalization) in the client and the drop |
| C. Session token: the owner answers one drop challenge with both signatures and gets a random token, then sends `Authorization: Bearer` | About 32 per request, plus one dual-signed exchange per session | Challenges, and a hash of every live token | Only when the session starts | Nothing directly; a stolen token (a proxy log, a compromised client) acts as the owner until it expires | Randomness on the drop; a token store; contradicts "No tokens" on a seized host |
| D. Ed25519 only, with the owner's Ed25519 key | About 200 | A replay cache | No | Everything the owner can do on the drop: list (ids, sizes, hours), fetch ciphertext, ack and so delete unread messages | Nothing new |
| E. A per-device Ed25519 request key, certified once by both owner signatures; requests signed with the device key | 64 plus the request; the 4,700-byte certificate is sent once and cached by the drop, or carried in the descriptor | A certificate store, or a new descriptor field | No | Same as D, for each certified device key | A certificate format, expiry or revocation, and either drop state or a schema change |
| F. Both signatures on state-changing calls (ack) only; reads with D or C | About 4,830 on ack, less on reads | As D or C | Only on ack | Listing and fetching, but not deleting | Two mechanisms |
| G. DPoP | JWT size plus signature | A `jti` cache | Possible with two proofs | Depends on the pairing | JSON, JWS and an OAuth access token Nightside does not have; an ML-DSA JOSE algorithm is still a draft |
| H. Transport authentication: onion client authorization or TLS client certificates | 0 in the request | Keys or a certificate authority on the host | No | Not applicable: onion client authorization is X25519 and onion-only; client certificates need a PKI and are not available on many serverless hosts | Not portable across the hosts in spec/carriers/README.md |

**What request authentication protects, and what it does not.** The drop itself can always list, withhold and delete what it stores. Owner authentication only keeps everyone else out. What an outsider gains by passing it: the inbox metadata (how many messages, their sizes, their commit hours); the ciphertext, which stays sealed to the recipients' HPKE hybrid keys and so needs a break of ML-KEM as well; and ack, which deletes unread messages. For a tip line, deletion before the owner reads is the real harm: a lost tip. A forged request must also be forged at the time it is sent, because of the time window, so request authentication has no "collect now, break later" exposure the way sealed content does. Ed25519 alone (D) would therefore protect against everyone who cannot break Ed25519 in real time; it is not the same weakening as sealing with a classical key. But it is still weaker than "both must verify", and it makes the request path the one place where Ed25519 alone is enough.

**Recommendation: A** (decision 6). It keeps one rule for everything the owner signs (both signatures, both verified, exactly the descriptor's algorithms), reuses the signing and verifying code that already exists for the descriptor, needs no secret and no token on the drop, and binds the same fields RFC 9421, DPoP and NIP-98 bind. Its cost is about 4.8 KB per owner request: an owner app that polls every 300 seconds sends about 288 requests and 1.9 MB a day, which is acceptable for an owner app and invisible to senders, who never sign anything. B is the standard alternative and is worth revisiting if tools that speak RFC 9421 matter; it signs the same facts and costs the same bytes, but needs a text canonicalization and a Structured Fields codec that nothing else in Nightside uses. A's fields map one to one onto RFC 9421 components (`@method`, the target URI, `Content-Digest`, `created`, `nonce`), so moving to B later changes the framing, not what is signed.

### Shape

```cddl
owner-request = {
  1 => tstr,                ; addr: the carrier address used, exactly as in the descriptor
  2 => tstr,                ; method: "GET" or "POST"
  3 => tstr,                ; target: path and query after addr, starting with "/"
  4 => sha256,              ; body: SHA-256 of the request body; of the empty string when there is none
  5 => unix-time,           ; time: when the owner signed
  6 => bstr .size 16,       ; nonce: random, from the caller's entropy
}

request-to-sign = [
  "nightside request",      ; context
  owner-request,
]

owner-auth = [
  owner-request,
  owner-sig,                ; spec/schema.md: one signature per owner key algorithm
]
```

- Signed bytes: the deterministic CBOR of `request-to-sign`. Ed25519 signs it as pure Ed25519. ML-DSA-87 signs it as pure ML-DSA with an empty context. This is exactly how `descriptor-to-sign` is signed (schema decision 9), with another context string, so a signed request can never be taken for a signed descriptor or the other way round.
- The request travels as `Authorization: Nightside <token>`, where `<token>` is the deterministic CBOR of `owner-auth` in base64url (RFC 4648, section 5) without padding. That fits the `token68` form of RFC 9110, section 11.4. The scheme name is not registered (decision 29 covers registrations).
- The header field value MUST NOT exceed 7,168 characters (decision 30), so the whole field line stays under the 8,192-byte header buffer that nginx uses by default. A typical value is about 6,450 characters and the largest possible with a 64-byte cursor and an onion address is about 6,620.

### Verifying

A drop checks, in any order, and answers 401 `auth` with `WWW-Authenticate: Nightside` if any check fails. It does not say which.

1. There is exactly one `Authorization` field, its scheme is `Nightside`, its value is within 7,168 characters, and its token is base64url without padding.
2. The token decodes strictly as `owner-auth`.
3. `addr` is exactly, byte for byte, one of the `addrs` of an `http` or `onion` carrier in the descriptor the drop serves. This binds the request to this drop, as Matrix binds `destination`.
4. `method` is exactly the request method.
5. `target` is exactly the request target as received (RFC 9110 origin form: path and query), with the path of `addr` removed from its front. For `addr` `https://drop.example.com/v1` and request target `/v1/inbox?after=x`, `target` is `/inbox?after=x`. No decoding or normalization of either string. A drop behind a proxy that rewrites the path MUST be configured with the path its clients use.
6. `body` is SHA-256 of the exact request body bytes received, or of the empty string when there is no body.
7. `time` is within `WINDOW` (300) seconds of the drop's clock: `now - 300 <= time <= now + 300` (decision 7).
8. `owner-sig` has exactly the algorithm ids of the descriptor's `owner` map, and every signature verifies over the deterministic CBOR of `request-to-sign`, rebuilt from the decoded `owner-request`. A missing or extra entry fails.
9. The replay cache does not hold SHA-256 of the `request-to-sign` bytes. The drop then stores that hash with expiry `time + WINDOW + 1` (H13), one past the last second at which check 7 still accepts the request, so the hash is present for every second in which it could pass. A hash already present fails.

**Freshness.** Three ways were weighed:

| Way | Needs from the core | Needs from the drop | Trade-off |
|---|---|---|---|
| Time window plus a replay cache (chosen) | `time` as an input to signing, `now` as an input to verifying | A clock and a cache of hashes for 300 seconds | One round trip. Fails when the owner's clock is more than 300 seconds off; every HTTP response carries `Date`, so a client can see and report the skew |
| Server nonce | Nothing about time | Issue, store and expire nonces | An extra round trip before every call, or a nonce carried on each response as DPoP does; a stateful store either way |
| Monotonic counter | A counter as input | The last counter per owner | Owner keys are shared by every owner device (a laptop and a phone), so their counters collide; a lost response desynchronizes them |

The nonce is not a server nonce: it makes two identical requests in the same second distinct, so the replay cache can key on the signed bytes, as DPoP keys on `jti`. A drop whose store has no create-if-absent write (H13) has a short race in which a replayed request inside the window may pass once; a replayed listing only returns what the replayer could already read from the captured response, and a replayed ack deletes nothing more.

**Core library.** Two calls cover this, both without I/O: sign an `owner-request` with the owner private key, a time and 32 bytes of caller entropy (for the nonce and ML-DSA's hedged signing), returning the `owner-auth` bytes; and verify `owner-auth` bytes against an `owner` key map, the expected address list, method, target and body hash, and a `now`. The replay cache is the drop's.

### Example

The owner lists its inbox at 2026-12-07T10:00:42Z (1796637642) through `https://drop.example.com/v1`, after the cursor `aaaaaadlcz2za`, with nonce `h'7f3c9a51e2d04b86a1f05c3e9d2b7a14'`.

```cbor-diag
["nightside request", {
  1: "https://drop.example.com/v1",
  2: "GET",
  3: "/inbox?after=aaaaaadlcz2za",
  4: h'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855',   / SHA-256 of nothing /
  5: 1796637642,
  6: h'7f3c9a51e2d04b86a1f05c3e9d2b7a14'
}]
```

The signed bytes, 143 bytes:

```
82716e69676874736964652072657175657374a601781b68747470733a2f2f64726f702e
6578616d706c652e636f6d2f7631026347455403781a2f696e626f783f61667465723d61
6161616161646c637a327a61045820e3b0c44298fc1c149afbf4c8996fb92427ae41e464
9b934ca495991b7852b855051a6b1683ca06507f3c9a51e2d04b86a1f05c3e9d2b7a14
```

`owner-auth` is `[that map, {-19: <64 bytes>, -50: <4,627 bytes>}]`: 124 bytes of request and 4,700 bytes of signatures with their CBOR framing, 4,825 bytes in all, 6,434 characters of base64url. The field starts `Authorization: Nightside gqYBeBtodHRwczovL2Ryb3AuZXhhbXBsZS5jb20vdjECY0dF`.

## Inbox: GET {addr}/inbox (H8)

Lists the messages the drop holds for the owner. Owner authentication (H7) is required.

```cddl
inbox = {
  1 => [* inbox-entry],     ; entries, at most 256
  2 => cursor,              ; next: pass as after= on the next call
  ? 3 => true,              ; more: more entries are available now
}

inbox-entry = {
  1 => envelope-id,         ; id
  2 => uint,                ; size: the compact envelope's length in bytes
  3 => unix-time,           ; time: start of the hour in which it was committed
}
```

- Without `after`, the listing starts at the oldest message held. With `after`, it continues from a cursor this drop returned earlier. A cursor that does not decode as base32, is longer than 64 bytes, or that the drop cannot read gets 400 `malformed`.
- Entries are ordered by `time`, oldest first. Within one hour the order is the drop's choice (decision 14).
- **No skips.** A drop MUST NOT return a `next` cursor from which a later listing would miss a message that was committed and not yet expired or deleted, including a message committed after the listing. Entries MAY repeat across pages; the owner's client ignores an id it already has. The usual way to meet this with a store that lists keys in order is in H13.
- `more` is present when the drop has more entries for the owner right now; the owner calls again with `next` at once. When it is absent, the owner polls again later with `next`.
- At most `PAGE` (256) entries per response. A drop MAY return fewer.
- The inbox lists every message held: unacknowledged messages, and acknowledged messages of an archiving profile, which stay until they expire (H11).
- `time` is the commit time rounded down to a multiple of `HOUR` (3,600). It is the only time a drop keeps for a message (H14).
- The entry does not carry the profile: the owner reads it from the header, which it fetches anyway in compact mode (decision 13).
- `size` is the length of the message's compact envelope, also for a message that arrived as an upload (H23, decision 58). An owner's client reads a message larger than the compact cap with the head and chunk calls of H28.
- Response: 200, `Content-Type: application/cbor`, `Cache-Control: no-store`.

### Example

The request is the one signed in H7. The drop holds two messages, one committed between 09:00 and 10:00 and one between 10:00 and 11:00 on 2026-12-07. Each id is the real envelope id of a test vector (`test-vectors/v1/sealed/mlkem1024-p384-one-recipient.cbor`, 1,876 bytes, and `xwing-one-recipient.cbor`, 1,332 bytes).

```
GET /v1/inbox?after=aaaaaadlcz2za HTTP/1.1
Host: drop.example.com
Authorization: Nightside gqYBeBtodHRwczovL2Ryb3AuZXhhbXBsZS5jb20vdjECY0dF... (6,434 characters)

HTTP/1.1 200 OK
Content-Type: application/cbor
Cache-Control: no-store
Content-Length: 105
```

```cbor-diag
{
  1: [
    {1: h'afeb62d4fda5083b425d777b772941f8f4f6ce2418e9d71111cde391996606a0',
     2: 1876, 3: 1796634000},                / 2026-12-07T09:00:00Z /
    {1: h'2c60b69aac845481d16d59bf3a8ab8562a18f864d190dc1e52627374f06ebba5',
     2: 1332, 3: 1796637600}                 / 2026-12-07T10:00:00Z /
  ],
  2: h'000000006b1683a0'                    / next, opaque /
}
```

```
a20182a3015820afeb62d4fda5083b425d777b772941f8f4f6ce2418e9d71111cde39199
6606a002190754031a6b167590a30158202c60b69aac845481d16d59bf3a8ab8562a18f8
64d190dc1e52627374f06ebba502190534031a6b1683a00248000000006b1683a0
```

The next call uses `after=aaaaaadlc2b2a`. An empty inbox is `{1: [], 2: h'000000006b1683a0'}`, hex `a201800248000000006b1683a0`.

## Fetch: GET {addr}/messages/{id} (H9)

Returns one whole envelope. Owner authentication (H7) is required.

- `{id}` is the 52-character text form of an envelope id (H3).
- If the drop holds an unexpired message with that id, the response is 200 with the exact envelope bytes that were committed, `Content-Type: application/cbor` and `Cache-Control: no-store`. The owner's client computes the envelope id from the header bytes and MUST check it equals `{id}` before it opens anything.
- Otherwise 404 `not-found`, for an authenticated owner only (H1).
- Fetching does not delete or change the message. Deletion happens on ack (H10) or at expiry (H11).

0.1 fetches the whole envelope, because a compact envelope is at most `limits.compact` bytes (256 KiB in the schema example) and the owner needs every part of it anyway (decision 11). The part and chunk form, `GET {addr}/messages/{id}/{part}/{n}`, and the head, `GET {addr}/messages/{id}/head`, are specified for 0.3 (H28) as longer paths under the same prefix: they do not conflict with this one, and a 0.3 drop serves every message both ways, except that it MAY refuse this call for a message larger than the compact cap (decision 61).

### Example

```
GET /v1/messages/frqlngvmqrkidulnlg7tvcvykyvbr6de2ginyhssmjzxj4doxosq HTTP/1.1
Host: drop.example.com
Authorization: Nightside gqYBeBtodHRwczovL2Ryb3AuZXhhbXBsZS5jb20vdjECY0dF... (6,482 characters)

HTTP/1.1 200 OK
Content-Type: application/cbor
Cache-Control: no-store
Content-Length: 1332

<the 1,332 bytes of test-vectors/v1/sealed/xwing-one-recipient.cbor>
```

The signed `target` is `/messages/frqlngvmqrkidulnlg7tvcvykyvbr6de2ginyhssmjzxj4doxosq` and its `request-to-sign` is 179 bytes. The same request without `Authorization`, or with an id the drop never held and no `Authorization`, gets 401 `auth`; with valid authentication and an unknown id it gets 404 `not-found`.

## Ack: POST {addr}/inbox/ack (H10)

The owner confirms it has the listed messages. Owner authentication (H7) is required, and the signed `body` hash covers the list.

```cddl
ack = [+ envelope-id]       ; at most 256 ids, no repeats
```

- For each id: if the message's profile archives (the descriptor's `profiles` entry has `archive: true`), nothing changes; otherwise the drop deletes the message (H11, decision 16).
- An id the drop does not hold is ignored. Ack is idempotent: the same body sent twice has the same effect as once.
- An empty list, more than 256 ids, or a repeated id gets 400 `malformed`. The body cap is 16,384 bytes (H15).
- Response: 204 No Content, once every deletion in the list is durable. If the drop fails partway, it answers 5xx and the owner sends the same ack again.
- An owner SHOULD ack a message once it has stored it locally. It MAY also ack a message that failed to open: a drop cannot tell a bad message from a good one, and an unacknowledged message only waits for its expiry. With several drops (0.6), leaving it unacknowledged is the safer default, and a copy that failed is acknowledged, if at all, only at the addresses whose copy failed (H40).
- From 0.4, ack of a message with a receipt marks the receipt acknowledged before the message is deleted (H32, H34).
- From 0.3, ack of a message that arrived as an upload also deletes its upload, and its chunks are removed within 86,400 seconds (H27, H29). An ack covers every part, fetched or not (H28).

### Example

```
POST /v1/inbox/ack HTTP/1.1
Host: drop.example.com
Content-Type: application/cbor
Content-Length: 69
Authorization: Nightside gqYBeBtodHRwczovL2Ryb3AuZXhhbXBsZS5jb20vdjECZFBP... (6,412 characters)
```

```cbor-diag
[h'2c60b69aac845481d16d59bf3a8ab8562a18f864d190dc1e52627374f06ebba5',
 h'afeb62d4fda5083b425d777b772941f8f4f6ce2418e9d71111cde391996606a0']
```

```
8258202c60b69aac845481d16d59bf3a8ab8562a18f864d190dc1e52627374f06ebba558
20afeb62d4fda5083b425d777b772941f8f4f6ce2418e9d71111cde391996606a0
```

The signed `owner-request` has `2: "POST"`, `3: "/inbox/ack"` and `4: h'b85fa513ec8132edca4f88c767cd63c5bdab08293033e5b4444dae89690e34da'`, SHA-256 of these 69 bytes. The response is `HTTP/1.1 204 No Content` with no body.

## Profiles, expiry and archive (H11)

**Profiles a 0.1 drop takes** (decision 18). A 0.1 drop commits messages of profile `tip`, `contact` and `file` only, when the descriptor offers them. It rejects `secret`, `report`, `hook` and `agent` with 422 `profile` even when offered, because each needs a sender rule a 0.1 drop cannot check: an invite token (`secret`), a signed app or agent key (`report`, `agent`), or edge sealing (`hook`), none of which is specified yet. A drop SHOULD refuse to start, with a message naming the profile, when its descriptor offers one of those four, so that no sender seals a message the drop will refuse. `contact` is taken without proof of work (H12).

**Time to live.** A message's ttl is the `ttl` of its profile in the descriptor's `profiles` entry if present, else the "Keeps for" column of the profile table in spec/nightside.md:

| Profile | Default ttl, seconds |
|---|---|
| `tip` (1) | 7,776,000 (90 days) |
| `contact` (3) | 2,592,000 (30 days) |
| `file` (4) | 604,800 (7 days) |

**Expiry.** With `hour` the message's `time` (its commit time rounded down to a multiple of 3,600), the message expires at `hour + 3,600 + ttl` (decision 17). That is at least `ttl` and less than `ttl + 3,600` seconds after the commit, and it is computed from the hour only, so the stored expiry reveals no more than the hour does. The drop enforces it: from that second on, the message is absent from every listing and fetch, acknowledged or not, and is removed from storage as H13 says. An unacknowledged message that expires is gone; the drop tells no one. An owner who wants longer sets a larger `ttl` in the descriptor.

**Archive.** A 0.1 drop implements nothing of spec/archive.md. Where a profile's rules have `archive: true` (only `tip` can, spec/schema.md decision 37), the drop does the smallest thing that keeps archive.md item 6 ("Ack doesn't delete"): an ack of that message changes nothing on the drop, and the message stays listed and fetchable until it expires (decision 16). The owner's client keeps its own record of what it has acknowledged.

**Read once.** Read once applies to `secret`, which a 0.1 drop does not take, so there is no delete on fetch in this document (schema decision 36).

## Sender gate in 0.1 (H12)

spec/schema.md defers the proof of work algorithm, the gate bytes and the descriptor's `abuse` field to a gate specification, needed before `contact` requires proof of work; none of them is in 0.1 (decision 19). This document does not design a proof of work. The options for 0.1:

| Option | What it costs | What it risks |
|---|---|---|
| 1. No sender gate in 0.1. The header's `gate` is stored and ignored. Abuse control is the drop's size cap, an optional request rate limit (H14), a storage quota (503 `full`) and expiry | Nothing to build. `contact` ships without the proof of work the profile table names | A flood can fill the quota and turn away real messages until the flood expires or the owner acks it: a loss of availability, never of confidentiality. Rate limiting without logging addresses is coarse. `tip` is exactly as open today, by the profile table |
| 2. Write a gate specification (algorithm, gate bytes, difficulty) before 0.1 ships | A design and review cycle before 0.1. A SHA-256 hashcash needs no new primitive but favors GPUs over phones in a browser; a memory-hard puzzle (Tor's onion service proof of work uses Equi-X) needs a primitive outside libcrux, which the project rules do not allow | Delays the first end-to-end milestone for the one profile that names proof of work |
| 3. Ship 0.1 without the `contact` profile; `tip` and `file` only | A 0.1 drop rejects `contact` | Contact forms, one of the first uses, wait for the gate. Floods hit `tip` the same way as under option 1 |
| 4. Invite tokens for everything | Defines invite tokens first | Closes the drop to strangers, which defeats `tip` and `contact` |
| 5. A third-party captcha | Nothing to design | Forbidden by THREAT_MODEL.md ("No Cloudflare Turnstile, no reCAPTCHA") for privacy profiles, and it sends sender traffic to a third party |

**Recommendation: option 1** (decision 19). It is the simplest thing that proves the 0.1 milestone, it leaves `tip` no weaker than the profile table already makes it, and it adds no field. One constraint follows for whoever writes the gate later: under schema decision 35 a new descriptor key is a new wire version, so the gate specification should fix difficulty per profile in the specification itself (the header already has `gate`), or the owner should decide now to accept a descriptor change for it.

## Storage (H13)

A drop needs five operations from its store. They are stated so that a SQLite database with a folder, and a serverless key-value or blob store (Cloudflare KV or R2, S3, DynamoDB, Deno KV), all fit (decision 24). The store is private to the drop: its layout is not part of the protocol and two drops never share one through this interface.

An entry has a key (bytes, at most 128), a value (bytes) and an expiry (Unix time, seconds).

| Operation | Contract |
|---|---|
| `put(key, value, expiry)` | Writes the entry atomically: a reader sees all of the value or none of it. If an unexpired entry with that key exists, it is left unchanged and `put` reports that it existed (create if absent). A store with no conditional write does a `get` first and accepts the race between the two. |
| `get(key)` | Returns the value, or absent. An entry whose expiry is at or before now is absent. |
| `list(prefix, start, limit)` | Returns up to `limit` keys that begin with `prefix` and sort after `start`, in ascending bytewise order, with expired entries left out. |
| `delete(key)` | Removes the entry. Deleting an absent key succeeds. |
| expire | An entry is absent to `get` and `list` from its expiry on, and its bytes are removed from storage within 86,400 seconds after it, by the store's own expiry or by a sweep the drop runs. |

No operation spans two keys, so no store needs transactions. The drop orders its writes so that a crash between two of them leaves nothing visible that should not be:

- **Commit** (H6 step 11) writes the message entry first, then the index entry. The index entry is the commit point: a message is listed only once both exist. A crash in between leaves a message entry nobody lists, which expires on its own, unless the sender repeats the POST: a repeat that finds the message entry puts the index entry for the stored commit hour, create if absent, which completes the commit without changing its hour or expiry.
- **Ack** (H10) deletes the index entry first, then the message entry. A crash in between leaves a message entry nobody lists, which expires on its own.
- **Owner replay cache** (H7) is one `put` per accepted owner request, expiring at `time + 301`, one past the last second at which the request still passes the time check.
- **Uploads** (0.3) add entries, not operations: H29.

**Layout (informative).** One layout that meets every rule above, with `be(x, n)` as in spec/sealing.md:

| Key | Value | Expiry |
|---|---|---|
| `m/` followed by the 32-byte envelope id | `be(hour, 8)`, the one-byte profile id, then the envelope bytes | `hour + 3,600 + ttl` |
| `i/` followed by `be(hour, 8)` and the envelope id | `be(size, 4)` | the same |
| `r/` followed by SHA-256 of a `request-to-sign` | empty | `time + 301`, one past the last second the time check accepts |

An inbox listing is `list("i/", start, 257)`: the first 256 keys are the page, and a 257th key means `more` is present. The cursor is the 40 bytes after `i/` of the last entry returned. To meet the no skips rule of H8, when a page ends in the current hour, which can still gain entries whose ids sort before the last one returned, `next` is `be(hour, 8)` alone, so the next call starts that hour again and its repeats are dropped by the owner; a page that ends in an earlier hour, which no longer changes, uses the full 40 bytes. An hour-only `next` would return the same page forever when the current hour holds more than 256 entries, so a page with `more` that ends in the current hour uses the full 40 bytes followed by `be(hour, 8)`: the listing moves on, and once a page has no `more`, `next` is that `be(hour, 8)` alone, so the hour is listed again from its start. A SQLite drop can instead keep a sequence number per message and use it as the cursor, at the cost of storing the commit order within the hour.

## What a drop stores and logs (H14)

THREAT_MODEL.md promises no IP logs, coarse timestamps, and nothing readable on a seized host. As rules a conformance test can check by driving a drop with requests and then reading its store, its log output and its responses (decision 25):

**Stored**

- For each message a drop MUST store nothing but the envelope bytes as received, the commit hour (a multiple of 3,600), the profile id and the expiry computed in H11. MUST NOT store a more precise time, a sender address, any request header, or a counter that orders messages within an hour beyond what H13 allows.
- A drop MUST NOT keep any record of a message after its ack deletes it or after it expires, apart from bytes waiting for physical removal under H13, and MUST NOT keep the ids of acknowledged messages.
- A drop MUST NOT store any secret: no private key, no token, no password. The only owner material it holds is the signed descriptor.
- A drop MUST NOT store anything about the owner's requests except the replay cache hashes of H7.
- For uploads (0.3), the rules of H29 apply in addition. For receipts and replies (0.4), H34 changes the rule above on records kept after an ack.

**Logged**

- A drop MUST NOT write to any log a client network address or port, or any value derived from one (a hash of an address is still an address), or the value of any request header (`User-Agent`, `Referer`, `Origin`, `Authorization`, `Cookie`, `X-Forwarded-For` and every other).
- A drop MUST NOT log an envelope id, a cursor, a request target with its path or query, or any part of a request or response body.
- A drop MAY log, per request, the endpoint name (for example `messages` or `inbox`), the status, the error code, and the time rounded down to a multiple of 3,600. It MAY keep counters (messages committed per hour, errors per code).

**Rate limiting**

- A drop MAY limit request rates. It MAY keep a client address in memory for that purpose, for at most 600 seconds, and MUST NOT write it to storage or to a log. A drop behind Tor sees no client address and limits per onion circuit or globally, or not at all.

**Responses**

- A drop MUST NOT set cookies or send `Set-Cookie`, and MUST NOT redirect a sender to another origin.
- A drop MUST NOT send any request to a third party while handling a request.
- A drop MAY hold a committed message back from listings for a random delay (THREAT_MODEL.md, Timing). This document sets no number for it.

**What a drop cannot control.** A hosting platform may log addresses and request times before the drop sees the request (a CDN, a load balancer, a function platform's request log), and a store may record its own write time (a file's change time, an object's last-modified time). Those are outside the drop's code. A deployment guide for each target under `deploy/` MUST say which of these the platform keeps and how to turn off what can be turned off; an operator who cannot turn them off SHOULD offer the onion carrier.

## Transport (H15)

**TLS.** An `http` carrier address is `https`. A drop MUST serve it over TLS 1.2 or later and SHOULD offer TLS 1.3 (RFC 9325). It SHOULD send `Strict-Transport-Security`. A client MUST NOT fall back to plain `http` for an `http` carrier (decision 26).

**Onion.** An `onion` carrier address MAY be plain `http` with a `.onion` host: the onion service already authenticates the host by its address and encrypts end to end. It MAY be `https`. Everything else in this document is the same for both carrier kinds. A clearnet drop MAY send `Onion-Location` on its no-script page (spec/carriers/onion.md, O7). How a client reaches an onion address (through a Tor SOCKS proxy, never through DNS) is in [spec/carriers/onion.md](onion.md).

**CORS.** A form or a receipt checker on another origin must be able to call the drop, so every response on every endpoint carries `Access-Control-Allow-Origin: *`, and a drop answers a preflight `OPTIONS` on any endpoint with 204 and (decision 27):

```
Access-Control-Allow-Origin: *
Access-Control-Allow-Methods: GET, POST, PUT
Access-Control-Allow-Headers: Authorization, Content-Type
Access-Control-Max-Age: 7200
```

- A `POST` with `Content-Type: application/cbor` is not a CORS-safelisted request (Fetch, "CORS-safelisted request-header": only `application/x-www-form-urlencoded`, `multipart/form-data` and `text/plain` are), so browsers send a preflight first. 7,200 seconds is the most Chromium caches (Firefox caches up to 86,400).
- `PUT` (0.3, H25) is listed because a chunk upload uses it.
- `Authorization` is listed by name: the wildcard `*` in `Access-Control-Allow-Headers` does not cover it.
- Responses also carry `Access-Control-Expose-Headers: Date, Retry-After`, so a browser client can read the clock skew and the retry time.
- A drop MUST NOT send `Access-Control-Allow-Credentials`. The wildcard is safe because nothing here uses ambient credentials such as cookies: the owner's authentication is a signature that another origin cannot produce.

**Caching.** The descriptor, and the form bundle when a drop serves it (H21): `Cache-Control: public, max-age=300` (H5). Every other response, errors and HTML pages included: `Cache-Control: no-store`.

**Request size caps.** A drop MUST accept, and MAY refuse anything over:

| What | Cap |
|---|---|
| `POST {addr}/messages` body | The compact cap of H6 step 3. Over it: 413 `too-large` |
| `POST {addr}/inbox/ack` body | 16,384 bytes (256 ids take 8,707). Over it: 413 `too-large` |
| `POST {addr}/paste` and `POST {addr}/file` body | `A(C) + 4,096` bytes, with `C` the compact cap of H6 step 3 and `A` the armor cap of [spec/armor.md, A4](../armor.md#size-a4) (H17). Over it: 413 `too-large`, as an HTML page |
| `POST {addr}/uploads` body (0.3) | The compact cap of H6 step 3. Over it: 413 `too-large` |
| `PUT {addr}/uploads/{id}/{part}/{n}` body (0.3) | 1,048,592 bytes, and exactly the chunk's length (H25). Over it: 413 `too-large` |
| `POST {addr}/uploads/{id}/commit` body (0.3) | The compact cap of H6 step 3. Over it: 413 `too-large` |
| `POST {addr}/replies/{receipt-id}` body (0.4) | The compact cap of H6 step 3 plus 8,192 bytes (H33). Over it: 413 `too-large` |
| Any `GET` or `OPTIONS` body | 0 bytes. Any body: 400 `malformed` |
| `Authorization` field value | 7,168 characters. Over it: 401 `auth` |
| Request target | 512 bytes. Over it: 414, with no body |

The drop's front end (a reverse proxy, a platform) MUST let an `Authorization` field of 7,168 characters through. nginx does by default (one header field may use one 8 KiB buffer); Cloudflare Workers allow 128 KB of request headers.

**Other response fields.** Every response carries `Date` (RFC 9110 requires it from a server with a clock) and `X-Content-Type-Options: nosniff`. Responses carry no `Server` version detail.

## Browser form in 0.1 (H16)

`@starside-io/nightside-form` defines `<nightside-form>`, a web component that seals in the browser and posts one compact envelope as H6 describes. In 0.1:

**Who serves it.** The website that embeds the form serves the form script file itself, from the npm package (decision 34). A drop does not serve the form bundle in 0.1. From 0.2 a drop MAY serve it too (H21).

**Form hash.** The descriptor's `form` (spec/schema.md, field 9) is SHA-256 of the exact bytes of the one published form script file. It is the digest a Subresource Integrity attribute `integrity="sha256-..."` carries: SRI writes it in base64, the descriptor holds the raw 32 bytes. The form script contains the SHA-256 of the WebAssembly module it loads and MUST check the module's bytes against it before instantiating it, so the one hash covers the module too (decision 31).

**`to`.** The `to` attribute is a drop URL: an `https` origin or any URL on it, or `http` when the host is a `.onion` address (decision 32). The form fetches the descriptor from `/.well-known/nightside` on that origin (H2, H5), MUST verify both owner signatures as H5 requires, and only then uses the addresses in it. The optional `fingerprint` attribute is the owner fingerprint in its 52-character text form (schema decision 11); when it is present, the form MUST refuse to seal if the descriptor's owner fingerprint differs. A key address such as `tips@example.com` is not a `to` in 0.1; key addresses arrive with discovery at 0.4.

**Scripts off.** Without scripts the element shows its fallback content: a short note telling the sender to seal with the `nightside` CLI (decision 33). From 0.2, where the drop offers the no-script page, the fallback links to it (H22).

**Nothing kept, nothing else contacted.** The form MUST NOT store anything in browser storage (cookies, `localStorage`, `sessionStorage`, IndexedDB, the Cache API) and MUST NOT send a request to any origin other than the origin of `to`, the origins of the addresses in the verified descriptor, and the origin the form script was loaded from.

**Success.** On a 2xx answer (H6) the form shows that the message was sent, and shows no receipt: receipts are 0.4. From 0.4 it shows the receipt phrase it drew, once (H35).

## No-script paths (H17)

Built in 0.2. Tor Browser at its Safest security level disables JavaScript on all sites (Tor Project support, "Security levels"), so the form of H16 cannot seal there. A sender then seals with the `nightside` CLI on their own machine ([spec/armor.md](../armor.md)) and hands the sealed envelope to the drop with a plain HTML form, which a browser submits without any script. A drop never receives plaintext on these paths: only the armor block or the `.nightside` file the CLI wrote.

**What a drop offers.** The no-script paths are three endpoints offered together or not at all (decision 35):

| Method and path | Does | Section |
|---|---|---|
| `GET {addr}/paste` | The no-script page: a textarea, a file input, the owner fingerprint, the descriptor as a download and the CLI steps | H20 |
| `POST {addr}/paste` | Takes one armor block from the textarea | H18 |
| `POST {addr}/file` | Takes one `.nightside` file, binary or armored, from the file input | H18 |

A drop that offers them offers them on every `http` and `onion` address it serves. A drop that does not answers all three with 404 `not-found` (H1). The descriptor has no field for this: whoever needs to know (a page author writing the fallback of H22, a test) sends `GET {addr}/paste`. A drop MAY offer them; nothing else in this document depends on them.

In this section and the next, `{p}` is the path of the address through which a request arrived (`/v1` for `https://drop.example.com/v1`, empty for an address with no path), and `C` is the compact cap of H6 step 3 for that address.

**Request encoding.** Both `POST` endpoints take `multipart/form-data` (RFC 7578) and nothing else (decision 36). It is the one form encoding of the HTML standard that carries the contents of a file input, so one parser serves both endpoints, and it carries the textarea's text without percent-encoding. A form that posts to these paths MUST have `method="post"` and `enctype="multipart/form-data"`; the default form encoding, `application/x-www-form-urlencoded` (HTML standard, 4.10.19.6), gets 415 `media-type`.

**Fields.** The body has exactly one part (decision 37):

- `POST {addr}/paste`: the part's `Content-Disposition` is `form-data` with `name="armor"`; its content is the textarea's text.
- `POST {addr}/file`: the part's `Content-Disposition` is `form-data` with `name="file"`; its content is the file's bytes.

The drop reads the part's name and content and nothing else. It ignores the part's `Content-Type` and its `filename` parameter. The file name is the one the sender's system gave the file, so it can name the sender: a drop MUST NOT store, log, show or act on it (H14). A part with a `Content-Transfer-Encoding` field (RFC 7578, section 4.7: senders SHOULD NOT generate one) is malformed. A form that posts to these paths therefore MUST NOT give a name to its submit button or carry any other named control, because a browser sends one part per named control.

**Size.** The request body is at most `A(C) + 4,096` bytes, where `A` is the armor cap of [spec/armor.md, A4](../armor.md#size-a4) (decision 39). The 4,096 bytes cover the boundary lines and the part's header fields, a file name included. With `C` = 262,144 the cap is 365,572 bytes. A binary `.nightside` file is at most `C` bytes, which is less than `A(C)`.

**Other origins.** `multipart/form-data` is a CORS-safelisted content type (Fetch, "CORS-safelisted request-header"), so a plain form on any origin can post to these paths without a preflight: the drop's own page (H20), a static page on another host, or an onion site. That is intended. Nothing on these paths uses cookies or any other ambient credential (H14), so a post from another origin can do nothing the sender could not do by hand.

## Paste and file: POST {addr}/paste and POST {addr}/file (H18)

Both endpoints end in exactly the checks of `POST {addr}/messages`. A drop MUST make these checks in this order and answer with the first that fails (decision 40), as an HTML page (H19):

1. **Rate.** As H6 step 1: 429 `busy`.
2. **Media type.** The `Content-Type` is `multipart/form-data` (compared case-insensitively, RFC 9110, section 8.3.1) with a `boundary` parameter (RFC 7578, section 4.1), or 415 `media-type`.
3. **Size.** The body is at most `A(C) + 4,096` bytes (H17), or 413 `too-large`. A larger `Content-Length` gets 413 without reading the body; a body without `Content-Length` is read only up to the cap plus one byte.
4. **Form.** The body parses as `multipart/form-data` under RFC 7578 with exactly one part, named `armor` on `/paste` and `file` on `/file`, with no `Content-Transfer-Encoding`. Otherwise 400 `malformed`.
5. **Unwrap.**
   - `/paste`: the part's content is decoded as an armor block with cap `C` ([spec/armor.md, A3](../armor.md#decoding-a3)).
   - `/file`: the part's content is a binary envelope or an armor block, told apart by its first byte ([spec/armor.md, A5](../armor.md#file-form-a5)); an armor block is decoded as for `/paste` (decision 38). An empty file is not a valid block.
   - "Not a valid block" gets 400 `malformed`; "too large" gets 413 `too-large`.
6. **The envelope.** The bytes from step 5 go through H6 steps 3 to 11 exactly as the body of a `POST {addr}/messages` would: the compact cap, strict decode, suite, profile, sealing marker, recipients, layout, room and commit, with the same status and code for each, the same envelope id, the same storage, and the same rule for duplicates.

So an envelope pasted, uploaded or posted as CBOR gets the same answer and becomes the same stored message, and the owner cannot tell which path a message came by. The drop stores the envelope bytes only, as H14 says: never the armored text, the part's header fields or the file name.

| Check | Status | Code | Step |
|---|---|---|---|
| Over the drop's request rate limit | 429 | `busy` | 1 |
| `Content-Type` is not `multipart/form-data` with a boundary | 415 | `media-type` | 2 |
| Body larger than `A(C) + 4,096` | 413 | `too-large` | 3 |
| Not `multipart/form-data`; no part, two or more parts, a part with another name, a `Content-Transfer-Encoding` | 400 | `malformed` | 4 |
| Not a valid armor block (spec/armor.md, A3), or an empty file | 400 | `malformed` | 5 |
| An armor block whose envelope is larger than `C` | 413 | `too-large` | 5 |
| Every row of the H6 reject table from step 3 on, unchanged | As H6 | As H6 | 6 |

**Example.** A sender pastes the block of [spec/armor.md, A6](../armor.md#example-a6) into the textarea of the page at `http://exampleabcxyz.onion/v1/paste`. The browser normalizes its line breaks to CR LF and sends:

```
POST /v1/paste HTTP/1.1
Host: exampleabcxyz.onion
Content-Type: multipart/form-data; boundary=nightsideexample7d3f
Content-Length: 2000

--nightsideexample7d3f
Content-Disposition: form-data; name="armor"

-----BEGIN NIGHTSIDE MESSAGE-----
g6UBAQIZZHoEAQWBowFCazECWQRg8A3i6lQH6Q4kyoSvtmTJY2mrzi8l/XHHhlY4
... (26 more lines)
-----END NIGHTSIDE MESSAGE-----

--nightsideexample7d3f--
```

Every line above ends in CR LF; the part's content is the 1,900 bytes of the block with CR LF line endings, and the blank line before the closing boundary is the block's own final line break. De-armored, it is the 1,332-byte envelope of the H6 example. Against a descriptor that lists `xwing`, offers `tip` and has a recipient `h'6b31'` with an `xwing` key, every check passes and the drop answers 200 with its success page (H19). The same file uploaded binary with `filename="message.nightside"` and `Content-Type: application/octet-stream` is a 1,501-byte body with the same result.

## HTML responses (H19)

The answers to `POST {addr}/paste` and `POST {addr}/file` are read by a person in a browser, so each is a small HTML page (decision 41):

- Success is 200 with the success page. Not 204: a browser that receives 204 for a form submission stays on the form and shows nothing. Not a redirect: a 303 to a "sent" page would add a request and a URL to the browser's history.
- A failure has the status and code of the check that failed (H18), from the table of H4, with that failure's page as the body. 429 and 503 carry `Retry-After` as in H4. A 5xx other than 503 MAY have no body.
- Every page is a complete HTML document with `Content-Type: text/html; charset=utf-8` and the header fields of H20, with no script, no style, no image and nothing else loaded. Its only link is to `{p}/paste` when the drop offers the page.
- Another method on `/paste` or `/file` gets 405 `method` as H4 says, in CBOR, with `Allow: GET, HEAD, POST` on `/paste` and `Allow: POST` on `/file`.

**What a page may say.** The bytes of every page depend only on the drop's configuration (its descriptor and the page text its operator chose) and on the status and code. A drop MUST NOT put into a page any part of the request (H4), the envelope id, a time, a count of messages, the sender's address, or whether the envelope was already held. Not reflecting the request also means a pasted block can never inject markup into a page. In particular (decision 42):

- The success page is byte for byte the same for every commit, a repeat included, so H6, "Duplicates and why they are not an oracle", holds unchanged: a party holding the header learns nothing from the page it would not learn from the 204 of `POST {addr}/messages`.
- The success page MAY say that the drop stored the sealed message, that the drop cannot read it, and that the sender can close the page. It MUST NOT show the envelope id or any receipt: receipts are 0.4, and an id written down by the sender is a trace that ties them to a stored message for nothing in return.
- An error page names the H4 code (for example `suite`) and says in one sentence what the sender can do:

| Status | Code | The page tells the sender (informative wording) |
|---|---|---|
| 200 | none | The sealed message was stored. The drop cannot read it. There is no receipt. |
| 400 | `malformed` | The block or file could not be read. Paste everything from the BEGIN line to the END line, or upload the file the CLI wrote. |
| 413 | `too-large` | The message is larger than this drop takes. |
| 415 | `media-type` | The form that sent this is not set up for this drop. Use the drop's own page. |
| 422 | `suite`, `profile`, `recipient`, `layout`, `sealed` | The message was not sealed for this drop's current descriptor. Download the descriptor again and seal again. |
| 429 | `busy` | The drop is busy. Try again later. |
| 503 | `full` | The drop has no room now. Try again later. |

## The no-script page: GET {addr}/paste (H20)

`GET {addr}/paste` returns 200 with the no-script page; `HEAD` returns its header fields. The page is the same bytes for every request to the same drop configuration, on every address it serves: no token, no nonce, no time, nothing per visitor (decision 44).

**What the page contains.** It MUST contain:

1. A paste form: `<form method="post" action="{p}/paste" enctype="multipart/form-data">` with one `<textarea name="armor" autocomplete="off" spellcheck="false">` and a submit button without a `name`.
2. A file form: `<form method="post" action="{p}/file" enctype="multipart/form-data">` with one `<input type="file" name="file">` (without `multiple`) and a submit button without a `name`.
3. The owner fingerprint in its 52-character text form (schema decision 11), with a sentence telling the sender to compare it with a fingerprint from a source they trust other than this page. A hostile host can change the page; the fingerprint on it is a convenience, and the CLI's `--fingerprint` check against the downloaded descriptor is what protects the sender.
4. A link to download the signed descriptor as a file: `<a href="/.well-known/nightside" download="nightside-descriptor.cbor">`. The descriptor is on the page's own origin (H2), and the `download` attribute saves a same-origin link as a file without any script (MDN, `<a>`, `download`), so H5 is unchanged (decision 45).
5. The steps to seal with the CLI: get the CLI and check it against the release (RELEASING.md); seal against the downloaded descriptor with `--fingerprint` and `--armor`; paste the block or upload the file. It SHOULD also show the message types and profiles the descriptor offers that the drop takes (H11), for the CLI's `--type` and `--profile`, and how to send with the CLI through Tor instead ([spec/carriers/onion.md](onion.md)).

Both `action` values are path-absolute (they start with `/` and have no scheme or host), so one page works on every origin the drop serves, a clearnet and an onion address alike, and `form-action 'self'` below holds.

The page MAY contain any other text (the operator's name, the language of its choice) and links (`<a href>`) to other origins, for example where to get the CLI. It MUST NOT load anything: no `<script>`, no `<style>` element or `style` attribute, no image, no font, no frame, no `<link>` (a favicon included), no `<meta http-equiv="refresh">`, and no form that posts anywhere but `{p}/paste` and `{p}/file`. It is usable without any style: the textarea is sized with `rows` and `cols`.

**Header fields.** Every response of H19 and H20 carries, besides `Date`, `Access-Control-Allow-Origin: *` and (on `https`) `Strict-Transport-Security` from H15 (decision 43):

```
Content-Type: text/html; charset=utf-8
Content-Security-Policy: default-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'
Referrer-Policy: no-referrer
X-Content-Type-Options: nosniff
X-Frame-Options: DENY
Cross-Origin-Opener-Policy: same-origin
Cache-Control: no-store
```

| Field | Why |
|---|---|
| `default-src 'none'` | Every fetch directive falls back to `default-src` (CSP Level 3, 6.1.3), so the page can run no script and load no style, image, font, frame or connection, even in a browser with scripts on and even if markup were injected |
| `form-action 'self'` | `form-action` does not fall back to `default-src` (MDN, CSP `form-action`), so it is set: the forms post only to the drop's own origin |
| `base-uri 'none'` | No `<base>` element can move the path-absolute actions elsewhere |
| `frame-ancestors 'none'` and `X-Frame-Options: DENY` | No other site can frame the page to relabel or overlay it. `frame-ancestors` does not fall back to `default-src` (CSP Level 3, 6.4.2); `X-Frame-Options` covers browsers without it (OWASP HTTP Headers Cheat Sheet) |
| `Referrer-Policy: no-referrer` | A link on the page sends no `Referer` naming the drop (Referrer Policy, 3.1) |
| `X-Content-Type-Options: nosniff` | As H15 |
| `Cross-Origin-Opener-Policy: same-origin` | A page that opened this one keeps no handle on it (OWASP HTTP Headers Cheat Sheet) |
| `Cache-Control: no-store` | No copy of the page, or of a page saying a message was sent, stays in the browser's cache (RFC 9111, 5.2.2.5): the Device layer of THREAT_MODEL.md |

Not sent, on purpose: `Set-Cookie` (H14); `X-XSS-Protection` (the OWASP cheat sheet says not to set it); `Permissions-Policy` (the page runs no script, so there is no feature to restrict); `Cross-Origin-Embedder-Policy` and `Cross-Origin-Resource-Policy` (the page loads nothing, and H15 already shares every response with `Access-Control-Allow-Origin: *`); a `Server` version (H15). A clearnet drop MAY add `Onion-Location` ([spec/carriers/onion.md, O7](onion.md#onion-location-o7)).

**Comparable practice.** SecureDrop's source interface sends `Cache-Control: no-store`, `X-Frame-Options: DENY`, `Referrer-Policy: same-origin`, `Cross-Origin-Opener-Policy: same-origin`, `Cross-Origin-Resource-Policy: same-origin`, `X-Content-Type-Options: nosniff` and a policy starting `default-src 'none'` that allows its own scripts, styles, images and fonts (`source.conf`, the Apache site configuration in its repository). OnionShare sends `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer` and `default-src 'self'; frame-ancestors 'none'; form-action 'self'; base-uri 'self'; img-src 'self' data:` (`web.py`). The no-script page loads nothing at all, so it can take the strictest form of both: `default-src 'none'` with no source allowed.

**Example (informative).** The smallest page that meets this section, for the address `http://exampleabcxyz.onion/v1`:

```html
<!doctype html>
<html lang="en">
<meta charset="utf-8">
<title>Send a sealed message</title>
<h1>Send a sealed message</h1>
<p>This page needs no JavaScript. Seal your message on your own computer with the
nightside command line tool, then paste the block or upload the file here.</p>
<p>Owner fingerprint: <code>rr6gbckj44s6mx7eo5bwzfzaeykj4q43q2xi5fsqnzlib3wadfhq</code>.
Check it against one you got from a source you trust, not from this page.</p>
<ol>
<li>Get the nightside CLI and check it against its release.</li>
<li><a href="/.well-known/nightside" download="nightside-descriptor.cbor">Download the signed descriptor</a>.</li>
<li>Seal: <code>nightside seal --to nightside-descriptor.cbor --fingerprint rr6gbckj44s6mx7eo5bwzfzaeykj4q43q2xi5fsqnzlib3wadfhq --profile tip --type tip/v1 --message note.txt --armor --out message.txt</code></li>
<li>Paste the contents of message.txt below, or upload it.</li>
</ol>
<form method="post" action="/v1/paste" enctype="multipart/form-data">
<textarea name="armor" rows="20" cols="70" autocomplete="off" spellcheck="false"></textarea>
<button>Send the pasted block</button>
</form>
<form method="post" action="/v1/file" enctype="multipart/form-data">
<input type="file" name="file">
<button>Send the file</button>
</form>
```

## Form bundle on the drop (H21)

Built in 0.2. A drop MAY serve the one-file form script and its WebAssembly module itself, so that a page on an onion site can load the form from the drop's own onion address and needs nothing from any other origin or network. It is off unless the operator turns it on (decision 46).

| Method and path | Body | `Content-Type` |
|---|---|---|
| `GET {addr}/nightside-form.js` | The form script file, `nightside-form.js` of `@starside-io/nightside-form` | `text/javascript; charset=utf-8` (RFC 9239, section 2; a module script is always UTF-8, section 4) |
| `GET {addr}/nightside-form.wasm` | The module that script loads, `nightside-form.wasm` | `application/wasm`, with no parameters (WebAssembly Web API, section 2, which refuses any other value when compiling a response) |

- The file names are the package's, and the script loads its module from next to itself, so the pair works without the element's `wasm` attribute. `HEAD` returns the header fields.
- **Pinned by the descriptor** (decision 48). A drop MUST NOT serve the bundle unless its descriptor has `form` (spec/schema.md, field 9) and the SHA-256 of the script bytes it would serve equals it, and MUST refuse to start with the bundle turned on otherwise. The module is pinned by the SHA-256 the script carries and checks before instantiating it (H16, decision 31). The drop serves the bytes unchanged; it MAY apply a `Content-Encoding`, which does not change the bytes a browser checks.
- **Caching** (decision 47). `Cache-Control: public, max-age=300`, as the descriptor (decision 28), so a new script and the descriptor whose `form` pins it reach browsers within the same five minutes. A drop MAY send a strong `ETag` and answer `If-None-Match` with 304.
- **Other origins.** The page that embeds the form writes the descriptor's `form` as its Subresource Integrity value and loads the script in CORS mode. Subresource Integrity requires CORS for a resource on another origin (SRI, 3.3.4, note), which `Access-Control-Allow-Origin: *` (H15) provides.
- When the bundle is not turned on, both paths get 404 `not-found`. The no-script page of H20 never loads it.

**Modules loaded on demand.** Built in 0.4. The script also loads two modules next to itself, only when it needs them: `nightside-form-reply.wasm`, to open an owner's reply, and `nightside-form-discovery.wasm`, for a key or name address. When the bundle is turned on, a drop MAY also be given either or both, and then serves each at `GET {addr}/nightside-form-reply.wasm` and `GET {addr}/nightside-form-discovery.wasm`, unchanged, with the `Content-Type`, the `HEAD` answer and the caching of `nightside-form.wasm` above (decisions 47 and 78). Each is optional on its own: a path whose module the drop was not given gets 404 `not-found`, and so do both when the bundle is not turned on. The drop does not check these two modules against the descriptor. It does not need to: the script carries the SHA-256 of each module and checks it before instantiating the module, and the script itself is pinned by the descriptor's `form` (decision 48), so a wrong or missing module only makes the feature that needs it fail.

```html
<script type="module" src="http://exampleabcxyz.onion/v1/nightside-form.js" crossorigin="anonymous"
        integrity="sha256-<the descriptor's form, in base64>"></script>
<nightside-form to="http://exampleabcxyz.onion/v1" fingerprint="rr6gbckj44s6mx7eo5bwzfzaeykj4q43q2xi5fsqnzlib3wadfhq">
  <p>This form needs JavaScript. Without it, use the
  <a href="http://exampleabcxyz.onion/v1/paste">page for sealed messages</a>.</p>
</nightside-form>
```

## Browser form with scripts off, from 0.2 (H22)

Built in 0.2. A browser that runs no script shows the element's fallback content, which the embedding page writes. Where the drop of `to` offers the no-script page (H17), the fallback SHOULD be a link to `{addr}/paste` for the address the sender should use (the onion address on an onion page), with a sentence saying that page needs no JavaScript (decision 49). Where the drop does not offer it, the fallback stays the note to seal with the `nightside` CLI of decision 33. With scripts on, the form behaves as H16 says, and sends to an onion address when `to` is one ([spec/carriers/onion.md, O4](onion.md#choosing-an-address-o4)).

## Multi-part messages (H23)

Built in 0.3, released in 0.4.0. A message too large for one request travels as an upload: the sender opens it with the header, sends the sealed chunks of parts 1 to N one per request, and commits it with the sealed manifest (part 0). The owner reads the header and the manifest first and fetches only the chunks it wants. Nothing about the message changes: it is the same header, the same envelope id, the same manifest and the same chunks as the compact envelope of that message (spec/schema.md, "Compact envelope"), carried in pieces.

**Compact or multi-part** (decision 51). With `C` the compact cap (H6 step 3) and `M` the message cap below:

- A sender SHOULD send a message whose compact envelope is at most `C` bytes compactly (`POST {addr}/messages`, H6), and MUST send a larger one as an upload (H24 to H26). It MAY upload a smaller one too, for example to resume over a bad connection; a drop that offers uploads takes any size up to `M` that way.
- `M` is the smaller of the descriptor's `limits.message` and the `max` of the carrier entry the request arrived through, if it has one, as decision 23 does for `C`. A drop that cannot tell the carrier entry uses the smallest `max` of its `http` and `onion` entries.
- What `limits.message` counts (spec/schema.md, decision 38): the length in bytes of the message's compact envelope, the deterministic CBOR encoding of `[header, part 0, part 1, ..., part N]`, whichever way the message travels. A sender knows it once the manifest is sealed, and within a few bytes from the header alone; a drop computes it from the header, the chunk lengths the header fixes, and part 0 at commit.
- **A drop MAY offer no uploads.** It then answers every upload path with 404 `not-found` (H1), and its descriptor SHOULD set `limits.message` equal to `limits.compact`, so a sender knows before sealing that nothing larger than `C` is taken. No descriptor field says whether a drop takes uploads.
- **One inbox.** A committed upload is listed, fetched, acknowledged and expires exactly as a compact message (H8 to H11). The owner cannot tell from the drop's answers which way a message came, and need not.

**The upload is named by its envelope id** (decision 52). The paths are `{addr}/uploads/{id}`, with `{id}` the 52-character text form of the envelope id (H3), not a value the drop issues. Why:

- Opening an upload needs the header bytes, whose SHA-256 is the id, so only the sender, or a party that copied the header on its way, can open one. Either could already post the whole envelope (H6, "Duplicates and why they are not an oracle").
- A drop-issued capability would sit in the same URL path as the envelope id, so it would be exposed to exactly the same parties (a TLS terminator, a platform's request log). It would protect nothing the id does not, and it would be a token stored on the host (THREAT_MODEL.md: "No tokens").
- A sender that lost its connection or restarted resumes from what it already has (the sealed message, or its header), with nothing else to keep.

What a party that knows an id but not the header can do, and why it is accepted: it can learn by sending a chunk whether an upload with that id is open, and it can fill a chunk slot the sender has not yet sent with bytes of the right length (every chunk but the last of a part is 1,048,592 bytes). The sender's own chunk then gets 409 `conflict` (H25), and the message cannot be opened; the sender seals it again (a new header, so a new id) and sends that. That is a loss of availability for one message, which anyone able to drop the sender's requests can cause anyway; it is never a loss of confidentiality. An operator who cannot keep request paths out of its platform's logs SHOULD offer the onion carrier (H14).

**Comparable protocols.** The upload follows the shape of S3 multipart upload, because a Nightside message is already cut into fixed, separately sealed and numbered chunks whose lengths the header fixes:

| Protocol | How an upload is named | How data is sent | Resume | Completion | What Nightside takes |
|---|---|---|---|---|---|
| tus 1.0 | `POST` with `Upload-Length` returns `201 Created` and a `Location` | `PATCH` at `Upload-Offset`, `application/offset+octet-stream`, in order; parallel only through the Concatenation extension | `HEAD` returns `Upload-Offset`; a wrong offset gets `409 Conflict` | When the offset reaches the length | 409 for a conflict; an expiry (the Expiration extension) |
| IETF resumable uploads, draft-ietf-httpbis-resumable-upload-16 | Any request with content; a `104` interim response carries `Location` | `PATCH` with `application/partial-upload` and `Upload-Offset`, in order | `HEAD` returns `Upload-Offset`; a wrong offset gets 409 | `Upload-Complete` set to true | Its security consideration: a URI that alone grants access is in effect a credential |
| S3 multipart upload | Create returns an upload ID | Numbered parts (1 to 10,000), "in any order", in parallel; re-sending a part number overwrites | List the parts uploaded | Complete with the part list; the object exists only after it; incomplete parts are billed until aborted, so a lifecycle rule should abort them | The shape: open, numbered pieces in any order, commit; nothing visible before commit; incomplete uploads cleaned up by expiry |
| Google Cloud Storage resumable upload | A session URI that "acts as an authentication token", active for up to a week | Sequential chunks, multiples of 256 KiB | Query the persisted offset | The last chunk | Persisted bytes "cannot be overwritten" |

The offset-based protocols (tus, the IETF draft, Google) send one byte stream in order, so resuming means agreeing on an offset. Nightside's pieces are already defined by the wire format (part, index, length), so the drop can check each one on arrival and the sender can send them in any order and in parallel with no offset arithmetic, no new header fields and no Structured Fields codec. Unlike S3, a stored chunk is never overwritten (as Google), because a second, different chunk at the same place is either a sender bug or tampering, and the drop cannot tell which bytes are right.

## Opening an upload: POST {addr}/uploads (H24)

The body is the header, exactly the bytes that are the first element of the message's compact envelope, with `Content-Type: application/cbor`. A drop MUST make these checks in this order and answer with the first that fails (decision 53), so that a message the drop would refuse costs the sender one small request:

1. **Rate.** As H6 step 1: 429 `busy`.
2. **Media type.** `Content-Type` is exactly `application/cbor`, or 415 `media-type`.
3. **Size.** The body is at most `C` bytes, or 413 `too-large`.
4. **Decode.** The body decodes strictly as one `header` (spec/schema.md): deterministic form, no trailing bytes, no unknown keys, version 1, unique kids (S13). Otherwise 400 `malformed`.
5. **Suite, profile, sealing marker, recipients.** H6 steps 5 to 8, unchanged: 422 `suite`, `profile`, `sealed` or `recipient`.
6. **Message size.** The compact envelope length with part 0 at its smallest (one chunk of 17 bytes) is at most `M`, or 413 `too-large`. Every other length in it is fixed by the header's `sizes` (S5).
7. **Room.** If the drop could not hold the chunks the header declares within its quota right now, 503 `full`. This check reserves nothing (decision 65).
8. **Open.** The drop computes the envelope id and creates the upload, or finds the one it already holds for that id (H27). It answers 200 with the upload's state.

The state is (decision 67):

```cddl
upload-state = {
  1 => [* bstr],            ; have: one bitmap per part 1 to N, in part order
  2 => unix-time,           ; expires: when the upload expires (H27)
}
```

- `have` has exactly `len(sizes)` entries. Entry `n-1` is the bitmap of part `n`: `ceil(k / 8)` bytes for its `k` chunks (S5), chunk `i` present when bit `7 - (i mod 8)` of byte `floor(i / 8)` is 1 (the first chunk is the high bit of the first byte), with unused bits 0. A part with no chunk stored has all bits 0.
- Response: 200, `Content-Type: application/cbor`, `Cache-Control: no-store`.
- Opening is idempotent. Opening the same header again returns the same upload and its current state; this is how a sender resumes (H27).

**Example.** The header of `test-vectors/v1/sealed/xwing-one-recipient.cbor` is its 1,195 bytes from offset 1 (`a5 01 01 02 19 64 7a ...`), with `sizes: [32]`: one part of one 48-byte chunk. Opened in the hour starting 2026-12-10T10:00:00Z (1796896800):

```
POST /v1/uploads HTTP/1.1
Host: drop.example.com
Content-Type: application/cbor
Content-Length: 1195

<the 1,195 header bytes>

HTTP/1.1 200 OK
Content-Type: application/cbor
Cache-Control: no-store
Content-Length: 11

{1: [h'00'], 2: 1796986800}            / no chunk yet; expires 2026-12-11T11:00:00Z /
```

Hex `a201814100021a6b1bd7b0`. The envelope id is `h'2c60b69aac845481d16d59bf3a8ab8562a18f864d190dc1e52627374f06ebba5'`, text form `frqlngvmqrkidulnlg7tvcvykyvbr6de2ginyhssmjzxj4doxosq`.

## Sending a chunk: PUT {addr}/uploads/{id}/{part}/{n} (H25)

One sealed chunk of part `{part}` (1 to N) at index `{n}` (0 to `k-1`), both in decimal with no sign and no leading zero. The body is the bare chunk (spec/schema.md, "Part and chunks": the AEAD ciphertext and its tag, no CBOR), with `Content-Type: application/octet-stream` (decision 54). Checks, in order:

1. **Rate.** 429 `busy`.
2. **Media type.** `Content-Type` is exactly `application/octet-stream`, or 415 `media-type`.
3. **Upload and slot.** The drop holds an unexpired upload for `{id}`, `{part}` is from 1 to N and `{n}` is below the part's chunk count, all in canonical form. Otherwise 404 `not-found`.
4. **Length.** A body over 1,048,592 bytes (`FULL`) gets 413 `too-large`, without reading it when `Content-Length` says so. A body of another length than the one the header fixes for that chunk (`sealed_chunk_len`, S5: `FULL` for every chunk but the last, and for the last the rest of the padded size plus 16) gets 422 `layout`.
5. **Room.** If storing it would take the drop over its quota, 503 `full`.
6. **Store.** If the slot is empty, the drop stores the chunk. If it holds exactly these bytes, nothing changes. If it holds other bytes, 409 `conflict` (decision 66) and nothing changes (decision 55).

On success, 204 No Content. A PUT is idempotent: the same chunk sent twice, or while an earlier copy is still in flight, is stored once and answered 204 both times. Chunks MAY be sent in any order and in parallel (decision 56); a sender SHOULD keep at most 4 PUTs of one upload in flight, and a drop MAY answer more with 429 `busy`. Part 0 is never sent this way: it is the body of the commit (H26).

A drop never opens, decrypts or checks the tag of a chunk (H6, "What a drop MUST NOT check or do"): the length is all it can check, and the owner checks the rest (S8).

## Committing: POST {addr}/uploads/{id}/commit (H26)

The body is part 0, the sealed manifest, as `part-chunks` (spec/schema.md): exactly the second element of the compact envelope, `[+ chunk]`, with `Content-Type: application/cbor`. The overview's name for this call was `/seal`; it is `/commit` because the drop seals nothing: the sender sealed the manifest, and "sealed" already names the edge sealing marker (decision 57). Checks, in order:

1. **Rate.** 429 `busy`.
2. **Media type.** `Content-Type` is exactly `application/cbor`, or 415 `media-type`.
3. **Size.** The body is at most `C` bytes, or 413 `too-large`.
4. **Upload.** The drop holds an unexpired upload for `{id}`, or 404 `not-found`.
5. **Decode.** The body decodes strictly as `part-chunks`: an array of at least one byte string, nothing after it. Otherwise 400 `malformed`.
6. **Layout of part 0.** Every chunk but the last is exactly 1,048,592 bytes and the last is from 17 to 1,048,592 bytes (H6 step 9, part 0). Otherwise 422 `layout`.
7. **Complete.** Every chunk of every part 1 to N is stored. Otherwise 409 `incomplete` (decision 66); the sender opens the upload again (H24) to see which are missing.
8. **Message size.** The compact envelope length, now exact, is at most `M`, or 413 `too-large`.
9. **Room.** If storing part 0 would take the drop over its quota, 503 `full`.
10. **Commit.** As H6 step 11: if the drop already holds an unexpired message with this id, it stores nothing new, makes sure its index entry exists, and answers exactly as for a new commit (H6, "Duplicates and why they are not an oracle"; the first stored copy, part 0 included, is kept). Otherwise it stores part 0 and commits the message atomically (H29): the message becomes visible to the owner's next listing all at once, never in part.

On commit, 204 No Content, as H6: a sender MUST treat any 2xx as committed and ignore any body. A commit sent again, after a lost response, gets the same answer while the upload lasts (H27).

**What is stored is the compact envelope.** After commit the drop holds exactly the header, part 0 and the chunks of parts 1 to N of one envelope, which is byte for byte the envelope a `POST {addr}/messages` of the same message would have stored. Its envelope id, its inbox `size` and every byte the owner fetches are the same either way (decision 58).

## Upload lifetime, resume and cost (H27)

**Lifetime** (decision 59). With `hour` the open time rounded down to a multiple of 3,600, an upload expires at `hour + 3,600 + 86,400`: between 24 and 25 hours after it was opened, computed from the hour only, as H11 does for messages. Sending chunks or opening it again does not extend it. From that second on, the upload is absent to every request (404 `not-found`), and the drop removes its chunks as H29 says. A message committed before then lives on with its own expiry (H11); its upload stays as it was until the upload expires, so that a resent chunk or commit gets the same answer as before. An ack that deletes the message deletes its upload at once (H10), so the drop keeps no record of an acknowledged id. There is no call to cancel an upload: a sender that gives up lets it expire, and no one else can cancel it.

**Resume.** Every request is idempotent, so a sender recovers from any lost request or response by sending it again:

| What was lost | What the sender does |
|---|---|
| The answer to an open | Opens again: same upload, current state |
| The answer to a chunk | Sends the same chunk again: 204 whether or not the first copy arrived |
| The answer to a commit | Commits again with the same part 0: 204 |
| The connection, mid-upload | Opens again with the same header and sends the chunks whose bit is 0 |
| Its own memory (a crash, a restart) | Opens again with the header from its sealed message and sends what is missing. It can do so only if it still has the sealed chunks, or the content key and the plaintext to seal them again (chunk sealing is deterministic, S5). A sender that has neither starts over with a new message: a new content key gives a new header and a new id |
| The upload itself (it expired) | Opens again: a new upload with no chunks, and sends everything again |

The drop answers the same whether a commit happened or not: after a commit, opening again shows every chunk present, which is also what a complete uncommitted upload shows, and a resent commit gets 204 either way. Only a party holding the header can open, so this tells no one more than H6 already lets the same party learn, and only while the upload lasts.

**What an incomplete upload costs a drop, and how it is bounded.** Senders are anonymous, there is no account, and there is no proof of work (H12). A drop bounds what uploads that are never committed can cost it with:

- The size caps: `M` per message, and one chunk per request.
- The lifetime: an uncommitted upload is gone 25 hours after its open hour at most, and its bytes within a further 86,400 seconds (H29).
- The quota: the bytes of uncommitted uploads count toward the same storage quota as committed messages (503 `full`, H24 step 7, H25 step 5). Opening reserves nothing (decision 65), so an attacker cannot hold room by sending headers alone: to take room it must send the chunks.
- An optional cap on the number of open uploads, answered with 503 `full` at open.
- Request rate limits (H14).

The worst case is the one H12 accepts for compact messages: a flood can fill the quota for about two days and turn away real uploads, a loss of availability, never of confidentiality. A drop behind Tor can also turn on Tor's onion service proof of work (spec/carriers/onion.md, O8).

## Reading a multi-part message (H28)

Every message, however it arrived, can be read in pieces with two calls. Both need owner authentication (H7) and come before every other check, as H1 says for the owner endpoints.

| Method and path | Response body |
|---|---|
| `GET {addr}/messages/{id}/head` | `envelope-head`, with `Content-Type: application/cbor` |
| `GET {addr}/messages/{id}/{part}/{n}` | One chunk of part `{part}` (1 to N) at index `{n}`, bare, with `Content-Type: application/octet-stream` |

```cddl
envelope-head = [
  header,
  part-chunks,              ; part 0, the sealed manifest
]
```

- `envelope-head` is the first two elements of the compact envelope, unchanged: the header bytes and part 0 exactly as committed. It is everything the owner needs to open the manifest (S8 steps 1 to 5) and to know every part's size, chunk count and chunk lengths from the header (decision 60).
- `{part}` and `{n}` are decimal with no sign and no leading zero. A part outside 1 to N, or an index at or above the part's chunk count, gets 404 `not-found`, as an unknown id does.
- Responses: 200, `Cache-Control: no-store`. A drop ignores a `Range` header field and serves the whole chunk (decision 60): a chunk is checked whole (S5), so a fraction of one is of no use.

**Lazy download.** The owner's client fetches the head, checks that SHA-256 of the header bytes is `{id}`, opens the manifest, and then fetches only the parts it wants, chunk by chunk, checking each chunk's length against the header before opening it and each part as S8 step 6 says. It MAY fetch chunks in any order and in parallel, and it resumes after a lost connection by fetching the chunks it does not yet hold. A signed request per chunk costs about 4.8 KB (H7), under 0.5% of a full chunk.

**How the owner knows a message is large.** From the inbox: `size` is the compact envelope length of every message (H8, decision 58), so no new field is needed. A drop MUST serve `GET {addr}/messages/{id}` (H9) for every message of at most `C` bytes, however it arrived. For a larger one it MAY serve it, streamed, or answer 413 `too-large` (decision 61); an owner's client SHOULD read a message larger than `C` with the head and chunk calls.

**Ack.** `POST {addr}/inbox/ack` (H10) is unchanged: it acknowledges the whole message. On a profile that does not archive, the drop deletes the message with every part, fetched or not, and its upload. An owner's client SHOULD ack a message only once it holds every part it wants from it, including parts it chose not to open yet.

## Storage for uploads (H29)

The five operations of H13 are enough: uploads add entries, not operations (decision 62). What changes:

- **Value size.** A store that takes uploads MUST hold values of at least 1,048,592 bytes plus a few bytes of framing (one chunk per entry). Object stores and most key-value stores do (Cloudflare Workers KV allows 25 MiB per value); a database whose items are smaller keeps chunks in a blob store beside it.
- **Commit point.** As for a compact message, the index entry is the commit point and is written last (H13). Before it, a commit has written the message entry, which records where the message's chunks are; a crash in between leaves a message entry nobody lists, which a resent commit completes, as H13 says for a resent compact POST.
- **Chunk entries are written once.** A chunk is put create-if-absent at its slot (H25 step 6); a slot that holds bytes is never rewritten. The chunks of an upload are the chunks of the message it commits: a commit moves and copies no chunk.
- **Removal.** Chunks become dead when their upload expires uncommitted, when their message expires, or when an ack deletes their message. A drop that takes uploads MUST remove the bytes of dead chunks within 86,400 seconds, as H13 already requires for expired entries, by a sweep it runs (on a serverless platform, a scheduled job). An ack only deletes the index, message and upload entries; the chunks are left to the sweep, so an ack costs a few writes however large the message.
- **No new record of an acknowledged id.** A chunk left for the sweep MUST NOT be taken for a stored chunk by a later upload with the same id: once the upload entry is deleted, a new upload of that id starts empty.
- **Serverless limits.** One request carries at most one chunk (1,048,592 bytes, under the 6 MB synchronous payload of AWS Lambda and the 100 MB request body of Cloudflare's smallest plan), opening and committing need a bounded number of store operations (about one listing page per 1,000 chunks to check that an upload is complete, which stays within the 50 subrequests of a free Cloudflare Worker for messages of many GiB), and nothing has to happen in the background except the sweep.

**Layout (informative).** One layout that meets the rules above, next to the layout of H13:

| Key | Value | Expiry |
|---|---|---|
| `u/` and the envelope id | `be(open hour, 8)`, a 16-byte generation the drop chose at random for this upload, then the header bytes | the upload's expiry (H27) |
| `c/`, the envelope id, the generation, `be(part, 8)` and `be(n, 8)` | the chunk | `open hour + 90,000 + ttl`, the latest its message could expire (a commit happens at the latest in the hour starting `open hour + 86,400`); the sweep removes it earlier when it is dead |
| `m/` and the envelope id | as H13, with in place of the envelope bytes a marker, the generation, the header and part 0 | `hour + 3,600 + ttl` (H11) |
| `i/`, `be(hour, 8)` and the envelope id | as H13 (`be(size, 4)` holds sizes up to 4 GiB; a drop that takes larger messages widens it) | the same |

A chunk entry is live while the `u/` entry or the `m/` entry of its id holds its generation; the sweep lists `c/` and deletes every chunk entry that is not. Checking that an upload is complete is `list("c/" + id + generation, ...)` page by page. The random generation is what keeps an old upload's chunks, waiting for the sweep, out of a new upload of the same id; it is not a secret and is never sent.

**What a drop stores and logs** (H14, extended for uploads):

- For an upload a drop MUST store nothing but the header bytes, the chunks as received, the open hour, the expiry and what its layout needs to find them (the generation above). It MUST NOT store a more precise time, a sender address, any request header, which chunk arrived when, or in what order.
- Once committed, the message is stored as H14 says, with its commit hour. The open hour stays in the upload entry until the upload expires, at most 25 hours later, or until an ack deletes it.
- A drop MUST NOT log an envelope id, a part number or a chunk index (they are in the request path). It MAY log the endpoint names `uploads`, `chunk`, `commit`, `head` and `part` with the status and the error code, as H14 allows.

## Streaming (H30)

Informative, except where it points at a rule of spec/sealing.md. Nothing here changes how a message is sealed or opened: it says how an implementation handles a large one without holding it in memory, and producing the same bytes.

**Sealing.** The header needs only each part's size and the wraps (S7 steps 2 to 5), not the part hashes, so a sealer can build the header from the file sizes, open the upload, then read each part once, chunk by chunk: hash it, pad the last chunk, seal each chunk (S5) and send it. The manifest, with every part's SHA-256, is sealed last and sent as the commit body. The bytes are exactly those of S7 in its own order (S7 note). A sealer of a large message MUST NOT need more memory than a few chunks, and:

- MUST read exactly `size` bytes of each part, and stop with an error if the file is longer or shorter than when its size was taken; a part changed while it is sealed cannot open (S1).
- Can seal a chunk again, to resend it, from the part key, the index and the same plaintext: chunk sealing takes no randomness (S5), so the bytes are the same.
- For a `text` part (S16), checks UTF-8 as it reads, and stops before committing if it fails.
- To resume after a restart, keeps either the sealed message (the CLI writes it to a `.nightside` file first and uploads from that file, which holds no key) or nothing, and then starts a new message. It MUST NOT write the content key or a part key to disk to resume.

**Opening.** An opener of a large message opens the head (S8 steps 1 to 5), then each part it wants chunk by chunk (S5), with memory for one chunk and a running SHA-256:

- It hands out a chunk's plaintext only after that chunk's tag verifies, and treats everything handed out as provisional until the part is accepted: final chunk verified, length and padding checked, SHA-256 equal to the manifest's (S15). A client that writes a part to disk writes it under a temporary name and gives it its real name only once the part is accepted, and deletes it if the part is rejected.
- A part of kind `secret` is buffered whole and released only once accepted (S15).
- It checks every chunk's length against the header before opening it (S8), and that SHA-256 of the header bytes is the envelope id before anything else.

## Paths without scripts, and the browser form (H31)

**No-script paths stay compact** (decision 63). `POST {addr}/paste` and `POST {addr}/file` (H17, H18) take one compact envelope, up to `C`, as in 0.2. A browser without scripts cannot cut a file into chunks or resume, and an armored block of a large message would be larger still. A sender with scripts off and a message over `C` sends it with the CLI's `send`, which uploads it and resumes, through Tor when the drop is an onion address (spec/carriers/onion.md).

**The browser form** (H16) MAY use the upload API, and SHOULD when the message is larger than `C` and the drop's `limits.message` allows it (decision 64). It then MUST:

- read each file in slices of one chunk (a `File` is a `Blob`, read by slices), seal each chunk as it goes, and keep at most a few chunks in memory, never a whole file or the whole sealed message;
- keep the content key, the part keys and the upload's progress in memory only, and write nothing to browser storage (H16: no cookies, `localStorage`, `sessionStorage`, IndexedDB or Cache API), so a resume is possible only while the page stays open; a page closed or reloaded abandons the upload, which expires on the drop (H27);
- not hand the upload to a service worker or any background mechanism that outlives the page;
- refuse, before sealing anything, a message whose compact envelope length would exceed `M`, and show the sender how far the upload has gone.

The form contacts the same origins as before (H16). A `PUT` and a body of `application/octet-stream` are not CORS-safelisted, so a browser sends a preflight, which H15 answers.

**`ref` parts** stay deferred (spec/schema.md, Deferred): multi-part needs none.

## Receipts: GET {addr}/receipts/{token} (H32)

Built in 0.4. A sender who set a receipt (spec/sealing.md, S17) can ask the drop, with nothing but its ten words, whether the owner has its message, and fetch the owner's reply. A drop MAY offer receipts; one that does not answers every path of H32 and H33 with 404 `not-found`, as a 0.3 drop does (decision 68).

**Filing a receipt.** When a drop that offers receipts commits a message (H6 step 11, H18, H26 step 10) whose header has a `receipt` of exactly 32 bytes, it files a receipt under that receipt id, create if absent, with the message's expiry (H11). A receipt id of any other length is ignored, as in 0.3, and never makes a message fail: H6 "What a drop MUST NOT check or do" still holds. A repeat of a message files nothing new. If a receipt is already filed under that id (a sender that reused a phrase, or a header copied with its receipt id into another message), the first stays and the later message has no receipt of its own (decision 68).

**Asking.** `{token}` is the receipt token in the 52-character text form of H3. A drop:

1. **Rate.** As H6 step 1: 429 `busy`.
2. **Token.** Decodes `{token}` (exactly 52 characters of lowercase base32, 32 bytes), computes the receipt id `SHA-256("nightside v1 receipt id" || token)` (S17), and looks it up.
3. If the token does not decode, or no unexpired receipt is filed under that id, 404 `not-found`. The answer is the same for a token that never existed, an expired receipt and a malformed token, so the drop says nothing about receipts to a caller without a token (decision 69).
4. Otherwise 200, `Content-Type: application/cbor`, `Cache-Control: no-store`, with:

```cddl
receipt-state = {
  1 => &(held: 1, acknowledged: 2),   ; status
  ? 2 => reply,                       ; the owner's reply, if there is one (H33)
}
```

| Status | Means | Who learns it |
|---|---|---|
| `held` (1) | The drop has committed the message and the owner has not acknowledged it | The holder of the token |
| `acknowledged` (2) | The owner acknowledged it (H10): the owner has it. On a profile that does not archive, the drop has deleted the message itself | The holder of the token |
| A `reply` present | The owner answered (H33) | The holder of the token, who alone can open it (S18) |
| 404 | No such receipt: never filed, expired, or never sent | Anyone |

The set is the smallest that answers the sender's two questions, "did it arrive" and "did they read it, and say anything" (decision 70). There is no "fetched" status, because it would tell the token's holder when the owner reads its inbox, and no "expired" status, because a drop keeps no record past expiry.

**The token is a capability.** It is 32 bytes from HKDF, so it cannot be guessed. Only the phrase gives it; the header, which every carrier sees, carries only its hash. Whoever learns a token (from the sender, or from a log of request paths, which H14 forbids the drop to write) can see the status and fetch the sealed reply, but cannot open the reply or learn the phrase. A drop MAY limit the rate of these requests as H14 allows. A sender SHOULD ask through Tor when it sent through Tor (spec/carriers/onion.md, O4): the request ties whoever asks to the message.

**No answer when sending** (decision 71). `POST {addr}/messages`, the no-script paths and the upload commit answer exactly as before: 204, or the fixed success page of H19, with no receipt in the body. The sender already has its phrase; anything else would break H6, "Duplicates and why they are not an oracle", and decision 42.

**Lifetime** (decision 72). A receipt lasts until the message's expiry (H11, `hour + 3,600 + ttl`), whether or not the owner acknowledges it and whether or not the profile archives. From that second on it is 404, with its reply.

## Replies: POST {addr}/replies/{receipt-id} (H33)

Built in 0.4. The owner answers a message by posting one sealed reply, filed under the message's receipt id. `{receipt-id}` is the header's 32-byte `receipt` in the text form of H3. The path names the receipt, not the message, because the owner may reply after acknowledging, when the drop no longer holds the message or its envelope id (decision 73).

The body, `Content-Type: application/cbor`:

```cddl
reply = [
  envelope,                 ; the reply: a compact envelope (spec/sealing.md, S18)
  owner-sig,                ; both owner signatures over reply-to-sign (S19)
]
```

Owner authentication (H7) comes first, as for every owner endpoint. Then, in this order, with the first that fails answered:

1. **Media type.** `application/cbor`, or 415 `media-type`.
2. **Size.** The body is at most `C + 8,192` bytes, `C` the compact cap of H6 step 3, or 413 `too-large`. 8,192 bytes cover the two signatures (4,691 bytes) and their framing (decision 74).
3. **Receipt.** An unexpired receipt is filed under `{receipt-id}` (H32), or 404 `not-found`.
4. **Decode.** The body decodes strictly as `reply`, and its envelope as H6 step 4 says, or 400 `malformed`.
5. **Shape.** The envelope's header has exactly one wrap, with `kid` `reply` (hex `7265706c79`), a `suite` the descriptor lists, and no `receipt`, `gate` or `sealed` field; its chunks follow the layout of H6 step 9. Otherwise 422 `recipient`, `suite` or `layout`, or 400 `malformed` for a field that must be absent.
6. **Envelope size.** The envelope is at most `C` bytes, or 413 `too-large`. A reply is compact only in 0.4.
7. **Signature.** `owner-sig` has exactly the descriptor's owner algorithms and each verifies over `reply-to-sign` built from `{receipt-id}` and SHA-256 of the envelope's bytes (S19), or 400 `malformed`. The drop checks it so a bug in the owner's client is caught at once; the sender checks it again.
8. **Room.** 503 `full`, as H6 step 10.
9. **Store.** One reply per receipt (decision 74): if none is filed, the drop files this one, create if absent, with the receipt's expiry; if the same bytes are filed, nothing changes; if other bytes are, 409 `conflict`.

On success, 204 No Content. Sent again, the same reply gets the same answer.

**What the drop learns.** That the owner answered a receipt, the reply's size, and (from the request) roughly when, which it does not store. The reply is sealed to a key only the phrase gives, so the drop cannot read it, and it learns nothing that ties the receipt to the sender beyond the receipt id it already filed. The sender's later `GET` is the only link between the reply and whoever asks for it (H32).

## Storage and logs for receipts (H34)

Built in 0.4. Receipts and replies use the five store operations of H13 with create-if-absent entries only, so no entry is ever rewritten (decision 76). One layout (informative), next to those of H13 and H29:

| Key | Value | Expiry |
|---|---|---|
| `t/` and the receipt id | empty | the message's expiry |
| `a/` and the receipt id | empty: the owner acknowledged | the same |
| `p/` and the receipt id | the `reply` body as received | the same |

- **Commit** writes `t/` before the index entry that makes the message visible, so a listed message always has its receipt.
- **Ack** (H10), for each message with a 32-byte receipt id, reads the receipt id from the stored header and writes `a/` before it deletes the index entry, so an ack never loses its status.
- A receipt's status is `acknowledged` when `a/` exists, else `held`; its reply is `p/`.

**What a drop stores, and the change to H14.** H14 says a drop keeps no record of a message after its ack. A receipt is that record, kept on purpose and as little of it as works: for a message with a receipt, a drop that offers receipts keeps, after the ack and until the message's expiry, the receipt id, the fact of the ack, and the reply. It MUST NOT keep with them the envelope id, the commit hour, the header or anything else of the message, so once the message is deleted the store ties a receipt id to no message: someone who seizes it learns that some message with that receipt id was acknowledged, and can link it to a message only with that message's header in hand. A drop MUST NOT log a receipt token or a receipt id (both are in request paths, H14).

## Receipts and replies in clients (H35)

Built in 0.4.

**Sender** (decision 77).

- A sender's client draws a receipt phrase and sets the header's `receipt` and the manifest's `reply` (S17, S18) by default for the `tip` and `contact` profiles, and MUST NOT set them for a profile without replies (S18). The CLI's `--no-receipt` turns them off. A message sealed for a QR code or a folder, which reaches no drop, departs from this default ([spec/carriers/qr.md, Q8](qr.md#receipts-and-replies-q8); [spec/carriers/folder.md, F8](folder.md#receipts-and-replies-f8)).
- It shows the phrase to the person once, after the drop's 2xx answer, with the drop address the sender will need to ask (a name address, key address or URL), and an instruction to write both down, and it never stores the phrase: it MUST NOT write the phrase to disk, browser storage or a log. The reference CLI writes it to standard error, not standard output, because standard output carries what scripts capture (the envelope id, or the envelope itself from `seal --out -`); `nightside seal`, which writes a file for the no-script paths (H17), prints it when it writes the file, since the receipt id is already in the header.
- To check, the client takes the phrase and the address, resolves and verifies the descriptor (spec/discovery.md; H5), derives the token, and sends `GET {addr}/receipts/{token}` through the address O4 picks. If there is a reply, it verifies the signature (S19) against the verified descriptor's owner keys, then opens the reply with the reply key (S18), and shows it. A reply that does not verify is discarded unopened.
- A sender with scripts off writes the phrase down from the CLI and checks with the CLI's `receipt` command; the no-script page (H20) SHOULD say so.

**Browser form.** With scripts on, the form draws the phrase in the browser, shows it once on success with the instruction to write it down, and keeps nothing (H16). The same package offers a second element that takes a phrase and checks a receipt as above.

**Owner.** The owner's client reads the receipt id from the message's header and the reply key from its manifest, seals a reply to it (S18: one wrap, kid `reply`, the message's profile, type `reply/v1`), signs it (S19), and posts it (H33) before the message expires. It MAY reply after acknowledging the message.

**Interoperability with 0.3.** A 0.3 drop stores the `receipt` field and ignores it (H6), and answers H32 and H33 with 404, which a 0.4 sender reports as "no receipt at this drop: it may not keep receipts, or the receipt expired". A 0.3 sender sets no receipt, and a 0.4 drop files none. A 0.3 owner's client ignores the manifest's `reply`.

## Several drops (H36)

Built in 0.6. One sealed message is held by several independent drops, so it survives the loss of all but one. The sender posts the same envelope to every drop address the descriptor lists, and the owner collects from every drop it can reach and keeps one copy per envelope id. Drops do not talk to each other. Each drop stays one drop, exactly as H1 to H35 describe it. Nothing on the wire changes: no new field in the descriptor, the header or any request, no new endpoint, no new error code and no new carrier kind (decision 79).

**Drop addresses.** The drop addresses of a descriptor are every well-formed entry (H2) of the `addrs` of every `http` (kind 1) and `onion` (kind 2) carrier, in descriptor order. Each is one place to send to and to collect from. A descriptor with one such address is the one drop case of every earlier version, and every rule below reduces to the earlier rules for it.

**Addresses, not drops.** The descriptor does not say which addresses belong to one drop. A drop with a clearnet and an onion address appears twice, and a client that sends to both sends one drop the same envelope twice, which that drop answers as a first commit and stores once (H6, "Duplicates and why they are not an oracle"). That is not an error. A client counts and reports addresses; it MUST NOT claim that a count of addresses is a count of independent drops (decision 79).

**The drops.** Each drop is configured with the owner's signed descriptor as H5 says, and the owner SHOULD give every drop the same descriptor bytes, so that every drop takes the same suites, recipients, profiles and limits. A drop needs nothing new: it never contacts, lists or copies to another drop (H14, "A drop MUST NOT send any request to a third party"), and nothing in its answers depends on other drops. An owner SHOULD give every `http` and `onion` carrier entry of such a descriptor the same `max`, or none: a drop that cannot tell the entry a request came through uses the smallest (H6 step 3), and a sender that expected a larger cap then gets 413 from that drop (decision 84).

**Out of scope.** Drops copying messages to each other, erasure coding, witness logs, a Nostr bridge, a browser owner, and any relay network run by the project are not part of 0.6 (decision 92). The project publishes the rules here and a reference example (H43); it does not deploy or operate drops for anyone.

## Which addresses (H37)

A client (a sender, an owner, or a sender checking a receipt) uses every drop address its route allows, where 0.5 used the first one. The route rules of [spec/carriers/onion.md, O4](onion.md#choosing-an-address-o4) are unchanged; only "the first address" becomes "every address" (decision 80):

| Route (O4) | Addresses used |
|---|---|
| 1. Onion asked for (an onion `to`, or the CLI's `--via onion`) | Every onion address, through Tor. Never an `http` address. None listed, or no Tor proxy: the operation fails (O2) |
| 2. A Tor proxy and nothing asked | Every onion address and every `http` address, all through Tor |
| 3. No Tor proxy and nothing asked | Every `http` address. Onion addresses are skipped with a note; a descriptor with only onion addresses fails (O2) |
| 4. `http` asked for (the CLI's `--via http`) | Every `http` address, through Tor when a proxy is configured |

- Once a Tor proxy is configured, no request of the operation goes around it (O4). One operation keeps one SOCKS username and password for all its connections, as O3 says (decision 81).
- A client MAY let the person narrow the set to one or a few of these addresses, as a local setting. It MUST NOT add an address outside the set.
- **The browser form** (H16) uses every onion address when `to` is an onion address, and every `http` address otherwise.
- **A library that sends through a fetch its caller supplies** cannot see whether that fetch goes through Tor, so it follows the browser rule above, and its caller may name the addresses to use, onion ones included when its fetch reaches them.
- **The descriptor** is still fetched from the one origin the address the person gave leads to (spec/discovery.md, D1 to D3), before any address is used. Every drop serves the same descriptor, so a drop URL of any of the owner's drops works as that address. If that one origin is unreachable, nothing is sent: several drops make a message survive the loss of drops after it is sent, not the loss of the place its descriptor is fetched from. A person who knows another drop URL of the same owner, or holds a descriptor file ([spec/carriers/file.md, E6](file.md#the-descriptor-file-e6)), uses that (decision 91).

## Sending to several drops (H38)

**Seal once.** The sender seals the message once, and sends that one envelope, with its one envelope id, to every address of H37. It MUST NOT seal the message again for another address: a second sealing gives a new header and so a new id, and the owner would see two messages (decision 82).

**Per address.** For each address, with `C` and `M` the compact cap and the message cap of that address (H6 step 3, H23), all read from the verified descriptor before any request:

- an envelope of at most `C` bytes is sent with `POST {addr}/messages` (H6);
- a larger one of at most `M` bytes is sent as an upload (H24 to H26);
- a larger one still is not sent to that address, which counts as failed, "too large for this address".

Each address has one outcome: committed (any 2xx, H6), refused (4xx, with the H4 code; an upload path answered 404 means the drop offers no uploads, H23), or failed (no answer, a timeout, a 5xx, 429 or 503 after the retries the client allows). A refusal or a failure at one address MUST NOT stop the client from trying the others, and different answers from different addresses (one 413 `too-large`, another 2xx) are each that address's own outcome (decision 84).

**Order and time.** Whether the addresses are tried one after another or at once is the implementation's choice. A slow or dead address MUST NOT keep the client from trying the others for longer than that address's own timeout (O5 for an address reached through Tor) (decision 85).

**Large messages.** Each address gets its own complete upload of the same header, the same part 0 and the same chunks. The sender pays the upload once per address: three addresses cost three times the bytes and three times the time on a shared link. Each upload resumes on its own (H27). Chunk sealing takes no randomness (S5), so a client reads or seals the same chunks again for each address; the reference CLI reads them from its sealed `.nightside` file.

**When a send succeeds** (decision 83). A send succeeds when at least `min` addresses committed the envelope. `min` is a local setting of the sender's client, 1 by default (the CLI's `--min-drops N` and an option of the same meaning in the libraries); it is never sent on the wire. The client reports how many addresses committed out of how many were tried, and for each address that did not commit, the address and the reason. When fewer than `min` committed, the send fails, and the client says which addresses did commit: those copies stay on their drops until the owner acknowledges them or they expire, because no call withdraws a committed message. A `min` larger than the number of addresses is not refused before sending: the client sends to every address as usual, and the send then fails for want of `min`.

**The receipt phrase** (H35) is shown once per send. For a send with compact posts only, it is shown after the last address has its outcome, when at least one address committed, even when the send fails for want of `min`: a message that reached one drop can reach the owner, and its sender needs the phrase to ask (decision 86). A client MAY show it before any upload begins instead, since an interrupted upload that is resumed later could otherwise never show it; the reference CLI does so when any address takes an upload.

**Sending again.** A sender MAY later send the same envelope to the addresses that failed, for as long as it holds the sealed message. Sending it again to an address that already committed it does nothing there (H6, "Duplicates and why they are not an oracle").

**No-script paths.** A person without scripts posts to one drop's page (H17 to H20). Posting the same block or file on the page of another drop of the same owner is sending the same envelope to a second address. Nothing on those paths changes.

## Collecting from several drops (H39)

**List every address.** The owner's client lists the inbox (H8) at every address of H37. An address that does not answer, or answers with an error, is reported and skipped for this run; the client collects from the others (decision 87).

**One copy per envelope id.** The client keeps one entry per envelope id across every listing, with the addresses that listed it. For each id it does not already hold (see "Ids taken" below), it fetches the message from one of those addresses (H9, or H28 for a message larger than `C`), checks that SHA-256 of the header bytes is the listed id before anything else (H9), and opens it (S8).

**A copy that fails.** Two envelopes with the same header and different chunks share an id (H6, "Duplicates and why they are not an oracle"; spec/schema.md, "Envelope id"), so the id check cannot catch a copy whose chunks were changed. A copy whose id check fails, or that does not open, is discarded, and the client fetches the same id from another address that listed it. The message counts as failed only when every copy the client could reach failed. Honest drops serve the bytes they committed (H6), so this happens only when a drop, or a party that saw the header before a drop committed it, changed the chunks.

Two things are not a failed copy. A transport or status error on a fetch (no answer, a timeout, a 404, a 429 or a 5xx) says nothing about the bytes: it is reported, the client tries another address, and nothing is acknowledged for it at that address. A copy that does not open only because none of the keys the owner's client was given matches a recipient entry of its header (the id check already ties that header to the copy) is the caller's own mistake: it is reported, its id is not recorded, and the client SHOULD NOT acknowledge it anywhere.

**Ids taken** (decision 88). The owner's client MUST keep a local record of the envelope id of every message it has stored after it opened. An id whose every reachable copy failed is not recorded as taken: a failed copy says nothing about the copies on other drops. A listed id that is in the record is not fetched, opened or shown again; it is acknowledged at that address (H40). A listed id that is not in the record is fetched and tried at every address whose copy has not already failed (see "Failed copies" below). This is the replay rule of spec/sealing.md, S9, applied across drops: a copy that turns up on a drop the owner could not reach on an earlier run, or a copy committed again after an ack deleted the first one (H6), is recognised and not delivered twice.

- The record MUST keep an id at least until `hour + 3,600 + ttl + 90,000`, where `hour` is the latest commit hour (the inbox `time`, H8) any address listed for that id, and `ttl` is the ttl of the message's profile (H11). `hour + 3,600 + ttl` is when the copies the owner saw expire; the 90,000 seconds cover a copy committed on another drop as late as an upload of the same send can commit (H27). The client MAY forget the id after that.
- A copy that appears after its id was forgotten (a replay by anyone who holds the envelope, or a sender sending the same envelope again much later) is delivered as a new message, as spec/sealing.md, S9 already allows. It opens to the same content.
- The record holds envelope ids only: no address, no time beyond what its lifetime needs, no content. It lives where the owner's messages live: the reference CLI uses the message directories it already writes, `DIR/<id>`, which last as long as the owner keeps them (from 0.8, a `DIR/<id>` that holds files is always a whole message, because every writer of the folder renames a finished working directory to it, [spec/plugins.md, P10](../plugins.md#the-messages-folder-p10), "Two writers on one folder"); the JavaScript library gives each id, with the latest commit hour listed for it, to a record its caller keeps.

**Failed copies.** The client MAY keep a local note of each pair of an envelope id and an address whose copy of it failed (the id check or the opening), so that it does not fetch that same copy again on every run; this matters on a profile that archives, where an ack deletes nothing. The note holds the id and the address only, and follows the lifetime bound of the record above. It MUST NOT stop the client from fetching and trying the copy of any other address, and it is dropped for an id once that id is in the record.

**Archive.** A profile that archives (H11, decision 16) works on each drop as before: an ack changes nothing there, the message stays listed until it expires, and the record keeps it from being delivered again on every run.

## Acknowledging on several drops (H40)

- Once a message has opened and is stored locally, the owner's client acknowledges its id at every address that listed it in this run: the address it fetched from, every address it did not fetch from, and every address whose copy failed when another copy opened (decision 89).
- While no copy of an id has opened, the client acknowledges, when it acknowledges messages that failed to open (H10, optional, and off by default in both reference clients), only at the addresses whose own copy it fetched and saw fail. It MUST NOT acknowledge that id at an address whose copy it has not fetched and checked. A failed copy from one address therefore never causes the copy of another address to be acknowledged unread. On a later run, an address that lists the id and whose copy has not failed before is fetched and tried (H39).
- An ack that does not succeed at one address (no answer, a 5xx) is not retried in a loop. For a stored message the id is in the record (H39), so the next run that reaches that address finds the copy listed and acknowledges it then.
- A drop the owner never reaches again keeps its copy until the copy expires (H11), and then removes it (H13). No other drop can delete it for the owner, because drops do not talk to each other. An owner who wants copies gone sooner reaches that drop again, or uses a shorter `ttl`.
- The order of acks across addresses carries no meaning, and no address learns whether the owner acknowledged the message anywhere else.

## Receipts and replies with several drops (H41)

Receipts and replies stay per drop (H32 to H35), with no new mechanism (decision 90):

- **Filing.** Every drop that commits a message with a receipt files it (H32). Each drop marks its own receipt acknowledged when the owner acknowledges the message there (H34). A drop that does not offer receipts, or never got the message, answers 404 for it.
- **Asking.** The sender keeps nothing after sending (H35), so it does not know which addresses committed. A sender's client that checks a receipt sends `GET {addr}/receipts/{token}` to every address of H37, in place of the one address of H35. It reads the answers together: a reply that verifies (S19) from any address is the reply, and a reply that does not verify is discarded without stopping the client from reading the other answers; the status is `acknowledged` if any address says so, else `held` if any address says so; only when every address answers 404 or fails does it report no receipt. A 404 from some addresses is expected and not reported as an error.
- **Replying.** The owner seals and signs one reply (S18, S19) and posts the same reply bytes to every address of H37 (H33). It MUST NOT seal a second, different reply for another address: one reply per receipt (decision 74) holds across drops, so every drop that has a reply has the same one. An address that answers 404 has no receipt for it, which is not a failure of the reply; the reply is posted when at least one address stores it (204). A 409 `conflict` at an address means another reply is already filed there, and is reported.

## Changing the set of drops (H42)

Adding or removing a drop is an ordinary descriptor change: the owner signs a descriptor with the new addresses and gives it to every drop (H5). Nothing else is announced, and no drop tells another (decision 93).

- **A sender with an older descriptor** (one cached for up to 300 seconds, decision 28, or a descriptor file) sends to the addresses that descriptor lists. A drop the owner removed and stopped is a failed address (H38); a removed drop still running takes the copy, which the owner reads only if it still collects from it. A drop the owner added gets nothing from that sender.
- **While drops hold different descriptors**, a drop may refuse with 422 (`suite`, `profile` or `recipient`) a message sealed against the other descriptor. That is a refusal at that address (H38), not a failure of the send.
- **The owner** SHOULD keep collecting from a drop it removed until the longest `ttl` of its profiles has passed since the drop stopped taking messages, so that no copy committed there before the change waits unread.

## Several drops: reference example and checks (H43)

Informative. What the build phase of 0.6 delivers: the example is [examples/several-drops/](../../examples/several-drops/README.md), and the checks are check 16 of the conformance suite.

**Reference example.** A directory `examples/several-drops/` holding a compose file and a walkthrough:

- The compose file runs three drops from the project's drop image (`ghcr.io/starside-io/nightside-drop`, [deploy/docker](../../deploy/docker/README.md)), each with its own store volume and its own loopback port, and nothing else. It is an example of a very simple deployment, not a network the project runs.
- The walkthrough makes an owner key, signs one descriptor with one `http` carrier listing the three loopback addresses, and gives the same descriptor to all three drops. On loopback without TLS the CLI is run with `--insecure-plain-http-loopback`, which is for tests only.
- Then: send one message and see "3 of 3 addresses committed"; stop two drops; run `nightside inbox` and read the message from the one left; start the two again and run `inbox` once more, which recognises the copies by id, does not deliver them again, and acknowledges them; stop two drops before a send and see the send succeed with 1 of 3, and fail with `--min-drops 2` while saying which address holds the copy.

**Conformance checks** the suite needs for 0.6 ([conformance/](../../conformance/)), for each client binding against three drops of each drop binding, over loopback:

1. Sending: one envelope id at every address; the report counts committed addresses and names every address that did not commit, with its reason.
2. A dead address (nothing listening) and a slow address (accepts and never answers) do not stop the other addresses from committing, and the send still succeeds with 1 of 3.
3. `min`: a send with fewer committed addresses than `min` fails and names the addresses that committed; the phrase is shown when at least one committed.
4. Different answers: one drop with a smaller `max` answers 413 while the others commit; the send succeeds and reports the 413 at that address; an address whose caps the message exceeds is not sent to at all.
5. Uploads: a message over `C` is uploaded to each address, and an interrupted upload to one address resumes without resending to the others.
6. Two addresses of one drop: the drop stores one copy and the client reports two committed addresses.
7. Collecting: with copies on three drops, the owner stores one message and acknowledges it at all three; with two drops stopped, it reads from the third; once they are started again, their copies are not delivered again and are acknowledged.
8. A copy with the same header and changed chunks on one drop: the owner fetches another drop's copy, stores the message, and acknowledges every copy.
9. The same, with only the drop holding the changed chunks reachable in a first run: the message fails, nothing is delivered, and no other drop is acknowledged. In a second run an honest drop is reachable: the message is delivered once, then acknowledged at every drop that lists it.
10. Receipts: the status reads `held` until the owner acknowledges at any drop, then `acknowledged`; one reply posted to all three is read back byte for byte from any one of them; a drop without receipts answers 404 and the check still finds the reply.
11. Route rules (H37): with only onion addresses and no proxy the send fails before any request; with `--via onion` no `http` address is contacted.

## Decisions

The owner answers by number.

The owner accepted decisions 1 to 34 as proposed for wire version 1. Decisions 35 to 50 are the defaults taken for 0.2, decisions 51 to 67 the defaults taken for 0.3, decisions 68 to 77 the defaults taken for 0.4, and decisions 79 to 93 the defaults taken for 0.6, under the owner's standing instruction; each can be overturned by number.

| # | Decision | Draft proposes | Alternatives | Why |
|---|---|---|---|---|
| 1 | Carrier address | Each `http` and `onion` `addrs` entry is the API base; endpoints are the address plus a fixed path; no trailing `/`, query or fragment | Address is the origin only and clients add `/v1` | Matches the schema example `https://drop.example.com/v1` and the DNS `d=` value; a host can mount the API under any path |
| 2 | `/v1` in the path | A naming convention; the version comes from the descriptor and the header | Clients require the path to end in `/v1`; a version header | One source of truth for the version, which is already signed |
| 3 | Owners per origin | One descriptor and one owner per origin in 0.1 | A per-address descriptor at `{addr}/descriptor`; `/.well-known/nightside/{name}` | Smallest thing that works; a later per-address location adds an endpoint without changing these |
| 4 | Encoding | CBOR bodies for objects; status, method and a few header fields are plain HTTP | Every response wrapped in a CBOR status object; JSON problem details (RFC 9457) | Fewest moving parts; no JSON in a CBOR protocol |
| 5 | Media type | `application/cbor` (registered, RFC 8949) for every body | Unregistered types such as `application/nightside-envelope` or `application/nightside+cbor` | Nothing to register; the endpoint already says which object it is |
| 6 | Owner request authentication | Option A of H7: both owner signatures over a CBOR request description on every owner call, about 4.8 KB per request | B (RFC 9421 with two signatures), C (session token), D (Ed25519 only), E (certified device key), F (dual signature on ack only) | Keeps "both must verify" everywhere, no token on the host, reuses the descriptor's signing code |
| 7 | Freshness | `time` within 300 seconds plus a replay cache of request hashes, and a 16-byte nonce | Server nonce; monotonic counter; time window alone; 60 seconds as NIP-98 suggests | One round trip, no counter shared across owner devices; 300 seconds tolerates laptop clock drift |
| 8 | What a request signs | `addr`, method, target (path and query), body hash, time, nonce, behind `"nightside request"` | The full URL as sent; RFC 9421 components; leave out the method | Binds the drop (as Matrix `destination`), the call and the body without URL normalization |
| 9 | `POST {addr}/messages` response | 204 with no body; senders accept any 2xx and ignore a body | Return the envelope id; 201 with a `Location` | The sender already has the id; 0.4 can add a receipt body without breaking 0.1 senders |
| 10 | Duplicates | Same answer as a new commit; first copy kept; expiry not extended; no record of acked ids | 409 Conflict; tombstones of acked ids until expiry | No delivery oracle for whoever holds the header; tombstones would keep ids of read messages on the host |
| 11 | Fetch in 0.1 | Whole envelope at `GET {addr}/messages/{id}` | Part and chunk fetch now, as spec/nightside.md lists | A compact envelope is small and needed whole; the part path fits under the same prefix at 0.3 |
| 12 | Id and cursor text form | Lowercase base32 without padding, as the fingerprint | Lowercase hex (64 characters); base64url (43) | One text form for 32-byte hashes across the project |
| 13 | Inbox entry fields | `id`, `size`, `time` | Id only; add the profile | Enough to sort, show and plan fetches; the profile is in the header the owner fetches anyway |
| 14 | Coarse time and listing order | Commit time rounded down to 3,600 seconds; order by hour; opaque cursor; repeats allowed, skips forbidden; at most 256 per page; `more` flag | A precise sequence number; 86,400-second buckets; no cursor, list everything | Hours keep the 24-hour `secret` ttl meaningful later and hide the minute; the cursor rule fits key-value stores with no counter |
| 15 | Ack shape | One call with up to 256 ids; unknown ids ignored; 204 | `DELETE {addr}/messages/{id}`, one id per call | One signed request for a whole page; 4.8 KB per call makes batching worth it |
| 16 | Archive on a 0.1 drop | Ack of an archiving profile changes nothing; the message stays listed until it expires | Hide acknowledged messages from listings; refuse descriptors that archive | Smallest behavior that keeps archive.md item 6; no extra per-message state |
| 17 | Expiry | ttl from the descriptor, else the profile table; expires at `hour + 3,600 + ttl`; enforced by the drop; an unacked message is deleted silently | Expiry from the precise commit time; tell the owner | Never shorter than ttl, and computed from the hour so it reveals nothing finer |
| 18 | Profiles a 0.1 drop takes | `tip`, `contact`, `file`; refuse `secret`, `report`, `hook`, `agent`, and refuse to start when they are offered | Take every offered profile and ignore their sender rules | A drop must not accept messages whose sender rule it cannot check |
| 19 | Sender gate in 0.1 | Option 1 of H12: no gate; `gate` ignored; size cap, rate limit, quota and expiry only; a later gate fixes difficulty per profile so no descriptor field is needed | Option 2 (gate spec first), 3 (no `contact` in 0.1), 4 (invite only) | Simplest path to the 0.1 milestone; `tip` is equally open by the profile table already |
| 20 | Carrier checks | Decode, suite, profile, sealing marker, kids with a key for the suite, `enc` and `key` lengths, chunk layout from `sizes` | Decode only | Every check uses public data and turns away junk before it is stored |
| 21 | `sealed` marker on `POST {addr}/messages` | Refused | Stored as sent | Only a drop's own edge sealing sets it; privacy profiles refuse edge sealed messages (THREAT_MODEL.md) |
| 22 | Error model | Status code plus `{1: code}` with 13 codes; every owner authentication failure is the same 401; owner endpoints check authentication first | Status code only; RFC 9457 JSON | One byte tells a sender which public rule it broke; nobody learns whether an id exists without the owner keys |
| 23 | Size cap on a message | The smaller of `limits.compact` and the carrier's `max`; 413 before reading the body | `limits.compact` only | `max` is "largest message this carrier takes", and for compact mode the message is the body |
| 24 | Storage contract | Five operations; `put` creates if absent; absolute coarse expiry; ascending bytewise `list`; bytes gone within 86,400 seconds of expiry; no multi-key transactions | Require transactions; precise expiry | Fits SQLite and a folder, KV and blob stores alike; object store lifecycle rules run about daily |
| 25 | Store and log rules | As H14: hour-rounded times only, no addresses or headers or ids in logs, addresses in memory for at most 600 seconds for rate limiting | No rate limiting state at all; hashed addresses in logs | Testable form of "no IP logs" and "coarse timestamps"; a hash of an address is still an address |
| 26 | TLS | `https` only for `http` carriers, TLS 1.2 or later, 1.3 preferred; plain `http` only for `.onion` hosts | Require TLS 1.3; require `https` on onion too | BCP 195; an onion service already encrypts and authenticates |
| 27 | CORS | `*` on every endpoint, no credentials, preflight cached 7,200 seconds | An origin allow list in the drop's configuration | Any form anywhere may post; signatures, not cookies, protect the owner calls |
| 28 | Descriptor caching | `public, max-age=300`; everything else `no-store` | Longer, for fewer fetches; `no-cache` with `ETag` | A rotated or revoked key reaches senders within 5 minutes; the descriptor has no expiry of its own (schema decision 19) |
| 29 | Registrations | Register nothing before 1.0, and nothing is registered at 1.0.0: the well-known name `nightside` (not in the IANA registry today) and the `Nightside` authentication scheme stay unregistered; registration is after 1.0 | Request a provisional well-known registration now (RFC 8615, Specification Required) | The specification is still a draft; a registration should point at a stable document |
| 30 | `Authorization` size cap | 7,168 characters, under nginx's default 8 KiB per header field | No cap; 16,384 | Two signatures fit with room for the longest target, and default proxies pass it |
| 31 | Bytes the form hash covers | The one published form script file, as its SRI digest; the script checks the WebAssembly module's SHA-256 before instantiating it | A hash over a bundle of several files; a hash of the module alone | One file, one digest, usable as an SRI attribute as is; the module check inside the script extends it to the module |
| 32 | `to` in 0.1 | A drop URL; descriptor from `/.well-known/nightside` on its origin; optional `fingerprint` attribute, checked when present | A key address such as `tips@example.com` | Uses only H2 and H5; key addresses need discovery, which is 0.4 |
| 33 | Form with scripts off | Fallback content: a note to seal with the `nightside` CLI | A no-script paste page now | `/v1/paste` and the armor block are 0.2 |
| 34 | Who serves the form in 0.1 | The embedding website, from the npm package | The drop serves the form bundle | No new drop endpoint in 0.1 |
| 35 | No-script paths as a unit | `GET {addr}/paste`, `POST {addr}/paste` and `POST {addr}/file` are offered together or not at all, on every address; optional for a drop; no descriptor field, a `GET {addr}/paste` tells | Each endpoint optional on its own; a descriptor flag | The page links both posts; no new field (schema decision 35 would make it a new wire version) |
| 36 | Request encoding | `multipart/form-data` only, for both endpoints | Also `application/x-www-form-urlencoded` on `/paste`; `text/plain` | The only HTML encoding that carries a file, so one parser; no percent-encoding of the block; works in every browser without scripts |
| 37 | Fields | Exactly one part, `armor` on `/paste` and `file` on `/file`; part `Content-Type` and `filename` ignored, the file name never stored or logged | Ignore extra parts; accept either name on either path | Nothing else to parse or keep; the file name can identify the sender |
| 38 | Armored file on `/file` | Accepted, told from binary by its first byte (spec/armor.md, A5 and decision 9) | Binary only | A sender who saved the block as a file (on Tails, say) can upload it; costs one byte test |
| 39 | Body cap | `A(C) + 4,096` bytes, `A` from spec/armor.md, A4; 365,572 for a 262,144-byte compact cap | `C` alone; a fixed cap | Fits the largest armored envelope with CR LF and the multipart framing, and follows the drop's own compact cap |
| 40 | Checks on the no-script paths | Rate, media type, body size, form, unwrap, then H6 steps 3 to 11 unchanged; unwrap failures are `malformed` or `too-large` | New error codes such as `armor` | Same answer and same stored message as `POST {addr}/messages`; no change to the `error-code` list |
| 41 | Answer to a form post | An HTML page; 200 on success, H4 statuses on failure; no redirect | 204; 303 to a success page; CBOR as everywhere else | A person reads it in a browser; 204 shows nothing; a redirect adds a request and a history entry |
| 42 | What the success page reveals | Fixed bytes for every commit, a repeat included; no envelope id, no time, no receipt | Show the envelope id | Keeps H6's duplicate rule; receipts are 0.4 and an id written down is only a trace |
| 43 | Page header fields | CSP `default-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'`, `Referrer-Policy: no-referrer`, `X-Frame-Options: DENY`, `Cross-Origin-Opener-Policy: same-origin`, `Cache-Control: no-store`, `nosniff` | SecureDrop's set (`Referrer-Policy: same-origin`, CORP, own scripts and styles); OnionShare's (`default-src 'self'`) | The page loads nothing, so the strictest policy costs nothing; no-store keeps nothing on the sender's device |
| 44 | Page path and shape | `GET {addr}/paste`; same bytes for every request; path-absolute form actions; no style, no image, nothing loaded | `GET {addr}/send`; `GET {addr}`; one inline style pinned by hash | One path name for the page and the paste it posts; a fixed page is testable and cannot tag a visitor; plain HTML works at Tor Browser's Safest level |
| 45 | Descriptor download | A same-origin link to `/.well-known/nightside` with a `download` attribute; H5 unchanged | A second path with `Content-Disposition: attachment` | No new endpoint and no change to H5 |
| 46 | Form bundle on the drop | Optional, off by default; `GET {addr}/nightside-form.js` and `GET {addr}/nightside-form.wasm` | Paths under `{addr}/form/`; content-addressed paths | The package's own file names, and the script finds its module next to itself; `{addr}/form` stays free for the deferred service sealed form |
| 47 | Bundle caching | `public, max-age=300`, as the descriptor | `no-cache` with `ETag`; long-lived `immutable` | Script and descriptor `form` roll out together within five minutes |
| 48 | Bundle pin | Served only when the descriptor's `form` equals SHA-256 of the script; otherwise the drop refuses to start with it on | Serve whatever is configured | A drop never serves a script its own descriptor does not pin |
| 49 | Scripts off, from 0.2 | Where the drop offers the no-script page, the fallback links to `{addr}/paste`; decision 33 otherwise | Always the CLI note | The page is the path that works in Tor Browser at its Safest level |
| 50 | Service sealed form (`POST {addr}/form`) | Stays deferred, with no target version | Specify it for 0.2 with the onion carrier, as the Deferred table had it | It sends plaintext to a server; no client can check that the server is the owner's own machine; the CLI and the no-script page already serve senders without scripts |
| 51 | Compact or multi-part | Compact up to `C` (SHOULD), upload above it (MUST), upload allowed below it; message cap `M` = smaller of `limits.message` and the carrier's `max`; a drop MAY offer no uploads (404) and then SHOULD set `limits.message` to `limits.compact` | A descriptor flag for uploads; uploads only above `C` | No new field; a small message may still want resume; `max` means the same as in decision 23 |
| 52 | Upload name | The envelope id, in the path | A random capability the drop issues at open (the IETF draft's "hard to guess" URI, Google's session URI) | A capability would sit in the same path as the id and so be exposed to the same parties; opening needs the header anyway; a restarted sender resumes with nothing extra kept; no token on the host |
| 53 | Open | `POST {addr}/uploads` with the header as body; checks rate, media type, size, strict decode, H6 steps 5 to 8, message size, room, in that order; 200 with the upload's state | 201 with `Location`; send the declared length as in tus | A refused message costs one small request; the same checks as H6 in the same order; the state answers a resume in the same call |
| 54 | Chunk body | The bare chunk, `application/octet-stream`, in `PUT` and in the chunk fetch | A CBOR byte string as everywhere else | The chunk has no CBOR form (schema decision 31); streams with no parsing; a registered media type |
| 55 | Rewriting a chunk | Never: identical bytes 204, other bytes 409 `conflict` | Last write wins, as S3 | A different chunk at the same place is a bug or tampering, and the drop cannot tell which is right; Google Cloud Storage does not overwrite persisted bytes either |
| 56 | Chunk order | Any order and in parallel; at most 4 in flight per upload recommended; 429 above what the drop takes | In order with an offset, as tus and the IETF draft | Every chunk is addressed and length-checked on its own; parallel sends speed up a slow link |
| 57 | Commit | `POST {addr}/uploads/{id}/commit`, body part 0 (`part-chunks`); checks part 0 layout, completeness, size, room; then H6 step 11 | Keep the overview's `/seal`; send part 0 as `PUT` chunks and a part-0 chunk count at commit | The drop seals nothing; part 0 has no length in the header, so it is best checked whole, and it is small |
| 58 | What a committed upload is | Byte for byte the compact envelope of the same message; inbox `size` is the compact envelope length either way | A separate size for uploads; a flag in the inbox entry | One inbox, one id, one set of bytes; the owner needs no new field |
| 59 | Upload lifetime | Expires at `open hour + 3,600 + 86,400`, not extended by activity; stays answerable after commit until then; deleted by ack; no cancel call | Extend on every chunk; a week, as Google; a `DELETE` as tus and the IETF draft | Bounds what an abandoned upload costs; a day covers a gigabyte over slow Tor; a cancel call would let anyone who saw the id cancel |
| 60 | Owner reads | `GET {addr}/messages/{id}/head` (the header and part 0) and `GET {addr}/messages/{id}/{part}/{n}` (one bare chunk, parts 1 to N); `Range` ignored | A separate header call and part 0 by chunk with a probe for its last chunk; byte ranges | The head is all the owner needs to open the manifest and plan the rest; part 0's chunk count is not in the header |
| 61 | Whole fetch of a large message | MUST for any message up to `C`; MAY, streamed, or 413 `too-large` above it | MUST always | A serverless drop cannot answer with gigabytes in one response |
| 62 | Store for uploads | The five operations of H13 unchanged; values of at least 1,048,592 bytes; chunks written once; index entry still the commit point; dead chunks removed within 86,400 seconds by a sweep; ack leaves chunks to the sweep | New operations (update expiry, multi-key commit); delete every chunk at ack | Fits folder, object and key-value stores and serverless request limits; an ack costs a few writes |
| 63 | No-script paths | Stay compact only | Accept an armored or binary multi-part message on `/file` | A browser without scripts cannot cut, resume or show progress; the CLI covers large messages |
| 64 | Browser form | MAY, and SHOULD above `C`, use uploads; slices of one chunk, a few chunks in memory, nothing in browser storage, resume only while the page is open | Compact only in the browser | Large tips from a browser, without breaking H16's nothing-kept rule |
| 65 | Room at open | Counts bytes actually stored; opening reserves nothing | Reserve the declared size at open | Otherwise anyone could hold a drop's room by sending headers alone |
| 66 | New error codes | `conflict` (14) and `incomplete` (15), both 409 | Reuse `layout` (422) | Both are fixable by the sender in different ways: give up on that message, or send the missing chunks |
| 67 | Upload state | `{have, expires}`: one bitmap per part, high bit first, and the expiry time | A list of missing chunk numbers; an offset per part | 128 bytes for a gigabyte; parallel sends leave holes an offset cannot describe |
| 68 | Receipts on a drop | Optional; filed at commit for a 32-byte `receipt` only, create if absent, first one kept; never a reason to refuse a message | Required on every 0.4 drop; refuse other lengths | A 0.3 message and a 0.3 drop keep working; no new reject |
| 69 | Asking for a receipt | `GET {addr}/receipts/{token}`, the token in the path; 404 for every miss | The receipt id in the path; a `POST` with the token in the body | Only the phrase gives the token, while the header gives everyone the id; a path keeps it a plain `GET` with no body |
| 70 | Receipt status | `held` or `acknowledged`, plus the reply if any | Add `fetched` and `expired` | Answers "did it arrive, did they read it" without telling anyone when the owner reads its inbox, and without records past expiry |
| 71 | Answer when sending | Unchanged: no receipt in any send response | A receipt status body on 2xx, as decision 9 left room for | The sender already holds its phrase; a body would break the duplicate rule and decision 42 |
| 72 | Receipt lifetime | Until the message's expiry, ack or not | Until the ack; a fixed time | The sender needs the status and the reply after the owner reads it |
| 73 | Reply path | `POST {addr}/replies/{receipt-id}` | `POST {addr}/messages/{id}/reply`, the overview's path | The owner may reply after an ack, when the drop no longer holds the message, and keeping its envelope id would break H14 |
| 74 | Replies per message | One, compact only, body up to `C + 8,192` bytes | Several; uploads for replies | Smallest thing that answers a message; a source can send again with a new receipt to continue |
| 75 | Reply signature on the drop | The drop verifies it before storing | Store it unchecked | Catches an owner client bug at once; costs one verification per reply |
| 76 | Receipt storage | Create-if-absent entries for the receipt, its ack and its reply, with the message's expiry; nothing that links them to the envelope id | A status field rewritten in place | Fits the five store operations, which have no update; a seized store ties no receipt to a message |
| 77 | Client defaults | A receipt and a reply key for `tip` and `contact` by default, `--no-receipt` to skip; the phrase shown once, never stored | Receipts only on request; save the phrase to a file | A source who did not ask for a receipt cannot get an answer; a stored phrase is a trace on the device |
| 78 | Modules the form loads on demand | With the bundle on, a drop MAY also serve `nightside-form-reply.wasm` and `nightside-form-discovery.wasm` at `{addr}/` and the same file name, each optional on its own, as `nightside-form.wasm` is served (decision 47); 404 when not given; not checked against the descriptor | Serve the script and its main module only; pin each module in the descriptor too | The script finds them next to itself and checks their SHA-256, which the descriptor's `form` already covers; without them a form loaded from a drop cannot open a reply or use a key or name address (built in 0.4) |
| 79 | Several drops on the wire | Nothing new: the drop addresses are every well-formed `addrs` entry of every `http` and `onion` carrier; clients count addresses, not drops | A descriptor field grouping addresses by drop; a `relay` carrier; a field listing the drops in the header | A descriptor already lists carriers with address lists; H6 already answers a repeat as a first commit, so two addresses of one drop cost one stored copy |
| 80 | Addresses used | Every address the O4 route allows, in place of the first; route rules unchanged; narrowing the set is a local setting | Onion addresses only when any exist; the first address with the others as fallback | Resilience needs every drop; through Tor a clearnet drop still sees no sender address; O4's promises (no clearnet when onion was asked, nothing around Tor) stay as they are |
| 81 | Tor circuits across addresses | One SOCKS username and password per operation, as O3 | A fresh pair per address | Fewer moving parts; colluding drops link the copies by envelope id anyway (THREAT_MODEL.md) |
| 82 | Sealing for several addresses | Seal once, send the same envelope everywhere | Seal per drop | One id is what lets the owner keep one copy; a second sealing is a second message |
| 83 | When a send succeeds | At least `min` addresses committed, `min` a local setting with default 1 (CLI `--min-drops N`); report committed out of tried and every failure with its reason | All must commit; a majority; a count in the descriptor | The message exists once one drop holds it; a stricter rule is the sender's own policy and needs nothing on the wire |
| 84 | Caps and refusals per address | `C` and `M` per address from the descriptor; over `M` an address is not tried; every refusal is that address's own failure; same `max` on every entry recommended | One cap for all addresses, the smallest | The descriptor already binds the caps per carrier entry; a drop's refusal says nothing about the others |
| 85 | Order and time | One after another or at once, the implementation's choice; a dead or slow address holds the others no longer than its own timeout | Always in parallel; always in descriptor order | Both work; the rule that matters is that one dead drop does not stop a send |
| 86 | Receipt phrase with several addresses | Shown once per send: with compact posts only, after the last outcome when at least one address committed, even if the send fails for want of `min`; a client MAY show it before uploads begin | Shown only when the send succeeds | A committed copy can reach the owner, and its sender then needs the phrase; an interrupted upload could otherwise never show it |
| 87 | Owner collect | List every address of H37, skip and report the unreachable ones, one copy per envelope id, fetch another address's copy when one fails | Stop at the first unreachable address; read the first address only | Reading from whichever drops answer is the point of several drops; the id check cannot catch changed chunks under a true header |
| 88 | Record of ids taken | Kept by the owner's client, ids of messages stored after they opened only, at least until `hour + 3,600 + ttl + 90,000` from the latest listed commit hour; may be forgotten after; an optional note of which address's copy failed, same bound, never a reason to skip another address | Forget at once; keep forever; record failed ids too | Recognises late copies and replays for as long as a copy of that send can exist; a bound keeps the record from growing without end; recording a failed id would let one bad copy hide the good ones |
| 89 | Ack with several drops | Once a copy has opened and is stored, ack every address that listed the id; while none has opened, ack a failed copy only where it was fetched and failed; a failed ack waits for the next run that reaches the address; unreached copies go at expiry | Ack only the address fetched from; ack every address after any failure; a tombstone sent to the other drops | Deletes every reachable copy of a message the owner has; one lying drop cannot get good copies deleted unread; needs no message between drops; expiry already bounds the rest |
| 90 | Receipts and replies with several drops | Per drop as H32 to H35; the sender asks every address and reads the answers together; the owner seals one reply and posts the same bytes everywhere | Ask only one address; a reply per drop | The sender keeps nothing, so it cannot know which drops hold its message; one reply keeps decision 74 true across drops |
| 91 | Descriptor fetch | Unchanged: from the one origin the address leads to; no fallback added to discovery | Several `d` and `o` values in the DNS record; try each drop URL in turn | No change to D1 to D3; any drop URL of the owner already works, and a descriptor file covers an unreachable origin |
| 92 | Out of scope for 0.6 | Drops copying to each other, erasure coding, witness logs, a Nostr bridge, a browser owner, a relay network run by the project | Specify drop to drop copying now | The simplest design first: the sender already reaches every drop |
| 93 | Changing the set of drops | An ordinary descriptor update given to every drop; the owner keeps collecting from a removed drop for the longest `ttl` | A message announcing drop changes; a descriptor serial | Nothing new to build; senders pick up a changed descriptor within 300 seconds (decision 28) |

## Deferred

Specified and built in 0.6, and so no longer deferred: sending one message to several drops and merging them on the owner side (H36 to H43).

Specified for 0.4, and so no longer deferred: receipts and replies (H32 to H35, with the reply path renamed `POST {addr}/replies/{receipt-id}`, decision 73), and discovery by key address and DNS record ([spec/discovery.md](../discovery.md)).

Specified for 0.3, and so no longer deferred: the multi-part upload API, `POST {addr}/uploads`, `PUT {addr}/uploads/{id}/{part}/{n}` and `POST {addr}/uploads/{id}/commit` (H23 to H27, the overview's `/seal` renamed `/commit`, decision 57), and part and chunk fetch with `GET {addr}/messages/{id}/head` and `GET {addr}/messages/{id}/{part}/{n}` (H28).

Specified for 0.2, and so no longer deferred: the no-JavaScript paths `POST {addr}/paste` and `POST {addr}/file` (H17 to H19), the no-script page (H20), a drop serving the form bundle itself (H21, in place of decision 34 for drops that turn it on), the armor text block, which has no header lines ([spec/armor.md](../armor.md)), and the client rules for onion addresses ([spec/carriers/onion.md](onion.md)).

| What | Needed by |
|---|---|
| `POST {addr}/form`, the service sealed form on the owner's own onion service (decision 50) | Not scheduled: it sends plaintext to a server, and needs a way for a sender to know the server is the owner's own machine |
| Tor embedded in a Nightside package (Arti or any other) | Not scheduled. Never in an existing package: if ever built, it is a separate transport package ([spec/carriers/onion.md, O1](onion.md#what-02-ships-o1)) |
| Tor's onion service proof of work | Not protocol: a setting of the operator's tor (`HiddenServicePoWDefensesEnabled`), which needs nothing from the drop ([spec/carriers/onion.md, O8](onion.md#running-a-drop-as-an-onion-service-o8)) |
| Splitting one message across several carriers (a manifest by one carrier, chunks by another) | Not in 0.3: every chunk of an upload goes to one drop |
| A receipt body on the `POST {addr}/messages` response, and a receipt on the success page of H19 | Not planned (decision 71) |
| Several replies to a message, replies to a reply, and replies larger than the compact cap | After 0.4 (decision 74) |
| DNS carrier | 0.5 |
| Drops copying messages to each other, erasure coding, witness logs, a Nostr bridge, and a relay network run by the project (decision 92) | Not planned. Several drops are specified and built in 0.6 (H36 to H43); no relay carrier is specified or planned, and relay retention promises are not planned |
| Proof of work algorithm, gate bytes and difficulty (decision 19), for messages from the browser, the CLI and a pasted block alike | A gate specification, before `contact` requires proof of work; not in 0.2 |
| Invite tokens, and so the `secret` profile on a drop, with read once on fetch | Before the `secret` profile ships |
| Signed app and agent keys (`report`, `agent`) and edge sealing (`hook`) on a drop | When those profiles ship; no roadmap step yet |
| Several owners under one origin (decision 3) | When a host needs it |
| A number for the random listing delay of H14 | Not in 0.1 |
| Registration of the well-known name, the authentication scheme and the underscored DNS name `_nightside` (decision 29; spec/discovery.md, D8) | After 1.0: nothing is registered at 1.0.0 |

## Changes this implies for spec/schema.md

Spec/schema.md is not edited by this document. No new field is needed in any object. The edits below are for a later change to it.

| Where in spec/schema.md | Change |
|---|---|
| Deferred, row "Owner request signatures for inbox, ack and reply calls" | Inbox, fetch and ack resolved by H7 of this document; reply stays with 0.4 and reuses H7 |
| Deferred, row "Proof of work algorithm and gate bytes, and the descriptor's `abuse` field (difficulty)" | Not in 0.1 (decision 19); needed by a gate specification before `contact` requires proof of work. If difficulty is fixed per profile by that specification, the `abuse` field is not needed at all |
| Descriptor, carrier `addrs` comment "URLs, or the zone for dns" | For kinds `http` and `onion`, each entry is an API base address as H2 of this document defines it (no trailing `/`, no query or fragment, `https` unless the host is `.onion`) |

## Sources

| What | Document | Section | Link |
|---|---|---|---|
| HTTP Message Signatures: components, parameters, multiple signatures, replay, content coverage | RFC 9421 | 2.2, 2.3, 3.1, 4.3, 5, 7.2.2, 7.2.8 | [rfc9421](https://www.rfc-editor.org/rfc/rfc9421.html) |
| HTTP signature algorithm registry, `ed25519` and `ml-dsa-87` | IANA HTTP Message Signature registry | HTTP Signature Algorithms | [iana](https://www.iana.org/assignments/http-message-signature/http-message-signature.xhtml) |
| ML-DSA for HTTP Message Signatures: pure ML-DSA, empty context, several signatures must not be satisfied by one | C2SP httpsig-pq v1.0.1 | whole | [c2sp.org/httpsig-pq](https://c2sp.org/httpsig-pq) |
| Content-Digest | RFC 9530 | 2, 5, 6 | [rfc9530](https://www.rfc-editor.org/rfc/rfc9530.html) |
| DPoP: proof claims, window, `jti` cache, server nonce | RFC 9449 | 4.2, 4.3, 8, 9, 11.1 | [rfc9449](https://www.rfc-editor.org/rfc/rfc9449.html) |
| Nostr HTTP Auth | NIP-98 | whole | [nips/98.md](https://github.com/nostr-protocol/nips/blob/master/98.md) |
| Matrix request authentication | Matrix Server-Server API | Authentication, Request Authentication | [spec.matrix.org](https://spec.matrix.org/latest/server-server-api/#request-authentication) |
| SecureDrop journalist API tokens | SecureDrop developer documentation | Journalist API, Authentication, Logout | [developers.securedrop.org](https://developers.securedrop.org/en/latest/journalist_api.html) |
| SecureDrop journalist interface behind an authenticated onion service | SecureDrop administrator documentation | Install SecureDrop, V3 onion services | [docs.securedrop.org](https://docs.securedrop.org/en/stable/admin/installation/install.html) |
| Signal sealed sender and delivery tokens | Signal blog, "Technology preview: Sealed sender for Signal" | whole | [signal.org](https://signal.org/blog/sealed-sender/) |
| Magic Wormhole mailbox server | Magic Wormhole documentation | Server protocol | [magic-wormhole.readthedocs.io](https://magic-wormhole.readthedocs.io/en/latest/server-protocol.html) |
| COSE `Sig_structure` and COSE_Sign1 | RFC 9052 | 4.2, 4.4 | [rfc9052](https://www.rfc-editor.org/rfc/rfc9052.html) |
| Well-known URIs, origin-rooted, registration | RFC 8615 | 3, 3.1, 5.1 | [rfc8615](https://www.rfc-editor.org/rfc/rfc8615.html) |
| Well-known URI registry (no `nightside` entry) | IANA | Well-Known URIs | [iana](https://www.iana.org/assignments/well-known-uris/well-known-uris.xhtml) |
| `application/cbor`, deterministic encoding | RFC 8949 | 4.2.1, 9.3 | [rfc8949](https://www.rfc-editor.org/rfc/rfc8949.html) |
| HTTP semantics: `token68` credentials, 401, 413, 414, 422, `Date` | RFC 9110 | 6.6.1, 11.4, 15.5.2, 15.5.14, 15.5.15, 15.5.21 | [rfc9110](https://www.rfc-editor.org/rfc/rfc9110.html) |
| Problem details (the JSON alternative) | RFC 9457 | 3, 5 | [rfc9457](https://www.rfc-editor.org/rfc/rfc9457.html) |
| Base32 and base64url | RFC 4648 | 5, 6 | [rfc4648](https://www.rfc-editor.org/rfc/rfc4648.html) |
| CORS-safelisted request headers | WHATWG Fetch | CORS-safelisted request-header | [fetch.spec.whatwg.org](https://fetch.spec.whatwg.org/#cors-safelisted-request-header) |
| Preflight cache caps (Chromium 7,200 s, Firefox 86,400 s) | MDN | Access-Control-Max-Age | [developer.mozilla.org](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Access-Control-Max-Age) |
| nginx header buffer default (4 buffers of 8k; a larger field gets 400) | nginx documentation | `large_client_header_buffers` | [nginx.org](https://nginx.org/en/docs/http/ngx_http_core_module.html#large_client_header_buffers) |
| Cloudflare Workers request header limit (128 KB) | Cloudflare documentation | Workers limits | [developers.cloudflare.com](https://developers.cloudflare.com/workers/platform/limits/) |
| TLS recommendations | RFC 9325 (BCP 195) | 3.1 | [rfc9325](https://www.rfc-editor.org/rfc/rfc9325.html) |
| Tor Browser's Safest level disables JavaScript on all sites | Tor Project support, "Security levels" | whole | [support.torproject.org](https://support.torproject.org/security-settings/) |
| `multipart/form-data`: boundary parameter, one part per field with `Content-Disposition: form-data; name`, `filename`, per-part `Content-Type`, no `Content-Transfer-Encoding` | RFC 7578 | 4.1, 4.2, 4.4, 4.7, 7 | [rfc7578](https://www.rfc-editor.org/rfc/rfc7578.html) |
| Form encodings and their default; a file input with no file; escaping of names and file names; line breaks normalized to CR LF | HTML Living Standard | 4.10.19.6, 4.10.22.4, 4.10.22.6, 4.10.22.8 | [html.spec.whatwg.org](https://html.spec.whatwg.org/multipage/form-control-infrastructure.html) |
| Media type tokens are case-insensitive | RFC 9110 | 8.3.1 | [rfc9110](https://www.rfc-editor.org/rfc/rfc9110.html#section-8.3.1) |
| `default-src` as the fallback for fetch directives; `frame-ancestors` does not fall back | Content Security Policy Level 3 | 6.1.3, 6.4.2 | [w3.org/TR/CSP3](https://www.w3.org/TR/CSP3/) |
| `form-action` does not fall back to `default-src` | MDN | CSP `form-action` | [developer.mozilla.org](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Content-Security-Policy/form-action) |
| `no-referrer` policy | W3C Referrer Policy | 3.1, 4.1 | [w3.org/TR/referrer-policy](https://www.w3.org/TR/referrer-policy/) |
| `no-store` | RFC 9111 | 5.2.2.5 | [rfc9111](https://www.rfc-editor.org/rfc/rfc9111.html#section-5.2.2.5) |
| `X-Frame-Options: DENY`, `Cross-Origin-Opener-Policy`, `X-XSS-Protection` not set, `no-store` for sensitive responses | OWASP HTTP Headers Cheat Sheet | whole | [cheatsheetseries.owasp.org](https://cheatsheetseries.owasp.org/cheatsheets/HTTP_Headers_Cheat_Sheet.html) |
| SecureDrop source interface response headers | SecureDrop repository, `install_files/ansible-base/roles/app/templates/sites-available/source.conf` | whole | [github.com/freedomofpress/securedrop](https://github.com/freedomofpress/securedrop/blob/develop/install_files/ansible-base/roles/app/templates/sites-available/source.conf) |
| OnionShare response headers | OnionShare repository, `cli/onionshare_cli/web/web.py` | `security_headers`, `add_security_headers` | [github.com/onionshare/onionshare](https://github.com/onionshare/onionshare/blob/main/cli/onionshare_cli/web/web.py) |
| `download` attribute, same-origin only | MDN | `<a>`, `download` | [developer.mozilla.org](https://developer.mozilla.org/en-US/docs/Web/HTML/Reference/Elements/a) |
| `text/javascript`, module scripts in UTF-8 | RFC 9239 | 2, 4 | [rfc9239](https://www.rfc-editor.org/rfc/rfc9239.html) |
| `application/wasm`, checked exactly when compiling a response | WebAssembly Web API | 2, 5 | [w3.org/TR/wasm-web-api-2](https://www.w3.org/TR/wasm-web-api-2/) |
| Subresource Integrity requires CORS | W3C Subresource Integrity | 3.3.4, 5.3 | [w3.org/TR/SRI](https://www.w3.org/TR/SRI/) |
| tus resumable upload protocol 1.0: creation, `HEAD` and `Upload-Offset`, `PATCH`, 409 on a wrong offset, Expiration, Concatenation, Termination | tus.io | Core Protocol, Protocol Extensions | [tus.io](https://tus.io/protocols/resumable-upload) |
| Resumable uploads for HTTP: `104` with `Location`, offset retrieval, `PATCH` with `application/partial-upload`, 409, cancellation, `Upload-Limit`, upload URIs as credentials | draft-ietf-httpbis-resumable-upload-16 (November 2026) | 5, 6, 7, 8, 9, 20.1 | [datatracker](https://datatracker.ietf.org/doc/draft-ietf-httpbis-resumable-upload/) |
| S3 multipart upload: upload ID, parts in any order and in parallel, overwrite of a re-sent part, complete with a part list, incomplete uploads billed, lifecycle abort; 10,000 parts, 5 MiB to 5 GiB | Amazon S3 User Guide | Uploading and copying objects using multipart upload; Amazon S3 multipart upload limits | [docs.aws.amazon.com](https://docs.aws.amazon.com/AmazonS3/latest/userguide/mpuoverview.html) |
| Google Cloud Storage resumable uploads: session URI as an authentication token, a week, 256 KiB multiples, persisted bytes not overwritten | Google Cloud Storage documentation | Resumable uploads | [docs.cloud.google.com](https://docs.cloud.google.com/storage/docs/resumable-uploads) |
| Cloudflare Workers request body (100 MB on Free and Pro) and subrequests (50 on Free) | Cloudflare documentation | Workers limits | [developers.cloudflare.com](https://developers.cloudflare.com/workers/platform/limits/) |
| Workers KV value size (25 MiB) | Cloudflare documentation | KV limits | [developers.cloudflare.com](https://developers.cloudflare.com/kv/platform/limits/) |
| AWS Lambda synchronous invocation payload (6 MB request and response) | AWS Lambda Developer Guide | Lambda quotas | [docs.aws.amazon.com](https://docs.aws.amazon.com/lambda/latest/dg/gettingstarted-limits.html) |

Fetched and checked: RFC 9421, the IANA HTTP signature algorithm registry, C2SP httpsig-pq, RFC 9530, RFC 9449, NIP-98, the Matrix Server-Server API (the first part of the page; replay protection was not found there, and the rest of the page was not read), the SecureDrop journalist API and install pages, the Signal sealed sender post, the Magic Wormhole server protocol, RFC 9052 section 4.4, RFC 8615, the IANA well-known registry, RFC 8949 (table of contents only for sections 9.3 and 4.2.1), RFC 9457, the Fetch safelist, the MDN preflight cache page, the nginx and Cloudflare limits. Not verified: how Signal's service authenticates a recipient fetching its messages (secondary sources only say HTTP Basic with the account password); RFC 9110 section text for `token68`, 401 and `Date` (cited from the RFC's structure, not re-read); RFC 9325 and RFC 4648 (not re-fetched); request header limits on AWS Lambda function URLs and API Gateway (not found in the page read); how often each object store's lifecycle rules actually run. For H17 to H22, fetched and checked in December 2026: the Tor support page on security levels, RFC 7578, HTML sections 4.10.19.6, 4.10.22.4, 4.10.22.6 and 4.10.22.8, CSP Level 3 sections 6.1.3 and 6.4.2, the MDN `form-action` and `<a>` pages, Referrer Policy 3.1 and 4.1, RFC 9111 5.2.2.5, the OWASP cheat sheet, SecureDrop's `source.conf` and OnionShare's `web.py` (main branches), RFC 9239, the WebAssembly Web API and SRI. For H23 to H31, fetched and checked on 10 December 2026: the tus protocol page, draft-ietf-httpbis-resumable-upload-16, the S3 multipart overview and limits pages, the Google Cloud Storage resumable uploads page, and the Cloudflare Workers, Workers KV and AWS Lambda limits pages.
