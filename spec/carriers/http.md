# HTTP carrier

HTTP carrier for wire version 1. The owner accepted every decision under [Decisions](#decisions) as proposed for wire version 1. Normative together with [spec/schema.md](../schema.md) and [spec/sealing.md](../sealing.md).

## Scope

The HTTP API that the `http` carrier (carrier kind 1) and the `onion` carrier (kind 2) share, for the 0.1 roadmap step: a sender drops one whole sealed envelope, the owner lists, fetches and acknowledges. This document covers:

- `GET /.well-known/nightside`, the signed descriptor (H5).
- `POST {addr}/messages`, one compact envelope per request, and every check a drop makes on it without any key (H6).
- `GET {addr}/inbox`, `GET {addr}/messages/{id}` and `POST {addr}/inbox/ack`, the owner calls (H8 to H10), and how the owner authenticates them (H7).
- Expiry, profiles and archive on a 0.1 drop (H11), the sender gate question (H12), the storage contract (H13), what a drop may store and log (H14), and transport rules (H15).
- The 0.1 browser form (H16).

Out of scope, and listed under [Deferred](#deferred): the no-JavaScript paths (`/v1/paste`, `/v1/file`), the service sealed form, the multi-part upload API, part and chunk fetch, receipts, replies, the armor text block, the DNS and relay carriers, discovery beyond the well-known location, and any proof of work algorithm.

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
| `OPTIONS` on any path above | Browser preflight | none | 204 | H15 |

- A request to any other path under `{addr}`, or to `/.well-known/nightside` with any method but GET, HEAD or OPTIONS, gets the error of H4: 404 `not-found` for an unknown path, 405 `method` for a known path with another method.
- The only query parameter defined is `after` on `GET {addr}/inbox`. Any other query parameter, or a query on any other endpoint, gets 400 `malformed`. A preflight `OPTIONS` (H15) is answered whatever its query, because a browser sends it to the URL of the request it precedes, query included.
- On the three owner endpoints the drop checks owner authentication (H7) before anything else that depends on the path, the query or the body. An unauthenticated request gets 401 `auth` whether or not the id, the cursor or the body is valid, so a caller without the owner keys cannot tell whether a message id exists (decision 22).

## Addresses and versioning (H2)

**The address is the API base.** For carrier kinds `http` and `onion`, each entry of `addrs` is the base address of this API (decision 1):

- An absolute URL with scheme `https`, or scheme `http` only when the host is an onion address (`.onion`) (H15).
- No query, no fragment, no user information, and no trailing `/`. The path MAY be empty or any path, and by convention ends in `/v1` (decision 2).
- A client builds every endpoint by appending a fixed path to the address string, with no normalization: `https://drop.example.com/v1` gives `https://drop.example.com/v1/messages`.

**The descriptor is origin-rooted.** The descriptor lives at `/.well-known/nightside` on the origin (scheme, host and port) of the address, whatever the address's path (RFC 8615, section 3): for `https://drop.example.com/v1` it is `https://drop.example.com/.well-known/nightside`; for `http://exampleabcxyz.onion/v1` it is `http://exampleabcxyz.onion/.well-known/nightside`.

**One owner per origin.** An origin serves exactly one descriptor and so one owner. A host that serves several owners gives each its own origin: its own host name or its own onion address (decision 3). Nothing in the API depends on the path of `{addr}`, so a later version can add a per-address descriptor location for hosts that put several owners under one origin, without changing any endpoint here.

**Versioning.** The wire version is the `v` field of the descriptor and of every header, 1 here. The `/v1` at the end of an address is a convention that tells a person which version an address serves; a client takes the version from the descriptor, never from the path. A drop that later serves wire version 2 publishes a second address for it (for example ending in `/v2`) in a version 2 descriptor. A drop serving wire version 1 rejects any envelope or body that is not version 1 with 400 `malformed`, because the strict decoder of spec/schema.md rejects it.

## Encodings and media types (H3)

**Bodies.** Every request and response body is either absent or exactly one CBOR value in deterministic encoding: the descriptor, the envelope, `inbox`, `ack` or `error`. Everything else is plain HTTP: the method, the path, the status code and a few header fields (decision 4). There is no JSON anywhere in this API.

**Media type.** Every body is sent with `Content-Type: application/cbor`, registered by RFC 8949, section 9.3. The endpoint says which object a body is. This document registers nothing and defines no new media type (decision 5). A drop rejects a `POST` whose `Content-Type` is not `application/cbor` (parameters are not allowed) with 415 `media-type`.

**Text forms.** An envelope id in a path, and a cursor in a query, is written as lowercase base32 (RFC 4648, section 6, the standard alphabet in lower case) without padding, the same text form as the owner fingerprint (schema decision 11): an envelope id is always 52 characters (decision 12). A drop compares these strings exactly; uppercase or padded forms are not the same id and get 404 `not-found` (for an id) or 400 `malformed` (for a cursor).

## Errors (H4)

Every error response has a status code from the table and the body `error`, except a 5xx other than 503, which MAY have no body. A client acts on the status code; the error code says which check failed, for a person or a log on the client side. Error responses never echo any part of the request and never say anything about stored messages.

```cddl
error = {
  1 => error-code,          ; code
}

error-code = &(
  malformed: 1, too-large: 2, media-type: 3, suite: 4, profile: 5,
  recipient: 6, layout: 7, sealed: 8, auth: 9, not-found: 10,
  method: 11, busy: 12, full: 13,
)
```

| Status | Code | When |
|---|---|---|
| 400 | `malformed` (1) | A body that fails strict decode, a header of another wire version, a query parameter that is not allowed, or a cursor that the drop did not issue |
| 401 | `auth` (9) | Owner authentication fails or is missing, for any reason (H7). Sent with `WWW-Authenticate: Nightside` |
| 404 | `not-found` (10) | An unknown path, or (owner authenticated) an envelope id the drop does not hold |
| 405 | `method` (11) | A known path with a method it does not take. Sent with `Allow` |
| 413 | `too-large` (2) | A body over the cap for the endpoint (H6, H15) |
| 415 | `media-type` (3) | A `POST` body without `Content-Type: application/cbor` |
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
- It MUST NOT check the `gate` or the `receipt` field. Both are stored as part of the header and ignored in 0.1 (H12; receipts are 0.4).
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
  2 => uint,                ; size: the envelope's length in bytes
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

0.1 fetches the whole envelope, because a compact envelope is at most `limits.compact` bytes (256 KiB in the schema example) and the owner needs every part of it anyway (decision 11). The part and chunk form of spec/nightside.md, `GET /v1/messages/{id}/{part}/{n}`, arrives with the upload API at 0.3 as a longer path under the same prefix: it does not conflict with this one, and a 0.3 drop serves compact messages both ways.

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
- An owner SHOULD ack a message once it has stored it locally, including a message that failed to open: a drop cannot tell a bad message from a good one, and an unacknowledged message only waits for its expiry.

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

**Archive.** A 0.1 drop is not a relay and implements nothing of spec/archive.md. Where a profile's rules have `archive: true` (only `tip` can, spec/schema.md decision 37), the drop does the smallest thing that keeps archive.md item 6 ("Ack doesn't delete"): an ack of that message changes nothing on the drop, and the message stays listed and fetchable until it expires (decision 16). The owner's client keeps its own record of what it has acknowledged.

**Read once.** Read once applies to `secret`, which a 0.1 drop does not take, so there is no delete on fetch in this document (schema decision 36).

## Sender gate in 0.1 (H12)

spec/schema.md defers the proof of work algorithm, the gate bytes and the descriptor's `abuse` field to 0.1 for the `contact` profile. This document does not design a proof of work. The options for 0.1:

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

**Onion.** An `onion` carrier address MAY be plain `http` with a `.onion` host: the onion service already authenticates the host by its address and encrypts end to end. It MAY be `https`. Everything else in this document is the same for both carrier kinds. A clearnet drop MAY send `Onion-Location` (spec/carriers/onion.md); onion-specific behavior beyond that is 0.2.

**CORS.** A form on another origin must be able to post, and an owner app in a browser tab must be able to call the owner endpoints, so every response on every endpoint carries `Access-Control-Allow-Origin: *`, and a drop answers a preflight `OPTIONS` on any endpoint with 204 and (decision 27):

```
Access-Control-Allow-Origin: *
Access-Control-Allow-Methods: GET, POST
Access-Control-Allow-Headers: Authorization, Content-Type
Access-Control-Max-Age: 7200
```

- A `POST` with `Content-Type: application/cbor` is not a CORS-safelisted request (Fetch, "CORS-safelisted request-header": only `application/x-www-form-urlencoded`, `multipart/form-data` and `text/plain` are), so browsers send a preflight first. 7,200 seconds is the most Chromium caches (Firefox caches up to 86,400).
- `Authorization` is listed by name: the wildcard `*` in `Access-Control-Allow-Headers` does not cover it.
- Responses also carry `Access-Control-Expose-Headers: Date, Retry-After`, so a browser client can read the clock skew and the retry time.
- A drop MUST NOT send `Access-Control-Allow-Credentials`. The wildcard is safe because nothing here uses ambient credentials such as cookies: the owner's authentication is a signature that another origin cannot produce.

**Caching.** The descriptor: `Cache-Control: public, max-age=300` (H5). Every other response, errors included: `Cache-Control: no-store`.

**Request size caps.** A drop MUST accept, and MAY refuse anything over:

| What | Cap |
|---|---|
| `POST {addr}/messages` body | The compact cap of H6 step 3. Over it: 413 `too-large` |
| `POST {addr}/inbox/ack` body | 16,384 bytes (256 ids take 8,707). Over it: 413 `too-large` |
| Any `GET` or `OPTIONS` body | 0 bytes. Any body: 400 `malformed` |
| `Authorization` field value | 7,168 characters. Over it: 401 `auth` |
| Request target | 512 bytes. Over it: 414, with no body |

The drop's front end (a reverse proxy, a platform) MUST let an `Authorization` field of 7,168 characters through. nginx does by default (one header field may use one 8 KiB buffer); Cloudflare Workers allow 128 KB of request headers.

**Other response fields.** Every response carries `Date` (RFC 9110 requires it from a server with a clock) and `X-Content-Type-Options: nosniff`. Responses carry no `Server` version detail.

## Browser form in 0.1 (H16)

`@nightside/form` defines `<nightside-form>`, a web component that seals in the browser and posts one compact envelope as H6 describes. In 0.1:

**Who serves it.** The website that embeds the form serves the form script file itself, from the npm package (decision 34). A drop does not serve the form bundle in 0.1.

**Form hash.** The descriptor's `form` (spec/schema.md, field 9) is SHA-256 of the exact bytes of the one published form script file. It is the digest a Subresource Integrity attribute `integrity="sha256-..."` carries: SRI writes it in base64, the descriptor holds the raw 32 bytes. The form script contains the SHA-256 of the WebAssembly module it loads and MUST check the module's bytes against it before instantiating it, so the one hash covers the module too (decision 31).

**`to`.** The `to` attribute is a drop URL: an `https` origin or any URL on it, or `http` when the host is a `.onion` address (decision 32). The form fetches the descriptor from `/.well-known/nightside` on that origin (H2, H5), MUST verify both owner signatures as H5 requires, and only then uses the addresses in it. The optional `fingerprint` attribute is the owner fingerprint in its 52-character text form (schema decision 11); when it is present, the form MUST refuse to seal if the descriptor's owner fingerprint differs. A key address such as `tips@example.com` is not a `to` in 0.1; key addresses arrive with discovery at 0.4.

**Scripts off.** Without scripts the element shows its fallback content: a short note telling the sender to seal with the `nightside` CLI (decision 33). The no-script paste page arrives with `/v1/paste` and the armor block at 0.2.

**Nothing kept, nothing else contacted.** The form MUST NOT store anything in browser storage (cookies, `localStorage`, `sessionStorage`, IndexedDB, the Cache API) and MUST NOT send a request to any origin other than the origin of `to`, the origins of the addresses in the verified descriptor, and the origin the form script was loaded from.

**Success.** On a 2xx answer (H6) the form shows that the message was sent, and shows no receipt: receipts are 0.4.

## Decisions

The owner answers by number.

The owner accepted every decision below as proposed for wire version 1.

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
| 29 | Registrations | Register nothing before 1.0: the well-known name `nightside` (not in the IANA registry today) and the `Nightside` authentication scheme stay unregistered | Request a provisional well-known registration now (RFC 8615, Specification Required) | The specification is still a draft; a registration should point at a stable document |
| 30 | `Authorization` size cap | 7,168 characters, under nginx's default 8 KiB per header field | No cap; 16,384 | Two signatures fit with room for the longest target, and default proxies pass it |
| 31 | Bytes the form hash covers | The one published form script file, as its SRI digest; the script checks the WebAssembly module's SHA-256 before instantiating it | A hash over a bundle of several files; a hash of the module alone | One file, one digest, usable as an SRI attribute as is; the module check inside the script extends it to the module |
| 32 | `to` in 0.1 | A drop URL; descriptor from `/.well-known/nightside` on its origin; optional `fingerprint` attribute, checked when present | A key address such as `tips@example.com` | Uses only H2 and H5; key addresses need discovery, which is 0.4 |
| 33 | Form with scripts off | Fallback content: a note to seal with the `nightside` CLI | A no-script paste page now | `/v1/paste` and the armor block are 0.2 |
| 34 | Who serves the form in 0.1 | The embedding website, from the npm package | The drop serves the form bundle | No new drop endpoint in 0.1 |

## Deferred

| What | Needed by |
|---|---|
| `POST /v1/paste` and `POST /v1/file`, the no-JavaScript paths | 0.2 |
| Armor text block and its header lines | 0.2 |
| `POST /v1/form`, the service sealed form on the owner's own onion service | 0.2 (onion carrier) |
| A drop serving the form bundle itself (decision 34) | 0.2 |
| Onion-specific behavior beyond H15 (embedded Tor, Tor's onion proof of work) | 0.2 |
| Multi-part upload API (`POST /v1/uploads`, `PUT /v1/uploads/{id}/{part}/{n}`, `POST /v1/uploads/{id}/seal`) | 0.3 |
| `GET {addr}/messages/{id}/{part}/{n}`, part and chunk fetch | 0.3 |
| `POST {addr}/messages/{id}/reply`, `GET {addr}/receipts/{id}`, receipts and replies, and a receipt body on the `POST {addr}/messages` response | 0.4 |
| Discovery beyond `/.well-known/nightside` (DNS record, key addresses) | 0.4 |
| DNS carrier | 0.5 |
| Relay carrier, and archive retention on relays | 0.6 |
| Proof of work algorithm, gate bytes and difficulty (decision 19) | A gate specification, before `contact` requires proof of work |
| Invite tokens, and so the `secret` profile on a drop, with read once on fetch | Before the `secret` profile ships |
| Signed app and agent keys (`report`, `agent`) and edge sealing (`hook`) on a drop | When those profiles ship; no roadmap step yet |
| Several owners under one origin (decision 3) | When a host needs it |
| A number for the random listing delay of H14 | Not in 0.1 |
| Registration of the well-known name and the authentication scheme (decision 29) | Before 1.0 |

## Changes this implies for spec/schema.md

Spec/schema.md is not edited by this document. No new field is needed in any object. The edits below are for a later change to it.

| Where in spec/schema.md | Change |
|---|---|
| Deferred, row "Owner request signatures for inbox, ack and reply calls" | Inbox, fetch and ack resolved by H7 of this document; reply stays with 0.4 and reuses H7 |
| Deferred, row "Proof of work algorithm and gate bytes, and the descriptor's `abuse` field (difficulty)" | Not in 0.1 (decision 19); needed by a gate specification before `contact` requires proof of work. If difficulty is fixed per profile by that specification, the `abuse` field is not needed at all |
| Descriptor, carrier `addrs` comment "URLs, or the zone for dns" | For kinds `http` and `onion`, each entry is an API base address as H2 of this document defines it (no trailing `/`, no query or fragment, `https` unless the host is `.onion`) |

## Conflicts with existing spec text

| File | Heading | Current text | This draft |
|---|---|---|---|
| spec/nightside.md | API over HTTP-like carriers | Paths written from the root, such as `/v1/inbox/ack` | Paths are relative to the carrier address, which by convention ends in `/v1` (H2) |
| spec/nightside.md | API over HTTP-like carriers | `GET /v1/messages/{id}/{part}/{n}` is the only owner fetch | 0.1 adds `GET {addr}/messages/{id}` for the whole envelope; the part path follows at 0.3 (decision 11) |
| spec/nightside.md | Profiles | `contact`: sender "Anyone, proof of work" | A 0.1 drop takes `contact` with no proof of work (decision 19) |
| spec/nightside.md | Profiles | `secret`, `report`, `hook`, `agent` listed as available | A 0.1 drop refuses them (decision 18) |
| spec/nightside.md | Roles and objects, Descriptor row | The descriptor carries "abuse rules" | No abuse field (decision 19; already deferred by spec/schema.md) |
| spec/carriers/onion.md | Abuse control native to Tor | "message proof of work runs in the browser when scripts are on, and in the CLI when they are off" | No message proof of work in 0.1 (decision 19) |
| spec/armor.md | What the relay checks | The relay checks that the block "carries enough proof of work" | No proof of work check until a gate specification exists (decision 19) |
| THREAT_MODEL.md | Threats, "Spam and floods" | "Proof of work computed on the sender's device, Tor's own onion proof of work, invite tokens, quotas" | 0.1 has quotas, size caps and rate limits only (decision 19) |
| THREAT_MODEL.md | Threats, "Third parties" | "The form script, fonts and proof of work ship from the drop itself" | In 0.1 the embedding website serves the form script; a drop serving it is 0.2 (decision 34) |
| spec/carriers/README.md | HTTP drops: functions and storage | Five storage operations, put, get, list, delete, expire, with no further contract | `put` is create if absent, expiry is absolute and hour-based, `list` is ordered (H13); a refinement rather than a contradiction |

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

Fetched and checked: RFC 9421, the IANA HTTP signature algorithm registry, C2SP httpsig-pq, RFC 9530, RFC 9449, NIP-98, the Matrix Server-Server API (the first part of the page; replay protection was not found there, and the rest of the page was not read), the SecureDrop journalist API and install pages, the Signal sealed sender post, the Magic Wormhole server protocol, RFC 9052 section 4.4, RFC 8615, the IANA well-known registry, RFC 8949 (table of contents only for sections 9.3 and 4.2.1), RFC 9457, the Fetch safelist, the MDN preflight cache page, the nginx and Cloudflare limits. Not verified: how Signal's service authenticates a recipient fetching its messages (secondary sources only say HTTP Basic with the account password); RFC 9110 section text for `token68`, 401 and `Date` (cited from the RFC's structure, not re-read); RFC 9325 and RFC 4648 (not re-fetched); request header limits on AWS Lambda function URLs and API Gateway (not found in the page read); how often each object store's lifecycle rules actually run.
