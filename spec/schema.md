# Wire schema

Schema for wire version 1. Normative together with [spec/sealing.md](sealing.md), which defines how a message is sealed and opened.

## Scope

This document gives the five Nightside objects a field-level shape in CDDL (RFC 8610): the descriptor, the header, the manifest, parts and their chunks, and the compact envelope that carries them together. The receipt only gets its reserved field.

Cryptographic behavior (the content key, HPKE parameters, key derivation, nonces, AAD, the final-chunk marker), padding and chunk sealing are defined in [spec/sealing.md](sealing.md). Out of scope, and listed under [Deferred](#deferred): the proof of work algorithm, invite tokens and receipts. The DNS carrier's text form is in [spec/carriers/dns.md](carriers/dns.md). The armor text form is in [spec/armor.md](armor.md).

The goal is the fewest fields that work. A field that is not needed for a step on the roadmap is left out.

## Encoding rules

Every object is CBOR (RFC 8949) in core deterministic encoding, section 4.2.1:

- Integers, lengths and tags in their shortest form.
- Definite lengths only. No indefinite-length strings, arrays or maps.
- Map keys sorted bytewise on their encoded form. For the small unsigned keys used here that is plain ascending order. For COSE algorithm keys, -19 (`0x32`) sorts before -50 (`0x38 0x31`).
- No duplicate keys. No floats. No tags. No `null`: an optional field is absent, and an optional flag is absent or `true`, never `false`.

A decoder rejects any input that is not in this form. What it does with an unknown map key is decision 35.

Field keys, the keys that name a field of an object, are small unsigned integers (one byte on the wire, 1 to 23). `nightside inspect` prints their names. Maps keyed by a registry value are the exception: `owner-key` and `owner-sig` are keyed by COSE algorithm ids (negative integers), a recipient's `keys` by suite id (0x0051, 0x647a), and `profiles` by profile id.

Keys, hashes, signatures and ciphertext are raw byte strings. Algorithms are named by a separate id field, never by a text prefix. Sizes are unsigned integers in bytes, durations are unsigned integers in seconds. Text such as `256KiB`, `90d` or `mlkem1024-p384:9aLm` is display only.

The CDDL blocks below form one file when read in order.

## Shared types and registries

```cddl
version = 1

suite-id = &(
  mlkem1024-p384: 0x0051,   ; HPKE KEM MLKEM1024-P384
  xwing: 0x647a,            ; HPKE KEM X-Wing
)

sig-alg = &(
  ed25519: -19,             ; COSE Ed25519
  mldsa87: -50,             ; COSE ML-DSA-87
)

profile-id = &(
  tip: 1, secret: 2, contact: 3, file: 4, report: 5, hook: 6, agent: 7,
)

part-kind = &(text: 1, json: 2, file: 3, secret: 4, ref: 5)

carrier-kind = &(http: 1, onion: 2, dns: 3, relay: 4)

gate-kind = &(pow: 1, invite: 2)

sealing-mode = &(edge: 1)

msg-type = tstr             ; "tip/v1"
kid = bstr .size (1..16)    ; recipient key id, opaque, chosen by the owner
sha256 = bstr .size 32
seconds = uint
receipt-id = bstr           ; derivation and size deferred to 0.4

hpke-public = {
  1 => suite-id,            ; suite
  2 => bstr,                ; key
}
```

| Registry | On the wire | Why |
|---|---|---|
| Suite id | HPKE KEM id, uint | A real registry exists (IANA HPKE KEM Identifiers). `frodokem976` and `hqc` are reserved names with no number until that registry assigns one. |
| Signature algorithm | COSE algorithm value, int | A real registry exists (IANA COSE Algorithms). Ed25519 is -19, ML-DSA-87 is -50. |
| Profile id | uint 1 to 7 | Fixed set from the profile table. One byte, and no spelling variants. |
| Part kind | uint 1 to 5 | Fixed set. One byte. |
| Carrier kind | uint 1 to 4 | Fixed set. I2P gets a number when it ships. The file, QR and folder carriers of 0.5 get none: they are never listed in a descriptor (decision 42). |
| Gate kind | uint 1 to 2 | Fixed set. |
| Sealing mode | uint, 1 is edge | Absent means sealed by the sender (browser, CLI, or the owner's own onion service). |
| Message type | text, `name/vN` | Open namespace with no registry. Owners and profiles add their own. |

Suite codepoints verified against the IANA HPKE registry: 0x0051 is MLKEM1024-P384 (draft-ietf-hpke-pq), 0x647A is X-Wing (draft-connolly-cfrg-xwing-kem). Signature codepoints verified against the IANA COSE registry: -19 Ed25519 (RFC 9864), -50 ML-DSA-87 (RFC 9964).

## Descriptor

Public, served at `GET /.well-known/nightside`, signed by the owner.

```cddl
descriptor = {
  descriptor-body,
  10 => owner-sig,          ; sig
}

unsigned-descriptor = { descriptor-body }

descriptor-body = (
  1 => version,             ; v
  2 => owner-key,           ; owner
  3 => [+ suite-id],        ; suites
  4 => [+ recipient],       ; recipients
  5 => [+ carrier],         ; carriers
  6 => limits,              ; limits
  7 => [+ msg-type],        ; accepts
  8 => profiles,            ; profiles
  ? 9 => sha256,            ; form
)

recipient = {
  1 => kid,                 ; kid
  2 => { + suite-id => bstr },  ; keys, one public key per suite
}

carrier = {
  1 => carrier-kind,        ; kind
  2 => [+ tstr],            ; addrs: URLs, or the zone for dns
  ? 3 => uint,              ; max: largest message this carrier takes, bytes
}

limits = {
  1 => uint,                ; compact: largest compact envelope, bytes
  2 => uint,                ; message: largest message, bytes
}

profiles = { + profile-id => profile-rules }

profile-rules = {
  ? 1 => seconds,           ; ttl, overrides the profile table
  ? 2 => true,              ; archive, only where the profile allows it
}
```

| Key | Name | Type | Req | Meaning |
|---|---|---|---|---|
| 1 | v | uint | yes | Wire version, 1. |
| 2 | owner | owner-key | yes | Owner signing keys, see [Owner key](#owner-key-signature-and-fingerprint). |
| 3 | suites | [+ suite-id] | yes | Suites the drop accepts, in the owner's order of preference. |
| 4 | recipients | [+ recipient] | yes | Device keys. Each has a kid and one public key per suite. |
| 5 | carriers | [+ carrier] | yes | Where to send. |
| 6 | limits | limits | yes | Size limits in bytes. `compact` is the largest compact envelope a drop takes in one request; `message` is the largest message, counted as the length of its compact envelope whichever way it travels, as one request or as an upload (decision 38; [spec/carriers/http.md, H23](carriers/http.md#multi-part-messages-h23)). |
| 7 | accepts | [+ msg-type] | yes | Message types the owner takes. |
| 8 | profiles | profiles | yes | Profiles the drop offers, with optional ttl and archive overrides. |
| 9 | form | sha256 | no | SHA-256 of the published form script file, its SRI digest ([spec/carriers/http.md, H16](carriers/http.md#browser-form-in-01-h16)). |
| 10 | sig | owner-sig | yes | Owner signatures. |

Recipient: 1 `kid`, 2 `keys`. Carrier: 1 `kind`, 2 `addrs`, 3 `max`. Limits: 1 `compact`, 2 `message`. Profile rules: 1 `ttl`, 2 `archive`.

**Unique kids.** No two recipients in a descriptor share a `kid`. A decoder rejects a descriptor with a duplicate ([spec/sealing.md, S13](sealing.md#wrapping-the-content-key-s2)). CDDL cannot express uniqueness, so this is a prose rule.

**Archive only on tip.** `archive` (profile rules key 2) may be set only in the `tip` entry of `profiles`, the one profile the profile table in spec/nightside.md marks "Optional" for archive. A descriptor that sets it on any other profile is invalid: a decoder MUST reject it as it rejects any descriptor that fails strict decoding, so a client and a drop refuse it, and a signer MUST refuse to sign it (decision 37).

**Carrier addresses.** For carrier kinds `http` and `onion`, each entry of `addrs` is the base address of the HTTP API, as [spec/carriers/http.md, H2](carriers/http.md#addresses-and-versioning-h2) defines it: an absolute URL with no trailing `/`, no query and no fragment, `https` unless the host is a `.onion` address.

**The `dns` kind.** For carrier kind `dns`, each entry of `addrs` is a zone as [spec/carriers/dns.md, N2](carriers/dns.md#address-in-the-descriptor-n2) defines it: a DNS name in A-label form, all lowercase, with no trailing dot, of at most 100 characters.

**The `relay` kind.** Informative: the `relay` carrier kind (4) is a reserved name. No relay carrier is specified, and 0.6 does not use it: several drops are `http` or `onion` carriers ([spec/archive.md](archive.md#several-drops-one-inbox-06)).

**Compact cap.** A sender MUST NOT send a compact envelope larger than `limits.compact`, or larger than the `max` of the carrier entry it sends through when that entry has one: the compact cap of [spec/carriers/http.md, H6](carriers/http.md#sending-post-addrmessages-h6) step 3 (decision 23 there).

```cbor-diag
{
  1: 1,
  2: {-19: h'01020304', -50: h'05060708'},
  3: [81, 25722],                     / mlkem1024-p384, xwing /
  4: [
    {1: h'01', 2: {81: h'0a0b0c0d', 25722: h'1a1b1c1d'}},
    {1: h'02', 2: {81: h'0e0f1011'}}
  ],
  5: [
    {1: 1, 2: ["https://drop.example.com/v1"]},
    {1: 2, 2: ["http://exampleabcxyz.onion/v1"]},
    {1: 3, 2: ["in.drop.example.com"], 3: 2048},
    {1: 4, 2: ["wss://relay-one.example", "wss://relay-two.example"]}
  ],
  6: {1: 262144, 2: 2147483648},      / 256 KiB, 2 GiB /
  7: ["contact/v1", "tip/v1", "secret/v1"],
  8: {1: {1: 7776000, 2: true}, 2: {}, 3: {}},   / tip 90 days, archive; secret; contact /
  9: h'b51eb51eb51eb51eb51eb51eb51eb51eb51eb51eb51eb51eb51eb51eb51eb51e',
  10: {-19: h'51525354', -50: h'55565758'}
}
```

## Header

Readable by the carrier and the owner. Sent alone to `POST /v1/uploads`, or as the first element of a compact envelope.

```cddl
header = {
  1 => version,             ; v
  2 => suite-id,            ; suite
  ? 3 => receipt-id,        ; receipt
  4 => profile-id,          ; profile
  5 => [+ wrap],            ; wraps
  6 => [* uint],            ; sizes: padded size of parts 1..N, bytes
  ? 7 => gate,              ; gate
  ? 8 => sealing-mode,      ; sealed
}

wrap = {
  1 => kid,                 ; kid
  2 => bstr,                ; enc: HPKE encapsulated key
  3 => bstr,                ; key: content key sealed with HPKE
}

gate = [gate-kind, bstr]    ; proof of work or invite token, bytes opaque for now
```

| Key | Name | Type | Req | Meaning |
|---|---|---|---|---|
| 1 | v | uint | yes | Wire version, 1. |
| 2 | suite | suite-id | yes | The one suite every wrap uses. |
| 3 | receipt | bstr | no | Receipt id, set by the sender. Absent when the sender keeps no receipt. |
| 4 | profile | profile-id | yes | Profile whose rules apply. |
| 5 | wraps | [+ wrap] | yes | The content key wrapped once per recipient. |
| 6 | sizes | [* uint] | yes | Padded size of each part, in part order. Entry 0 is part 1. |
| 7 | gate | gate | no | Proof of work or invite token. |
| 8 | sealed | uint | no | Present and 1 when the drop sealed the message on arrival. |

Wrap: 1 `kid`, 2 `enc`, 3 `key`.

**Unique kids.** No two wraps in a header share a `kid`. A decoder rejects a header with a duplicate ([spec/sealing.md, S13](sealing.md#wrapping-the-content-key-s2)). CDDL cannot express uniqueness, so this is a prose rule.

**Envelope id.** The envelope id is never carried. It is SHA-256 over the deterministic CBOR bytes of the header. It commits to everything in the header: version, suite, receipt id, profile, every wrap, the padded sizes, the gate and the sealing marker. It does not commit to the manifest or any chunk, because `POST /v1/uploads` returns the id before either exists. Two envelopes with the same header and different chunks share an id. Chunk integrity comes from the AEAD on each chunk and the part hashes in the manifest, which only the owner can check. A drop cannot alter a chunk without the owner noticing, but it can serve a bad chunk under a good id.

```cbor-diag
{
  1: 1,
  2: 81,                              / mlkem1024-p384 /
  3: h'2a2b2c2d',
  4: 1,                               / tip /
  5: [
    {1: h'01', 2: h'c1c2c3c4', 3: h'd1d2d3d4'},
    {1: h'02', 2: h'c5c6c7c8', 3: h'd5d6d7d8'}
  ],
  6: [2048, 3604480, 40],
  7: [1, h'0f0e0d0c']                 / proof of work /
}
```

## Manifest

Readable by the owner only. Sealed as part 0 of the message.

```cddl
manifest = {
  1 => msg-type,            ; type
  ? 2 => tstr,              ; from: sender details, only if typed
  ? 3 => part-no,           ; body: the part shown as the message body
  ? 4 => hpke-public,       ; reply: one-time reply key
  5 => [* part-entry],      ; parts, in part order
}

part-no = uint .ge 1

part-entry = {
  1 => part-kind,           ; kind
  ? 2 => tstr,              ; name: file name, or label for a secret
  ? 3 => tstr,              ; media: media type
  4 => uint,                ; size: plaintext size before padding, bytes
  5 => sha256,              ; sha256: of the plaintext before padding
}
```

| Key | Name | Type | Req | Meaning |
|---|---|---|---|---|
| 1 | type | msg-type | yes | Message type, such as `tip/v1`. |
| 2 | from | tstr | no | Sender details, free text, only if the sender typed them. |
| 3 | body | uint | no | Part number of the body. |
| 4 | reply | hpke-public | no | One-time public key the owner seals a reply to. |
| 5 | parts | [* part-entry] | yes | One entry per part. Entry 0 is part 1. |

Part entry: 1 `kind`, 2 `name`, 3 `media`, 4 `size`, 5 `sha256`. Reply key: 1 `suite`, 2 `key`.

```cbor-diag
{
  1: "tip/v1",
  3: 1,
  4: {1: 81, 2: h'e1e2e3e4'},
  5: [
    {1: 1, 3: "text/markdown", 4: 2048,
     5: h'a91fa91fa91fa91fa91fa91fa91fa91fa91fa91fa91fa91fa91fa91fa91fa91f'},
    {1: 3, 2: "invoices-q3.pdf", 3: "application/pdf", 4: 3565158,
     5: h'07cc07cc07cc07cc07cc07cc07cc07cc07cc07cc07cc07cc07cc07cc07cc07cc'},
    {1: 4, 2: "Staging API key", 4: 40,
     5: h'5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e'}
  ]
}
```

## Part and chunks

A part has no CBOR form of its own. On the wire it is a sequence of chunks, and its description lives in the manifest entry.

- Parts are numbered by position. Part 0 is the sealed manifest. Parts 1 to N follow the manifest's `parts` list and the header's `sizes` list.
- Each part 1 to N is padded with zero bytes to its size in the header, which is Padme of its plaintext size ([spec/sealing.md, S6](sealing.md#padding-s6)), then split into chunks of 1,048,576 plaintext bytes (decision 16). The last chunk may be shorter. Chunks are numbered from 0.
- A chunk is the bare AEAD output, ciphertext followed by its 16-byte tag, with no CBOR wrapper, so a full sealed chunk is 1,048,592 bytes. It is addressed by envelope id, part number and chunk index, as in `PUT /v1/uploads/{id}/{part}/{n}`.
- The chunk count of a part with padded size `P` is `max(1, ceil(P / 1,048,576))`, so the manifest does not carry it. A zero-length part is one empty final chunk, 16 bytes sealed.
- The manifest is chunked and sealed the same way. Part 0's plaintext is exactly one manifest in deterministic CBOR, with no bytes after it; an opener rejects a message with any ([spec/sealing.md, S12](sealing.md#padding-s6)). Its size is not in the header, and it is not padded in wire version 1 ([spec/sealing.md, S6](sealing.md#padding-s6)). A carrier sees its ciphertext length (the chunks of part 0) when the upload is sealed or in the compact envelope, which hints at the number of parts and the length of names, media types and sender details.

How the content key is wrapped, how part keys are derived, and how each chunk is sealed (nonce, AAD, final-chunk marker) are defined in [spec/sealing.md](sealing.md).

```cddl
chunk = bstr                ; AEAD ciphertext and tag, nothing else
part-chunks = [+ chunk]     ; one part, chunks in index order
```

```cbor-diag
h'f0f1f2f3f4f5f6f7'                   / one chunk /
```

## Compact envelope

The whole message in one value: the body of `POST /v1/messages`, and the exact contents of a `.nightside` file.

```cddl
envelope = [
  header,
  + part-chunks,            ; element 1 is part 0 (manifest), element 2 is part 1, and so on
]
```

The header inside the envelope is encoded exactly as it is hashed, so the envelope id can be computed from the envelope.

```cbor-diag
[
  {1: 1, 2: 25722, 4: 3, 5: [{1: h'01', 2: h'c1c2', 3: h'd1d2'}], 6: [1024],
   7: [1, h'0f0e']},
  [h'a0a1a2a3'],                      / part 0, the manifest /
  [h'b0b1b2b3']                       / part 1 /
]
```

## Receipt

Built in 0.4. The header's `receipt` (key 3) and the manifest's `reply` (key 4) are the fields wire version 1 already reserved for receipts and replies; 0.4 uses them as they are, and adds no field.

- `receipt`, when a sender sets it, is the 32-byte receipt id derived from a ten-word receipt phrase ([spec/sealing.md, S17](sealing.md#receipt-phrase-receipt-token-and-receipt-id-s17), decisions 39 and 40). The decoder still takes any byte string, so every message valid in 0.3 stays valid; a drop files a receipt only for a 32-byte id and otherwise ignores the field, as it always has ([spec/carriers/http.md, H32](carriers/http.md#receipts-get-addrreceiptstoken-h32)).
- `reply` is the one-time reply public key derived from the same phrase (S18), set only when `receipt` is set.
- The reply is a sealed message of its own, carried with the owner's signature (S19) in a `reply` object ([spec/carriers/http.md, H33](carriers/http.md#replies-post-addrrepliesreceipt-id-h33), decision 41).

## Owner key, signature and fingerprint

### What the standards define

- RFC 10073 (composite ML-DSA for X.509, Proposed Standard, November 2026) defines six ML-DSA-87 composites, paired with ECDSA P-384, ECDSA brainpoolP384r1, Ed448, RSA-PSS 3072, RSA-PSS 4096 and ECDSA P-521. It pairs Ed25519 only with ML-DSA-44 and ML-DSA-65. [RFC 10073](https://www.rfc-editor.org/info/rfc10073), [datatracker](https://datatracker.ietf.org/doc/draft-ietf-lamps-pq-composite-sigs/)
- The JOSE and COSE composite draft, draft-ietf-jose-pq-composite-sigs-07 (an Internet-Draft, not an RFC), defines one ML-DSA-87 composite, ML-DSA-87-ES384 (ECDSA P-384), with its COSE value still TBD (requested -57). Its only Ed25519 composite is ML-DSA-44-Ed25519. [draft-ietf-jose-pq-composite-sigs](https://datatracker.ietf.org/doc/html/draft-ietf-jose-pq-composite-sigs)
- COSE registers the single algorithms: Ed25519 is -19 (RFC 9864) and ML-DSA-87 is -50 (RFC 9964). No composite has a COSE value yet. [IANA COSE registry](https://www.iana.org/assignments/cose/cose.xhtml)
- COSE_Sign (RFC 9052, section 4.1) carries several independent signatures from different algorithms over one payload. [RFC 9052](https://www.rfc-editor.org/rfc/rfc9052.html)

**No standard defines ML-DSA-87 with Ed25519.** The spec's `ed25519+mldsa87` names a pair no composite covers.

### Options

| Option | Standard | libcrux today | Trade-off |
|---|---|---|---|
| A. Two independent signatures, Ed25519 and ML-DSA-87, over the same bytes. Both must verify. | Each algorithm is standard and has a COSE id. The pairing is the COSE_Sign multi-signer pattern, not a composite. | Yes: `libcrux-ed25519`, `libcrux-ml-dsa` (44, 65, 87) | Keeps ML-DSA-87 and the spec's pair. No combiner. Without a composite's binding, each half is a valid signature on its own, so "both required" must be enforced by the verifier and the owner keys must be used for Nightside only. |
| B. Composite ML-DSA-87 with ECDSA P-384 | RFC 10073, and the only ML-DSA-87 composite in the JOSE/COSE draft | No: `libcrux-ecdsa` supports P-256 only | The most standard answer and the same curve as the default KEM suite. Needs a second crypto library and a COSE value that does not exist yet. |
| C. Composite ML-DSA-87 with Ed448 | RFC 10073 only | No Ed448 | Same problem as B, and not in the JOSE/COSE draft. |
| D. Composite ML-DSA-65 or ML-DSA-44 with Ed25519 | RFC 10073 (65 and 44), JOSE/COSE draft (44) | Both halves yes; the composite glue would be ours | Drops below ML-DSA-87, against the CIRG answer in suites.md. |

Sources for the libcrux column: [libcrux README](https://github.com/cryspen/libcrux), [libcrux-ml-dsa](https://docs.rs/crate/libcrux-ml-dsa/latest), [libcrux-ecdsa](https://docs.rs/libcrux-ecdsa/latest/libcrux_ecdsa/) ("For now only P-256 is supported").

**Recommendation: A.** It is the only option that keeps ML-DSA-87, stays inside libcrux and invents nothing. Revisit B when libcrux ships ECDSA P-384 and COSE assigns ML-DSA-87-ES384 a value: the shape below takes a composite as one more algorithm id with no schema change.

### Shape

```cddl
owner-key = { + sig-alg => bstr }   ; public key per algorithm
owner-sig = { + sig-alg => bstr }   ; signature per algorithm

descriptor-to-sign = [
  "nightside descriptor",           ; context
  unsigned-descriptor,
]
```

- At launch `owner-key` holds exactly -19 (32-byte Ed25519 key) and -50 (2,592-byte ML-DSA-87 key).
- `sig` must have exactly the same algorithm ids as `owner`, and every signature must verify. A missing or extra entry fails.
- Signed bytes: the deterministic CBOR of `descriptor-to-sign`, which is the descriptor without key 10 behind a fixed context string, the same idea as COSE's `Sig_structure`. Ed25519 signs it as pure Ed25519. ML-DSA-87 signs it as pure ML-DSA with an empty context.

```cbor-diag
["nightside descriptor", {1: 1, 2: {-19: h'01020304', -50: h'05060708'}, 3: [81], 4: [{1: h'01', 2: {81: h'0a0b0c0d'}}], 5: [{1: 1, 2: ["https://drop.example.com/v1"]}], 6: {1: 262144, 2: 2147483648}, 7: ["tip/v1"], 8: {1: {}}}]
```

### Fingerprint and DNS

An ML-DSA-87 public key is 2,592 bytes, too big to pin in a TXT record. DNS key pinning already solves this with a hash of the key structure:

- DANE/TLSA can pin a SHA-256 of the SubjectPublicKeyInfo, the key together with its algorithm (selector 1, matching type 1). [RFC 6698](https://www.rfc-editor.org/rfc/rfc6698.html)
- SSHFP stores a SHA-256 of the SSH public key blob (fingerprint type 2). [RFC 4255](https://www.rfc-editor.org/rfc/rfc4255.html), [RFC 6594](https://www.rfc-editor.org/rfc/rfc6594.html)
- DKIM puts the whole key in `p=` as base64, which works for a 32-byte Ed25519 key and needs split TXT strings for large keys. [RFC 6376](https://www.rfc-editor.org/rfc/rfc6376.html), [RFC 8463](https://www.rfc-editor.org/rfc/rfc8463.html)

Proposal, in the TLSA and SSHFP style: the owner fingerprint is SHA-256 over the deterministic CBOR of `owner-key`. It covers both keys and their algorithm ids, so neither can be swapped or dropped. `k=` in the TXT record and the part after `ns1:` in a key address both hold this fingerprint as lowercase base32 without padding (52 characters). `v=ns1` fixes SHA-256 as the hash.

```
_nightside.tips.example.com.  TXT  "v=ns1; k=abcdefghijklmnopqrstuvwxyz234567abcdefghijklmnopqrst; d=https://drop.example.com/v1"
```

The record's name, its full grammar and the key address are specified for 0.4 in [spec/discovery.md, D2 and D3](discovery.md#key-address-d2). The six words stay out of 0.4 (spec/discovery.md, Design intent).

## Open decisions

The owner answers by number.

The owner accepted decisions 1 to 37 as proposed for wire version 1. Decision 38 is a default taken for 0.3, decisions 39 to 41 defaults taken for 0.4, decision 42 a default taken for 0.5, and decision 43 a default taken for 1.0, under the owner's standing instruction, with no change to the wire format; each can be overturned by number.

| # | Decision | Draft proposes | Alternatives | Why |
|---|---|---|---|---|
| 1 | Key numbering | Field keys start at 1 in every object and stay at or below 23 | Start at 0 | One byte per key either way. 1 matches COSE habit. |
| 2 | Suite id on the wire | HPKE KEM id as uint | Own small enum (1, 2); text names | Reuses a real registry; X-Wing costs 3 bytes, once per header. |
| 3 | Reserved suites | `frodokem976` and `hqc` get no number | Assign private numbers now | A number we invent may collide with the one the HPKE registry later assigns. |
| 4 | Signature algorithm id | COSE algorithm value | Own enum | Reuses a real registry; a future composite gets its COSE value. |
| 5 | Profile, part kind, carrier kind, gate kind, sealing mode | Small uint enums | Short text | One byte, no spelling variants, and `inspect` prints names. |
| 6 | Message type | Text, `name/vN` | Registry of ints | Open namespace that owners extend. |
| 7 | Owner signature scheme | Option A: Ed25519 and ML-DSA-87, both required | B, C, D in the table above | Only option that keeps ML-DSA-87 within libcrux and adds no combiner. |
| 8 | Owner key and sig shape | Maps keyed by algorithm id | Array of `[alg, key]` pairs; one composite blob | No duplicates by construction, sorted by the encoding rules, fits a later composite. |
| 9 | Signed bytes | Deterministic CBOR of `["nightside descriptor", descriptor without key 10]`; pure Ed25519, pure ML-DSA-87 with empty context | Full COSE_Sign wrapper; context in the ML-DSA context string instead | Same idea as COSE's Sig_structure with no extra headers, and both algorithms sign identical bytes. |
| 10 | Fingerprint | SHA-256 of deterministic CBOR of `owner-key` | Hash of the ML-DSA key alone; full keys in DNS | TLSA and SSHFP pin hashes; hashing the structure binds both keys and their algorithms. |
| 11 | Fingerprint text form | Lowercase base32, no padding, 52 chars | base64url (43 chars); base58 | Case-insensitive like DNS names and onion addresses, safer to read aloud and type. |
| 12 | Recipient key id | Opaque bstr, 1 to 16 bytes, owner chosen | Text label; hash of the key | Text such as "desk" shows device names to every carrier; a key hash is longer and changes on rotation. |
| 13 | Keys per recipient | `keys` map from suite id to public key | One key per recipient entry | suites.md says several keys per recipient; the header's single suite picks one. |
| 14 | Descriptor `suites` | Kept, as preference order | Drop it and derive from recipient keys | It is in the spec as the CIRG answer, but it may be redundant: owner may drop it. |
| 15 | Carrier shape | One shape: `kind`, `addrs` list, optional `max` | Per-kind maps (`url`, `zone`, `urls`) | One shape is simpler to decode; dns puts its zone in `addrs`. |
| 16 | Chunk size | Fixed by wire version 1 at 1,048,576 plaintext bytes, 1,048,592 sealed (spec/sealing.md, S5); `limits.chunk` dropped | Keep it in the descriptor; carry it in the header | A per-drop value would have to travel with every message for drops and archives. |
| 17 | Per-profile overrides | Only `ttl` and `archive` | Full override set; none | `thirdParty` is fixed by the profile table and loosening it in a descriptor weakens a privacy rule. |
| 18 | Form pin | Kept as one SHA-256; `noscript` dropped | Drop `form` until the form ships | THREAT_MODEL relies on the pinned form hash; which no-JS path a page offers is not a wire concern. It covers the bytes of the one published form script file, which checks the WebAssembly module it loads (spec/carriers/http.md, H16, decision 31). |
| 19 | Descriptor freshness | No serial or expiry | Add a serial number or an expiry | Left out for size. A hostile host can replay an older signed descriptor with a revoked key until one is added. |
| 20 | Envelope id | Computed: SHA-256 of the header | Hash of the whole ciphertext | `POST /v1/uploads` returns the id before any chunk exists, so only the header can be hashed. Resolves the conflict between nightside.md (Receipt row) and archive.md (item 1). |
| 21 | Receipt id presence | Optional in the header | Required | Profiles without receipts (hook, secret) have nothing to put there. |
| 22 | Part numbering | Manifest is part 0; parts 1 to N by position; no text part id | Keep text ids such as `p1` | The API already addresses parts by number; ids would be a second name for the same thing. |
| 23 | Header sizes | Padded part sizes only; manifest size not listed and manifest not padded | Also list the manifest size; pad the manifest to a bucket | The manifest is added at seal time and needs no slot in advance. Trade-off: its unpadded length is visible to the carrier at seal time; manifest padding is not in wire version 1 (spec/sealing.md, S6). |
| 24 | Gate | `[kind, bytes]` array | Two separate optional fields | One field instead of two; a header has one gate at most. |
| 25 | Sealing marker | `sealed: 1` only for edge sealed | `true` flag | A uint leaves room for another mode without a new key. Service sealed counts as sealed by the owner, so no marker. |
| 26 | Wrap shape | Map `{kid, enc, key}` | Three-element array | Same integer-keyed map form as every other object, so `inspect` names each field; costs 3 bytes per recipient. |
| 27 | Sender details | One optional text field | Structured map (name, contact) | Smallest thing that carries what a sender types. |
| 28 | Part entry fields | `kind`, `name`, `media`, `size`, `sha256`; `size` and `sha256` required on every part | Keep `label`, `chunks`, `readOnce` | `label` merges into `name`; `chunks` is derived; the `secret` kind already means shown once on the owner's screen. Read once as a message rule (the carrier deletes after the first fetch) is decision 36. |
| 29 | Part hash input | SHA-256 of the plaintext before padding | Hash of the padded plaintext; hash of the ciphertext | Checks what the owner actually reads, after padding is removed. |
| 30 | Manifest sealing | Part 0, chunked and sealed like any part | A separate single sealed blob | One code path for every part and for `GET /v1/messages/{id}/0/{n}`. |
| 31 | Chunk form | Bare AEAD ciphertext and tag, no CBOR | CBOR bstr or map with index | Address (id, part, index) already says where it belongs; a wrapper adds bytes and nothing to check. |
| 32 | Compact envelope | `[header, + part-chunks]` | Map; one concatenated bstr per part | Smallest structure that keeps chunk boundaries explicit. |
| 33 | `.nightside` file | Same bytes as the compact envelope, no tag | Self-described CBOR tag 55799 as file magic | No tags rule; the file extension already names the type. |
| 34 | Header fields | The header fields listed above, nothing more | Drop `v` (implied by suite) | `v` lets a decoder reject a future header before reading anything else. |
| 35 | Unknown map keys | Reject in every object for wire version 1; a new field means a new `v` | Ignore unknown keys everywhere; ignore them in the manifest only; a COSE-style list of critical keys | The descriptor is signed and the header is hashed for the envelope id: a decoder that drops a key it does not know re-encodes different bytes, so the signature or id no longer matches, and a carrier could miss a field that changes meaning (a new gate kind). The manifest is neither signed nor hashed and is read only by the owner's client, so ignoring there would be safe for bytes, but it could silently drop a field the sender relied on, and that client updates with the protocol anyway. One rule for all three is simplest. |
| 36 | Read once | No field. `secret` is read once and every other profile is not, as the profile table says; the `file` profile's "Optional" is deferred | A descriptor profile rule (`? 3 => true` in `profile-rules`), set by the owner per drop; a header flag set by the sender per message | Read once is enforced by the carrier, so it cannot live in the sealed manifest. Who chooses it for `file` (owner or sender) is open. |
| 37 | Archive outside `tip` | Invalid: only the `tip` entry of `profiles` may set `archive`; a decoder rejects any other, and a signer refuses to sign it | Ignore `archive` where the profile table does not allow it; leave the check to carriers | The profile table allows archive on `tip` only. A flag that is signed but ignored promises a retention no carrier keeps, and a check in the decoder reaches every client and drop at once. |
| 38 | Which bytes `limits.message` counts | The length of the message's compact envelope (the deterministic CBOR of `[header, + part-chunks]`), whether it is sent as one request or as an upload | The sum of the sealed chunks; the sum of the padded plaintexts; the plaintext size | One number for both ways a message travels, the same number the inbox reports as `size`, computable by a sender before sending and by a drop from the header and part 0, with no wire change |
| 39 | Receipt phrase | Ten words from the EFF large wordlist, about 129 bits, with the derivations of spec/sealing.md S17 | Six to eight words with a slow password hash; a random file; a 16-byte value shown as base32 | No password hash in the tree, so the phrase itself carries the entropy against an offline search by anyone holding the header; words survive being written on paper |
| 40 | Receipt id | Exactly 32 bytes when set: SHA-256 of a context string and the receipt token; other lengths still decode and are ignored by drops | 16 bytes; the token itself | Large enough to be a lookup key with no collisions; the drop checks the token against it without the header ever carrying the token |
| 41 | Reply object | `[envelope, owner-sig]`: the reply's compact envelope and the owner's signature over it (spec/sealing.md S19); no new field in the header or manifest | A signature part inside the sealed reply; no signature | The sender checks the owner before opening anything; the drop checks it too and refuses forgeries |
| 42 | Carrier kinds for 0.5 | `dns` (3) as already registered, its `addrs` a zone ([spec/carriers/dns.md, N2](carriers/dns.md#address-in-the-descriptor-n2)); the file, QR and folder carriers get no carrier kind and are never listed in `carriers` | Register `file`, `qr` and `folder` as kinds 5, 6 and 7 | A file or a QR code has no address to send to, and a folder's path means something only where it is mounted and would show internal names in a public descriptor; any sealed message reaches the owner by those carriers whatever the descriptor lists; and a new kind is a value every 0.4 decoder rejects, so a descriptor listing one would be refused whole (test vector `invalid/descriptor-unknown-carrier-kind`) |
| 43 | Descriptor serial or expiry at 1.0 | Not part of wire version 1: decision 19 stands for wire version 1, and a serial or an expiry is deferred to a later wire version | Add a serial or an expiry to wire version 1 before 1.0 | Decision 35 rejects an unknown key in every object for wire version 1, so a new descriptor field needs a new `v`; adding one to wire version 1 would change its rules and its test vectors, which 1.0.0 keeps stable. The replay of an older signed descriptor that decision 19 names stays possible until a later wire version adds one; a descriptor is cached for at most 5 minutes (spec/carriers/http.md, decision 28) |

## Deferred

Part key derivation, chunk nonces, AAD and the final-chunk marker (S4, S5), HPKE parameters and content key wrapping (S1, S2), and the padding scheme (S6, S11, S14) are resolved in [spec/sealing.md](sealing.md#decisions). The bytes the form hash covers are resolved in [spec/carriers/http.md, H16](carriers/http.md#browser-form-in-01-h16). The armor text block is specified for 0.2 in [spec/armor.md](armor.md), with no header lines (armor decision 2); it wraps the compact envelope's bytes and changes nothing in this document. The upload API's request and response bodies are specified for 0.3 in [spec/carriers/http.md, H23 to H28](carriers/http.md#multi-part-messages-h23): they carry the header, the chunks and part 0 exactly as this document defines them, and add no field to any object here. Which bytes `limits.message` counts is decision 38. Receipts, the reply key and replies are specified for 0.4 ([Receipt](#receipt); spec/sealing.md, S17 to S19), and the DNS record grammar and key addresses in [spec/discovery.md](discovery.md).

| What | Needed by |
|---|---|
| Manifest padding | Not in wire version 1 (spec/sealing.md, S6) |
| Optional cover padding to a fixed message size | Not in wire version 1 (spec/sealing.md, S14) |
| Read once for the `file` profile, and who sets it (decision 36) | When the `file` profile ships |
| Proof of work algorithm and gate bytes, and the descriptor's `abuse` field (difficulty). Not in 0.1 ([spec/carriers/http.md](carriers/http.md#sender-gate-in-01-h12), decision 19). If the gate specification fixes difficulty per profile, the `abuse` field is not needed at all | A gate specification, before `contact` requires proof of work |
| Invite token format | Before the `secret` profile ships |
| `ref` part target format | After 0.3: multi-part messages do not need it ([spec/carriers/http.md, H31](carriers/http.md#paths-without-scripts-and-the-browser-form-h31)) |
| Six words for checking the owner key by eye | Not in 0.4 (spec/discovery.md, Design intent) |
| A slow password hash for a shorter receipt phrase | A primitive outside the tree; an owner decision (spec/sealing.md, S17) |
| Replies to a reply, and replies larger than the compact cap | After 0.4 |
| I2P carrier kind. The file, QR and folder carriers need none (decision 42) | When I2P ships |
| Sending one message to several drops, and merging them on the owner side | Specified for 0.6 with no change to this schema ([spec/carriers/http.md, H36 to H43](carriers/http.md#several-drops-h36)), built in 0.6. Erasure coding, witness logs and Nostr wrapping are not planned |
| SLH-DSA, for a signature made rarely and kept for a long time | No version: nothing signs with it today, release signatures are Sigstore attestations, and witness logs are not planned |
| Descriptor serial or expiry (decision 19) | Not in wire version 1; a later wire version (decision 43) |
| Test vectors | From code, in `test-vectors/` |
