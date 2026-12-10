# Sealing

Sealing construction for wire version 1. Normative together with [spec/schema.md](schema.md), whose cryptographic [Deferred](schema.md#deferred) rows it resolves.

## Scope

How a version 1 message is sealed and opened: the content key, how it is wrapped for each recipient, how part keys are derived, how parts are padded and split into chunks, how chunks are sealed, and every check an opener makes. The objects themselves (descriptor, header, manifest, chunks, compact envelope) and their CBOR encoding are in [spec/schema.md](schema.md). Proof of work, invite tokens and owner request signatures are out of scope. The receipt phrase and its derivations, the reply key and the reply signature are specified for 0.4 in S17 to S19; a reply is sealed as any other message.

Rule zero holds throughout: every construction below is a published one, used as published, and each is cited in [Sources](#sources). Nothing here is new cryptography.

## Notation

- Byte strings are written as hex or as ASCII text in backticks. An ASCII string is its bytes with no length prefix and no terminator.
- `a || b` is the concatenation of byte strings `a` and `b`.
- `be(x, N)` is the unsigned integer `x` written as exactly N bytes, big-endian.
- `HKDF-Extract` and `HKDF-Expand` are from RFC 5869 with SHA-256 unless a suite says otherwise.
- `SealBase` and `OpenBase` are the RFC 9180 single-shot functions (section 6.1) with `Setup<MODE>` set to `SetupBaseS` and `SetupBaseR` (section 5.1.1).
- `AEAD.Seal(key, nonce, aad, pt)` and `AEAD.Open(key, nonce, aad, ct)` are AEAD_CHACHA20_POLY1305 from RFC 8439 section 2.8. `Seal` returns the ciphertext followed by the 16-byte tag. `Open` returns the plaintext or fails.

| Constant | Value | Meaning |
|---|---|---|
| `CHUNK` | 1,048,576 | Plaintext bytes in every chunk but the last of a part (schema decision 16) |
| `TAG` | 16 | ChaCha20-Poly1305 tag length |
| `FULL` | 1,048,592 | `CHUNK + TAG`, the length of every sealed chunk but the last |
| `WRAP_INFO` | `nightside v1 wrap` (17 bytes, hex `6e69676874736964652076312077726170`) | HPKE `info` |
| `PART_INFO` | `nightside v1 part` (17 bytes, hex `6e69676874736964652076312070617274`) | HKDF `info` prefix |

## Content key (S1)

Each message has one content key (CEK): 32 bytes taken from the caller-supplied randomness (see [Randomness](#randomness-s10)). A CEK seals exactly one message. A sealer never reuses a CEK, and never changes a part's plaintext after sealing it under a CEK: any change is a new message with a new CEK and a new header. This is the same rule age states for its payload ("The payload MUST NOT be modified without re-encrypting it as a new file with a fresh nonce").

## Wrapping the content key (S2)

The CEK is wrapped once per recipient with HPKE (RFC 9180) in base mode (`mode_base`, 0x00): the sender is anonymous and holds no key. Each wrap is one single-shot seal:

```
enc, key = SealBase(pkR, info = WRAP_INFO, aad = "", pt = CEK)
```

`pkR` is the recipient's public key for the header's suite, taken from the recipient's `keys` map in the descriptor. The header's `wrap` holds `kid` (the recipient's kid from the descriptor), `enc` (the HPKE encapsulated key) and `key` (the HPKE ciphertext: the 32-byte CEK followed by the 16-byte tag, 48 bytes).

| Suite | KEM | KDF | AEAD | `enc` | `key` | Per recipient |
|---|---|---|---|---|---|---|
| `mlkem1024-p384` | MLKEM1024-P384, 0x0051 | HKDF-SHA384, 0x0002 | ChaCha20Poly1305, 0x0003 | 1,665 B | 48 B | 1,713 B |
| `xwing` | X-Wing (MLKEM768-X25519), 0x647a | HKDF-SHA256, 0x0001 | ChaCha20Poly1305, 0x0003 | 1,120 B | 48 B | 1,168 B |

**Unique kids (S13).** A header must not contain two wraps with the same kid, and a descriptor must not contain two recipients with the same kid. A decoder rejects either. A sealer therefore wraps the CEK at most once per recipient.

`enc` is the KEM's Nenc from the HPKE KEM registry (1,665 for 0x0051, 1,120 for 0x647a). `key` is Nt (16) more than the 32-byte CEK. The per recipient column is `enc` plus `key`, and matches "Header bytes per recipient" in [spec/suites.md](suites.md#measured). On the wire each wrap also carries its kid and CBOR framing: a 3-entry map, three one-byte keys and three byte-string heads, which adds 9 bytes plus the kid's own length and head.

What the drafts say about the KDF:

- draft-ietf-hpke-pq-05 defines its KEMs independently of the KDF and the AEAD, and mandates no pairing. It also defines SHA-3 based KDFs, noting that relying solely on SHA-3 "could be convenient", which is a convenience and not a recommendation. Its section 6 names AES-256-GCM and ChaCha20Poly1305 as the longer-key AEADs some regimes call for. Its test vectors pair 0x0051 with HKDF-SHA384 and AES-256-GCM (A.6), and MLKEM768-X25519 (0x647a) with HKDF-SHA256 and ChaCha20Poly1305 (A.5). The `xwing` row above is exactly A.5. The `mlkem1024-p384` row shares its KEM and KDF with A.6 but uses ChaCha20Poly1305, a combination with no published vector; Nightside's own test vectors are the reference for it.
- draft-connolly-cfrg-xwing-kem-11, section 5.6 ("Use in HPKE"), only maps X-Wing onto the HPKE KEM interface. It says nothing about the KDF or AEAD.
- draft-ietf-hpke-pq-05 asks IANA to replace the 0x647a entry with MLKEM768-X25519 from draft-irtf-cfrg-concrete-hybrid-kems, which states that construction "is identical to the X-Wing construction". Encapsulation and decapsulation are the same either way. The two drafts differ only in HPKE `DeriveKeyPair` (X-Wing hashes `ikm` with plain SHAKE256, draft-ietf-hpke-pq uses `SHAKE256.LabeledDerive`), which this document never uses: recipient keys are generated by the owner and published in the descriptor.

## Envelope id (S3)

The envelope id is SHA-256 over the deterministic CBOR bytes of the header, as [spec/schema.md](schema.md#header) says. Because the id feeds every part key (S4), the header is complete, with every wrap and every padded size, before any part is sealed. An opener computes the id from the exact header bytes it received. A header that is not in deterministic form is rejected by the decoder before this point (schema "Encoding rules"), so there is exactly one byte string to hash.

## Part keys (S4)

Parts are numbered as in spec/schema.md: 0 is the manifest, 1 to N are the parts. The key for part `n` is:

```
PRK      = HKDF-Extract(salt = envelope_id, IKM = CEK)           ; HKDF-SHA256, 32 bytes
part_key = HKDF-Expand(PRK, info = PART_INFO || be(n, 8), L = 32)
```

`envelope_id` is the 32-byte SHA-256 from S3. `be(n, 8)` is `n` as 8 bytes big-endian, so the `info` for part 1 is the 25 bytes `6e696768747369646520763120706172740000000000000001`. PRK is the same for every part of a message and can be computed once.

**What the salt buys.** The salt binds every part key to the whole header. If a carrier changes any header byte (version, suite, receipt id, profile, a wrap, a padded size, the gate, the sealing marker), the envelope id changes, every part key changes, and the first chunk of part 0 fails its tag. Nothing opens. This is how "a message whose bytes do not check out is dropped" is achieved without a sender signature: a carrier cannot alter part of a message and leave the rest readable. It can only drop the message, or replace it with a whole new message of its own, which is no different from any anonymous sender (see [What this does not give](#what-this-does-not-give-s9)).

## Chunks (S5)

Every part, the manifest included, is sealed with the STREAM construction (Hoang, Reyhanitabar, Rogaway, Vizár, CRYPTO 2015) in the variant the age file format uses for its payload, on ChaCha20-Poly1305. The one parameter that differs from age is the chunk size: age uses 64 KiB, Nightside uses `CHUNK` (1 MiB) because schema decision 16 fixes it.

**Splitting.** The part plaintext (after padding, S6) of `P` bytes is split into `k = max(1, ceil(P / CHUNK))` chunks. Chunks 0 to `k-2` hold exactly `CHUNK` bytes. The last chunk holds the rest, between 1 and `CHUNK` bytes. A part with `P = 0` is one empty final chunk, and that is the only case in which a final chunk is empty. When `P` is a multiple of `CHUNK` the last full chunk is the final chunk; no empty chunk follows it.

**Sealing chunk i.** With the part key from S4:

```
nonce_i = be(i, 11) || (0x01 if i = k-1 else 0x00)     ; 12 bytes
chunk_i = AEAD.Seal(part_key, nonce_i, aad = "", pt = plaintext chunk i)
```

The sealed chunk is the ciphertext followed by the 16-byte tag: `FULL` (1,048,592) bytes for a full chunk, and `TAG` (16) bytes for the empty final chunk of a zero-length part. That byte string is the bare `chunk` of spec/schema.md, with no CBOR wrapper. Example nonces: chunk 0 of a one-chunk part is `000000000000000000000001`; chunk 1 of a three-chunk part is `000000000000000000000100`.

age states the same layout in these words: "the first 11 bytes are a big endian chunk counter starting at zero and incrementing by one for each subsequent chunk; the last byte is 0x01 for the final chunk and 0x00 for all preceding ones. The final chunk MAY be shorter than 64 KiB but MUST NOT be empty unless the whole payload is empty."

| Padded size `P` | Chunks | Last chunk plaintext | Sealed bytes of the part |
|---|---|---|---|
| 0 | 1 | 0 | 16 |
| 40 | 1 | 40 | 56 |
| 2,048 | 1 | 2,048 | 2,064 |
| 1,048,576 | 1 | 1,048,576 | 1,048,592 |
| 1,081,344 | 2 | 32,768 | 1,081,376 |
| 3,604,480 | 4 | 458,752 | 3,604,544 |

**What STREAM guarantees.** Each chunk's tag covers its position (the counter) and whether it ends the part (the flag), and each part has its own key. With the key unknown to the carrier, chunks of a part cannot be reordered, dropped, duplicated or truncated, or moved between parts or messages, without the opener noticing:

| Carrier does | What the opener sees |
|---|---|
| Swaps chunks i and j | Chunk at position i was sealed with counter j: tag fails |
| Drops a middle chunk | Every later chunk sits one position early: tag fails at the gap |
| Duplicates a chunk | The copy sits at the wrong position: tag fails; a copy appended after the final chunk is a chunk after a final chunk |
| Truncates the part | The last chunk delivered was sealed with flag 0 but is opened as final: tag fails. For parts 1 to N the chunk count also no longer matches the padded size |
| Appends chunks | The true final chunk is opened as non-final: tag fails, or the extra chunks follow a final chunk |
| Moves a chunk to another part or message | Different part key: tag fails |
| Changes any header byte | Different envelope id, so every part key differs: tag fails on part 0, chunk 0 |

The tag only says the chunk is the one the key holder sealed at that position. Whether the whole message is what the sender meant is checked by the manifest hashes (S6, S8).

How an opener decides which chunk is final does not change the result: a chunk opens under at most one of the two flags, so a part is accepted exactly when chunks 0 to `k-2` open with flag 0, chunk `k-1` opens with flag 1, and nothing follows. For parts 1 to N, `k` is known from the padded size in the header. For part 0, `k` is the number of chunks delivered.

## Padding (S6)

**Padme.** Each part 1 to N is padded with zero bytes from its plaintext length `L` to `Padme(L)`. Padme is Algorithm 1 of Nikitin, Barman, Lueks, Underwood, Hubaux, Ford, "Reducing Metadata Leakage from Encrypted Files and Communication with PURBs" (PoPETs 2019, issue 4), reproduced exactly:

```
E  = floor(log2(L))          ; L's floating-point exponent
S  = floor(log2(E)) + 1      ; number of bits to represent E
z  = E - S                   ; number of low bits to set to 0
m  = (1 << z) - 1            ; mask of z ones in the low bits
L' = (L + m) & ~m            ; round up, clearing the low z bits
```

In integer terms, `floor(log2(x))` is the bit length of `x` minus one. For every `L >= 2`, `z >= 0`. The paper defines no result for `L = 0` or `L = 1`, where `log2` of zero is undefined, and its reference code (`experiments-padding/padme.py` in the paper's `dedis/purb` repository) fails on both.

**Padme(0) and Padme(1) (S11).** For these two inputs Nightside defines `Padme(0) = 0` and `Padme(1) = 1`: the identity, which is the value the formula gives with `z = 0`. This is a Nightside definition, not something the paper says. A part with plaintext length 0 therefore has padded size 0 and is one empty final chunk of 16 sealed bytes (S5).

| L | Padme(L) | Overhead |
|---|---|---|
| 0 | 0 (S11) | 0 |
| 1 | 1 (S11) | 0 |
| 2 | 2 | 0 |
| 3 | 3 | 0 |
| 8 | 8 | 0 |
| 9 | 10 | 1 |
| 40 | 40 | 0 |
| 1,000 | 1,024 | 24 |
| 2,048 | 2,048 | 0 |
| 1,048,576 | 1,048,576 | 0 |
| 1,048,577 | 1,081,344 | 32,767 |
| 3,565,158 | 3,604,480 | 39,322 |
| 2^30 (1,073,741,824) | 1,073,741,824 | 0 |

The 9 to 10 row is the paper's own worked example (its Table 1). The paper bounds the overhead at 12%, falling as `L` grows.

**Header and manifest sizes.** Header `sizes[n-1]` is `Padme(L)` for part n, in bytes. The plaintext length `L` is the manifest entry's `size`, and the manifest entry's `sha256` is SHA-256 of the `L` plaintext bytes before padding (schema decision 29). Only the owner sees `size` and `sha256`.

**The manifest is not padded** in version 1 (schema decision 23). Part 0's plaintext is the manifest's deterministic CBOR bytes, and its sealed length is that length plus 16 bytes per chunk. A carrier that sees part 0 (in a compact envelope, or when an upload is sealed) learns the exact manifest length, which hints at the number of parts, the length of file names, media types and sender details, and whether a reply key is present.

**Part 0 is exactly one manifest (S12).** Part 0's plaintext is exactly one manifest in deterministic CBOR. Any byte after it rejects the message.

**No cover padding (S14).** Wire version 1 defines no cover padding. Padme on each part 1 to N is the only padding.

Not in version 1:

- Manifest padding (schema decision 23).
- Optional cover padding to a fixed message size (THREAT_MODEL.md, Size row).

**Checks on open.** For each part n from 1 to N: the bytes after the first `size` bytes of the opened plaintext are all zero, and header `sizes[n-1]` equals `Padme(size)`. Either check failing rejects the message.

## Sealing a message (S7)

In this order, the only one that works, because each step needs the output of the one before:

1. Build the manifest. For each part, record `size` (its plaintext length) and `sha256` (SHA-256 of the unpadded plaintext), plus its kind and optional name and media type. The sealer reads every part in full here, and again in step 7.
2. Take the 32-byte CEK from the caller-supplied randomness.
3. Wrap the CEK for each recipient (S2). Each wrap takes fresh randomness for its HPKE encapsulation.
4. Build the header with `sizes[n-1] = Padme(size of part n)` and the wraps, then the other header fields.
5. Encode the header in deterministic CBOR and hash it with SHA-256: the envelope id (S3).
6. Derive the part keys for parts 0 to N (S4).
7. Seal the manifest as part 0, and each part 1 to N, padded with zeros to its header size, as chunks (S5).

The header goes out first (`POST /v1/uploads` returns the envelope id before any chunk exists), so steps 1 to 5 complete before any part is sent.

**Streaming (informative).** Step 4 needs only the part sizes from step 1; the part hashes are needed only by the manifest, which is sealed in step 7. A sealer of a large message can therefore take each part's size, complete steps 2 to 6, and then hash each part while it seals and sends it, sealing the manifest last. The bytes are exactly those of the order above. How an upload and a lazy download use this, and the memory bounds, are in [spec/carriers/http.md, H30](carriers/http.md#streaming-h30); what an opener may release before a part is accepted is S15.

**Text parts are UTF-8 (S16).** The plaintext of a part of kind `text` (part-kind 1), meaning its `size` bytes before padding (S6), is valid UTF-8 (RFC 3629). A sealer refuses to seal a `text` part that is not. An opener rejects the message when one is not (S8 step 6).

## Opening a message (S8)

Before step 1, the header has been decoded under spec/schema.md, including the kid uniqueness rule of S13. Then:

1. Check that the owner holds a private key for the header's suite, and collect the wraps whose `kid` matches one of the owner's kids with a key for that suite, in header order. Kids are unique within a header and within a descriptor (S13), so each wrap matches at most one owner key.
2. Try those wraps in header order: `CEK = OpenBase(enc, skR, info = WRAP_INFO, aad = "", ct = key)`. The first wrap that opens and gives exactly 32 bytes gives the CEK. If none does, the message is rejected.
3. Compute the envelope id: SHA-256 of the exact header bytes received.
4. Derive the part keys (S4).
5. Open part 0 chunk by chunk (S5) and decode the manifest with the strict decoder of spec/schema.md. The decoded manifest must use every byte of part 0's plaintext (S12).
6. For each part the owner wants, open its chunks in order (S5), check the padding and the padded size (S6), check SHA-256 of the first `size` bytes against the manifest's `sha256`, and for a part of kind `text` check that those bytes are valid UTF-8 (S16).

### An opener rejects the message when

| Check | Step |
|---|---|
| The header has two wraps with the same kid (header decode, S13) | Before 1 |
| The header suite is not one the owner holds a key for | 1 |
| No wrap has a kid of one of the owner's keys for the header's suite | 1 |
| No matching wrap opens under HPKE | 2 |
| No matching wrap gives a CEK of exactly 32 bytes | 2 |
| Any chunk's tag fails | 5, 6 |
| A non-final chunk is not exactly 1,048,592 bytes | 5, 6 |
| The final flag is in the wrong place, or chunks follow a final chunk | 5, 6 |
| The final chunk of a part is empty and the part has more than one chunk | 5, 6 |
| For parts 1 to N, the chunk count or the total opened length does not match the padded size in the header | 6 |
| The manifest fails strict decode | 5 |
| Any byte follows the manifest in part 0's plaintext | 5 |
| The number of manifest `parts` differs from the number of header `sizes` | 5 |
| Header `sizes[n-1]` is not `Padme(size)` of manifest entry n | 5, 6 |
| A padding byte is not zero | 6 |
| SHA-256 of the unpadded part differs from the manifest's `sha256` | 6 |
| A part of kind `text` is not valid UTF-8 (S16) | 6 |

Any failure rejects the whole message. Lazy download means parts are fetched and verified one at a time: the owner may open and read the manifest before fetching any other part, and each later part passes every check above on its own when it is fetched.

### Releasing plaintext (S15)

- A chunk's plaintext may be handed to the caller only after that chunk's tag has verified, never before.
- A part is accepted only when its final chunk has verified, its length and padding checks pass, and its SHA-256 matches the manifest.
- Output handed out before a part is accepted is provisional. If the part is later rejected, the caller must discard that output and must not act on it.
- An implementation that buffers a whole part and releases it only once the part is accepted is also conformant. That is the required behavior for parts of kind `secret`.
- The manifest (part 0) is never streamed. It is released only after all of part 0 has verified and decoded.

This follows age. Its specification says "Streaming decryption MUST signal an error if the end of file is reached without successfully decrypting a final chunk", and its manual page (age(1), "Exit status") says partial output on error is generated "only if it was possible to securely authenticate it". Neither says what the caller does with that partial output; the provisional rule above is Nightside's.

## What this does not give (S9)

- **No sender authentication.** Anyone with the descriptor can seal to the owner. That is the point of a drop. Who sent a message is whatever the manifest's `from` says, if anything.
- **Recipients may not see the same message.** A sender can wrap different content keys for different recipients, and ChaCha20-Poly1305 does not commit to its key, so two recipients of one header can open different content. The same sender can also publish two different chunk sets under one header, so one envelope id (spec/schema.md, "Envelope id").
- **The carrier sees the header.** Suite, profile, kids, the number of recipients, padded part sizes, the number of parts, the gate and the sealing marker are all in the clear, and so is the unpadded manifest length (S6).
- **Replay.** A whole valid envelope can be delivered again. It has the same envelope id, so deduplicating by envelope id is the carrier's and the owner's job.
- **No forward secrecy against a recipient key.** HPKE base mode wraps the CEK to the recipient's long-term key. Whoever later gets that private key opens every message wrapped to it that they hold a copy of. Revocation and rotation are in [THREAT_MODEL.md](../THREAT_MODEL.md), "A device key leaks".

## Randomness (S10)

The sealer needs randomness for the CEK (32 bytes) and for each HPKE encapsulation (one per recipient). The core library takes it from the caller and never reads a system RNG. The bytes must come from a cryptographically secure source. This document does not specify a DRBG. Test vectors fix the randomness, so they reproduce byte for byte.

## Receipt phrase, receipt token and receipt id (S17)

Built for 0.4, not yet released. A receipt lets a sender who kept nothing but a few words come back to the drop, see whether the owner has the message, and read the owner's reply. Three values are derived from the words, and they MUST NOT be confused:

| Value | Who holds it | What it is for | Where it travels |
|---|---|---|---|
| Receipt phrase | The sender only | The secret everything else comes from | Nowhere: written down or memorised |
| Receipt token | The sender; the drop sees it when asked | Proves to the drop that the asker holds the phrase | The path of `GET {addr}/receipts/{token}` ([spec/carriers/http.md, H32](carriers/http.md#receipts-get-addrreceiptstoken-h32)) |
| Receipt id | Anyone who sees the header | Lets the drop file the receipt without learning the token | The header's `receipt` (key 3) |

| Constant | Value |
|---|---|
| `RECEIPT_SALT` | `nightside v1 receipt` (20 bytes, hex `6e69676874736964652076312072656365697074`) |
| `TOKEN_INFO` | `nightside v1 receipt token` (26 bytes, hex `6e6967687473696465207631207265636569707420746f6b656e`) |
| `ID_PREFIX` | `nightside v1 receipt id` (23 bytes, hex `6e69676874736964652076312072656365697074206964`) |
| `REPLY_INFO` | `nightside v1 reply key` (22 bytes, hex `6e6967687473696465207631207265706c79206b6579`) |

**The phrase** (schema decision 39). Ten words drawn independently and uniformly from the EFF large wordlist (7,776 words), from the caller's randomness (S10). That is `10 * log2(7,776)`, about 129.2 bits. The phrase's bytes are the ten words in lowercase ASCII, in the order drawn, joined by single spaces (0x20), with nothing before or after. A client that reads a phrase typed by a person folds ASCII letters to lowercase, splits on any run of whitespace, and MUST refuse it unless it is exactly ten words of the list; it then rebuilds the bytes as above.

Why ten words and no slow hash: the receipt id is in the header, which every carrier of the message sees, so anyone holding the header can test guesses of the phrase offline at the cost of one HKDF and one SHA-256 each. A memorable short phrase made safe by a deliberately slow password hash (Argon2, scrypt) would need a primitive that is not in the tree (rule zero, [Library mapping](#library-mapping-informative)). Without one, the phrase itself must carry enough entropy that an offline search is out of reach: about 129 bits, the security level of the 256-bit symmetric keys elsewhere in the protocol against a classical search, and still far beyond reach of a quantum search, which gives at best a square-root speedup that does not parallelise well.

**Derivation.** With HKDF-SHA256 as in [Notation](#notation):

```
PRK_r   = HKDF-Extract(salt = RECEIPT_SALT, IKM = phrase bytes)          ; 32 bytes
token   = HKDF-Expand(PRK_r, info = TOKEN_INFO, L = 32)                  ; receipt token
id      = SHA-256(ID_PREFIX || token)                                   ; receipt id, 32 bytes
```

- The header's `receipt` is exactly `id`, 32 bytes, when a sender sets one (schema decision 40).
- The drop is given `token` and computes `id` from it to find the receipt. It cannot get the phrase or `PRK_r` back from `token`, so it cannot derive the reply key (S18).
- A carrier that holds only the header has `id`. It cannot compute `token` from it (SHA-256 is one-way), so it cannot ask the drop about the receipt.
- A sender MUST draw a fresh phrase for every message, and MUST NOT reuse a phrase, a token or an id across messages.

**Example** (every word is on the list, so a client accepts this phrase; it is the `s17-listed` vector of `test-vectors/v1/receipt/`). For the 66-byte phrase `absurd baffle cable dagger eagle fabric gallery habitat ice jacket`:

```
PRK_r = 5ed8b0f2030bb7a4de7c43b25664aca85487d89d191fff96d7c22e9bfa8c3ad4
token = f1f794655d2d0ff6d7e6f5aba9670885d1c490b4f3588db1d3621bfabb152a1a
        text form: 6h3zizk5fuh7nv7g6wv2szyiqxi4jefu6nmi3motmin7voyvfina
id    = c3d8aa44c3d69718666c672f15bdfcd72ebb69474a57105b12e3c05a3f9863aa
```

## Reply key (S18)

Built for 0.4, not yet released. The manifest's `reply` (key 4) is a one-time public key the owner seals a reply to. It is derived from the receipt phrase, so the sender can re-derive the private key from the words alone:

```
seed    = HKDF-Expand(PRK_r, info = REPLY_INFO || be(suite, 2), L = 32)   ; reply private key
public  = the KEM public key generated from seed, for suite
```

- `suite` is the message's suite (the header's `suite`), and the manifest's `reply` is `{1: suite, 2: public}`.
- `seed` is the reply private key itself, in exactly the form recipient private keys already have: for both launch suites the KEM's private key is a 32-byte seed that the KEM expands. For `xwing` it is the X-Wing decapsulation key and `public` is `GenerateKeyPairDerand(seed)` (draft-connolly-cfrg-xwing-kem-11, sections 5.1 and 5.2.1). For `mlkem1024-p384` it is the 32-byte seed of MLKEM1024-P384 (`Nseed` = `Ndk` = 32, draft-irtf-cfrg-concrete-hybrid-kems-04, section 4.3), expanded as that draft says. This is the KEM's own key generation from a seed, as `kem_key_gen_derand` of `hpke-rs-libcrux` 0.8.1 implements it for both suites, and not HPKE `DeriveKeyPair`, which S2 notes the protocol never uses.
- The info carries the suite, so the same phrase never gives the same seed for two suites.
- Key generation from a seed can fail for `mlkem1024-p384`, with negligible probability, if the P-384 scalar sampling rejects every candidate. A sender MUST derive the reply key right after drawing the phrase, and draw a new phrase if it fails, so a phrase a sender writes down always works.
- A sender sets `reply` only when the header has a `receipt`: without the phrase, nobody could fetch or open the reply. A sender MUST NOT set `reply` on a profile whose "Replies" column in the profile table of spec/nightside.md says No (`secret`, `file`, `report`, `hook`).

The reply itself is an ordinary sealed message (S1 to S8) to this one key, with:

- One wrap, whose `kid` is the 5 bytes `reply` (hex `7265706c79`), and the header `suite` equal to the reply key's suite.
- The header `profile` of the message it answers, and no `receipt`, `gate` or `sealed` field.
- A manifest of type `reply/v1`, with no `reply` key: a reply cannot be answered in 0.4.

The sender opens it as S8 says, with the one recipient key (`kid` `reply`, private key `seed`).

## Reply signature (S19)

Built for 0.4, not yet released. Anyone can seal a message to the reply key, so the sender needs to know a reply comes from the owner. The owner signs it with both owner keys, exactly as it signs a descriptor (schema decision 9) and an owner request (spec/carriers/http.md, H7), under its own context string, so a reply signature can never be taken for either:

```cddl
reply-to-sign = [
  "nightside reply",        ; context
  bstr .size 32,            ; the receipt id of the message answered (S17)
  bstr .size 32,            ; SHA-256 of the reply's compact envelope bytes
]
```

- Signed bytes: the deterministic CBOR of `reply-to-sign`. Ed25519 signs it as pure Ed25519, ML-DSA-87 as pure ML-DSA with an empty context. The signature is an `owner-sig` (spec/schema.md), with exactly the descriptor's owner algorithms.
- The hash covers the whole reply envelope, chunks included, not only its envelope id, because an envelope id does not commit to the chunks (spec/schema.md, "Envelope id").
- The receipt id binds the reply to the message: a drop cannot move a signed reply from one receipt to another.
- The sender verifies the signature with the `owner` keys of the drop's descriptor, after verifying that descriptor and checking its fingerprint against the one the sender trusts (spec/discovery.md, D2 and D3), and before opening the reply. A reply whose signature does not verify is discarded unopened.

## Decisions

| # | Decision | Value | Source | Why |
|---|---|---|---|---|
| S1 | Content key | One random 32-byte CEK per message, from caller randomness | spec/nightside.md, "How sealing works"; RFC 9180 section 6.1 wraps it | One symmetric key for every part, wrapped once per recipient |
| S2 | Wrap | HPKE base mode single-shot seal of the CEK; 0x0051 with HKDF-SHA384, 0x647a with HKDF-SHA256, both ChaCha20Poly1305; `info` `nightside v1 wrap`, empty `aad` | RFC 9180 sections 5.1.1, 6.1; draft-ietf-hpke-pq-05; draft-connolly-cfrg-xwing-kem-11 | Standard KEMs and registry ids; one AEAD across the whole protocol |
| S3 | Envelope id | SHA-256 of the deterministic CBOR header | spec/schema.md decision 20; FIPS 180-4 | Known before any chunk; commits to every header field |
| S4 | Part keys | HKDF-SHA256, salt envelope id, IKM CEK, info `nightside v1 part` plus 8-byte big-endian part number, 32 bytes | RFC 5869 sections 2.2, 2.3 | Binds every part key to the whole header, so a changed header opens nothing |
| S5 | Chunks | STREAM as in age: 11-byte big-endian counter plus final flag byte, empty AAD, ChaCha20-Poly1305, 1 MiB chunks | STREAM (CRYPTO 2015); age spec, "Payload"; RFC 8439 section 2.8 | Detects reorder, drop, duplicate and truncation per chunk; seekable; lazy download |
| S6 | Padding | Parts 1 to N zero-padded to Padme(L); header holds padded sizes; manifest not padded | PURBs paper, Algorithm 1; schema decision 23 | Leaks O(log log M) bits of length at no more than 12% overhead |
| S7 | Seal order | Manifest, CEK, wraps, header, envelope id, part keys, chunks | Follows from S3 and S4 | The id needs the full header before any part key exists |
| S8 | Open and reject | Every check in the reject table rejects the whole message; parts are verified one at a time, manifest first | Follows from S2 to S6 | A message that does not check out is dropped |
| S9 | Limits | No sender auth, no cross-recipient consistency, header visible, replay possible, no forward secrecy | RFC 9180 sections 5.1.1, 9; THREAT_MODEL.md | Stated so no one relies on what is not there |
| S10 | Randomness | Supplied by the caller from a CSPRNG; DRBG not specified; fixed in test vectors | Project rule: core does no I/O | Deterministic tests, no platform RNG in core |
| S11 | Padme below 2 | `Padme(0) = 0`, `Padme(1) = 1`, a Nightside definition | Nightside; the PURBs paper leaves both undefined | The identity is what the formula gives with `z = 0`; a zero-length part stays one 16-byte empty final chunk |
| S12 | Part 0 contents | Exactly one manifest in deterministic CBOR; any byte after it rejects the message | Follows from schema decision 23 (manifest not padded) | One encoding per manifest, nothing for a sender to hide after it |
| S13 | Unique kids | No two wraps in a header and no two recipients in a descriptor share a kid; a decoder rejects either. The opener tries matching wraps in header order and takes the first that opens | Nightside | One wrap per recipient key; a deterministic opening rule |
| S14 | Cover padding | None in wire version 1; Padme on each part is the only padding | Nightside | Keeps version 1 to one padding rule |
| S15 | Releasing plaintext | Per chunk only after its tag verifies; a part is accepted only after all its checks; earlier output is provisional; `secret` parts and the manifest are released only whole | age specification, "Payload"; age(1) | Streams large parts without holding them in memory, without acting on unverified output |
| S16 | Text parts | A part of kind `text` is valid UTF-8 before padding; a sealer refuses one that is not, an opener rejects the message | RFC 3629; Nightside | The kind promises text, and both sides enforce it, so no client has to guess at bytes it shows as text |
| S17 | Receipt | Ten words from the EFF large wordlist (about 129 bits); `PRK_r` = HKDF-Extract(`nightside v1 receipt`, phrase); token = HKDF-Expand(`PRK_r`, `nightside v1 receipt token`, 32); receipt id = SHA-256(`nightside v1 receipt id` \|\| token) | RFC 5869; FIPS 180-4; Nightside | No slow hash in the tree, so the phrase carries the entropy; the drop gets a token it can check and the header carries only its hash |
| S18 | Reply key | seed = HKDF-Expand(`PRK_r`, `nightside v1 reply key` \|\| be(suite, 2), 32), the KEM private key seed; public key by the KEM's key generation from the seed; reply sealed as any message to one wrap with kid `reply` | draft-connolly-cfrg-xwing-kem-11, 5.2.1; draft-irtf-cfrg-concrete-hybrid-kems-04, 4.3; Nightside | The sender re-derives the key from the words alone; the seed is the private key form both launch suites already use |
| S19 | Reply signature | Both owner keys over `["nightside reply", receipt id, SHA-256 of the reply envelope]` | schema decision 9; Nightside | The descriptor's signature scheme under a new context; covers every byte of the reply and binds it to one receipt |
## Library mapping (informative)

Project rule: cryptography only through libcrux, and HPKE only through hpke-rs on its libcrux backend. Versions and licenses below are as resolved by a scratch Cargo build on crates.io in December 2026 (rustc 1.89.0), for the host (aarch64-apple-darwin) and for `wasm32-unknown-unknown` with the library `no_std`.

| Primitive | Crate and version | License | API | `no_std` on wasm32-unknown-unknown | System RNG |
|---|---|---|---|---|---|
| HPKE base mode, both suites | `hpke-rs` 0.8.1 with `hpke-rs-libcrux` 0.8.1 (pulls `hpke-rs-crypto` 0.8.0); feature `draft-ietf-hpke-pq`, `default-features = false` on both | MPL-2.0 (allowed per crate in deny.toml) | `Hpke::<HpkeLibcrux<R>>::new_with_rng(Mode::Base, kem, kdf, AeadAlgorithm::ChaCha20Poly1305, rng)`, then `seal` and `open`; `KemAlgorithm::MlKem1024P384` (0x0051), `KemAlgorithm::XWingDraft06` (0x647a), `KdfAlgorithm::HkdfSha384`, `KdfAlgorithm::HkdfSha256` | Yes | No, if `hpke-rs-libcrux` default features are off: its default feature `sys-rng` (and the `hpke-rs` feature `libcrux`) pull in the system RNG. With `new_with_rng`, every HPKE random byte comes from the caller's `TryCryptoRng` |
| SHA-256 | `libcrux-sha2` 0.0.10 | Apache-2.0 | `sha256(&[u8]) -> [u8; 32]`; incremental hashing through the `Digest` trait for large parts | Yes | No |
| HKDF-SHA256 | `libcrux-hkdf` 0.0.10, with `libcrux-secrets` 0.0.8 for its input types | Apache-2.0 | `Hkdf::<Sha2_256>::extract` and `expand` | Yes | No |
| ChaCha20-Poly1305 | `libcrux-chacha20poly1305` 0.0.11 | Apache-2.0 | `encrypt` and `decrypt` with a 32-byte key and 12-byte nonce; output is ciphertext followed by tag; one call takes at most `u32::MAX` bytes, far above `CHUNK` | Yes | No |

Every primitive is available directly from libcrux; there is no blocker. `libcrux-aead` 0.0.11 is pulled in by `hpke-rs-libcrux` and also offers ChaCha20-Poly1305. All libcrux crates are pre-1.0 (0.0.x) and should be pinned with `=`, as spec/suites.md already says.

The scratch build replayed the draft-ietf-hpke-pq-05 test vectors A.5 (MLKEM768-X25519, HKDF-SHA256, ChaCha20Poly1305) and A.6 (MLKEM1024-P384, HKDF-SHA384, AES-256-GCM) through `hpke-rs`: `DeriveKeyPair(ikmR)` gave the published `pkRm` and opening the published `enc` and `ct` gave the published `pt`. It measured `enc` at 1,120 and 1,665 bytes and `key` at 48 bytes for the two suites, a full sealed chunk at 1,048,592 bytes and an empty final chunk at 16 bytes, and confirmed that a chunk fails to open under the wrong flag, the wrong counter, another part number or another envelope id. `hpke-rs` 0.8.1 documents its post-quantum support as validated against draft-ietf-hpke-pq-04; the replay above covers -05.

## Sources

| Construction | Document | Section | Link |
|---|---|---|---|
| HPKE base mode, `SetupBaseS`/`SetupBaseR` | RFC 9180, Hybrid Public Key Encryption | 5.1.1 | [rfc9180](https://www.rfc-editor.org/rfc/rfc9180.html#section-5.1.1) |
| HPKE single-shot seal and open | RFC 9180 | 6.1 | [rfc9180](https://www.rfc-editor.org/rfc/rfc9180.html#section-6.1) |
| HPKE KDF and AEAD ids, Nt | RFC 9180 | 7.2, 7.3 | [rfc9180](https://www.rfc-editor.org/rfc/rfc9180.html#section-7.2) |
| HPKE successor (obsoletes RFC 9180 if approved; same section numbers 5.1.1 and 6.1) | draft-ietf-hpke-hpke-06 | 5.1.1, 6.1 | [datatracker](https://datatracker.ietf.org/doc/html/draft-ietf-hpke-hpke) |
| KEM 0x0051 MLKEM1024-P384, 0x647a MLKEM768-X25519, Nenc, test vectors | draft-ietf-hpke-pq-05 | 4, 6, 8.2, A.5, A.6 | [datatracker](https://datatracker.ietf.org/doc/html/draft-ietf-hpke-pq) |
| MLKEM768-X25519 identical to X-Wing | draft-irtf-cfrg-concrete-hybrid-kems-04 | MLKEM768-X25519 | [datatracker](https://datatracker.ietf.org/doc/html/draft-irtf-cfrg-concrete-hybrid-kems) |
| X-Wing KEM, use in HPKE, codepoint 0x647a | draft-connolly-cfrg-xwing-kem-11 | 5.6, 7 | [datatracker](https://datatracker.ietf.org/doc/html/draft-connolly-cfrg-xwing-kem) |
| HPKE KEM and KDF registries | IANA HPKE registry | KEM and KDF identifiers | [iana](https://www.iana.org/assignments/hpke/hpke.xhtml) |
| HKDF extract-then-expand | RFC 5869 | 2.2, 2.3 | [rfc5869](https://www.rfc-editor.org/rfc/rfc5869.html#section-2.2) |
| ChaCha20-Poly1305 AEAD | RFC 8439 | 2.8 | [rfc8439](https://www.rfc-editor.org/rfc/rfc8439.html#section-2.8) |
| STREAM variant, nonce layout, empty final chunk | age (C2SP) | Payload | [c2sp.org/age](https://c2sp.org/age) (age-encryption.org/v1 redirects to the same text) |
| Streaming output only after authentication | age(1) manual page | Exit status | [doc/age.1.ronn](https://github.com/FiloSottile/age/blob/main/doc/age.1.ronn) |
| STREAM | Hoang, Reyhanitabar, Rogaway, Vizár, "Online Authenticated-Encryption and its Nonce-Reuse Misuse-Resistance", CRYPTO 2015, LNCS 9215, pp. 493 to 517 | | [doi 10.1007/978-3-662-47989-6_24](https://doi.org/10.1007/978-3-662-47989-6_24), [ePrint 2015/189](https://eprint.iacr.org/2015/189) |
| Padme | Nikitin, Barman, Lueks, Underwood, Hubaux, Ford, "Reducing Metadata Leakage from Encrypted Files and Communication with PURBs", PoPETs 2019 (4), pp. 6 to 33 | 4.4, Algorithm 1 | [PoPETs](https://petsymposium.org/popets/2019/popets-2019-0056.pdf), [arXiv 1806.03160](https://arxiv.org/abs/1806.03160) |
| SHA-256 | FIPS 180-4 | 6.2 | [NIST](https://csrc.nist.gov/pubs/fips/180-4/upd1/final) |
| X-Wing decapsulation key as a 32-byte seed, `GenerateKeyPairDerand` (S18) | draft-connolly-cfrg-xwing-kem-11 | 5.1, 5.2, 5.2.1 | [datatracker](https://datatracker.ietf.org/doc/html/draft-connolly-cfrg-xwing-kem) |
| MLKEM1024-P384 `Nseed` and `Ndk` of 32 bytes (S18) | draft-irtf-cfrg-concrete-hybrid-kems-04 | 4.3 | [datatracker](https://datatracker.ietf.org/doc/html/draft-irtf-cfrg-concrete-hybrid-kems) |
| `kem_key_gen_derand`: KEM key pair from a seed (S18) | `hpke-rs-crypto` 0.8.0 `HpkeCrypto`; `hpke-rs-libcrux` 0.8.1 source, `kem_key_gen_derand` for `MlKem1024P384` and `XWingDraft06` | trait docs; `src/lib.rs` | [docs.rs](https://docs.rs/hpke-rs-crypto/0.8.0/hpke_rs_crypto/trait.HpkeCrypto.html) |
| EFF large wordlist, 7,776 words (S17) | Electronic Frontier Foundation, "Dice-generated passphrases" | whole | [eff.org/dice](https://www.eff.org/dice) |
| Deterministic CBOR | RFC 8949 | 4.2.1 | [rfc8949](https://www.rfc-editor.org/rfc/rfc8949.html#section-4.2.1) |

Fetched and checked: every row except two. The STREAM paper's PDF refused automated download (HTTP 403); its ePrint abstract page and its CRYPTO 2015 listing were checked, and the nonce layout used here is taken from the age specification, which cites it. FIPS 180-4 and RFC 8949 were not re-fetched; they are cited as spec/schema.md already uses them.
