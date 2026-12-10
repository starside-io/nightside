# Test vectors

The upload, receipt, reply and discovery vectors (0.3 and 0.4) cover what ships from version 0.4.0 on, which carries the 0.3 work and the 0.4 work together (there was no 0.3.0 release). The file, QR, DNS and folder vectors cover the 0.5 carriers, built on the 0.5 branch and not yet released.

Test vectors for Nightside wire version 1, in twelve sets:

- Encoding vectors (`v1/valid/`, `v1/invalid/`): deterministic CBOR (RFC 8949) for the wire format of `spec/schema.md`. Every implementation must match them byte for byte.
- Sealed vectors (`v1/sealed/`): whole messages sealed and opened as `spec/sealing.md` defines. Every implementation must open them; see below.
- Signed vectors (`v1/signed/`): descriptors signed by real owner keys as `spec/schema.md`, "Owner key, signature and fingerprint", defines. Every implementation must verify the valid ones, reject the invalid ones and compute the same fingerprint; see below.
- HTTP carrier vectors (`v1/http/`): the bodies, owner request signatures and drop checks of `spec/carriers/http.md`, its no-script paths, and its uploads and reading by pieces. Every client and drop must match them; see below.
- Armor vectors (`v1/armor/`): the armor text block and the `.nightside` file form of `spec/armor.md`. Every encoder and decoder must match them; see below.
- Receipt vectors (`v1/receipt/`): the receipt phrase and its derivations of `spec/sealing.md` S17 and S18; see below.
- Reply vectors (`v1/reply/`): a message with a receipt, the owner's signed reply and the `receipt-state` bodies of S18, S19 and `spec/carriers/http.md` H32; see below.
- Discovery vectors (`v1/discovery/`): addresses, the `_nightside` TXT record and DNS over HTTPS messages of `spec/discovery.md`; see below.
- File, QR, DNS and folder carrier vectors (`v1/file/`, `v1/qr/`, `v1/dns/`, `v1/folder/`): the carriers of `spec/carriers/file.md`, `qr.md`, `dns.md` and `folder.md`; see "Carrier vectors (0.5)" below.

## Layout

```
v1/
  index.json         every vector: name, object, file, and a description or reason
  generate.py        the generator
  valid/NAME.cbor    raw binary CBOR, one object per file
  valid/NAME.diag    the same value in CBOR diagnostic notation, for humans
  invalid/NAME.cbor  raw bytes that must be rejected
  sealed/            sealed messages, see "Sealed vectors"
  signed/            signed descriptors, see "Signed vectors"
  http/              HTTP carrier vectors, see "HTTP carrier vectors"
  file/ qr/ dns/ folder/
                     the 0.5 carrier vectors, see "Carrier vectors (0.5)"
```

`object` in `index.json` is one of `descriptor`, `unsigned-descriptor`, `descriptor-to-sign`, `header`, `manifest` or `envelope`. Entries are sorted by name.

## What an implementation must do

- Valid: decoding the file as its object succeeds, and re-encoding the result gives the identical bytes. A `descriptor-to-sign-X` vector is not decoded on its own: it must equal the signed bytes of `unsigned-descriptor-X` (and of `descriptor-X` where that exists).
- Invalid: decoding the file as its object fails. Each invalid vector breaks exactly one rule, named in its `reason`.

## Regenerating

```
python3 test-vectors/v1/generate.py
```

The generator uses the Python 3 standard library only and encodes CBOR by hand, so it does not depend on any Nightside implementation. Running it twice produces identical files.

## Scope

The encoding vectors cover encoding only. Every key, signature, encapsulated key, wrapped key, hash and ciphertext byte in them is a placeholder, not real key material. The sealed and signed vectors below are real cryptography.

## Sealed vectors

### Layout

```
v1/sealed/
  index.json            every sealed vector: name, file, suite, and a description (valid)
                        or a base and reason (invalid). Sorted by name. Also, under
                        `streamed`, the vectors defined by rule (below), in full.
  NAME.cbor             a compact envelope (spec/schema.md, "Compact envelope")
  NAME.json             what is needed to open it and to check every step
  invalid/NAME.cbor     an envelope that must fail to open with the keys given
  invalid/NAME.json     its keys, the valid vector it was made from, and the reason
```

`NAME.json` of a valid vector holds, as lowercase hex unless noted:

- `suite` and `profile` (names), `recipients` (each `kid`, `public_key`, `private_key`; any one of them opens the message). The private key is the 32-byte KEM private key seed defined by the HPKE KEM (`SerializePrivateKey` of draft-ietf-hpke-pq-05): the X-Wing seed for `xwing`, the MLKEM1024-P384 seed for `mlkem1024-p384`.
- `seed`: informative only (see below).
- `cek`, `envelope_id`, `prk`, `part_keys` (part 0 to N): the intermediate values of spec/sealing.md S1, S3 and S4.
- `header` (the header CBOR bytes, as hashed for the envelope id) and `manifest` (the manifest CBOR bytes, the plaintext of part 0).
- `parts`: for each part 1 to N, its `size`, `padded` size, `sha256`, and either its `plaintext` (parts up to 4 KiB) or a `plaintext_rule` for larger parts (byte i is i mod 251).

`invalid/NAME.json` holds the `recipients` of its `base` vector, the `base` name, the `row` of the spec/sealing.md S8 reject table it breaks, and a one-sentence `reason`. Each invalid vector differs from its base by exactly one defect.

Every row of the S8 reject table has at least one invalid vector, except:

- "The final chunk of a part is empty and the part has more than one chunk": the smallest such envelope needs a full 1,048,592-byte chunk before the empty one, which would take `sealed/` past its size budget of about 1.5 MiB. The row is tested in nightside-core (`row_16_empty_final_chunk_after_full` in `tests/seal_open.rs`, and a unit test in `src/opening.rs`).

### Vectors defined by rule

A part of three or more chunks needs a padded size above 2 MiB: the smallest, 2,097,153 bytes, pads to 2,162,688 (spec/sealing.md S6) and seals to 1,048,592 + 1,048,592 + 65,552 bytes, an envelope of 2,164,071 bytes. That is more than the size budget of `sealed/` (about 1.5 MiB), so such a vector is defined by rule instead of stored. Each entry of `streamed` in `index.json` holds what `NAME.json` holds for a stored vector (recipients and private keys, `seed`, `cek`, `envelope_id`, `prk`, `part_keys`, `header`, `manifest`, and `parts` with the `plaintext_rule`), and in place of the envelope:

- `part0`: the chunks of part 0, in full.
- for each part, `chunks`: the `index`, `length` and `sha256` of every sealed chunk.
- `envelope`: the `length` and `sha256` of the compact envelope.

To check one, compute the plaintext from the rule, seal it with the content key: the part keys from `cek` and `envelope_id`, every chunk as spec/sealing.md S5 says, and compare each chunk's SHA-256; or build the envelope `[header, part0, part 1 chunks]` and open it as a valid vector. `xwing-three-chunk-part` is the one such vector: one `file` part, sealed by streaming (`Sealer` in nightside-core, spec/sealing.md S7 "Streaming") and checked against whole-message sealing, which gives the same bytes.

### What an implementation must do

- Valid: open the envelope with each listed recipient key; the envelope id, the manifest and every part's plaintext must equal the JSON.
- Invalid: opening the envelope with the listed keys, including every part, must fail.
- Sealing does **not** have to reproduce these bytes. Randomness is supplied by the caller and spec/sealing.md S10 specifies no generator, so a sealer's output is implementation specific. The `seed` field records the 32 bytes of entropy nightside-core seeded its generator with (the HMAC-DRBG of hpke-rs-libcrux; the content key is its first 32 bytes, then each wrap's encapsulation randomness in header order). It is information about this implementation, not part of the protocol, and spec/sealing.md S10 stays as written.

The intermediate values let a reviewer check the symmetric steps with any SHA-256, HMAC-SHA256 and ChaCha20-Poly1305: the envelope id from `header`, the PRK and every part key from `cek` and `envelope_id`, and every chunk of the envelope. The HPKE wrap is the one step that needs an HPKE implementation of the suite.

### Provenance

There is no second implementation yet. These vectors are produced by nightside-core with fixed seeds, and nightside-core's cryptography is checked against published known-answer tests: SHA-256 (FIPS 180-4), HKDF-SHA256 (RFC 5869), ChaCha20-Poly1305 (RFC 8439), and HPKE with draft-ietf-hpke-pq-05 vectors A.5 and A.6. The `xwing` suite matches A.5 exactly. `mlkem1024-p384` with ChaCha20-Poly1305 has no published HPKE vector (A.6 uses AES-256-GCM), so these are the first vectors for that combination. Treat them as one implementation's output, checked as above, until a second implementation opens them.

### Regenerating

```
cargo run -p nightside-core --example sealed-vectors --features seal,open,hazmat
```

The `hazmat` feature is needed because the JSON carries the content key, the PRK and the part keys.

The inputs, keys and seeds are defined in `crates/nightside-core/tests/support/sealed.rs`. Running the example twice writes identical files, and `cargo test -p nightside-core --all-features` regenerates every file in memory and compares it byte for byte with the one on disk, the `streamed` entries of `index.json` included.

## Signed vectors

### Layout

```
v1/signed/
  index.json            every signed vector: name, file, expect, and a description (valid)
                        or a base and reason (invalid). Sorted by name.
  NAME.cbor             a full descriptor (spec/schema.md, "Descriptor"), signed
  NAME.json             what is needed to check the signature and the fingerprint
  invalid/NAME.cbor     a descriptor that verification must reject
```

`expect` in `index.json` is `valid`, or for an invalid vector the nightside-core error it fails with: `SignatureInvalid` (a signature does not verify), `InvalidLength` (a signature of the wrong length), `AlgorithmSet` (`owner` or `sig` does not hold exactly -19 and -50) or `ArchiveNotAllowed` (`archive` set on a profile other than `tip`).

`NAME.json` of a valid vector holds, as lowercase hex unless noted:

- `fingerprint` (32 bytes) and `fingerprint_base32` (its 52-character text form): SHA-256 of `owner_key_cbor`, the deterministic CBOR of the `owner` map exactly as it sits inside the descriptor.
- `signing_bytes`: the deterministic CBOR of `["nightside descriptor", unsigned-descriptor]`, the bytes both signatures cover.
- `owner_ed25519_seed` (the 32-byte RFC 8032 private key) and `owner_ml_dsa_87_seed` (the 32-byte FIPS 204 seed `xi`), and `ml_dsa_87_rnd`, the 32-byte hedged randomness of the ML-DSA-87 signature. Ed25519 is deterministic, so these three reproduce both signatures exactly.
- `owner_entropy` and `sign_entropy`: informative only, the entropy nightside-core seeded its generator with to derive the two seeds and `rnd` (see "Sealed vectors" for why this is not part of the protocol).

The recipient public keys are real keys generated from fixed seeds; they play no part in the signature beyond being signed bytes.

Each invalid vector starts from `minimal` and has exactly one defect, named in its `reason`: a flipped bit in either signature, a changed body byte, either owner key swapped for another valid key, a signature over the unsigned descriptor without the context wrapper, an ML-DSA-87 signature made with a non-empty context, a signature of the wrong length, a missing algorithm in `owner` or `sig`, or `archive` on a profile other than `tip`. The three missing-algorithm vectors (`owner-only-ed25519`, `sig-missing-ed25519`, `sig-missing-ml-dsa-87`) are already rejected by a strict decoder, since the schema requires exactly -19 and -50 in both maps. So are the two archive vectors (`archive-on-file`, `archive-on-secret`), whose signatures are valid over their body: the schema allows `archive` on `tip` only (spec/schema.md, decision 37). The others decode and fail only at verification.

### What an implementation must do

- Valid: decode the descriptor, re-encode it to the identical bytes, verify both signatures (pure Ed25519 and pure ML-DSA-87 with an empty context) over the signed bytes, and compute the fingerprint and its base32 form given in the JSON.
- Invalid: decoding and verifying must fail.
- Signing from the listed seeds and `rnd` must reproduce the signatures byte for byte.

### Provenance

These vectors are produced by nightside-core with fixed seeds. Its Ed25519 is checked against RFC 8032 section 7.1 (TEST 1 to 3), its ML-DSA-87 against NIST ACVP vectors for FIPS 204 (key generation, pure external signing both hedged and deterministic with an empty context, and a failing verification), and its base32 against RFC 4648 section 10.

### Regenerating

```
cargo run -p nightside-core --example signed-vectors --features open
```

The inputs and seeds are defined in `crates/nightside-core/tests/support/signed.rs`. Running the example twice writes identical files, and `cargo test -p nightside-core --features open` regenerates every file in memory and compares it byte for byte with the one on disk.

## HTTP carrier vectors

### Layout

```
v1/http/
  index.json              every vector, in ten lists (uploads, receipts, examples,
                          descriptors, envelopes, owner_requests, messages,
                          noscript_headers, noscript_pages, noscript_requests), each
                          sorted by name but noscript_headers
  examples/NAME.cbor      the worked examples of spec/carriers/http.md, byte for byte
  descriptors/NAME.cbor   signed descriptors a drop is configured with
  envelopes/NAME.cbor     envelopes with one defect each, made from sealed/xwing-one-recipient
  requests/NAME.json      one owner request each, as a drop receives it
  noscript/pages/NAME.html      the HTML pages of the no-script paths, byte for byte
  noscript/requests/NAME.bin    whole request bodies the form rule below does not build
  uploads/NAME.json       one upload scenario each: requests to one fresh drop, in order
  receipts/NAME.json      one receipt scenario each, in the form of an upload scenario
```

- `examples`: the 15 `error` bodies (H4), the H8 inbox and empty inbox, the H10 ack body and the H7 `request-to-sign`. Each must decode strictly as its `object` and encode back to the same bytes.
- `descriptors`: signed with the owner key of `signed/minimal.cbor` (seeds in `signed/minimal.json`). `drop` is `start` when a 0.1 drop starts with it, or `refuse` with the reason (H11).
- `owner_requests`: each JSON holds the descriptor it is checked against (`signed/minimal.cbor`), the drop's clock `now`, the `method`, the request `target` as received, the `body` (hex) and every `Authorization` field value. `expect` is `valid` or `RequestAuth`. A valid one also holds its `request_to_sign`, the `replay_hash` the drop keeps for H7 check 9, its `time`, `nonce` and `ml_dsa_87_rnd`, and the owner seeds: with those, both signatures are reproducible. Each invalid one starts from the valid `base` and has exactly one defect, named in its `reason`, covering every check of H7 "Verifying" but the replay cache, which needs drop state.
- `messages`: one `POST /v1/messages` each, with the `descriptor` and the `body` as paths under `v1/` (most bodies are existing `sealed/` and `sealed/invalid/` files, used by reference), the one `content_type` value (or `null` for none), the carrier address the request came `via` (or `null` when the drop cannot tell), whether the drop has `room`, and the expected `status` and `code`. An accepted one (204) also gives the `profile` and the `ttl` (H11). Every row of the H6 reject table has at least one vector, except the rate limit (429 `busy`), which is the drop's own policy and not a function of the request.

### No-script paths

The three endpoints of H17 to H20 (`GET {addr}/paste`, `POST {addr}/paste`, `POST {addr}/file`), every address path `/v1`.

- `noscript_pages`: `paste`, the no-script page of `descriptors/drop.cbor` (H20); `sent`, the one success page (H19); and `error-CODE` for each of the ten codes a `POST` to these paths can get. Each with its `status` and `code`.
- `noscript_headers`: the header fields of every page, in order, `Date` left out (it comes first). A 429 or 503 page adds `Retry-After` after them. `Onion-Location` (spec/carriers/onion.md, O7) is not in the set: it is an option, and the vectors run without it.
- `noscript_requests`: one request each, with the `descriptor`, whether the drop offers the paths (`no_script`), the `method`, the request `target`, the one `content_type` (or `null`), the `body`, the carrier address it came `via`, whether the drop has `room`, and the expected `status` and `code`. `answer` is `page` (the body is the file `expected`, an HTML page), `cbor` (the body is `expected`, the CBOR error body of `code`) or `empty`; a 405 gives its `allow`.

The body is `null` (none), a whole file under `noscript/requests/` when `form` is `null`, or built by the form rule from the envelope at `body` when `form` is one of:

| `form` | Target | The one part |
|---|---|---|
| `paste` | `/v1/paste` | `Content-Disposition: form-data; name="armor"`; the canonical block of spec/armor.md, A2, of the envelope's bytes, with every `LF` written as `CR LF` (as a browser sends a textarea) |
| `file-binary` | `/v1/file` | `Content-Disposition: form-data; name="file"; filename="message.nightside"` and `Content-Type: application/octet-stream`; the envelope's bytes |
| `file-armor` | `/v1/file` | `Content-Disposition: form-data; name="file"; filename="message.txt"` and `Content-Type: text/plain`; the canonical block with `LF` line endings (as the CLI writes it) |

The whole body is `--nightsideexample7d3f`, CR LF, the part's header lines each ending in CR LF, CR LF, the content, CR LF, then `--nightsideexample7d3f--` and CR LF, with `Content-Type: multipart/form-data; boundary=nightsideexample7d3f`: the framing of the H18 example. A2 is applied to any bytes here, envelopes that fail H6 included, which the armor encoder itself refuses. `paste-h18-example` and `file-h18-example` are this rule's output for `sealed/xwing-one-recipient`, 2,000 and 1,501 bytes, as H18 states.

Every `messages` vector is sent by each of the three forms (`paste-NAME`, `file-binary-NAME`, `file-armor-NAME`) and expects the same status and code, with the success page for a 204 (H18 step 6), except the `media-type-*` vectors (the CBOR `Content-Type` a form never sends; the form's own are below) and the `drop-offers-secret` vectors (a drop refuses to start with it). The other requests cover each step of H18 (wrong media type and the urlencoded form encoding, 415; no part, two parts, a named submit button, a wrong part name, `Content-Transfer-Encoding`, LF framing and a folded header line, 400; an empty file and an empty paste, 400; a body one byte over `A(C) + 4,096` and an armored envelope of `C + 1` bytes, 413, each next to the same at the cap), the page, `HEAD`, a query, 405 on each path, the preflight, and a drop that does not offer the paths (404 `not-found` in CBOR).

### Uploads (0.3)

`uploads`: one scenario per file, for `spec/carriers/http.md` H23 to H29: opening an upload (valid, every reject in step order, a repeat, the quota and the cap on open uploads), the `upload-state` (empty, partial, bitmaps of 8, 9 and 1,024 chunks and of several parts), chunks (valid, a repeat, a conflict, every wrong length, slots out of range and numbers that are not canonical or overflow, the media type, after expiry), commits (valid, incomplete, part 0 faults, over the message cap, a message already held, a retry, after an ack), reading by head and chunk (owner authentication first, out of range, `Range` ignored, a message posted whole), the inbox `size`, the expiry of an upload, an ack that deletes the upload and the open after it, the sweep, and a drop that takes no uploads, by its descriptor or by its operator. `same-message-compact` and `same-message-upload` send `xwing-three-chunk-part` both ways and must read the same (decision 58).

Each file holds the `descriptor` (a path under `v1/`), the `message` the scenario sends (a sealed vector file, or `streamed:xwing-three-chunk-part`, the vector `sealed/index.json` defines by rule), whether the drop takes uploads (`uploads`), its `max_open_uploads` and `quota` (only 0, so every store answers alike), and the `steps`. A step is a request at the drop's clock `now`: its `method`, `target`, one `content_type`, a `range` field the drop must ignore, the `authorization` of an owner request (signed with the owner key of `signed/minimal.cbor` at `now`), the `body`, and the expected `status`, `code`, `allow` (on a 405), `methods` (`Access-Control-Allow-Methods` on a preflight) and `response` body. Or a step is a sweep at `now` (`"sweep": true`) after which the drop holds `chunks_left` chunk entries; a drop that sweeps when it starts runs it by starting at that time on the same store.

Large bodies are defined by rule rather than stored. A `body` or `response` is `null` (none), `{"hex": ...}`, `{"chunk": [part, n]}` (that chunk of the scenario's message: for a file, of its compact envelope; for `xwing-three-chunk-part`, sealed again with ChaCha20-Poly1305 from its part key and plaintext rule in `sealed/index.json`, spec/sealing.md S5, and checked against the listed SHA-256), `{"fill": [byte, length]}`, or `{"envelope": true}` (the message's compact envelope). Every expected answer is built from the wire objects (the `upload-state`, the `inbox`, the envelope head, the chunk), not by running a drop. The new descriptors are `drop-huge` (compact cap 4,194,304, so the three-chunk message can be posted whole), `drop-message-cap` (compact 1,200, message 1,300) and `drop-no-uploads` (message equal to compact).

Times start at 2026-12-10T10:00:42Z, in the hour of the H24 example: an upload opened then expires at 1796986800. A drop runs each step at its `now` (`nightside-drop --insecure-test-clock`, `serve.js --insecure-test-clock`, or the `now` option of `createDrop`), and must make every new upload's generation random, as the steps after an expiry or an ack show.

### Receipts (0.4)

`receipts`: one scenario per file, for `spec/carriers/http.md` H32 to H34, in the step format of the upload scenarios: a receipt filed by `POST /v1/messages` (`held`), by `POST /v1/paste` and `POST /v1/file` (`filed-by-paste`, `filed-by-file`) and by an upload's commit and not its open (`filed-by-upload`); `GET /v1/receipts/{token}` held, acknowledged (`acknowledged` for a profile that does not archive, `acknowledged-archive` for one that does), with a reply, and every miss (`receipt-misses`: a token never filed, the receipt id in place of the token, upper case, one character short or long, characters outside the alphabet, all 404 with the same body; a query, another method, a preflight); the receipt's lifetime (`expired`); `POST /v1/replies/{receipt-id}` (`reply`: the reply taken, the same bytes again 204, other bytes 409 `conflict`; `reply-after-ack`; `reply-rejects`: one failing request per check of H33, in its order, owner authentication first, an unsigned request over the body cap included; `reply-suite`: an `xwing` reply on a drop whose descriptor lists `mlkem1024-p384` only); a message with a 31-byte receipt, taken and filing nothing (`short-receipt`); a repeat of a message filing nothing new (`duplicate`); two messages with one receipt id, the first kept with its expiry (`first-kept`); and a drop with receipts off (`receipts-off`).

Each file holds the `descriptor`, the `message` (always `reply/xwing/message.cbor`, a tip sealed with a receipt to kid `6b31`, which every descriptor here lists), the receipt `token` in its text form and the `receipt_id` in hex (both from the phrase of `reply/xwing/vector.json`), whether the drop offers receipts (`receipts`) and the no-script paths (`no_script`), and the `steps`, as for uploads, with no sweep step. The other messages are given in hex in their steps: the same message with profile `contact` (the same receipt id, a profile `drop.cbor` does not archive), with a receipt of 31 bytes, and `reply/mlkem1024-p384/message.cbor`. The replies are `reply/xwing/reply.cbor` and `reply/mlkem1024-p384/reply.cbor` signed again with the owner key of `signed/minimal.cbor`, the owner of every descriptor here; `reply/xwing/signed-reply.cbor` is the reply signed by another owner; the replies that fail step 5 of H33 carry real owner signatures, so each fails one check only. A no-script answer is the HTML page of `noscript/pages/`. Times start at 2026-12-10T10:00:42Z: a `contact` message committed then expires, with its receipt, at 1796986800.

### What an implementation must do

- A client signs owner requests that a drop verifies: the valid requests must verify against their descriptor at `now`, and signing with the listed seeds, `nonce`, `time` and `ml_dsa_87_rnd` must reproduce the token.
- A drop must accept every valid owner request, reject every invalid one with 401 `auth`, and answer every message vector with its status and code. For `drop-offers-secret`, which a drop refuses to start with, the expected code is that of the H6 checks alone.
- A drop that offers the no-script paths must answer every `noscript_requests` vector with its status, the exact bytes of its expected body, and, on a page, exactly the `noscript_headers` fields; and must store for each accepted one exactly what the same envelope stores through `POST /v1/messages`.
- A drop that takes uploads must answer every step of every `uploads` scenario with its status and the exact bytes of its expected body, and hold the listed number of chunk entries after each sweep.
- A drop that offers receipts must answer every step of every `receipts` scenario with its status and the exact bytes of its expected body; one that does not must answer as `receipts-off` does.

### Provenance

These vectors are produced by nightside-carriers and nightside-core with fixed seeds, from the existing `sealed/` and `signed/` files. The worked examples were also encoded by hand with a standalone script and match the hex in spec/carriers/http.md. The pages are those of nightside-carriers, which both the Rust drop and `@starside-io/nightside-drop` serve; the conformance suite checks both against them.

### Regenerating

```
cargo run -p nightside-carriers --example http-vectors --features drop,client
```

The inputs and seeds are defined in `crates/nightside-carriers/tests/support/http.rs`, the no-script vectors in `tests/support/noscript.rs` next to it, the upload scenarios in `tests/support/uploads.rs`, and the receipt scenarios in `tests/support/receipts.rs`. Running the example twice writes identical files, and `cargo test -p nightside-carriers --all-features` regenerates every file in memory and compares it byte for byte with the one on disk.

## Armor vectors

The armor text block and the `.nightside` file form of `spec/armor.md` (A1 to A6). Every input is built from the envelopes in `sealed/` and `http/envelopes/`, which are only referenced, never copied or changed.

### Layout

```
v1/armor/
  index.json              every vector, in three lists (encode, decode, file), each sorted by name
  encode/NAME.txt         the canonical block of sealed/NAME.cbor
  valid/NAME.txt          decoder inputs that decode to an envelope
  invalid/NAME.txt        decoder inputs that must fail
  file/NAME.nightside     file form inputs that no other list already has
```

Every path in `index.json` is relative to `v1/`, because the lists name files in `sealed/` and `http/envelopes/` as well as in `armor/`.

- `encode`: `envelope`, the envelope, and `file`, its canonical block (A2). Every valid sealed vector but `xwing-large-part`, whose 1.4 MB block would more than double the size of the vectors; the crate tests armor it and decode it back. The set has envelopes with 0, 1 and 2 padding characters and two whose last line is exactly 64 characters (`mlkem1024-p384-three-recipients`, `xwing-three-recipients`). `xwing-one-recipient` is the example of A6.
- `decode`: `file`, the input; `compact_cap`, the `C` to decode with; `expect`, one of `valid`, `invalid` or `too-large`. A valid one names the `envelope` it decodes to; a failing one names the `rule` of A3 it breaks and gives a `reason`. Every `encode` block is also a `decode` vector (`canonical-NAME`).
- `file`: as `decode`, for `read_nightside_file` (A5): the input is a binary envelope when its first byte is 0x80 to 0x9B, and armor text otherwise.

The rules, in the order a decoder may find them:

| `rule` | Result | Breaks |
|---|---|---|
| `too-long` | `too-large` | The input is longer than `A(C)` (A4), checked before anything is read |
| `no-begin` | `invalid` | No line equal to `-----BEGIN NIGHTSIDE MESSAGE-----` |
| `no-end` | `invalid` | No line equal to `-----END NIGHTSIDE MESSAGE-----` after it |
| `boundary-in-body` | `invalid` | A line between them starts with `-----` |
| `empty-body` | `invalid` | The body is empty once whitespace is removed |
| `character` | `invalid` | A byte outside the base64 alphabet and `=` |
| `padding` | `invalid` | `=` other than as the last one or two characters |
| `length` | `invalid` | The body length is not a multiple of 4 |
| `pad-bits` | `invalid` | The pad bits of the last group are not zero |
| `envelope-over-cap` | `too-large` | The envelope is longer than `C`; for a binary file, the file is |

A decoder reports only the result, `invalid` or `too-large`; the rule says which check the vector was built to fail, and nightside-armor's tests check it.

### What an implementation must do

- An encoder must produce each `encode` block from its envelope byte for byte, and refuse bytes that do not decode strictly as an envelope.
- A decoder must give each `decode` vector its result with the `compact_cap` given: the exact bytes of `envelope`, or the failure. A file reader must do the same for each `file` vector.
- `not-an-envelope` decodes to `http/envelopes/trailing-byte.cbor`, which strict envelope decode rejects: the decoder does not decode the CBOR, its caller does.

### Provenance

These vectors are produced by nightside-armor. Its tests check that `encode/xwing-one-recipient.txt` is the block printed in `spec/armor.md`, A6, byte for byte, with the length (1,870 bytes) and SHA-256 the spec states, and check every `encode` block against a second, bit-at-a-time base64 written in the tests. The conformance suite checks that `@starside-io/nightside/armor` agrees on every vector.

### Regenerating

```
cargo run -p nightside-armor --example armor-vectors
```

The inputs are defined in `crates/nightside-armor/tests/support/vectors.rs`. Running the example twice writes identical files, and `cargo test -p nightside-armor` regenerates every file in memory and compares it byte for byte with the one on disk.

## Receipt vectors

The receipt phrase and its derivations of `spec/sealing.md` S17 and S18 (0.4).

### Layout

```
v1/receipt/
  index.json     the derivation vectors (name, file, whether every word is on the list)
                 and the parse cases file
  NAME.json      a phrase and every value derived from it, as lowercase hex unless noted:
                 phrase, phrase_hex, on_list, prk_r, token, token_text (52 characters),
                 receipt_id, receipt_id_text, and for each launch suite reply_seed_SUITE
                 and reply_public_SUITE. A drawn vector also gives draw_entropy and draw_suite.
  parse.json     phrases as a person types them, each with the canonical phrase a client
                 rebuilds or "InvalidPhrase"
```

`s17-listed` is the worked example of S17 and reproduces it exactly: every word is on the EFF large wordlist. `s17-example` is the example S17 printed before: two of its words (`gadget`, `jaguar`) are not on the list, so it derives from its bytes but does not parse.

### What an implementation must do

- From each `phrase_hex`, derive `prk_r`, `token`, `receipt_id` and both reply seeds and public keys exactly (HKDF-SHA256 and SHA-256 with the context strings of S17 and S18; the public key by the suite's own key generation from the seed).
- Write the token and the receipt id in the 52-character text form of spec/carriers/http.md H3.
- Parse each `parse.json` input to its `canonical` phrase, or refuse it.

### Provenance

The `drawn-*` phrases are informative: they come from this implementation's HMAC-DRBG seeded with `draw_entropy` (S10 specifies no DRBG), with two bytes per word, values below 62,208 kept as `v mod 7,776`. Everything else is the derivation itself.

## Reply vectors

A message sealed with a receipt, the owner's reply to it, and the reply's signature (`spec/sealing.md` S18 and S19, `spec/schema.md` decision 41, `spec/carriers/http.md` H32 and H33).

### Layout

```
v1/reply/
  index.json                          the valid vectors and the invalid ones
  SUITE/vector.json                   keys, seeds, the phrase, the receipt id, texts and hashes
  SUITE/message.cbor                  a tip sealed to recipient kid 6b31 with a receipt:
                                      header receipt and manifest reply set
  SUITE/reply.cbor                    the reply: one wrap, kid reply, profile tip, type reply/v1
  SUITE/reply-to-sign.cbor            ["nightside reply", receipt id, SHA-256 of reply.cbor]
  SUITE/signed-reply.cbor             the reply object [envelope, owner-sig]
  SUITE/receipt-state-held.cbor       {1: 1}
  SUITE/receipt-state-acknowledged.cbor  {1: 2, 2: the reply object}
  invalid/SUITE-NAME.cbor             a reply object or reply envelope that must be refused
```

### What an implementation must do

- Open `message.cbor` with the recipient key: its header `receipt` is the receipt id of the phrase and its manifest `reply` the reply public key of the phrase for the suite.
- Rebuild `reply-to-sign.cbor` from the receipt id and `reply.cbor`, verify both signatures of `signed-reply.cbor` with the owner public keys, then open the reply with kid `reply` and the reply seed as private key, and find `reply_text`.
- Decode both `receipt-state` bodies and encode them again to the same bytes.
- Refuse each invalid vector with the check its `index.json` entry names: `verify` (the signature over `reply-to-sign` built from the entry's `receipt_id`) or `open` (the reply shape of S18, before any cryptography).

### Provenance

Every `*_entropy` is informative, the seed of this implementation's HMAC-DRBG for that operation; the keys, seeds, envelopes and signed bytes are given in full, so a second implementation checks the vectors without reproducing the randomness.

### Regenerating

```
cargo run -p nightside-core --example receipt-vectors --features seal,open,receipt,hazmat
```

The inputs are defined in `crates/nightside-core/tests/support/receipt.rs`. Running the example twice writes identical files, and `cargo test -p nightside-core --all-features` regenerates every file in memory and compares it byte for byte with the one on disk.

## Discovery vectors

Addresses, the `_nightside` TXT record and the DNS over HTTPS messages of `spec/discovery.md` D1 to D6 (0.4).

### Layout

```
v1/discovery/
  index.json        the files below, and every DNS response with its expected result
  addresses.json    inputs, each with its form (drop-url, key, name) and canonical values,
                    or the error
  records.json      the TXT records at a name (each as its character-strings), with the
                    parsed k and the d and o origins, or the error
  doh/query.bin     the query for tips._nightside.example.com
  doh/NAME.bin      a DNS response to that query
```

### What an implementation must do

- Classify and parse each address as given, folding ASCII case, and refuse each error case without trying another form.
- Select and parse each record set as given: join the strings, keep only records beginning with `v=ns1`, require exactly one, and apply every rule of the grammar.
- Produce `doh/query.bin` byte for byte for the name.
- Read each response to the records, the AD bit and the smallest TTL given, or refuse it. Error names are those of nightside-discovery; another implementation needs only to refuse.

### Provenance

Every expected value is written by hand in `crates/nightside-discovery/tests/support/vectors.rs` from the spec, and every DNS message is built there byte by byte; nightside-discovery's tests run each case through its API.

### Regenerating

```
cargo run -p nightside-discovery --example discovery-vectors
```

Running it twice writes identical files, and `cargo test -p nightside-discovery` compares every file with the generator byte for byte.

## Carrier vectors (0.5)

Four sets, one per carrier of 0.5, each with its own `index.json` whose `description` fields say what every list holds. Paths in them are relative to `v1/`, and every input is an existing vector file (`sealed/`, `signed/`, `armor/`, `http/descriptors/`, `http/envelopes/`) or a byte pattern defined by rule, so no set adds keys or seeds of its own. The carriers add no byte to an envelope or a descriptor, so these vectors are about names, frames, file kinds and decisions, never new wire objects.

| Set | Spec | What it holds |
|---|---|---|
| `file/` | `spec/carriers/file.md`, "Test vectors" | `kinds`: files and the kind their first byte gives (E3); `expected_kind`: a message where a descriptor is expected and the reverse, each refused; `names`: the default name `{id}.nightside` of each sealed vector (E2); `streaming`: a multi-part envelope read chunk by chunk (E5); `messages`: duplicates, a truncated file and trailing bytes (E7); `descriptors`: a valid descriptor file, a changed signature byte and a wrong pinned fingerprint (E6). Inputs under `kinds/` and `messages/`. |
| `qr/` | `spec/carriers/qr.md`, "Test vectors" | `writer`: a payload, `F` and the exact frame texts, or the refusal (Q3, Q6); `reader`: frame texts in scan order and the result of each scan, valid and invalid (Q4, Q5); `encoder`: a text, a level and the module matrix of the project's QR encoder, under `encoder/`; `svg`: the SVG string of a frame, under `svg/`. |
| `dns/` | `spec/carriers/dns.md`, "Test vectors" | `senders`: the frame names of an envelope for a zone, byte for byte, with the tag (N3); `refused`: an envelope over the cap (N7); `scripts`: queries in order against a fresh DNS drop and the answer each gets, as the text of the one TXT record or `null` for an empty NOERROR answer, with what the store holds afterwards (N4, N5). Envelopes built by rule are under `blobs/`. |
| `folder/` | `spec/carriers/folder.md`, "Test vectors" | `names` and `temp_names` (F2), `classify`: names and what a reader makes of them (F2, F4 step 1); `stale` and `start_of_hour`: the clock rules (F3 step 5, F4 steps 3 and 6); `listings`: a folder and the reader's decision for every name (F4); `writes`: what a sender writes, or not (F3); `descriptors`: `nightside-descriptor.cbor` verdicts (F6). Inputs under `files/` and `descriptors/`. |

### What an implementation must do

- A writer (a `.nightside` file name, QR frames, DNS frame names, a folder message name) produces exactly the listed strings and bytes.
- A reader (the first-byte rule, the QR set builder, a DNS drop, a folder reader) gives exactly the listed result for every input, in the listed order, refusing what is listed as refused.
- The QR encoder produces the listed module matrices and SVG strings; a reader of QR codes need not, since any conforming encoder may choose another symbol.

### Provenance

Every expected value is written in `crates/nightside-carriers/tests/support/{file,qr,dns,folder}.rs` and checked against the code before anything is written. The conformance suite (`conformance/README.md`, checks 12 to 15) runs the Rust and JavaScript implementations of each carrier against them.

### Regenerating

```
cargo run -p nightside-carriers --example file-vectors --features file,drop
cargo run -p nightside-carriers --example qr-vectors --features qr
cargo run -p nightside-carriers --example dns-vectors --features dns,drop,test-util
cargo run -p nightside-carriers --example folder-vectors --features folder,drop
```

Running each twice writes identical files, and `cargo test -p nightside-carriers --all-features` regenerates every file in memory and compares it byte for byte with the one on disk. `dns-vectors --check` writes nothing and fails if any file differs.
