# Test vectors

Test vectors for Nightside wire version 1, in four sets:

- Encoding vectors (`v1/valid/`, `v1/invalid/`): deterministic CBOR (RFC 8949) for the wire format of `spec/schema.md`. Every implementation must match them byte for byte.
- Sealed vectors (`v1/sealed/`): whole messages sealed and opened as `spec/sealing.md` defines. Every implementation must open them; see below.
- Signed vectors (`v1/signed/`): descriptors signed by real owner keys as `spec/schema.md`, "Owner key, signature and fingerprint", defines. Every implementation must verify the valid ones, reject the invalid ones and compute the same fingerprint; see below.
- HTTP carrier vectors (`v1/http/`): the bodies, owner request signatures and drop checks of `spec/carriers/http.md`. Every client and drop must match them; see below.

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
                        or a base and reason (invalid). Sorted by name.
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

The inputs, keys and seeds are defined in `crates/nightside-core/tests/support/sealed.rs`. Running the example twice writes identical files, and `cargo test -p nightside-core --all-features` regenerates every file in memory and compares it byte for byte with the one on disk.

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
  index.json              every vector, in five lists (examples, descriptors, envelopes,
                          owner_requests, messages), each sorted by name
  examples/NAME.cbor      the worked examples of spec/carriers/http.md, byte for byte
  descriptors/NAME.cbor   signed descriptors a drop is configured with
  envelopes/NAME.cbor     envelopes with one defect each, made from sealed/xwing-one-recipient
  requests/NAME.json      one owner request each, as a drop receives it
```

- `examples`: the 13 `error` bodies (H4), the H8 inbox and empty inbox, the H10 ack body and the H7 `request-to-sign`. Each must decode strictly as its `object` and encode back to the same bytes.
- `descriptors`: signed with the owner key of `signed/minimal.cbor` (seeds in `signed/minimal.json`). `drop` is `start` when a 0.1 drop starts with it, or `refuse` with the reason (H11).
- `owner_requests`: each JSON holds the descriptor it is checked against (`signed/minimal.cbor`), the drop's clock `now`, the `method`, the request `target` as received, the `body` (hex) and every `Authorization` field value. `expect` is `valid` or `RequestAuth`. A valid one also holds its `request_to_sign`, the `replay_hash` the drop keeps for H7 check 9, its `time`, `nonce` and `ml_dsa_87_rnd`, and the owner seeds: with those, both signatures are reproducible. Each invalid one starts from the valid `base` and has exactly one defect, named in its `reason`, covering every check of H7 "Verifying" but the replay cache, which needs drop state.
- `messages`: one `POST /v1/messages` each, with the `descriptor` and the `body` as paths under `v1/` (most bodies are existing `sealed/` and `sealed/invalid/` files, used by reference), the one `content_type` value (or `null` for none), the carrier address the request came `via` (or `null` when the drop cannot tell), whether the drop has `room`, and the expected `status` and `code`. An accepted one (204) also gives the `profile` and the `ttl` (H11). Every row of the H6 reject table has at least one vector, except the rate limit (429 `busy`), which is the drop's own policy and not a function of the request.

### What an implementation must do

- A client signs owner requests that a drop verifies: the valid requests must verify against their descriptor at `now`, and signing with the listed seeds, `nonce`, `time` and `ml_dsa_87_rnd` must reproduce the token.
- A drop must accept every valid owner request, reject every invalid one with 401 `auth`, and answer every message vector with its status and code. For `drop-offers-secret`, which a drop refuses to start with, the expected code is that of the H6 checks alone.

### Provenance

These vectors are produced by nightside-carriers and nightside-core with fixed seeds, from the existing `sealed/` and `signed/` files. The worked examples were also encoded by hand with a standalone script and match the hex in spec/carriers/http.md.

### Regenerating

```
cargo run -p nightside-carriers --example http-vectors --features drop,client
```

The inputs and seeds are defined in `crates/nightside-carriers/tests/support/http.rs`. Running the example twice writes identical files, and `cargo test -p nightside-carriers --all-features` regenerates every file in memory and compares it byte for byte with the one on disk.
