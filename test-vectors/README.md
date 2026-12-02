# Test vectors

Deterministic CBOR (RFC 8949) test vectors for the Nightside wire format, as defined in `spec/schema.md`. Every implementation must match them byte for byte.

## Layout

```
v1/
  index.json         every vector: name, object, file, and a description or reason
  generate.py        the generator
  valid/NAME.cbor    raw binary CBOR, one object per file
  valid/NAME.diag    the same value in CBOR diagnostic notation, for humans
  invalid/NAME.cbor  raw bytes that must be rejected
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

These vectors cover encoding only. No cryptographic vectors exist yet. Every key, signature, encapsulated key, wrapped key, hash and ciphertext byte in them is a placeholder, not real key material.
