# Research

Throwaway benches behind the picks in `spec/suites.md` and the CBOR choice in `spec/nightside.md`. They are not part of the build and measure candidates that were later rejected too.

## kembench

Times keygen, encapsulation and decapsulation for each KEM on its own, sums them for each hybrid, and compares header encodings (JSON, YAML, CBOR, MessagePack, postcard). Also prints the AEAD tag overhead for multi-part messages.

```
cd research/kembench && cargo run --release
```

Results on an Apple Silicon Mac, Rust release build, December 2026:

| Option | Public key | Per recipient in header | Seal | Open |
|---|---|---|---|---|
| X25519 alone (not post-quantum) | 32 B | 80 B | 44.8 µs | |
| X-Wing: X25519 + ML-KEM-768 | 1216 B | 1168 B | 57 µs | 42 µs |
| X25519 + ML-KEM-1024 | 1600 B | 1648 B | 62 µs | 48 µs |
| P-384 + ML-KEM-1024 | 1665 B | 1713 B | 785 µs | 628 µs |
| X25519 + FrodoKEM-976 | 15664 B | 15872 B | 2.1 ms | 2.1 ms |

Multi-part overhead: 16 B of tag per 1 MiB chunk (0.0015%). The KEM runs once per recipient per message, never per part or chunk.

The header struct in `main.rs` still carries the old `x25519-mlkem1024` suite name. That suite was dropped because no standard defines it.

## wasmsize

A seal-only `cdylib` for `wasm32-unknown-unknown`, built with the size profile from the release plan, to measure what the sealing code costs a browser bundle.

```
rustup target add wasm32-unknown-unknown
cd research/wasmsize
cargo build --release --target wasm32-unknown-unknown --features xwing
cargo build --release --target wasm32-unknown-unknown --features frodo
```

Gzipped seal path: X-Wing 14,791 B, ML-KEM-1024 14,889 B, with FrodoKEM 23,601 B.
