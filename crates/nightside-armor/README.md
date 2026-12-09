# nightside-armor

The Nightside armor text block and `.nightside` file form ([spec/armor.md](https://github.com/starside-io/nightside/blob/main/spec/armor.md)): one compact envelope as plain text, so a sender can paste it into a textarea, an email or a chat.

```
-----BEGIN NIGHTSIDE MESSAGE-----
g6UBAQIZZHoEAQWBowFCazECWQRg8A3i6lQH6Q4kyoSvtmTJY2mrzi8l/XHHhlY4
...
X2Vt16G3fNUNuiW8b77Lc5zlZy3HjZV8jjMxeIFqgdDTvINw
-----END NIGHTSIDE MESSAGE-----
```

Armor wraps the envelope's bytes and changes none of them: decoding a block gives back exactly the bytes that were encoded, so the envelope id and every check of the protocol are unchanged. There are no header lines and no checksum: the envelope is already authenticated.

| Function | Does |
|---|---|
| `armor(envelope)` | The one canonical block of an envelope (A2): base64 in 64-character lines, `LF` line endings. Refuses bytes that do not strictly decode as an envelope |
| `dearmor(text, compact_cap)` | The envelope bytes of a block (A3). Takes any line ending, a byte order mark, spaces and tabs, any line width and text around the block; strict about everything else. Fails with `ArmorError::Invalid` or `ArmorError::TooLarge` |
| `armor_cap(compact_cap)` | `A(C)`, the most input bytes `dearmor` reads for a compact cap `C` (A4) |
| `read_nightside_file(bytes, compact_cap)` | The envelope of a `.nightside` file, binary or armored, told apart by its first byte (A5) |

`dearmor` and `read_nightside_file` do not decode the CBOR: the caller decodes the result strictly, as for any envelope it receives. A drop answers `Invalid` with 400 `malformed` and `TooLarge` with 413 `too-large`.

The crate does no I/O, is `no_std` (it needs `alloc`), has no feature and no unsafe code. Its one dependency is `nightside-core` without features, for the strict envelope decode of `armor`.

## Example

```rust
use nightside_armor::{ArmorError, armor, dearmor};

fn paste_round_trip(envelope: &[u8]) -> Result<(), ArmorError> {
    let block = armor(envelope).map_err(|_| ArmorError::Invalid)?;
    // A browser sends a textarea with CR LF line endings.
    let pasted = block.replace('\n', "\r\n");
    let back = dearmor(pasted.as_bytes(), 262_144)?;
    assert_eq!(back, envelope);
    Ok(())
}
```

## Test vectors

`test-vectors/v1/armor/` in the repository holds the encoder, decoder and file form vectors of spec/armor.md, A6. `cargo run -p nightside-armor --example armor-vectors` regenerates them, and the crate's tests compare every file with the generator's output byte for byte.

## License

Licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or [MIT license](LICENSE-MIT), at your option.
