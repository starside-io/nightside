# nightside-wasm

The sender, owner and drop WebAssembly builds of Nightside: a thin export layer over `nightside-core`, `nightside-carriers` and `nightside-discovery` for the npm packages `@starside-io/nightside` and `@starside-io/nightside-drop`. All cryptography, all wire encoding and every rule of the HTTP carrier stay in those crates. The `wasm-bindgen` exports exist only on `wasm32`; on other targets the crate is plain Rust.

The released packages are 1.0.0, which carries the 0.7 work and the 0.8 work together (there was no 0.7.0 or 0.8.0 release, only release candidates). The 0.3 work and the 0.4 work were released together in 0.4.0 (there was no 0.3.0 release). The upload, reply and discovery parts (0.3 and 0.4) ship in the npm packages from 0.4.0 on, and so does anything in sections marked "from 0.3" or "from 0.4".

It reads no random number generator and no clock, and does not link `getrandom`: the JavaScript wrapper passes in 32 bytes from `crypto.getRandomValues` and the time.

## Features

No feature is on by default. Each build enables one.

| Feature | Build |
|---|---|
| `sender` | `describe` and `seal` (with a receipt from a canonical phrase), and the sender side of the HTTP carrier, receipts included. No opening or signing code |
| `owner` | `sender`, plus `open` and the owner side of the HTTP carrier (signed owner requests, inbox, fetch, ack), and sealing, signing and posting a reply |
| `drop` | The drop's request handler, `DropHandler`. No sealing, opening or signing code |
| `words` | Drawing and parsing a receipt phrase: the EFF wordlist. The npm sender build is `sender` with `words` |
| `reply-open` | Verifying and opening a reply as its sender: the npm reply build, loaded only when a receipt carries a reply |
| `discovery` | Addresses, the `_nightside` TXT record and DNS over HTTPS messages (`nightside-discovery`): the npm discovery build |

The npm packages build it with `wasm-bindgen` and `wasm-opt -Oz`; JavaScript users install `@starside-io/nightside` or `@starside-io/nightside-drop` instead of this crate.

## License

Licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or [MIT license](LICENSE-MIT), at your option.
