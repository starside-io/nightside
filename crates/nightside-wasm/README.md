# nightside-wasm

The sender, owner and drop WebAssembly builds of Nightside: a thin export layer over `nightside-core` and `nightside-carriers` for the npm packages `@starside-io/nightside` and `@starside-io/nightside-drop`. All cryptography, all wire encoding and every rule of the HTTP carrier stay in those crates. The `wasm-bindgen` exports exist only on `wasm32`; on other targets the crate is plain Rust.

It reads no random number generator and no clock, and does not link `getrandom`: the JavaScript wrapper passes in 32 bytes from `crypto.getRandomValues` and the time.

## Features

No feature is on by default. Each build enables one.

| Feature | Build |
|---|---|
| `sender` | `describe` and `seal`, and the sender side of the HTTP carrier. No opening or signing code |
| `owner` | `sender`, plus `open` and the owner side of the HTTP carrier (signed owner requests, inbox, fetch, ack) |
| `drop` | The drop's request handler, `DropHandler`. No sealing, opening or signing code |

The npm packages build it with `wasm-bindgen` and `wasm-opt -Oz`; JavaScript users install `@starside-io/nightside` or `@starside-io/nightside-drop` instead of this crate.

## License

Licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or [MIT license](LICENSE-MIT), at your option.
