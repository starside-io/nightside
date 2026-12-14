# nightside-carriers

Carriers move sealed Nightside envelopes. The HTTP carrier (`spec/carriers/http.md` in the repository) is shared by the `http` and `onion` carrier kinds; the file, QR, DNS and folder carriers (`spec/carriers/file.md`, `qr.md`, `dns.md` and `folder.md`) are each behind a feature of their own. Like `nightside-core`, this crate does no I/O: no sockets, no files, no clock. Callers pass bytes, strings and the time, and move the bytes themselves. It is `no_std`.

The released packages are 1.0.0, which carries the 0.7 work and the 0.8 work together (there was no 0.7.0 or 0.8.0 release, only release candidates). The 0.3 work and the 0.4 work were released together in 0.4.0 (there was no 0.3.0 release). Uploads and reading by pieces (0.3) and receipts and replies (0.4) ship from 0.4.0 on, and so does anything in sections marked "from 0.3" or "from 0.4". The `file`, `qr`, `dns` and `folder` features ship from 0.5.0 on.

The self-hosted drop server [`nightside-drop`](https://crates.io/crates/nightside-drop) and the [`nightside-cli`](https://crates.io/crates/nightside-cli) client are built on it.

## Features

No feature is on by default. With none, the crate is the HTTP carrier's wire objects and pure rules: the error codes and `error` body, carrier addresses, `inbox`, `ack`, `upload-state` and `part-chunks`, ttl and expiry, and the storage contract with its key layout and cursor rule. It depends on `nightside-core` with no feature.

| Feature | Adds |
|---|---|
| `drop` | The drop side: descriptor checks before a drop starts, the checks on `POST {addr}/messages`, owner request verification and the transport-free request handler, with the optional no-script paths (`multipart/form-data` parsing, armor unwrap through `nightside-armor`, the HTML pages) and form bundle, the upload API and reading by head and chunk (0.3), and the sweep of dead chunks. The handler takes the time and 16 random bytes per request from its caller. Enables `nightside-core/seal` |
| `client` | The client side: building each request, signing owner requests and checking each response, uploads (open, chunk, commit, the `upload-state` and what is missing) and reads by head and chunk included. Enables `nightside-core/open` |
| `test-util` | An in-memory store, `http::MemoryStore`, for tests. Enables no dependency |
| `file` | The file carrier (0.5): the first-byte rule that tells a binary envelope, a descriptor and armor text apart, reading armor through `nightside-armor`, the default name `{id}.nightside`, the start of the hour for the modification time, and the reader steps. Adds `nightside-armor` |
| `qr` | The QR carrier (0.5): frames from a payload, the set builder that reads frames in any order, and the project's own QR encoder (alphanumeric mode only) with terminal and SVG output. SHA-256 for the tag is passed in by the caller. Adds no dependency |
| `dns` | The DNS carrier (0.5): frame names, the zone check, the assembly, the answers, the sender loop and the name server of a DNS drop (a DNS message in, the answer out), over the DNS message codec of `nightside-discovery`. Committing a joined envelope also needs `drop`. Adds `nightside-discovery` |
| `folder` | The folder carrier (0.5): message and temporary names, the classes of names in a folder, the reader decision, the stale rule and the start of the hour. With `drop` or `client` too: the reader decision from a file's bytes, the sender's checks before writing and the check of `nightside-descriptor.cbor`. Adds no dependency |

Rate limiting, TLS and reading the request off the network are the caller's.

## License

Licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or [MIT license](LICENSE-MIT), at your option.
