# @starside-io/nightside-carrier-http

HTTP carrier for Nightside: `getDescriptor`, `send`, `checkReceipt`, `inbox`, `fetchMessage`, `fetchHead`, `fetchChunk`, `ack` and `postReply` over `fetch`. It re-exports `@starside-io/nightside/carrier`, where the code lives; see the `@starside-io/nightside` README for the API.

The released packages are 1.0.0, which carries the 0.7 work and the 0.8 work together (there was no 0.7.0 or 0.8.0 release, only release candidates). The 0.3 work and the 0.4 work were released together in 0.4.0 (there was no 0.3.0 release). Uploads and reading by pieces (0.3) and receipts and replies (0.4) ship from 0.4.0 on, and so does anything in sections marked "from 0.3" or "from 0.4". From 0.6, `send`, `checkReceipt` and `postReply` use every drop address of the descriptor, and `dropAddresses` and `SendError` are exported; see "Several drops (from 0.6)" in the `@starside-io/nightside` README.

| Import                                       | Re-exports                       | Has                                                                                                                                                                                                                     |
| -------------------------------------------- | -------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `@starside-io/nightside-carrier-http`        | `@starside-io/nightside/carrier` | the compact calls, the owner's head and chunk reads (spec/carriers/http.md H5 to H10, H28), and from 0.4 the receipt calls: `checkReceipt` and `parsePhrase` for the sender (H32, H35), `postReply` for the owner (H33) |
| `@starside-io/nightside-carrier-http/upload` | `@starside-io/nightside/upload`  | the upload client for large messages, `sendMessage`, `createUpload` and from 0.6 `createUploads`, and `sealStream` (H23 to H27, H38)                                                                                    |

The upload client is a separate entry point so that a page that only sends small messages does not load it. `checkReceipt` verifies and opens a reply in a separate WebAssembly build, loaded only when the drop returns one; `sealReply`, which seals and signs the reply before `postReply` sends it, is in `@starside-io/nightside/open`. Discovery (key and name addresses, DNS over HTTPS) is in `@starside-io/nightside/discovery`, not here: it is not part of the HTTP carrier.

## Install

```
npm install @starside-io/nightside-carrier-http
```

## License

Licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or [MIT license](LICENSE-MIT), at your option.
