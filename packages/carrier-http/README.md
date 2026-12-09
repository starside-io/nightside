# @starside-io/nightside-carrier-http

HTTP carrier for Nightside: `getDescriptor`, `send`, `inbox`, `fetchMessage`, `fetchHead`, `fetchChunk` and `ack` over `fetch`. It re-exports `@starside-io/nightside/carrier`, where the code lives; see the `@starside-io/nightside` README for the API.

| Import                                       | Re-exports                       | Has                                                                                                   |
| -------------------------------------------- | -------------------------------- | ----------------------------------------------------------------------------------------------------- |
| `@starside-io/nightside-carrier-http`        | `@starside-io/nightside/carrier` | the compact calls, and the owner's head and chunk reads (spec/carriers/http.md H5 to H10, H28)        |
| `@starside-io/nightside-carrier-http/upload` | `@starside-io/nightside/upload`  | the upload client for large messages, `sendMessage` and `createUpload`, and `sealStream` (H23 to H27) |

The upload client is a separate entry point so that a page that only sends small messages does not load it.

## Install

```
npm install @starside-io/nightside-carrier-http
```

## License

Licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or [MIT license](LICENSE-MIT), at your option.
