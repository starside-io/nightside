# @starside-io/nightside-drop

A Nightside drop (the server side of [spec/carriers/http.md](https://github.com/starside-io/nightside/blob/main/spec/carriers/http.md)) as one web-standard request handler over a store you choose. Every rule of the HTTP API runs in WebAssembly built from `nightside-carriers` (the `drop` build of `crates/nightside-wasm`): this package reads the request, performs the store operations the handler asks for, and writes back exactly the status, headers and body the handler produced. No runtime dependencies.

```js
import { createDrop, memoryStore } from "@starside-io/nightside-drop";

const drop = await createDrop({ descriptor, store: memoryStore() });
export default { fetch: (request) => drop.fetch(request) };
```

## Install

```
npm install @starside-io/nightside-drop
```

| Import                                   | Has                                                | Runs on                                                                                        |
| ---------------------------------------- | -------------------------------------------------- | ---------------------------------------------------------------------------------------------- |
| `@starside-io/nightside-drop`            | `createDrop`, `memoryStore`, the `Store` interface | any runtime with `Request`, `Response` and WebAssembly: Node 26, Deno, Bun, Cloudflare Workers |
| `@starside-io/nightside-drop/file-store` | `fileStore(dir)`                                   | Node                                                                                           |
| `dist/serve.js`                          | a drop on `node:http`                              | Node                                                                                           |

## createDrop

`createDrop({ descriptor, store, now?, retryAfter?, wasm? })` resolves to `{ fetch(request, info?), handle(raw), broken }`.

- It rejects when a drop must not start with the descriptor (H5, H11): a signature that does not verify, a profile a 0.1 drop does not take (`secret`, `report`, `hook`, `agent`), a carrier address that breaks H2, or no `http` or `onion` address. The drop never signs anything and holds no private key.
- `now` is the drop's clock in Unix seconds (default `Date.now()`); `retryAfter` is the `Retry-After` of a 503 `full` (default 3,600). `wasm` is the drop module for hosts that cannot fetch `dist/wasm/drop/nightside_wasm_bg.wasm` next to `dist/index.js` (on Cloudflare Workers, import the `.wasm` file and pass the module).
- `fetch(request, info?)` takes the method, the request target (path and query of `request.url`, or `info.target` when the host has the target exactly as received), the `Authorization` and `Content-Type` fields, `Content-Length`, and the body, read only up to the handler's limit plus one byte (none at all when `Content-Length` is over the limit). `info.via` names the carrier address the request came through, when the host knows it (H6 step 3). A `Request` merges repeated header fields into one value; a merged `Authorization` or `Content-Type` fails exactly as two fields would.
- `handle(raw)` is the same for host adapters that keep each header field apart and the target as received (`serve.js` uses it).
- It never rejects: a store that throws, or anything unexpected, is a 500 with no body. Nothing about the failure reaches the client.
- It logs nothing, never reads the client's address, and stores only what H14 allows: the envelope, its commit hour, profile and expiry, the index entry, and the replay cache hashes of owner requests.
- Not here: rate limiting (429 `busy` is the host's job, before the handler), TLS (`Strict-Transport-Security` included), and the random listing delay of H14.

**Traps.** The release build aborts on a Rust panic, which traps the WebAssembly instance. After a trap nothing in that instance's memory is trusted: every drop of the process answers 500 to every request, `drop.broken` is `true`, and `createDrop` rejects. Replace the process or isolate. There is no re-instantiation: the wasm-bindgen glue holds one instance per module.

## The Store interface

H13 in JavaScript. Keys and values are `Uint8Array`, an expiry is Unix seconds, and every method may return a value or a promise.

| Method                            | Contract                                                                                                                                                   |
| --------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `put(key, value, expiry, now)`    | Writes atomically. If an unexpired entry has the key, leaves it unchanged and returns `"existed"`; else writes and returns `"created"` (create if absent). |
| `get(key, now)`                   | The value, or `undefined`. An entry whose expiry is at or before `now` is absent.                                                                          |
| `list(prefix, start, limit, now)` | Up to `limit` keys that begin with `prefix` and sort strictly after `start`, in ascending bytewise order, without expired entries.                         |
| `delete(key)`                     | Removes the entry; deleting an absent key succeeds.                                                                                                        |
| `hasRoom?(bytes)`                 | Whether storing `bytes` more stays within the quota (H6 step 10). Absent means always.                                                                     |

Expiry: an entry is absent from its expiry on, and its bytes must be gone within 86,400 seconds after it, by the store's own expiry or a sweep. Keys are at most 128 bytes; the handler writes 34 to 42.

`memoryStore({ quota? })` keeps everything in a `Map`, for tests and demos. With `quota`, `hasRoom` is false once the values held and the new bytes would exceed it.

## fileStore

`fileStore(dir)` keeps one file per entry in `dir` (created with mode 0700): the expiry as eight bytes big-endian, then the value. A file's name is its key in lower-case base32hex (RFC 4648 section 7) without padding, which sorts like the key and is safe on case-insensitive file systems.

How it meets H13:

- **Atomic put.** The value is written and `fsync`ed to a new file under `dir/.tmp`, then `link`ed to its name. A reader opens either the old name (absent) or the complete file, never a partial one.
- **Create if absent.** `link` fails with `EEXIST` when the name exists, in the kernel, so of any number of concurrent puts of one key, in one process or several, exactly one creates it. If the existing entry is expired, it is moved aside under `.tmp` (`rename`), checked again, and the put retries; an entry that turns out fresh is linked back.
- **Ordered list.** `readdir`, decode, sort bytewise, then read each candidate's expiry until `limit` live keys are found.
- **Delete.** `unlink`; `ENOENT` is success.
- **Expire.** `get` and `list` compare the stored expiry with `now`. `sweep(now)` removes expired entries (and files a crash left in `.tmp` for over an hour); `serve.js` runs it at start and every hour.
- **Durability.** The file is `fsync`ed before it is linked, and the directory after, where the platform allows a directory `fsync`.

What it cannot guarantee:

- Replacing an expired entry is not one atomic step: between moving the old file aside and linking the new one, a reader on another process may briefly see the key absent, and two processes replacing the same expired key at the same moment rely on the re-check. H13's "accepts the race" covers the cross-process case.
- `hasRoom` is not implemented (no quota).
- The file system keeps its own times: a file's modification and change times record the write time to the second or better, which H14 says is outside the drop's code. Mount the directory with `noatime`, and on a host where this matters keep the store on an encrypted volume or use the onion carrier.
- `list` reads the whole directory each time: fine for thousands of entries, not for millions.

## serve.js

```
node dist/serve.js --descriptor FILE --store DIR [--listen HOST:PORT]
```

A drop on `node:http` over `fileStore(DIR)`, for tests and local use. It listens on `127.0.0.1:8787` by default (port `0` picks a free one) and prints one line once it listens, with the address it listens on, and nothing per request. It keeps each `Authorization` and `Content-Type` field apart and passes the request target exactly as received. A request whose body it does not read to the end gets `Connection: close`; serve.js then reads and drops what the client still sends, for at most 2 seconds and 1 MiB (never more than the announced `Content-Length`), before it closes, so a client still uploading reads the answer rather than a reset (RFC 9112, section 9.6). There is no TLS: put a TLS front end before it, or serve it as an onion service, whose addresses may be plain `http` (H15).

## Cloudflare KV and R2

No adapter for them ships yet. The interface fits both; this is how the five operations would map, with the expiry kept next to the value so that `get` and `list` can apply it to the second (H13), whatever the platform's own expiry does.

Keys: both stores take string keys and list them in lexicographic order of their bytes, so encode keys with an order-preserving text form (lower-case hex, or base32hex as `fileStore` does).

**Workers KV**

| Operation | Mapping                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                  |
| --------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `put`     | KV has no conditional write: `getWithMetadata(key)` first, return `"existed"` if it holds a live entry, else `put(key, value, { metadata: { expiry }, expiration })`. This is H13's "does a `get` first and accepts the race" case. KV is also eventually consistent across locations (a write can take up to about a minute to be seen elsewhere), which widens the race: two sends of one envelope can both create (harmless, same bytes), and a replayed owner request can pass once within that window, the race H7 already accepts for such stores. |
| `get`     | `getWithMetadata(key, "arrayBuffer")`; absent if missing or `metadata.expiry <= now`.                                                                                                                                                                                                                                                                                                                                                                                                                                                                    |
| `list`    | `list({ prefix, cursor })`, which returns keys in order with their metadata; skip keys up to and including `start` (KV has no "start after"), skip expired ones, stop at `limit`. Skipping costs one list call per 1,000 keys before `start`.                                                                                                                                                                                                                                                                                                            |
| `delete`  | `delete(key)`; deleting a missing key succeeds.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                          |
| `hasRoom` | No native quota: keep a counter, or leave it out.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                        |
| expire    | `expiration` at the entry's expiry removes it. KV refuses an expiration less than 60 seconds ahead; for those (replay cache entries signed near the end of their window) use an expiration 60 seconds ahead and rely on the stored expiry.                                                                                                                                                                                                                                                                                                               |

**R2**

| Operation | Mapping                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                  |
| --------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `put`     | `put(key, value, { onlyIf, customMetadata: { expiry } })` with a condition that only succeeds when no object exists, if the binding's conditional put supports one (check the current R2 documentation); a refused put means `"existed"` once `head(key)` shows a live entry. Without such a condition: `head` first, then `put`, and H13's "accepts the race" applies. An expired object still present (lifecycle rules run about daily) must be deleted before the conditional put can succeed, and that delete races with other writers the same way. |
| `get`     | `get(key)`; absent if missing or its `customMetadata.expiry <= now`.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                     |
| `list`    | `list({ prefix, startAfter: start, limit, include: ["customMetadata"] })`, skipping expired objects and listing again from the last key until `limit` live keys are found or the listing ends.                                                                                                                                                                                                                                                                                                                                                           |
| `delete`  | `delete(key)`; deleting a missing key succeeds.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                          |
| `hasRoom` | No native quota: keep a counter, or leave it out.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                        |
| expire    | Lifecycle rules delete objects a number of days after upload, not at an absolute time, so they cannot remove every entry within 86,400 seconds of its own expiry: run a scheduled sweep (a Cron Trigger) that deletes expired objects, and keep a lifecycle rule as a backstop.                                                                                                                                                                                                                                                                          |

Both platforms log requests on their own (H14, "What a drop cannot control"): a deployment guide under `deploy/` must say what each keeps.

## Building

`pnpm build` runs `../js/scripts/build-wasm.mjs --out dist/wasm drop` (cargo, wasm-bindgen, `wasm-opt -Oz`, the same tools as `@starside-io/nightside`), then TypeScript. The root `pnpm build` builds one package at a time, because every WebAssembly build goes through the same cargo output file.

## License

Licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or [MIT license](LICENSE-MIT), at your option.
