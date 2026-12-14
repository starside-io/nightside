# @starside-io/nightside-drop

A Nightside drop (the server side of [spec/carriers/http.md](https://github.com/starside-io/nightside/blob/main/spec/carriers/http.md)) as one web-standard request handler over a store you choose. Every rule of the HTTP API runs in WebAssembly built from `nightside-carriers` (the `drop` build of `crates/nightside-wasm`): this package reads the request, performs the store operations the handler asks for, and writes back exactly the status, headers and body the handler produced. No runtime dependencies.

The released packages are 1.0.0, which carries the 0.7 work and the 0.8 work together (there was no 0.7.0 or 0.8.0 release, only release candidates). The 0.3 work and the 0.4 work were released together in 0.4.0 (there was no 0.3.0 release). Uploads (0.3) and receipts and replies (0.4) ship from 0.4.0 on, and so does anything in sections marked "from 0.3" or "from 0.4".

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
| `@starside-io/nightside-drop/file-store` | `fileStore(dir, { quota? })`                       | Node                                                                                           |
| `dist/serve.js`                          | a drop on `node:http`                              | Node                                                                                           |

## createDrop

`createDrop({ descriptor, store, now?, retryAfter?, wasm?, noScript?, onionLocation?, formBundle?, uploads?, maxOpenUploads?, receipts?, lazySweep? })` resolves to `{ fetch(request, info?), handle(raw), commit(envelope, { cap }), sweep(options?), broken }`.

- It rejects when a drop must not start with the descriptor (H5, H11): a signature that does not verify, a profile a 0.1 drop does not take (`secret`, `report`, `hook`, `agent`), a carrier address that breaks H2, or no `http` or `onion` address. The drop never signs anything and holds no private key.
- `now` is the drop's clock in Unix seconds (default `Date.now()`); `retryAfter` is the `Retry-After` of a 503 `full` (default 3,600). `wasm` is the drop module for hosts that cannot fetch `dist/wasm/drop/nightside_wasm_bg.wasm` next to `dist/index.js` (on Cloudflare Workers, import the `.wasm` file and pass the module).
- `fetch(request, info?)` takes the method, the request target (path and query of `request.url`, or `info.target` when the host has the target exactly as received), the `Authorization` and `Content-Type` fields, `Content-Length`, and the body, read only up to the handler's limit plus one byte (none at all when `Content-Length` is over the limit). `info.via` names the carrier address the request came through, when the host knows it (H6 step 3). A `Request` merges repeated header fields into one value; a merged `Authorization` or `Content-Type` fails exactly as two fields would.
- `handle(raw)` is the same for host adapters that keep each header field apart and the target as received (`serve.js` uses it).
- It never rejects: a store that throws, or anything unexpected, is a 500 with no body. Nothing about the failure reaches the client.
- `commit(envelope, { cap })` (0.5) commits a whole envelope that came by another carrier than a request body, such as one the DNS carrier joined from its frames (spec/carriers/dns.md, N4, used by `@starside-io/nightside-carrier-dns/server`): the checks of `POST {addr}/messages` (H6 steps 3 to 11) with the smaller of `cap` and the descriptor's `limits.compact` as the compact cap, then room and commit through the store, the same entries a request body gets, receipts included. It resolves `{ status, code? }`: the status `POST {addr}/messages` would give (2xx when committed or already held) and the H4 code of a failed check. A failure inside is a 500, as for `fetch`; a `cap` that is not a non-negative safe integer rejects with a `RangeError`. Rate limiting (step 1) is the caller's.
- It logs nothing, never reads the client's address, and stores only what H14 allows: the envelope, its commit hour, profile and expiry, the index entry, and the replay cache hashes of owner requests; for an upload (H29), its header, chunks, open hour and a random generation; for a receipt (H34), the entries of "Receipts and replies" below.
- Not here: rate limiting (429 `busy` is the host's job, before the handler), TLS (`Strict-Transport-Security` included), and the random listing delay of H14.

**Traps.** The release build aborts on a Rust panic, which traps the WebAssembly instance. After a trap nothing in that instance's memory is trusted: every drop of the process answers 500 to every request, `drop.broken` is `true`, and `createDrop` rejects. Replace the process or isolate. There is no re-instantiation: the wasm-bindgen glue holds one instance per module.

## No-script paths (from 0.2)

Off by default. With `noScript: true` the drop offers the three paths of spec/carriers/http.md H17 to H20, together:

- `GET {addr}/paste` (and `HEAD`): the no-script page. A textarea for an armor block, a file input for a `.nightside` file, the owner fingerprint, a link that downloads the signed descriptor, and the CLI steps. The same bytes for every visitor; no script, no style, nothing loaded.
- `POST {addr}/paste` and `POST {addr}/file`: `multipart/form-data` with exactly one part, `armor` or `file`. The drop unwraps the block or the file (binary or armored) and then makes exactly the checks of `POST {addr}/messages`, storing exactly the same bytes. The part's file name and `Content-Type` are never read, stored or logged.
- Every answer is a small HTML page with the H4 status: 200 and the same page for every commit (a repeat included), or the page of the error code. The pages carry `Content-Security-Policy: default-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'`, `Referrer-Policy: no-referrer`, `X-Frame-Options: DENY`, `Cross-Origin-Opener-Policy: same-origin` and `Cache-Control: no-store`, and never a cookie. Another method on these paths gets 405 in CBOR.

The form parsing, the unwrap, the checks and the pages all run in the WebAssembly handler, from `nightside-carriers`, the code of the Rust `nightside-drop` too: `fetch` and `handle` pass the raw body and the `Content-Type` values, never `Request.formData()`. Both drops answer the vectors of `test-vectors/v1/http/noscript/` byte for byte. The body is read up to `A(C) + 4,096` bytes on these two paths (365,572 for a compact cap of 262,144), and a larger `Content-Length` gets the 413 page without the body being read.

- `onionLocation` (with `noScript`): an onion address of the descriptor. The pages of a request that came `via` a clearnet `http` address carry `Onion-Location` with that address and the same endpoint path (spec/carriers/onion.md, O7); never through an onion address, never when `via` is unknown, never on CBOR answers. `createDrop` rejects an address that is not an `onion` carrier address of the descriptor (`code` `address-refused`).
- `formBundle: { script, wasm }`: serves `nightside-form.js` and `nightside-form.wasm` of `@starside-io/nightside-form` at `{addr}/nightside-form.js` (`text/javascript; charset=utf-8`) and `{addr}/nightside-form.wasm` (`application/wasm`), with `Cache-Control: public, max-age=300` (H21). `createDrop` rejects (`code` `descriptor-invalid`) unless the descriptor's `form` is SHA-256 of `script`. Off: both paths are 404.
- `formBundle: { script, wasm, replyWasm?, discoveryWasm? }` (from 0.4, decision 78): the two modules the form script loads on demand, `nightside-form-reply.wasm` (to open an owner's reply) and `nightside-form-discovery.wasm` (for a key or name address), served at `{addr}/nightside-form-reply.wasm` and `{addr}/nightside-form-discovery.wasm` exactly as `wasm` is (`application/wasm`, `Cache-Control: public, max-age=300`, `HEAD`, preflight). Each is optional on its own; a path whose module is not given is 404. They are not checked against the descriptor: the pinned script checks the SHA-256 of each before it instantiates it. Give all four files of the form's `dist/` so a form loaded from the drop can check receipts with replies and use key and name addresses.

## Uploads (from 0.3)

A message larger than the compact cap travels as an upload (spec/carriers/http.md H23 to H27): `POST {addr}/uploads` with the header, `PUT {addr}/uploads/{id}/{part}/{n}` with one sealed chunk of at most 1,048,592 bytes (`application/octet-stream`), and `POST {addr}/uploads/{id}/commit` with part 0. The owner reads any message, however it arrived, with `GET {addr}/messages/{id}/head` and `GET {addr}/messages/{id}/{part}/{n}` (H28). A committed upload is byte for byte the compact envelope of the same message: the same envelope id, the same inbox `size`, the same bytes on every read. All of it runs in the WebAssembly handler, the code of the Rust `nightside-drop` too; both drops answer the vectors of `test-vectors/v1/http/uploads/` byte for byte.

- **On or off.** Uploads are on when the descriptor's `limits.message` is larger than its `limits.compact` (decision 51). `uploads: false` turns them off whatever the descriptor says: every upload path is then 404 `not-found`. Reading by head and chunk stays on either way.
- **`maxOpenUploads`.** The most uploads held at once; a new one over it gets 503 `full`. An upload counts until it expires, committed or not (at most 25 hours after its open hour). Opening an upload already held is never refused by it.
- **Quota.** `hasRoom` is asked before every chunk and every commit, and at open for the chunks still missing; opening reserves nothing (decision 65). The store's quota counts every byte it holds, chunks of uploads not committed yet included.
- **Randomness.** Each request gets 16 bytes from `crypto.getRandomValues`, the generation of an upload it may open: chunks of an expired or acknowledged upload, waiting for the sweep, are never taken for a new upload of the same id (H29).
- **Whole fetch.** `GET {addr}/messages/{id}` serves every message of at most the compact cap, an upload included (the drop assembles it from its chunks), and answers 413 `too-large` for a larger one (decision 61): read it by head and chunk.
- **Request bodies.** The body is read up to the handler's limit plus one byte: the compact cap on the open and the commit, 1,048,592 bytes on a chunk. A larger `Content-Length` gets 413 without the body being read.

**The sweep.** Chunks become dead when their upload expires uncommitted, or when their message expires or is acknowledged; an ack deletes only the index, message and upload entries, a few writes however large the message. `drop.sweep()` removes dead chunks, then calls the store's own `sweep(now)` if it has one (`memoryStore` and `fileStore` do), and resolves `{ removed, done }`. Run it at least once a day (H29: dead bytes go within 86,400 seconds). With `{ maxOperations }` it stops after that many store operations and the next call goes on where it stopped, for a platform that bounds the work of one invocation. `lazySweep` (on by default) runs a sweep of at most 256 store operations on an upload open, at most once an hour per instance, so a platform without a scheduler still bounds its storage while uploads arrive; it adds that work to the open request.

**What a serverless deployment must provide:**

- A request body limit of at least one chunk plus the request head: 1,048,592 bytes of body (under the 6 MB of AWS Lambda and the 100 MB of Cloudflare's smallest plan) and an `Authorization` field of 7,168 characters.
- Values of at least 1,048,592 bytes in the store, plus its own framing (Workers KV takes 25 MiB; a database with smaller items keeps chunks in a blob store beside it).
- A scheduled call of `drop.sweep()` at least once a day (a Cron Trigger), or the lazy sweep: without either, dead chunks stay until their store expiry, up to the profile's ttl plus 25 hours.
- A bounded number of store operations per request: opening and committing list one page per 1,000 chunks of the upload, so a message of a few GiB stays within the 50 subrequests of a free Cloudflare Worker; a `list` of one upload's chunks must not read the whole store (both stores here keep them apart).

## Receipts and replies (from 0.4)

On by default; `receipts: false` turns them off (spec/carriers/http.md H32 to H34). A sender who sealed its message with a receipt phrase asks `GET {addr}/receipts/{token}` with the token its phrase gives, and gets `receipt-state`: `held`, or `acknowledged` once the owner acknowledged the message, and the owner's reply when there is one. Every miss is 404: an unknown token, an expired receipt and a path that is not a token at all get the same answer, after the same work (one SHA-256 and three `get`s). The owner posts one signed reply per receipt at `POST {addr}/replies/{receipt-id}` (owner authentication first, then the checks of H33 in order); the same bytes again get 204, other bytes 409 `conflict`. The drop verifies the reply's owner signatures before it stores it. All of it runs in the WebAssembly handler, the code of the Rust `nightside-drop` too; both drops answer the vectors of `test-vectors/v1/http/receipts/` byte for byte.

What the store holds, per receipt, all written create if absent and never rewritten, each a plain store entry:

- `t/` and the 32-byte receipt id: its own expiry, 8 bytes big-endian. Written when a message whose header has a 32-byte `receipt` is committed, by `POST {addr}/messages`, the no-script paths or an upload's commit, after the message entry and before the index entry.
- `a/` and the receipt id: empty. Written when the owner acknowledges the message, before its index entry is deleted, and only if `t/` is filed.
- `p/` and the receipt id: the owner's `reply` body, as received. Written when the owner's reply passes every check.

All three expire at the message's expiry (`hour + 3,600 + ttl`), whether or not the owner acknowledged it.

Nothing else: no envelope id, no commit hour, no header. Once an ack deletes the message (a profile that does not archive), nothing in the store ties a receipt id to it. The first receipt filed under an id is kept: a repeat of the message, or another message with the same receipt id, files nothing new. A message whose `receipt` is not 32 bytes is taken as before and files nothing. With `receipts: false` nothing is filed at commit or ack and both paths are 404, as on a drop before 0.4. A store's quota counts these entries like any other; `drop.sweep()` and the store's own expiry remove them, as every expired entry. The tokens and receipt ids travel in request paths, which this package never logs. There is no rate limit here (as for every path): a host that limits rates does it before the handler, and answers 429 `busy`.

## The Store interface

H13 in JavaScript. Keys and values are `Uint8Array`, an expiry is Unix seconds, and every method may return a value or a promise.

| Method                            | Contract                                                                                                                                                   |
| --------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `put(key, value, expiry, now)`    | Writes atomically. If an unexpired entry has the key, leaves it unchanged and returns `"existed"`; else writes and returns `"created"` (create if absent). |
| `get(key, now)`                   | The value, or `undefined`. An entry whose expiry is at or before `now` is absent.                                                                          |
| `list(prefix, start, limit, now)` | Up to `limit` keys that begin with `prefix` and sort strictly after `start`, in ascending bytewise order, without expired entries.                         |
| `delete(key)`                     | Removes the entry; deleting an absent key succeeds.                                                                                                        |
| `hasRoom?(bytes)`                 | Whether storing `bytes` more stays within the quota (H6 step 10). Absent means always.                                                                     |
| `sweep?(now)`                     | Removes the bytes of expired entries, for a store without its own expiry; `drop.sweep()` calls it after removing dead chunks.                              |

Expiry: an entry is absent from its expiry on, and its bytes must be gone within 86,400 seconds after it, by the store's own expiry or a sweep. Keys are at most 128 bytes; the handler writes 34 to 66. Values are up to 1,048,592 bytes for a chunk (H29), and a `list` with the prefix of one upload's chunks (`c/`, the envelope id and the generation, 50 bytes) should cost that upload's keys only.

`memoryStore({ quota? })` keeps everything in a `Map`, for tests and demos, with its keys in order, so a `list` costs the keys it returns. With `quota`, `hasRoom` is false once the values held and the new bytes would exceed it.

## fileStore

`fileStore(dir, { quota? })` keeps one file per entry in `dir` (created with mode 0700): the expiry as eight bytes big-endian, then the value. A file's name is its key in lower-case base32hex (RFC 4648 section 7) without padding, which sorts like the key and is safe on case-insensitive file systems. A chunk of an upload (a 66-byte key starting `c/`) goes one level down, in `dir/c/GROUP/SLOT`: GROUP is its first 50 bytes (the envelope id and the upload's generation) and SLOT the part and index, so a listing of one upload's chunks reads that directory only. With `quota`, `hasRoom` is false once the files held and the new bytes would exceed it; the count starts from the files on disk and follows this process's writes (several processes on one directory each keep their own count).

How it meets H13:

- **Atomic put.** The value is written and `fsync`ed to a new file under `dir/.tmp`, then `link`ed to its name. A reader opens either the old name (absent) or the complete file, never a partial one.
- **Create if absent.** `link` fails with `EEXIST` when the name exists, in the kernel, so of any number of concurrent puts of one key, in one process or several, exactly one creates it. If the existing entry is expired, it is moved aside under `.tmp` (`rename`), checked again, and the put retries; an entry that turns out fresh is linked back.
- **Ordered list.** `readdir`, decode, sort bytewise, then read each candidate's expiry until `limit` live keys are found.
- **Delete.** `unlink`; `ENOENT` is success.
- **Expire.** `get` and `list` compare the stored expiry with `now`. `sweep(now)` removes expired entries (and files a crash left in `.tmp` for over an hour); `serve.js` runs it at start and every hour.
- **Durability.** The file is `fsync`ed before it is linked, and the directory after, where the platform allows a directory `fsync`.

What it cannot guarantee:

- Replacing an expired entry is not one atomic step: between moving the old file aside and linking the new one, a reader on another process may briefly see the key absent, and two processes replacing the same expired key at the same moment rely on the re-check. H13's "accepts the race" covers the cross-process case.
- The file system keeps its own times: a file's modification and change times record the write time to the second or better, which H14 says is outside the drop's code. Mount the directory with `noatime`, and on a host where this matters keep the store on an encrypted volume or use the onion carrier.
- `list` reads the whole directory each time (one upload's directory for its chunks): fine for thousands of entries, not for millions.

## serve.js

```
node dist/serve.js --descriptor FILE --store DIR [--listen HOST:PORT]
  [--no-script [--onion-location ADDR]] [--form-script FILE --form-wasm FILE
  [--form-reply-wasm FILE] [--form-discovery-wasm FILE]]
  [--quota BYTES] [--no-uploads | --max-open-uploads COUNT] [--no-receipts]
  [--insecure-test-clock SECONDS]
```

A drop on `node:http` over `fileStore(DIR)`, for tests and local use. It listens on `127.0.0.1:8787` by default (port `0` picks a free one) and prints one line once it listens, with the address it listens on, and nothing per request. It keeps each `Authorization` and `Content-Type` field apart and passes the request target exactly as received. A request whose body it does not read to the end gets `Connection: close`; serve.js then reads and drops what the client still sends, for at most 2 seconds and 1 MiB (never more than the announced `Content-Length`), before it closes, so a client still uploading reads the answer rather than a reset (RFC 9112, section 9.6). `--no-script`, `--onion-location` and `--form-script` with `--form-wasm` are the options of the same names above, and `--form-reply-wasm` and `--form-discovery-wasm` (each only with `--form-script` and `--form-wasm`) are `replyWasm` and `discoveryWasm`; serve.js passes no carrier address, so it never sends `Onion-Location`. `--no-uploads` and `--max-open-uploads` are `uploads: false` and `maxOpenUploads`, and `--no-receipts` is `receipts: false`; `--quota` is `fileStore`'s quota (none by default). A chunk body is read up to 1,048,592 bytes and no further. It runs `drop.sweep()` at start and every hour, with no lazy sweep. `--insecure-test-clock` answers every request as if the time were SECONDS, for conformance tests only, as `nightside-drop`'s option of that name. There is no TLS: put a TLS front end before it, or serve it as an onion service, whose addresses may be plain `http` (H15).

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
