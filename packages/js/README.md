# @starside-io/nightside

Seal to a Nightside drop and send it there, and list, fetch, open and acknowledge what was sent, from a browser or Node. All cryptography, all wire encoding and every rule of the HTTP carrier run in WebAssembly built from `nightside-core` and `nightside-carriers`; this package is a thin wrapper with no runtime dependencies.

## Install

```
npm install @starside-io/nightside
```

## Entry points

| Import                           | Does                                                                                         | Loads                                                                       |
| -------------------------------- | -------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------- |
| `@starside-io/nightside/seal`    | `readDescriptor`, `seal`, `getDescriptor`, `send`                                            | the sender build (no opening, no signing)                                   |
| `@starside-io/nightside/open`    | `open`, `openHead`, `readMessage`, `inbox`, `fetchMessage`, `fetchHead`, `fetchChunk`, `ack` | the owner build (also opens and signs)                                      |
| `@starside-io/nightside/carrier` | `getDescriptor`, `send`, `inbox`, `fetchMessage`, `fetchHead`, `fetchChunk`, `ack`           | each build through its own functions                                        |
| `@starside-io/nightside/upload`  | `sealStream`, `sendMessage`, `createUpload` (large messages)                                 | the sender build only                                                       |
| `@starside-io/nightside/armor`   | `armor`, `dearmor`, `readNightsideFile`, `armorCap`                                          | the sender build for `armor` and `armorCap`, the owner build for the others |
| `@starside-io/nightside`         | re-exports all of them                                                                       | each build on its first use                                                 |

Each WebAssembly build is fetched and instantiated on the first call, never at import. `@starside-io/nightside/seal` never references the owner build. `@starside-io/nightside-carrier-http` re-exports `@starside-io/nightside/carrier`: the HTTP carrier builds and reads every request in the WebAssembly modules this package loads, and `send` belongs next to `seal` here, so the code lives in this package and `@starside-io/nightside-carrier-http` depends on it rather than the other way round.

## Seal

```js
import { readDescriptor, seal } from "@starside-io/nightside/seal";

const drop = await readDescriptor(descriptorBytes); // verifies both owner signatures
const { envelope, id } = await seal(drop, {
  message: "Meet at the north gate at nine.",
  from: "Ada, ada@example.com", // optional sender details
  files: [file],
  fingerprint: "the owner fingerprint you were given",
});
```

`seal` verifies the descriptor again before sealing, whatever `drop` is. The rules are those of `nightside seal`:

- `fingerprint`, if given, must equal the descriptor's, or nothing is sealed.
- `suite` defaults to the descriptor's first. `type` and `profile` are required unless the descriptor offers exactly one; a value it does not list is rejected.
- The message is sealed to every recipient with a key for the suite.
- `message` is part 1 (kind `text`) and the manifest body. Each file is the next part (kind `file`), named after `File.name` or the given `name`.
- `from` is the manifest `from`: the sender details, free text, sealed for the owner only. An empty or whitespace-only string means none, so the manifest has a `from` only when the sender typed one. The spec sets no length limit on it, and none is added here.

Every seal reads 32 bytes from `crypto.getRandomValues`. If it is missing, `seal` throws; there is no fallback.

## The Drop

`readDescriptor` and `getDescriptor` return a frozen `Drop`, read from a descriptor whose owner signatures verified:

| Field         | Holds                                                                                                                                                          |
| ------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `fingerprint` | The owner fingerprint, 52 characters of lowercase base32                                                                                                       |
| `suites`      | Suite names, in the owner's order of preference                                                                                                                |
| `accepts`     | The message types the owner takes                                                                                                                              |
| `profiles`    | Profile names                                                                                                                                                  |
| `addresses`   | The well-formed addresses of the `http` and `onion` carriers, in descriptor order                                                                              |
| `carriers`    | One `{ address, kind, max? }` per entry of `addresses`, in the same order: `kind` is `"http"` or `"onion"`, `max` the carrier's `max` in bytes when it has one |
| `limits`      | `{ compact, message }`, the descriptor's `limits` in bytes                                                                                                     |
| `bytes`       | The descriptor bytes, as read                                                                                                                                  |

The compact cap of an address (spec/schema.md, "Compact cap") is the smaller of `limits.compact` and its carrier's `max`. `send` enforces it on the sealed envelope; a caller can compare the plaintext size against it first to refuse early, since the envelope is always larger than the plaintext. Sizes are numbers, exact up to 2^53.

## Send

```js
import { getDescriptor, seal, send } from "@starside-io/nightside/seal";

const drop = await getDescriptor("https://drop.example.com/v1", { fingerprint });
const sealed = await seal(drop, { message: "Meet at the north gate at nine." });
const { id, idText } = await send(drop, sealed);
```

- `getDescriptor(where)` fetches `/.well-known/nightside` on the origin of a carrier address or an origin, and verifies both owner signatures (and `fingerprint`, if given) before returning. The origin must be `https`, or `http` with a `.onion` host. The result is the same `Drop` as `readDescriptor`'s; `drop.addresses` lists its `http` and `onion` carrier addresses.
- `send(drop, sealed)` sends compactly only: an envelope over the compact cap is refused with `over-compact-cap`. To send a message of any size, use `sendMessage` from `@starside-io/nightside/upload` ([Large messages](#large-messages-from-03)).
- `send(drop, sealed)` verifies the descriptor again, picks the address (`address` if the descriptor lists it, else its first `http` address; an `onion` address only when given), refuses an envelope over the drop's compact cap before sending, and posts it. Any 2xx means committed; the body is ignored. It never falls back from `https` to `http`.
- `send(drop, sealed, { to })`: pass the `to` the user gave (the drop URL given to `getDescriptor`). When its host ends in `.onion` (spec/carriers/onion.md, O4), `send` posts to the first address of the descriptor's first `onion` carrier and fails with `address-refused`, sending nothing, when the descriptor lists none; it never falls back to an `http` address. An `address` given with an onion `to` must be an `onion` address of the descriptor, or the call fails the same way. Any other `to` changes nothing. An `Onion-Location` header is never read: the addresses come from the signed descriptor only.
- Every call takes `fetch` (default `globalThis.fetch`) and `signal`, and sends with `redirect: "error"`, `credentials: "omit"`, `cache: "no-store"` and `referrerPolicy: "no-referrer"`. A status that is not the call's success rejects with a `CarrierError` carrying `status`, the error `code` name (H4) when the body is an error, and the drop's `date`.

## Inbox

```js
import { ack, fetchMessage, inbox, open } from "@starside-io/nightside/open";

const owner = { ed25519Seed, mlDsa87Seed }; // the owner key's two 32-byte seeds
const { entries, next, more } = await inbox(drop, owner, { all: true });
for (const entry of entries) {
  const envelope = await fetchMessage(drop, owner, entry.id); // its id is checked
  const opened = await open(envelope, keys);
}
await ack(
  drop,
  owner,
  entries.map((e) => e.id),
);
```

Each owner call signs one request in WebAssembly with both owner keys, this device's clock (`Date.now()`, in seconds) and 32 fresh bytes from `crypto.getRandomValues`, and refuses seeds that are not the descriptor's owner key before sending anything. A 401 is almost always clock skew: its error says so and carries the drop's `Date`. Keep `next` and pass it as `after` on the next poll; entries may repeat across polls, so keep the ids you have.

## Open

```js
import { open } from "@starside-io/nightside/open";

const { id, type, from, body, parts } = await open(envelope, [{ kid, suite: "xwing", privateKey }]);
```

Every part is opened and verified before anything is returned. Any failure rejects with one error and no plaintext. `from` is the manifest's sender details, present only when the sender set them.

## Large messages (from 0.3)

A message whose compact envelope is over the drop's compact cap `C` travels as an upload (spec/carriers/http.md H23 to H27): its header opens the upload, each sealed chunk of 1 MiB goes in its own `PUT`, and part 0, the sealed manifest, commits it. The owner reads it back by head and chunk (H28). Neither side holds a part in memory: a part is sealed and opened one chunk at a time inside WebAssembly, under a handle that never lets a key out.

The upload client lives in its own entry point, `@starside-io/nightside/upload`, so a page that only sends small messages with `/seal` or `/carrier` does not load it (it is about 9 KB gzip of JavaScript; see size/README.md).

### Seal by streaming

```js
import { sealStream } from "@starside-io/nightside/upload";

const stream = await sealStream(drop, {
  message: "The files are attached.",
  files: [fileInput.files[0], { name: "log.txt", size: 52_000_000, stream: readable }],
});
stream.id; // the envelope id, 32 bytes; stream.idText is its text form
stream.header; // the body of POST {addr}/uploads
stream.size; // the exact compact envelope length, before any part is read
for await (const chunk of stream) {
  // { part, index, bytes }: one sealed chunk, read and sealed just now
}
const part0 = await stream.finish(); // the sealed manifest, sealed last
```

- `sealStream` takes the options of `seal`. A part is a string, bytes, a `Blob` (a `File` is one, read by slices of one chunk), or a sized stream `{ size, stream, name? }` whose `stream` is a `ReadableStream` or an async iterable of bytes and yields exactly `size` bytes.
- It verifies the descriptor and applies the rules of `seal`, then builds the header and the envelope id from the part sizes alone (spec/sealing.md S7, "Streaming"). Nothing is read until `next()` (or the `for await` loop) asks for the next chunk.
- A source that ends early or runs past its size fails with `part-size`; a `text` part that is not UTF-8 fails with `text-invalid`. After a failure the stream is spent and nothing it sealed may be sent: seal again.
- `toEnvelope()` seals everything and returns the compact envelope, the same bytes `seal` would give: for a message that fits in memory.
- `close()` frees the sealer and its keys early; `finish()` frees it too.

Sizes are numbers and must be non-negative safe integers: a size above `Number.MAX_SAFE_INTEGER` (2^53 - 1) throws a `RangeError` before anything is sealed.

### Send a message of any size

```js
import { createUpload, sealStream, sendMessage } from "@starside-io/nightside/upload";

const { id, idText, mode } = await sendMessage(drop, await sealStream(drop, options), {
  onProgress: ({ sentBytes, totalBytes }) => bar.update(sentBytes / totalBytes),
  signal: controller.signal,
});
```

- `sendMessage(drop, message)` takes a `SealStream`, or a compact envelope (`seal`'s result or its bytes). It sends compactly (`POST {addr}/messages`) when the compact envelope is at most `C`, and as an upload above it (`mode: "upload"` uploads whatever the size). The descriptor is verified again and the address picked as `send` picks it, the onion rule of `to` included (spec/carriers/onion.md, O4).
- A message over the message cap `M` (the smaller of `limits.message` and the carrier's `max`) is refused with `over-message-cap` before any request.
- At most 4 `PUT`s are in flight (`concurrency` lowers it). A request is sent again after a network error (an answer cut short included), a 5xx or a 429, with exponential backoff (`retries`, default 6; `delay`, default 500 ms; `maxDelay`, default 30 s), and after the drop's `Retry-After` on a 429 or 503 when it is at most `maxRetryAfter` (default 60 s). A longer `Retry-After` (a full drop sends 3,600) fails the call with the drop's `CarrierError`.
- A chunk answered 409 `conflict` is fatal: the slot holds other bytes, so the message can never complete; seal it again (a new id). A commit answered 409 `incomplete` opens the upload again and sends what is missing.
- `signal` aborts every request in flight; the call rejects with the abort reason.

To resume beyond one call, keep an `Upload`:

```js
const upload = await createUpload(drop, stream, { onProgress });
try {
  await upload.send({ signal });
} catch {
  // later, while the page is open: a fresh open, then only what is missing
  await upload.send();
}
```

`send()` opens the upload (again), sends every chunk the drop does not hold, and commits. The envelope id stays the same: nothing is sealed again. Chunks are kept in memory only until the drop confirms them (at most 4 in flight and one being sealed), so a `SealStream` upload whose chunks the drop then loses (its upload expired after 24 to 25 hours) cannot be completed and fails with `part-size`; an envelope given whole can always be resent. `upload.progress` says how far it went. Nothing is written to any browser storage, and nothing outlives the `Upload` object.

### Read a large message

```js
import { readMessage } from "@starside-io/nightside/open";

const message = await readMessage(drop, owner, entry.id, keys); // head fetched, manifest opened
for (const info of message.parts) {
  // { part, kind, name?, media?, size, chunks }: nothing fetched yet
}
const reader = await message.readPart(2);
await reader.stream().pipeTo(temporaryFile); // closes only once the part is accepted
await renameToRealName(); // only now
message.close();
await ack(drop, owner, [entry.id]); // once every part you want is accepted
```

- `readMessage` fetches the head (`GET {addr}/messages/{id}/head`; its id is checked) and opens the manifest (spec/sealing.md S8 steps 1 to 5). Each part fetches its chunks (`GET {addr}/messages/{id}/{part}/{n}`) only when read, one by one, each sent again after a network error, a 5xx or a 429. Any message can be read this way; one larger than `C` must be, since a drop may refuse to serve it whole.
- `fetchHead` and `fetchChunk` are the two calls on their own (also in `/carrier`), and `openHead(head, keys, source?)` opens a head from bytes, with any chunk source.

**What may be used, and when (S15).** A chunk's plaintext is handed out only once its tag verifies, and it is **provisional** until the whole part is accepted: every chunk opened, padding zero, SHA-256 equal to the manifest's, UTF-8 for `text`. The API makes the difference hard to miss:

- `reader.chunks()` yields `Provisional` objects whose bytes are read through `provisionalBytes`; then `await reader.finish()` accepts the part (an `AcceptedPart`) or rejects with `open-failed`. Do not act on provisional bytes (show them as final, run them, give a file its real name) before `finish()` resolves, and discard them all if it rejects.
- `reader.stream()` is a `ReadableStream` that closes only once the part is accepted and errors if it is rejected, so a pipe never ends cleanly on a bad part. Its bytes are provisional all the same until it closes.
- A part of kind `secret` is never handed out chunk by chunk: `chunks()` yields nothing, `finish()` returns it whole in `secret`, and `stream()` delivers it in one piece at the end.

Acknowledging is explicit, as before: `ack` deletes the whole message, every part included, so call it only once every part you want is accepted. Handles: `message.close()` and `reader.close()` free the keys in WebAssembly; a part reader frees itself when its part is accepted or rejected; a call on a freed handle fails with `handle-invalid`.

### Memory

One chunk of plaintext (1 MiB) crosses into WebAssembly per call, and one sealed chunk comes back. Sealing and opening a 40 MiB part peaks at about 3.3 MiB of WebAssembly memory for the sender build and 4.4 MiB for the owner build (test/memory.test.js asserts under 8 MiB), whatever the part size. A part of kind `secret` is held whole until accepted (S15).

## Armor

```js
import { armor, dearmor, readNightsideFile } from "@starside-io/nightside/armor";

const block = await armor(sealed.envelope); // "-----BEGIN NIGHTSIDE MESSAGE-----\n..."
const envelope = await dearmor(textarea.value, drop.limits.compact);
const fromFile = await readNightsideFile(fileBytes, drop.limits.compact); // binary or armored
```

The armor text block of spec/armor.md carries one envelope as plain text, to paste into a textarea, an email or a chat. `armor` writes the one canonical block of an envelope (64-character base64 lines, `\n` line endings) and refuses bytes that are not an envelope. `dearmor` takes the text as it was pasted (any line ending, a byte order mark, spaces and tabs, any line width, text before and after the block) and is strict about everything else; a string is read as UTF-8. `readNightsideFile` reads a `.nightside` file, a binary envelope or an armor block, told apart by its first byte. Both take the compact cap `C` in bytes and reject with `armor-too-large` when the text is longer than `armorCap(C)` or the envelope longer than `C`, and with `armor-invalid` for anything else. Neither decodes the envelope: `open` and `send` do.

## Errors

A check that fails inside WebAssembly rejects with a `NightsideError` (exported by every entry point). Its `code` is stable and is what to branch on; its `message` is for people and may change.

```js
import { NightsideError, send } from "@starside-io/nightside/seal";

try {
  await send(drop, sealed);
} catch (e) {
  if (e instanceof NightsideError && e.code === "over-compact-cap") {
    // too large for this drop; nothing was sent
  }
}
```

| `code`                 | When                                                                                                                               |
| ---------------------- | ---------------------------------------------------------------------------------------------------------------------------------- |
| `descriptor-invalid`   | The descriptor does not decode strictly or its owner signatures do not verify                                                      |
| `fingerprint-invalid`  | A fingerprint given is not 52 characters of lowercase base32                                                                       |
| `fingerprint-mismatch` | The descriptor's owner fingerprint is not the one given (`fingerprint` of `seal` or `getDescriptor`)                               |
| `type-refused`         | The type is not one the descriptor accepts, or it accepts several and none was given                                               |
| `profile-refused`      | The profile is unknown or not offered, or several are offered and none was given                                                   |
| `suite-refused`        | The suite is unknown, reserved (FrodoKEM, HQC) or not listed                                                                       |
| `recipient-missing`    | No recipient in the descriptor has a key for the suite                                                                             |
| `address-refused`      | The address or location given cannot be used, or no `http` address to default to (no `onion` one for an onion `to`)                |
| `over-compact-cap`     | `send`: the envelope is over the drop's compact cap; nothing was sent                                                              |
| `text-invalid`         | `seal`: a `message` given as bytes is not valid UTF-8                                                                              |
| `envelope-invalid`     | `send`, `armor`: the envelope does not decode                                                                                      |
| `open-failed`          | `open`: the envelope does not open with the keys given, or fails a check                                                           |
| `key-invalid`          | A key is malformed, or the owner seeds are not the descriptor's owner key                                                          |
| `request-invalid`      | An owner call argument cannot be used: an envelope id, a cursor, an ack list out of range                                          |
| `response-invalid`     | A response with the success status fails a check (a malformed body, an envelope that is not the one asked for)                     |
| `armor-invalid`        | `dearmor`, `readNightsideFile`: not a valid armor block, or a file that is neither a binary envelope nor a block                   |
| `armor-too-large`      | `dearmor`, `readNightsideFile`: the text is longer than `armorCap` of the compact cap, or the envelope longer than the compact cap |
| `part-size`            | `sealStream`: a part's source ended early or ran past its size; an `Upload` whose missing chunks are no longer held                |
| `handle-invalid`       | A call on a closed, finished or freed `SealStream`, `Upload`, `OpenedHead` or `PartReader`                                         |
| `over-message-cap`     | `sendMessage`, `createUpload`: the message is over the drop's message cap; nothing was sent                                        |
| `internal`             | Anything else, including a failure of the WebAssembly module itself                                                                |

A status from the drop that is not the call's success is a `CarrierError` instead (see [Send](#send)): its `code` is the drop's H4 error code name, such as `suite` or `too-large`. Errors that never reach WebAssembly (a network failure, an abort, `crypto.getRandomValues` missing, a compact cap or a size that is not a non-negative safe integer) are plain `Error`s. `part-size`, `handle-invalid` and `over-message-cap` may also come from the wrapper itself, as `NightsideError`s. A `CarrierError` also carries the drop's `retryAfter`, when the response exposes it.

## Loading the sender module yourself

```js
import { setSenderWasm } from "@starside-io/nightside/seal";

setSenderWasm(async () => {
  const response = await fetch("/assets/nightside-sender.wasm");
  return new Uint8Array(await response.arrayBuffer());
});
```

`setSenderWasm(load)` replaces where the sender build's module bytes come from (by default the file next to this package). `load` runs on the first call that needs the module, and again on the next call if it rejects; whatever it resolves to (a `Response` or the bytes) is instantiated as is, and a rejection instantiates nothing. This is where a caller checks the bytes before they run: `@starside-io/nightside-form` resolves only bytes whose SHA-256 matches the hash built into its script. It throws once the module has started loading, so call it before the first `readDescriptor`, `seal`, `getDescriptor` or `send`.

## Limits of this version

- `seal` reads every file fully into memory and returns the whole envelope, and `open` takes the whole envelope: a message must fit in memory several times over (the WebAssembly memory is at most 4 GiB). For large messages use `sealStream`, `sendMessage` and `readMessage` ([Large messages](#large-messages-from-03)).
- Chunks of a part are fetched one at a time, in order; no parallel download yet.
- `seal` does not enforce the descriptor's size limits, as in the CLI; `send` refuses an envelope over the compact cap.
- The URL of each request goes through `fetch`, which normalizes it (WHATWG URL). An address whose path `fetch` would rewrite (dot segments, some percent-encodings) cannot be used for owner calls: the drop compares the signed target with the target it receives.
- No key generation or descriptor signing in JavaScript.

## Secrets

The wrapper zeroes the entropy and every temporary copy it makes of plaintext, private keys or owner seeds. The WebAssembly module zeroes every block of its memory it frees. Buffers you pass in, and the results you receive, are yours to wipe.

## Building

`pnpm build` runs `scripts/build-wasm.mjs` (cargo, wasm-bindgen, `wasm-opt -Oz`) and then TypeScript. It needs:

- Rust through rustup (`rust-toolchain.toml` selects the version and the wasm32 target);
- `wasm-bindgen-cli` at the version pinned in the root `Cargo.toml`, under `target/tools`: `cargo install --locked --version 0.2.130 --root target/tools wasm-bindgen-cli`;
- `wasm-opt`, from the `binaryen` root devDependency (`pnpm install`).

The tests also run the native CLI from `cargo build -p nightside-cli`, and skip with a message when it is missing.

## License

Licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or [MIT license](LICENSE-MIT), at your option.
