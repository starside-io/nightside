# @starside-io/nightside

Seal to a Nightside drop and send it there, and check a receipt and read the owner's reply, from a browser or Node. List, fetch, open, acknowledge and answer what was sent on the owner's own machine (Node or a local application): the owner's keys must not be given to a page served by someone else. All cryptography, all wire encoding, every rule of the HTTP carrier and of discovery run in WebAssembly built from `nightside-core`, `nightside-carriers` and `nightside-discovery`; this package is a thin wrapper with no runtime dependencies.

The released packages are 1.0.0, which carries the 0.7 work and the 0.8 work together (there was no 0.7.0 or 0.8.0 release, only release candidates). The 0.3 work and the 0.4 work were released together in 0.4.0 (there was no 0.3.0 release). `/upload` and chunked reading (0.3), and receipts, replies and `/discovery` (0.4) ship from 0.4.0 on, and so does anything in sections marked "from 0.3" or "from 0.4". The 0.6 work ships from 0.6.0 on, and so does anything in sections marked "from 0.6". The 0.7 work ships from 0.8.0 on, and so does anything in sections and lines marked "from 0.7".

## Install

```
npm install @starside-io/nightside
```

## Entry points

| Import                             | Does                                                                                                                                               | Loads                                                                                     |
| ---------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------- |
| Import                             | Does                                                                                                                                               | Loads                                                                                     |
| ---------------------------------- | ------------------------------------------------------------------------------------------------------------------------                           | ----------------------------------------------------------------------------------------- |
| `@starside-io/nightside/seal`      | `readDescriptor`, `seal`, `parsePhrase`, `getDescriptor`, `send`, `dropAddresses`                                                                  | the sender build (no opening, no signing)                                                 |
| `@starside-io/nightside/open`      | `open`, `openHead`, `readMessage`, `sealReply`, `collect`, `inbox`, `fetchMessage`, `fetchHead`, `fetchChunk`, `ack`, `postReply`, `dropAddresses` | the owner build (also opens and signs)                                                    |
| `@starside-io/nightside/carrier`   | `getDescriptor`, `send`, `checkReceipt`, `parsePhrase`, `inbox`, `fetchMessage`, `fetchHead`, `fetchChunk`, `ack`, `postReply`, `dropAddresses`    | each build through its own functions; `checkReceipt` the reply build only for a reply     |
| `@starside-io/nightside/upload`    | `sealStream`, `sendMessage`, `createUpload`, `createUploads` (large messages), `dropAddresses`                                                     | the sender build only                                                                     |
| `@starside-io/nightside/armor`     | `armor`, `dearmor`, `readNightsideFile`, `armorCap`, `envelopeId`                                                                                  | the sender build for `armor`, `armorCap` and `envelopeId`, the owner build for the others |
| `@starside-io/nightside/discovery` | `parseAddress`, `resolve` (key and name addresses)                                                                                                 | the discovery build, and the sender build to verify the descriptor                        |
| `@starside-io/nightside`           | re-exports all of them                                                                                                                             | each build on its first use                                                               |

Each WebAssembly build is fetched and instantiated on the first call, never at import. `@starside-io/nightside/seal` never references the owner build, the reply build or the discovery build. `@starside-io/nightside-carrier-http` re-exports `@starside-io/nightside/carrier`: the HTTP carrier builds and reads every request in the WebAssembly modules this package loads, and `send` belongs next to `seal` here, so the code lives in this package and `@starside-io/nightside-carrier-http` depends on it rather than the other way round.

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

- `receipt` (from 0.4): seal with a receipt, on by default for `tip` and `contact` ([Receipts and replies](#receipts-and-replies-from-04)).

Every seal reads 32 bytes from `crypto.getRandomValues` (and 32 more to draw a receipt phrase). If it is missing, `seal` throws; there is no fallback.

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
- `send(drop, sealed)` sends compactly only: at an address whose compact cap the envelope is over, it fails there with `over-compact-cap` and nothing is sent to it. To send a message of any size, use `sendMessage` from `@starside-io/nightside/upload` ([Large messages](#large-messages-from-03)).
- From 0.6, `send(drop, sealed)` verifies the descriptor again and posts the same envelope to every address of `dropAddresses` at once ([Several drops](#several-drops-from-06)). Any 2xx means committed at that address; the body is ignored. It never falls back from `https` to `http`. It resolves to `{ id, idText, committed, tried, addresses }`.
- `send(drop, sealed, { to })`: pass the `to` the user gave (the drop URL given to `getDescriptor`). When its host ends in `.onion` (spec/carriers/onion.md, O4), `send` posts to every `onion` address of the descriptor and fails with `address-refused`, sending nothing, when the descriptor lists none; it never uses an `http` address. An `address` given with an onion `to` must be an `onion` address of the descriptor, or the call fails the same way. Any other `to` changes nothing. An `Onion-Location` header is never read: the addresses come from the signed descriptor only.
- Every call takes `fetch` (default `globalThis.fetch`), `signal` and, from 0.6, `timeout` (ms for each request; default none), and sends with `redirect: "error"`, `credentials: "omit"`, `cache: "no-store"` and `referrerPolicy: "no-referrer"`. A status that is not the call's success rejects with a `CarrierError` carrying `status`, the error `code` name (H4) when the body is an error, and the drop's `date`.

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

- `sendMessage(drop, message)` takes a `SealStream`, or a compact envelope (`seal`'s result or its bytes). From 0.6 it sends to every address `send` uses, at once, each on its own: compactly (`POST {addr}/messages`) when the compact envelope is at most that address's `C`, and as an upload above it (`mode: "upload"` uploads whatever the size). A `SealStream` is sealed once for every address. It resolves and rejects as `send`, with `mode` on each address's outcome, and `mode: "upload"` on the result when any address took an upload.
- At an address whose message cap `M` (the smaller of `limits.message` and the carrier's `max`) the message is over, it fails with `over-message-cap` and nothing is sent to it.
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

`createUpload` goes to one address: the first of `dropAddresses` (narrow it with `address`). For every address, `createUploads(drop, message, options)` gives one `Upload` per address whose `M` takes the message, in descriptor order; each sends and resumes on its own. A `SealStream` is sealed once for all of them: a sealed chunk is held until every upload not closed has taken it, so an upload that stops while the others go on keeps the chunks after its place in memory until it resumes or is closed. Close an upload you give up on.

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

## Receipts and replies (from 0.4)

A receipt lets a sender who keeps nothing but ten words come back to the drop, see whether the owner has the message, and read the owner's reply (spec/sealing.md S17 to S19, spec/carriers/http.md H32 to H35).

### Seal with a receipt, and show the words once

```js
import { getDescriptor, seal, send } from "@starside-io/nightside/seal";

const drop = await getDescriptor("https://drop.example.com/v1");
const sealed = await seal(drop, { message: "Meet at the north gate at nine." });
await send(drop, sealed);
if (sealed.receipt !== undefined) {
  // Shown once, after the drop accepted the message, with the address.
  show(`Write these down with the address ${address}: ${sealed.receipt.words()}`);
  sealed.receipt.wipe();
}
```

- `receipt` defaults to on for the `tip` and `contact` profiles (decision 77) and off for every other. `receipt: false` turns it off; `receipt: true` asks for one on another profile that takes replies (`agent`), and is refused with `receipt-refused` on one that does not (`secret`, `file`, `report`, `hook`). `sealStream` takes the same option; its phrase is `SealStream.receipt`.
- The phrase is a fresh draw of ten words from the EFF large wordlist for every message (about 129 bits). It is returned this once, as a `ReceiptPhrase`, and kept nowhere else. Its `words()` is the only way to the words: `String(phrase)`, `JSON.stringify` and `console.log` show `[receipt phrase]`, and it has no enumerable property. `wipe()` zeroes it once the page is done.
- Never write the words to a log, a URL, a cookie, `localStorage`, `sessionStorage`, IndexedDB, the Cache API or any other store: a stored phrase is a trace on the device (H35). Show them to the person, with the drop address and an instruction to write both down, and nothing more.
- Inside WebAssembly the phrase crosses as a fresh copy of its bytes into each call that needs it, which the module wipes before returning. No error message ever holds it.

### Check a receipt, and show a reply

```js
import { checkReceipt, getDescriptor } from "@starside-io/nightside/carrier";

const drop = await getDescriptor(address);
const check = await checkReceipt(drop, typedWords); // or the ReceiptPhrase from seal
// check.status: "held" | "acknowledged" | "unknown"
if (check.reply !== undefined) {
  show(new TextDecoder().decode(check.reply.parts[0].bytes));
}
```

`checkReceipt(drop, phrase, options)` verifies the descriptor again, derives the receipt token from the phrase and asks `GET {addr}/receipts/{token}` at every address `send` uses (narrowed by `options.address`; an onion `to` asks through onion addresses only), and reads the answers together (H41). It takes the words as a person types them, in any case and with any whitespace between them, read as `parsePhrase` reads them (`phrase-invalid` if they are not ten listed words). It resolves:

- `acknowledged`: an address says the owner has it;
- `held`: no address says so, and an address has the message;
- `unknown`: every address that answered knows no such receipt (a 404). A drop may not keep receipts (a 0.3 drop answers so), the receipt may have expired with the message, or the message never arrived.

An address that cannot be reached or answers another status is skipped; when every address fails, the call rejects with the first one's error. When the owner replied, `reply` is the first reply whose owner signature verifies against the owner keys of the verified descriptor and the phrase's receipt id (S19), then opened with the phrase's reply key (S18): `{ id, type, from, body, parts, profile, suite }`, as `open` gives a message. A reply that does not verify is discarded unopened, and nothing of it is returned; with one address, as before 0.6, it rejects the whole call with `reply-invalid`. Only a reply loads the reply build. The request carries the token, never the phrase; it ties whoever asks to the message, so ask through Tor when the message went through Tor.

### Reply as the owner

```js
import { open, sealReply } from "@starside-io/nightside/open";
import { postReply } from "@starside-io/nightside/carrier";

const opened = await open(envelope, keys);
if (opened.canReply) {
  const target = opened.replyTarget; // public: keep it with the message to reply later
  const reply = await sealReply(drop, owner, target, { message: "Received. Thank you." });
  await postReply(drop, owner, reply);
}
```

- `open`, `openHead` and `readMessage` give `canReply` and, when it is true, `replyTarget`: the receipt id, the message's profile, the reply key and its suite. It is public data, safe to keep, so the owner may reply later, after acknowledging the message.
- `sealReply(drop, owner, target, { message, files, from })` seals the reply to the reply key alone (one wrap, kid `reply`, type `reply/v1`, the message's profile) and signs it with both owner keys; the seeds must be the descriptor's owner key (`key-invalid`). Only the sender's phrase opens it.
- `postReply(drop, owner, reply)` posts the same reply bytes to every address `send` uses, at once, each signed as an owner request (`POST {addr}/replies/{receipt-id}`, H41). A reply is compact only: one over the compact cap is refused at that address before anything is sent there. A drop answers 404 (no receipt under that id: none, expired, or no receipts at this drop), which is not a failure of the reply, and 409 `conflict` (another reply is already filed; one per receipt), each as that address's `CarrierError`. It resolves, with each address's outcome, when at least one address filed it, and rejects as `send` does otherwise. The same reply posted again is accepted again.

### What a receipt costs, and where the code lives

Measured on 2026-12-10 (gzip): drawing a phrase needs the 7,776-word list (28,015 bytes in the sender build), and sealing with a receipt derives the reply key, which links key generation (16,063 bytes). Both are in the sender build. A separate module for the list would weigh 107,625 bytes, because drawing must also generate the reply key (S18), so the default for `tip` and `contact` would load 80 KB more; a page that sends without a receipt carries the list instead. Verifying and opening a reply needs the decapsulation and opening code, 31,115 bytes in the sender build, or a separate reply build of 204,466 bytes: it is the separate build, loaded only when the drop returns a reply, since a page that only sends never opens one. Deriving from a phrase already in canonical form never needs the list.

## Addresses and discovery (from 0.4)

A person can share a drop as a drop URL, a key address or a name address (spec/discovery.md D1):

| Form         | Example                                                                     | Resolves to                                                                                                                |
| ------------ | --------------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------- |
| Drop URL     | `https://drop.example.com/v1`                                               | the descriptor on that origin                                                                                              |
| Key address  | `ns1:rr6gbckj44s6mx7eo5bwzfzaeykj4q43q2xi5fsqnzlib3wadfhq@drop.example.com` | the descriptor on the host, whose owner fingerprint must be the address's                                                  |
| Name address | `tips@example.com`                                                          | the TXT record `tips._nightside.example.com`, then the descriptor it points to, whose fingerprint must be the record's `k` |

```js
import { resolve } from "@starside-io/nightside/discovery";
import { seal, send } from "@starside-io/nightside/seal";

const { drop, to, authenticated } = await resolve("tips@example.com", {
  doh: "https://dns.example/dns-query", // your choice; there is no default
  fingerprint: printedFingerprint, // optional, from somewhere other than DNS
});
await send(drop, await seal(drop, { message }), { to });
```

- `parseAddress(text)` tells the forms apart and parses one, or rejects with `address-invalid` (its `reason` the rule: `NotAnAddress`, `InvalidKeyAddress`, `ULabel`, ...). Names are taken in A-label form only (`xn--`): convert a domain with other characters with IDNA2008 first.
- `resolve(text, options)` returns `{ address, drop, to, authenticated? }`: the drop verified (both owner signatures), pinned to the key address or the record's `k`, and to `options.fingerprint` when given. `to` is the URL the descriptor came from; pass it to `send` so an onion address keeps its message on onion. `onion: true` uses the record's `o` instead of `d`.
- Any mismatch rejects with a `FingerprintMismatchError` (`code` `fingerprint-mismatch`) whose `expected` and `found` carry both fingerprints, and nothing is sealed or sent. A pin that differs from the record's `k` stops before the descriptor is fetched, and from a key address before anything is fetched: one of the two sources is wrong or hostile, and the library cannot tell which, so show both.
- Address parsing, the record, the DNS messages and the fingerprint checks run in the discovery build (nightside-discovery), the same code as the Rust crates. It is a separate build (28,297 bytes gzip) loaded only by these two functions; in the sender build it would have added 12,394 bytes to every page.

**DNS over HTTPS.** A page cannot make a DNS query, so a name address is looked up with DNS over HTTPS (RFC 8484): the query, ID 0, TXT only, with the DNSSEC OK bit, is `POST`ed as `application/dns-message` through `fetch` to the URL in `options.doh`. There is no default server, so a name address without `doh` rejects with `doh-required` before any request; key addresses and drop URLs need none. The page author chooses the server, and should know that it is one more origin the page contacts (allow it in the page's Content Security Policy, `connect-src`), and that it learns the name looked up (`tips._nightside.example.com`), so that someone is about to write to that address. A key address involves no DNS at all. The answer is never cached.

**What the record can be trusted for (D6).** Without DNSSEC, the record is only as trustworthy as the DNS provider and the path to the DNS over HTTPS server: whoever controls the answer can publish their own `k` and `d`, and `resolve` will then verify a descriptor signed by their key. The record's `k` protects against a hostile host of the drop or of a website, which can change the descriptor but cannot sign it with the owner's keys; it does not protect against a hostile DNS provider. `authenticated` is the AD bit: the server says it validated the answer with DNSSEC; show it. An answer the server reports as bogus (SERVFAIL) is refused with `lookup-failed`, and so is any other DNS error. Anything but exactly one `v=ns1` record is `record-invalid`. A tip line should also publish its fingerprint somewhere independent of its DNS, and senders who can should use the key address, or pass the fingerprint they got elsewhere as `fingerprint`.

## Several drops (from 0.6)

One sealed message can be held by several independent drops, so it survives the loss of all but one (spec/carriers/http.md H36 to H43). A descriptor lists the drops as addresses; nothing on the wire changes, and each drop is one drop as before. With one address, every call behaves as in 0.5.

### Which addresses

`dropAddresses(drop, { to, address })` gives the addresses a call uses (H37): every `http` address of the descriptor in order, or every `onion` address when `to` is an onion address (never an `http` one then). `address`, one address or a list, narrows them; it must name addresses the descriptor lists (only `onion` ones with an onion `to`), or the call fails with `address-refused` before any request. Without an onion `to`, an `onion` address is used only when named in `address`, by a caller whose `fetch` reaches it (through Tor). The library cannot see a Tor proxy, so it never adds onion addresses by itself. `send`, `sendMessage`, `createUploads`, `checkReceipt`, `postReply` and `collect` all use it. The count is of addresses, not of drops: a drop with two addresses is two (H36).

### Send, and what each address did

```js
import { SendError, send } from "@starside-io/nightside/seal";

try {
  const { committed, tried, addresses } = await send(drop, sealed, {
    minDrops: 2,
    timeout: 60_000,
  });
  show(`${committed} of ${tried} addresses have it`);
} catch (e) {
  if (e instanceof SendError) {
    // e.result.addresses: which committed; their copies stay until the owner reads them or they expire
  }
}
```

- The message is sealed once and the same envelope, with its one envelope id, goes to every address at once. One address that refuses, fails or hangs never stops the others; `timeout` bounds how long any one request may take.
- Each entry of `addresses` is `{ address, outcome, error?, mode? }`: `committed` (a 2xx), `refused` (a 4xx other than 429, with its `CarrierError`, such as a 413 `too-large` from a drop with a smaller `max`), or `failed` (too large for that address before anything was sent, no answer, a timeout, a 429 or a 5xx).
- `minDrops` (default 1; a `RangeError` before anything is sent unless it is a positive safe integer) is how many must commit. With fewer, the call rejects with a `SendError` (`code` `min-drops`) whose `result` holds the same report. With one address that did not commit, it rejects with that address's own error, as before 0.6.
- The receipt phrase (`sealed.receipt`) is the caller's: show it once when at least one address committed (`committed > 0`, or `e.result.committed > 0` on a `SendError`), even when the send fails for want of `minDrops`, and wipe it otherwise (H38, decision 86).
- To send again to the addresses that did not commit, call `send` with those in `address`; an address that already has it answers as before (H6).

### Collect as the owner

```js
import { collect } from "@starside-io/nightside/open";

const taken = myRecord; // { has(id), add(id, hour) }, kept on disk
const { stored, failed, errors } = await collect(
  drop,
  owner,
  keys,
  async (message, id, address, hour) => {
    await saveToDisk(id, message); // an Opened, or an OpenedHead whose parts you read here
  },
  { taken },
);
```

`collect(drop, owner, keys, store, options)` lists the inbox at every address, keeps one entry per envelope id with the addresses that listed it, and for each id not in `taken` fetches a copy from the first address that listed it (its id checked), opens it and calls `store`: with an `Opened` up to that address's compact cap, or an `OpenedHead` above it, whose parts `store` must read before it resolves, then the id, the address the copy came from and the latest commit hour any address listed for it (from 0.7). Once `store` resolves, the id is added to `taken` with the latest commit hour listed for it, and acknowledged at every address that listed it, failed copies included (H40). An id already in `taken` is acknowledged and not delivered again. Acks are sent at the end, up to 256 per request; one that fails is reported and waits for the next run. `ack: false` acknowledges nothing (the CLI's `--no-ack`); messages are still stored and recorded.

What counts as a failed copy, by error code:

- A failed copy is only one whose bytes fail a check: a `NightsideError` with code `response-invalid` (the id check, or a malformed answer to a fetch) or `open-failed` (the message does not open, or a chunk of a large message fails while `store` reads it). The next address's copy is then tried (H39). An id whose every copy fetched failed goes in `failed` and is not taken. Such a copy is acknowledged where it failed only with `ackFailed: true` (off by default), and never at an address whose copy was not fetched and checked: a lying drop never gets another drop's copy acknowledged unread.
- Wrong keys are not a failed copy: an open that fails with `reason` `NoMatchingWrap` or `SuiteNotHeld` (no key given matches the header, which the id check already ties to the copy) is reported in `errors` and never acknowledged. From 0.7 an entry of `errors` for a fetch, an open or a `store` also names the envelope `id`, so a caller can list the messages that are not for its keys. A wrong private key under the right kid fails as `open-failed` with `reason` `OpenFailed`, exactly as a tampered chunk does, so the library cannot tell the two apart; that is why `ackFailed` is off unless asked for.
- Anything else (a 5xx, 429 or 404, a timeout, an abort, a refused address, any other code) is not a failed copy: it is reported in `errors` with its address, the next address's copy is tried, and nothing is acknowledged for it there.
- An error `store` throws for its own reasons (anything but a `NightsideError` with one of the two codes above, so a disk error) ends that id for this run: it is reported once, nothing is recorded and nothing is acknowledged anywhere, and the next run delivers it again.

**The record of ids taken** (H39, decision 88). The library has no disk. `taken` is any object with `has(id)` and `add(id, hour)` (either may return a promise); keep an id at least until `hour + 3,600 + ttl + 90,000` seconds, `ttl` the ttl of the message's profile, then it may go. Without one, `collect` keeps a record in memory, shared by every call of the page or process and lost with it: an owner who collects again after a restart must give one that lasts, or a copy acknowledged nowhere yet (on a drop that was down) is delivered again.

`inbox`, `fetchMessage`, `fetchHead`, `fetchChunk` and `ack` stay one address per call (the first `http` address by default), for callers that collect their own way.

### Upgrading from 0.5

- `send` and `sendMessage` send to every `http` address (every `onion` address for an onion `to`) where 0.5 used the first. Pass `address` to keep one address. Their result gains `committed`, `tried` and `addresses`; `id` and `idText` are unchanged. A failure at one of several addresses no longer rejects: check `committed`, or set `minDrops`. When none commits, the rejection is a `SendError` (with one address, its own error, as before).
- `checkReceipt` and `postReply` ask and post at every address. `postReply` now resolves to the report in place of `undefined`, and a 404 or 409 at one of several addresses no longer rejects.
- `createUpload` uses the first address of `dropAddresses`, as before; use `createUploads` or `sendMessage` for every address.
- `SendOptions.address`, `CheckReceiptOptions.address` and `UploadOptions.address` also take a list. `Upload.send()` resolves to `{ id, idText }` (the new type `EnvelopeId`).

## Key file, reply-to file and descriptor (from 0.7)

For an owner's own program on the owner's machine, such as the MCP server of `@starside-io/nightside-mcp` (spec/plugins.md, P8 to P10). None of them reads or writes a file: the caller does.

```js
import { collect, readKeyFile } from "@starside-io/nightside/open";

const file = await readKeyFile(bytesOfKeyCbor); // checked for mode 0600 by the caller, as the CLI does
try {
  const result = await collect(drop, file.owner, file.keys, store, { ack: false });
} finally {
  file.wipe();
}
```

- `readKeyFile(bytes)` decodes the key file `nightside init` writes (`key.cbor`, version 1) with the CLI's own decoder, in the owner build: `fingerprint` (public), `owner` (the two seeds, for the owner calls, `collect` and `sealReply`), `keys` (every device key, for `open`, `readMessage` and `collect`) and `wipe()`, which zeroes the seeds and keys. Anything else rejects with `key-invalid`. `bytes` is left as given; wipe it too.
- `readReplyTo(bytes)` reads the `reply-to` file `nightside inbox` and `nightside open` write next to a message that can be answered, into the `ReplyTarget` `sealReply` takes (`request-invalid` for anything else). `replyToText(target)` writes that file's text, byte for byte as the CLI does, so `nightside reply --to-message` reads it.
- `describeDrop(drop)` verifies a descriptor and returns all it says but its signatures and owner keys: every carrier (`kind`, `addresses`, `max`), every profile (`name`, `ttl`, `archive`), every recipient (`kid` in hex, `suites`), the suites and the limits.
- `open`, `openHead` and `readMessage` also give `profile`, the header's profile by name.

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
| `over-message-cap`     | `sendMessage`, `createUpload`, `createUploads`: the message is over the drop's message cap; nothing was sent                       |
| `min-drops`            | `send`, `sendMessage`, `postReply`: fewer addresses than `minDrops` (1 for a reply) committed; a `SendError` with each outcome     |
| `phrase-invalid`       | `parsePhrase`, `checkReceipt`: not ten words of the EFF large wordlist                                                             |
| `receipt-refused`      | `seal`, `sealStream`: `receipt: true` on a profile without replies                                                                 |
| `reply-invalid`        | `checkReceipt`: the reply's owner signature does not verify, or the reply does not have the reply shape or does not open           |
| `address-invalid`      | `parseAddress`, `resolve`: not a drop URL, key address or name address, or one that breaks its grammar                             |
| `record-invalid`       | `resolve`: no `v=ns1` record, several, one that breaks the grammar, or none for the route                                          |
| `lookup-failed`        | `resolve`: the DNS over HTTPS server could not be reached or did not answer 200, or its answer is malformed or an error (SERVFAIL) |
| `doh-required`         | `resolve`: a name address without an `https` `doh` server; nothing was looked up                                                   |
| `internal`             | Anything else, including a failure of the WebAssembly module itself                                                                |

From 0.4 a `NightsideError` may also have a `reason`: the name of the nightside-core or nightside-discovery rule that failed (`InvalidPhrase`, `SignatureInvalid`, `ReplyShape`, `ServFail`, `Rcode(5)`, `PinMismatch`), for callers that need the exact rule. A fingerprint mismatch in `resolve` is a `FingerprintMismatchError`, a `NightsideError` with `expected` and `found`.

A status from the drop that is not the call's success is a `CarrierError` instead (see [Send](#send)): its `code` is the drop's H4 error code name, such as `suite` or `too-large`. Errors that never reach WebAssembly (a network failure, an abort, `crypto.getRandomValues` missing, a compact cap or a size that is not a non-negative safe integer) are plain `Error`s. `part-size`, `handle-invalid` and `over-message-cap` may also come from the wrapper itself, as `NightsideError`s. A `CarrierError` also carries the drop's `retryAfter`, when the response exposes it.

## Loading the sender module yourself

```js
import { setSenderWasm } from "@starside-io/nightside/seal";

setSenderWasm(async () => {
  const response = await fetch("/assets/nightside-sender.wasm");
  return new Uint8Array(await response.arrayBuffer());
});
```

`setReplyWasm` (from `/carrier`) and `setDiscoveryWasm` (from `/discovery`) do the same for the reply and discovery builds.

`setSenderWasm(load)` replaces where the sender build's module bytes come from (by default the file next to this package). `load` runs on the first call that needs the module, and again on the next call if it rejects; whatever it resolves to (a `Response` or the bytes) is instantiated as is, and a rejection instantiates nothing. This is where a caller checks the bytes before they run: `@starside-io/nightside-form` resolves only bytes whose SHA-256 matches the hash built into its script. It throws once the module has started loading, so call it before the first `readDescriptor`, `seal`, `getDescriptor` or `send`.

## Limits of this version

- `seal` reads every file fully into memory and returns the whole envelope, and `open` takes the whole envelope: a message must fit in memory several times over (the WebAssembly memory is at most 4 GiB). For large messages use `sealStream`, `sendMessage` and `readMessage` ([Large messages](#large-messages-from-03)).
- Chunks of a part are fetched one at a time, in order; no parallel download yet.
- `seal` does not enforce the descriptor's size limits, as in the CLI; `send` refuses an envelope over the compact cap.
- The URL of each request goes through `fetch`, which normalizes it (WHATWG URL). An address whose path `fetch` would rewrite (dot segments, some percent-encodings) cannot be used for owner calls: the drop compares the signed target with the target it receives.
- No key generation or descriptor signing in JavaScript.

## Secrets

The wrapper zeroes the entropy and every temporary copy it makes of plaintext, private keys, owner seeds or a receipt phrase. The WebAssembly module zeroes every block of its memory it frees. Buffers you pass in, and the results you receive, are yours to wipe.

## Building

`pnpm build` runs `scripts/build-wasm.mjs` (cargo, wasm-bindgen, `wasm-opt -Oz`) and then TypeScript. It needs:

- Rust through rustup (`rust-toolchain.toml` selects the version and the wasm32 target);
- `wasm-bindgen-cli` at the version pinned in the root `Cargo.toml`, under `target/tools`: `cargo install --locked --version 0.2.130 --root target/tools wasm-bindgen-cli`;
- `wasm-opt`, from the `binaryen` root devDependency (`pnpm install`).

The tests also run the native CLI from `cargo build -p nightside-cli`, and skip with a message when it is missing.

## License

Licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or [MIT license](LICENSE-MIT), at your option.

The sender WebAssembly module contains the EFF large wordlist, licensed under CC BY 4.0: see [NOTICE](NOTICE) for the attribution.
