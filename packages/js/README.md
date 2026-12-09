# @starside-io/nightside

Seal to a Nightside drop and send it there, and list, fetch, open and acknowledge what was sent, from a browser or Node. All cryptography, all wire encoding and every rule of the HTTP carrier run in WebAssembly built from `nightside-core` and `nightside-carriers`; this package is a thin wrapper with no runtime dependencies.

## Install

```
npm install @starside-io/nightside
```

## Entry points

| Import                           | Does                                                    | Loads                                                                       |
| -------------------------------- | ------------------------------------------------------- | --------------------------------------------------------------------------- |
| `@starside-io/nightside/seal`    | `readDescriptor`, `seal`, `getDescriptor`, `send`       | the sender build (no opening, no signing)                                   |
| `@starside-io/nightside/open`    | `open`, `inbox`, `fetchMessage`, `ack`                  | the owner build (also opens and signs)                                      |
| `@starside-io/nightside/carrier` | `getDescriptor`, `send`, `inbox`, `fetchMessage`, `ack` | each build through its own functions                                        |
| `@starside-io/nightside/armor`   | `armor`, `dearmor`, `readNightsideFile`, `armorCap`     | the sender build for `armor` and `armorCap`, the owner build for the others |
| `@starside-io/nightside`         | re-exports all of them                                  | each build on its first use                                                 |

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
| `internal`             | Anything else, including a failure of the WebAssembly module itself                                                                |

A status from the drop that is not the call's success is a `CarrierError` instead (see [Send](#send)): its `code` is the drop's H4 error code name, such as `suite` or `too-large`. Errors that never reach WebAssembly (a network failure, an abort, `crypto.getRandomValues` missing, a compact cap that is not a non-negative safe integer) are plain `Error`s.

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

- No streaming. `seal` reads every file fully into memory and returns the whole envelope; `open` takes the whole envelope. A message must fit in memory several times over (the WebAssembly memory is at most 4 GiB). Chunk-by-chunk sealing of large files waits for a streaming API in the core.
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
