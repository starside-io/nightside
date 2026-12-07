# @nightside/js

Seal to a Nightside drop and send it there, and list, fetch, open and acknowledge what was sent, from a browser or Node. All cryptography, all wire encoding and every rule of the HTTP carrier run in WebAssembly built from `nightside-core` and `nightside-carriers`; this package is a thin wrapper with no runtime dependencies.

## Entry points

| Import                  | Does                                                    | Loads                                     |
| ----------------------- | ------------------------------------------------------- | ----------------------------------------- |
| `@nightside/js/seal`    | `readDescriptor`, `seal`, `getDescriptor`, `send`       | the sender build (no opening, no signing) |
| `@nightside/js/open`    | `open`, `inbox`, `fetchMessage`, `ack`                  | the owner build (also opens and signs)    |
| `@nightside/js/carrier` | `getDescriptor`, `send`, `inbox`, `fetchMessage`, `ack` | each build through its own functions      |
| `@nightside/js`         | re-exports all of them                                  | each build on its first use               |

Each WebAssembly build is fetched and instantiated on the first call, never at import. `@nightside/js/seal` never references the owner build. `@nightside/carrier-http` re-exports `@nightside/js/carrier`: the HTTP carrier builds and reads every request in the WebAssembly modules this package loads, and `send` belongs next to `seal` here, so the code lives in this package and `@nightside/carrier-http` depends on it rather than the other way round.

## Seal

```js
import { readDescriptor, seal } from "@nightside/js/seal";

const drop = await readDescriptor(descriptorBytes); // verifies both owner signatures
const { envelope, id } = await seal(drop, {
  message: "Meet at the north gate at nine.",
  files: [file],
  fingerprint: "the owner fingerprint you were given",
});
```

`seal` verifies the descriptor again before sealing, whatever `drop` is. The rules are those of `nightside seal`:

- `fingerprint`, if given, must equal the descriptor's, or nothing is sealed.
- `suite` defaults to the descriptor's first. `type` and `profile` are required unless the descriptor offers exactly one; a value it does not list is rejected.
- The message is sealed to every recipient with a key for the suite.
- `message` is part 1 (kind `text`) and the manifest body. Each file is the next part (kind `file`), named after `File.name` or the given `name`.

Every seal reads 32 bytes from `crypto.getRandomValues`. If it is missing, `seal` throws; there is no fallback.

## Send

```js
import { getDescriptor, seal, send } from "@nightside/js/seal";

const drop = await getDescriptor("https://drop.example.com/v1", { fingerprint });
const sealed = await seal(drop, { message: "Meet at the north gate at nine." });
const { id, idText } = await send(drop, sealed);
```

- `getDescriptor(where)` fetches `/.well-known/nightside` on the origin of a carrier address or an origin, and verifies both owner signatures (and `fingerprint`, if given) before returning. The origin must be `https`, or `http` with a `.onion` host. The result is the same `Drop` as `readDescriptor`'s; `drop.addresses` lists its `http` and `onion` carrier addresses.
- `send(drop, sealed)` verifies the descriptor again, picks the address (`address` if the descriptor lists it, else its first `http` address; an `onion` address only when given), refuses an envelope over the drop's compact cap before sending, and posts it. Any 2xx means committed; the body is ignored. It never falls back from `https` to `http`.
- Every call takes `fetch` (default `globalThis.fetch`) and `signal`, and sends with `redirect: "error"`, `credentials: "omit"`, `cache: "no-store"` and `referrerPolicy: "no-referrer"`. A status that is not the call's success rejects with a `CarrierError` carrying `status`, the error `code` name (H4) when the body is an error, and the drop's `date`.

## Inbox

```js
import { ack, fetchMessage, inbox, open } from "@nightside/js/open";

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
import { open } from "@nightside/js/open";

const { id, type, body, parts } = await open(envelope, [{ kid, suite: "xwing", privateKey }]);
```

Every part is opened and verified before anything is returned. Any failure rejects with one error and no plaintext.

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
