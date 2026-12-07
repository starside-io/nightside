# @nightside/js

Seal to a Nightside drop, and open what was sealed, from a browser or Node. All cryptography and all wire encoding run in WebAssembly built from `nightside-core`; this package is a thin wrapper with no runtime dependencies.

## Entry points

| Import               | Does                     | Loads                           |
| -------------------- | ------------------------ | ------------------------------- |
| `@nightside/js/seal` | `readDescriptor`, `seal` | the sender build (sealing only) |
| `@nightside/js/open` | `open`                   | the owner build (also opens)    |
| `@nightside/js`      | re-exports both          | each build on its first use     |

Each WebAssembly build is fetched and instantiated on the first call, never at import. `@nightside/js/seal` never references the owner build.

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

## Open

```js
import { open } from "@nightside/js/open";

const { id, type, body, parts } = await open(envelope, [{ kid, suite: "xwing", privateKey }]);
```

Every part is opened and verified before anything is returned. Any failure rejects with one error and no plaintext.

## Limits of this version

- No streaming. `seal` reads every file fully into memory and returns the whole envelope; `open` takes the whole envelope. A message must fit in memory several times over (the WebAssembly memory is at most 4 GiB). Chunk-by-chunk sealing of large files waits for a streaming API in the core.
- The size limits in a descriptor are not enforced, as in the CLI.
- No key generation or descriptor signing in JavaScript.

## Secrets

The wrapper zeroes the entropy and every temporary copy it makes of plaintext or private keys. The WebAssembly module zeroes every block of its memory it frees. Buffers you pass in, and the results you receive, are yours to wipe.

## Building

`pnpm build` runs `scripts/build-wasm.mjs` (cargo, wasm-bindgen, `wasm-opt -Oz`) and then TypeScript. It needs:

- Rust through rustup (`rust-toolchain.toml` selects the version and the wasm32 target);
- `wasm-bindgen-cli` at the version pinned in the root `Cargo.toml`, under `target/tools`: `cargo install --locked --version 0.2.130 --root target/tools wasm-bindgen-cli`;
- `wasm-opt`, from the `binaryen` root devDependency (`pnpm install`).

The tests also run the native CLI from `cargo build -p nightside-cli`, and skip with a message when it is missing.
