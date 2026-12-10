# Conformance

The suite RELEASING.md step 4 runs: every binding against the vectors in `test-vectors/v1`, and every binding against every other binding. It is a small Node program with no dependencies (built-in modules only) that treats each binding as a black box behind one adapter.

The checks for uploads, receipts, replies and discovery (0.3 and 0.4) cover what ships from version 0.4.0 on, which carries the 0.3 work and the 0.4 work together (there was no 0.3.0 release).

## Running it

Build both bindings first, then run the suite from the repository root:

```
cargo build -p nightside-cli -p nightside-drop
cargo build -p nightside-armor --example armor-tool
cargo build -p nightside-core --example receipt-tool --features seal,open,receipt,hazmat
cargo build -p nightside-discovery --example discovery-tool
pnpm install
pnpm build
node conformance/run.mjs
```

It needs Node 26. It prints one line per case, then a summary table (binding by check), a sealer by opener matrix, a client by drop matrix, every case that does not apply with the reason, and every failure. It exits 1 if any case fails, 0 otherwise. A full run takes about a minute.

Options:

- `--vectors DIR`: read the vectors from DIR instead of `test-vectors/v1`, for example a copy with one byte changed, to see the suite fail.
- `--only NAME[,NAME]`: run only these bindings. Owner keys for checks 3 and 4 still come from any built binding that can make them.

`NIGHTSIDE_CLI` and `NIGHTSIDE_DROP` override the paths of the two Rust binaries (default `target/debug/nightside` and `target/debug/nightside-drop`). `NIGHTSIDE_ARMOR_TOOL` overrides the path of the armor helper (default `target/debug/examples/armor-tool`); when it is missing, the Rust adapter builds it once with `cargo build -p nightside-armor --example armor-tool`. `NIGHTSIDE_RECEIPT_TOOL` and `NIGHTSIDE_DISCOVERY_TOOL` do the same for the receipt and discovery helpers (default `target/debug/examples/receipt-tool` and `target/debug/examples/discovery-tool`), which the adapter also builds once when they are missing.

Everything the suite writes (key files, envelopes, drop stores) goes in folders it makes under the OS temporary folder and removes at the end. It never reads or writes a key in your home folder. Drops listen on 127.0.0.1 only and are stopped through their process handle.

## What it checks

1. **Vectors in.** The index files, eight and one per 0.5 carrier (`armor/index.json`, `receipt/index.json`, `reply/index.json` and `discovery/index.json` included) must agree with the files on disk: an index entry whose file is missing fails, and so does a file no index names (other than an index, `generate.py`, or the `.diag` or `.json` companion of an indexed `.cbor`). New vectors are picked up from the indexes without code changes. Then, per binding:
   - every encoding vector (`valid/`, `invalid/`) decodes or is rejected as its object;
   - every signed descriptor (`signed/`, `http/descriptors/`) verifies, with the fingerprint its sidecar gives, and every invalid one is rejected;
   - every valid sealed vector opens with each recipient key on its own, to the manifest's type, sender details, part kinds, names and media types and to every part's plaintext, and every invalid one fails to open with all of its keys;
   - every drop starts with, or refuses, each `http/descriptors/` file as its index says, and answers each `POST /v1/messages` vector with its status and the exact error body from `http/examples/`, five times in a row, over real loopback HTTP.

   A byte mismatch prints the first differing offset.
2. **Deterministic sealing.** A binding that could take fixed entropy would have to reproduce the sealed vectors byte for byte. Neither binding can today (see below), so both are covered by check 3 instead.
3. **Cross sealing.** For each ordered pair of bindings (A seals, B opens, A = B included), each launch suite (`mlkem1024-p384`, `xwing`) and five messages (text only; text and sender details; text and two files, one empty; parts of 1,048,576 and 1,048,577 bytes, at the Padme and chunk boundary; non-ASCII text, sender details and file name), A seals to a freshly generated owner and B opens it to the same bytes, part kinds, names and sender details.
4. **Cross carrier.** For each ordered pair (client binding, drop binding), over real loopback HTTP with a port the OS picks: the descriptor is fetched and verified, a message is sent, the inbox lists it, it is fetched and opened, it is acknowledged, and the inbox no longer lists it.
5. **Armor.** For each binding with armor operations: the block of every valid sealed vector must equal its `armor/encode/` file byte for byte (`xwing-large-part` has none), and every `armor/index.json` decode and file vector must give its result, the envelope's exact bytes or the failure class (`invalid`, `too-large`). Then the bindings must agree with each other on every block and every result.

6. **No-script paths.** For each drop binding, started with its no-script option: every `noscript_requests` vector of `http/index.json` over real loopback HTTP, with its status, the exact bytes of its expected body (a page, a CBOR error, or none), its `Allow`, and on every page exactly the `noscript_headers` fields in order (the fields of the HTTP shell, `Date`, `Content-Length`, `Connection`, `Keep-Alive` and `Transfer-Encoding`, left out). A `POST` is sent twice (five times for a 413) and must get the same answer each time, so a repeat gets the same success page. Bodies are the vector's file, or built by the form rule of test-vectors/README.md from its envelope. Then the drops must give each other byte-identical statuses, header fields and bodies for every vector both ran. Last, for each drop, a fresh owner, and each pair of a sealing binding and an owner client binding: a message sealed by the first is posted as a pasted block (that binding's own armor, with CR LF line endings), a binary file and an armored file, and each time the drop answers with the success page and the owner client lists exactly one message, fetches and opens it, acknowledges it, and lists none. Then the form bundle (H21, decision 78): each drop is started with the four files of the built `packages/form/dist` (the script, its module and the two modules it loads on demand) and a fresh owner whose descriptor pins the script; each file is fetched at the URL the script resolves for it (its name next to the script) and must have the SHA-256 that `nightside-form.json` lists, the served script must carry the SHA-256 of both on-demand modules, and the drops must give each other byte-identical answers for the four paths.

7. **Uploads.** For each drop binding: every scenario of `http/index.json`'s `uploads` list (test-vectors/README.md, "Uploads") over real loopback HTTP, in a fresh store, with the drop's test clock at each step's time. The drop is started again on the same store whenever the time moves, and a sweep step is such a start (both drops sweep when they start) followed by a count of the chunk files left. Each answer must have its status, the exact bytes of its expected body (bodies defined by rule are built by `lib/uploads.mjs`, which seals the chunks of `xwing-three-chunk-part` again and checks them against their SHA-256), and its `Allow` and `Access-Control-Allow-Methods` fields; a 413 is sent five times. Then the drops must give each other byte-identical statuses, header fields and bodies for every step, and on each drop the same message posted whole and uploaded must read the same, whole fetch, head and every chunk (decision 58). Last, for each drop, an upload of `xwing-three-chunk-part` is interrupted after 0, 1, 2 and 3 of its chunks, the drop stopped and started again, and resumed through a fresh open: the state must show exactly the chunks sent, and once the missing ones are sent and the upload committed, every read must give the bytes of the compact envelope.

8. **Receipts.** For each binding with receipt operations: every `receipt/index.json` derivation vector gives, from its phrase bytes, exactly its `PRK_r`, receipt token, receipt id, their 52-character text forms, and the reply seed and public key of both launch suites (spec/sealing.md S17, S18), the `s17-example` vector included; and every case of `receipt/parse.json` gives its canonical phrase, or is refused as `InvalidPhrase`.
9. **Replies.** For each binding with reply operations, per launch suite of `reply/index.json`: the `reply-to-sign` bytes the suite builds itself from the receipt id and SHA-256 of `reply.cbor` equal the vector's file; the signed reply verifies with the owner public keys over them (S19) and reports that hash; the reply opens with the phrase alone to its suite, profile `tip`, type `reply/v1` and its text (S18); and both `receipt-state` bodies decode to their status and reply and encode again to the same bytes (spec/carriers/http.md H32). Every invalid vector is refused with the error its index names, by verifying it against its `receipt_id` or by opening it.
10. **Discovery.** For each binding with discovery operations: every case of `discovery/addresses.json` gives its form and canonical values or its error (spec/discovery.md D1 to D4), every case of `discovery/records.json` its `k` and `d` and `o` origins or its error (D3), the query for the index's name equals `doh/query.bin` byte for byte (D5), and every DNS response of the index gives its TXT records, AD bit and TTL, or its error (D5, D6).

   Error names in checks 8 to 10 are those of nightside-core and nightside-discovery; a binding reports the name of the error it refused with.

11. **Receipts on drops.** For each drop binding: every scenario of `http/index.json`'s `receipts` list (test-vectors/README.md, "Receipts"), run as the upload scenarios of check 7, with the drop's receipts and no-script options as the scenario sets them; then the drops must give each other byte-identical statuses, header fields and bodies for every step. After the `reply-after-ack` scenario the drop's store, read back through the adapter, must hold exactly one receipt, one acknowledged and one reply entry under the receipt id, no message, index, upload or chunk entry, and nowhere the message's envelope id (bytes or hex) or header (H34); and a message without a receipt must file nothing. Last, a round trip for each binding that seals with a receipt, each drop and each owner client binding, over loopback with a fresh owner: a tip sealed with a receipt is posted, its receipt reads `held`, the owner client lists, fetches, opens and acknowledges it, the receipt reads `acknowledged`, the owner's signed reply is posted (204), and the receipt state carries it byte for byte; the reply's owner signature verifies and it opens to its text. For the Rust binding, sealing with a receipt, sealing and signing the reply, and verifying and opening it are done by `receipt-tool` (`seal`, `reply`, `verify-reply`, `open-reply`) until the CLI has receipt commands; for the JS binding by `@starside-io/nightside` itself (`seal` with a receipt, `open`, `sealReply`, and the reply build's verify and open), which draws its own phrase and returns it. The owner client's own part (list, fetch, open, ack) is each binding's.

12 to 15. **The 0.5 carriers.** File (12), QR (13), DNS (14) and folder (15), each in its own case file under `carriers/` (`file.mjs`, `qr.mjs`, `dns.mjs`, `folder.mjs`), which reads its own `test-vectors/v1/<carrier>/index.json` (its files count for check 1) and registers its own cases, with any binding glue it needs; `carriers/file.mjs` describes the interface. None is built yet: each registers no case.

## Adapters

`adapters/rust.mjs` runs the built `nightside` CLI and `nightside-drop` server, and for check 5 `armor-tool`, an example binary of nightside-armor (`crates/nightside-armor/examples/armor-tool.rs`), which calls the armor functions directly: the CLI reads and writes armor only inside `seal`, `open` and `inspect`. For checks 8 to 10 it runs `receipt-tool`, an example binary of nightside-core (`crates/nightside-core/examples/receipt-tool.rs`), and `discovery-tool`, an example binary of nightside-discovery (`crates/nightside-discovery/examples/discovery-tool.rs`), which call the receipt, reply and discovery functions directly until the CLI has them. `adapters/js.mjs` imports the built `packages/js/dist` and `packages/drop/dist` by path and runs `packages/drop/dist/serve.js` as the drop; for checks 8 to 11 it calls `@starside-io/nightside` (`parsePhrase`, `seal`, `open`, `sealReply`, `parseAddress`) and a few of its built internal modules (see "What it does not cover").

Every `.mjs` file in `adapters/` is a binding. It exports `create(root)`, which returns an object with a `name` and the operations the binding has. An operation the binding lacks is a string instead of a function: the reason, printed as "not applicable".

| Member | Used by | Contract |
|---|---|---|
| `name` | all | Short name shown in the report |
| `available()` | all | `null` if the binding is built, otherwise what to run |
| `decode(object, path)` | 1 | Strictly decode the file as `object`; throw if rejected |
| `readDescriptor(path)` | 1 | Decode and verify a signed descriptor; resolve `{ fingerprint }` or throw |
| `open(envelope, keys)` | 1, 3 | Open with `keys` (`{ kid, suite, privateKey, publicKey }`); resolve `{ type, from, parts: [{ kind, name, media, bytes }] }`, and `id` if known, or throw |
| `deterministicSeal` | 2 | Reason string while no binding takes fixed entropy |
| `seal(owner, message, suite)` | 3 | Seal `{ text, from, files: [{ name, bytes }] }` to `owner.descriptor`; resolve the envelope |
| `makeOwner(address, { form })` | 3, 4, 6 | Optional: fresh owner keys and a descriptor with an http carrier at `address`, and the form hash `form` (hex) when given; resolve `{ descriptor, descriptorPath, fingerprint, signing, keys }` |
| `dropStarts(path)` | 1 | Start a drop with the descriptor; throw if it refuses |
| `startDrop(path, { port, room, dir, noScript, clock, uploads, maxOpenUploads, receipts, formBundle })` | 1, 4, 6, 7, 11 | Start a drop listening on 127.0.0.1 with its store under `dir`, serving the form bundle `formBundle` (`{ script, wasm, replyWasm?, discoveryWasm? }`, file paths) when given, with the no-script paths when `noScript`, its test clock at `clock` when given, uploads off when `uploads` is false, at most `maxOpenUploads` uploads when given, and receipts off when `receipts` is false; resolve `{ port, stop }` |
| `chunkFiles(dir)` | 7 | The number of chunk files in the store of a drop started with `dir` |
| `storeEntries(dir)` | 11 | Every entry of the store of a drop started with `dir`, as `{ key, value }` bytes (the key with its two-byte prefix, the value without the stored expiry) |
| `dropVia`, `dropNoRoom` | 1 | Optional reason strings when the drop cannot take a request through a named carrier, or cannot be started with no room |
| `armor` | 5 | `{ encode(envelope), decode(path, compactCap), readFile(path, compactCap) }`: resolve the block or the envelope as bytes, or throw with `armorClass` (`invalid`, `too-large`, `not-an-envelope`) |
| `receipts` | 8, 11 | `{ derive(phraseHex), parse(text) }`: resolve the derived values by their vector names, or `{ canonical }` as hex; a refusal throws with `errorName`. Optional `derived`: the names of the derived values the binding reports, when it keeps some secret (the JS binding does not hand out `PRK_r` or the reply seeds; the token, the receipt id and the reply public keys come from them). Optional for check 11: `seal(descriptorPath, phraseHex, text, entropyHex)` resolves `{ envelope, suite, envelope_id_text, receipt_id, receipt_id_text, token_text }`, and `phrase_hex` when the binding drew its own phrase instead of `phraseHex`; `reply(message, key, signing, text, entropyHex, addr, time, descriptor)` resolves `{ body, receipt_id_text, authorization }` |
| `replies` | 9 | `{ verify(path, receiptId, ed25519, mlDsa87), open(path, phraseHex), receiptState(path) }`: resolve `{ verified, envelope_sha256 }`, `{ suite, profile, type, parts, part1 }` and `{ status, reencoded_same, reply }`; a refusal throws with `errorName` |
| `discovery` | 10 | `{ address(text), records(records), query(name), response(path, name) }`: resolve the parsed values, `-` for an absent one; a refusal throws with `errorName` |
| `client.session(owner, address)` | 4 | Resolve `{ descriptor?, send, list, fetchOpen, ack }` for that drop; `client.steps` notes steps the binding merges |

An error that means the adapter called its binding wrongly (a usage error from the CLI, a non-`NightsideError` from the JS package) carries `harness: true`, so it never counts as the rejection an invalid vector expects.

To add a binding (Swift, Python), add `adapters/NAME.mjs` with the members it can offer, then add its build to `.github/workflows/conformance.yml`. Owner keys come from the first built binding with `makeOwner`; the others read them as plain values.

## What it does not cover

- **Byte-identical sealing.** Neither binding takes caller entropy: the CLI reads `getrandom` and `@starside-io/nightside` reads `crypto.getRandomValues`, and no option supplies either. The sealed vectors also set `media` `text/plain` on text parts, which neither `nightside seal` nor `seal()` sets. Check 2 is therefore not applicable to both, and the sealed vectors are opened, not reproduced. Signing is not reproduced either: the CLI signs ML-DSA-87 hedged with OS entropy.
- **Re-encoding.** No binding exposes re-encoding a decoded object, so "re-encoding gives the identical bytes" is checked only by the Rust crate tests (`crates/nightside-core/tests`).
- **Encoding vectors in JS.** `@starside-io/nightside` has no decode-only call; `readDescriptor` verifies signatures, which the encoding vectors' placeholder signatures cannot pass.
- **Envelope id from the CLI.** `nightside open` does not print the envelope id, so only the JS binding's id is compared with the sealed vectors.
- **HTTP vectors beyond messages and descriptors.** The `examples`, `envelopes` and `owner_requests` lists are checked for existence only; the crate and package tests (`crates/nightside-carriers`, `packages/drop`) cover them. Owner requests need the drop's clock set to the vector's `now`, which only `nightside-drop` offers (`--insecure-test-clock`), and reproducing a client's token needs signing randomness no client takes.
- **Some message vectors.** `drop-offers-secret` vectors (a drop refuses to start with it) and `via` vectors on the JS drop (`serve.js` passes no carrier address). The same holds for the no-script vectors built from them. `Onion-Location` and the form bundle are options the vectors do not turn on; the crate and package tests cover them.
- **Key generation and descriptor building in JS.** `@starside-io/nightside` has neither, so the Rust binding makes every owner for checks 3 and 4. The CLI also merges steps: `send` fetches and verifies the descriptor, and `inbox --out-dir` fetches and opens in one command.
- **Receipt secrets and entropy in JS.** `@starside-io/nightside` never hands out `PRK_r` or a reply seed, so check 8 compares the token, the receipt id, their text forms and both reply public keys for the JS binding, which come from them. Its `seal` takes no phrase and no entropy from its caller (a fresh phrase per message, S17), so check 11's JS round trip uses the phrase it drew. The JS adapter reaches the package's built internal modules for what the public API keeps out of reach on purpose: deriving from phrase bytes not on the list (the S17 example), checking a reply against bare owner keys (the reply vectors have no descriptor), the raw DNS calls behind `resolve`, and the signed reply request the runner posts itself. The reply vectors' `message.cbor` is opened by nightside-core's tests, not by the suite.
- **Receipts in the CLI.** In check 11's round trip, `receipt-tool` seals with a receipt, replies and opens the reply for the Rust binding until the `nightside` CLI has receipt commands.
- Browsers, other operating systems, release builds and the archive suites.
