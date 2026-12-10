# @starside-io/nightside-carrier-file

The file carrier for Nightside: a sealed message or a signed descriptor as a file, told apart by its first byte, named `{id}.nightside`, and offered as a browser download with the right media type. It reads and writes no file system itself: the caller passes bytes. See [spec/carriers/file.md](https://github.com/starside-io/nightside/blob/main/spec/carriers/file.md).

Built for 0.5, not yet released: the package is private in this repository and not on npm yet.

ESM only, no side effects. Its one dependency is `@starside-io/nightside`, whose `/armor` entry reads and writes armor text in WebAssembly, loaded on the first armor call only.

## Use

```js
import { fileName, readFile, toBlob } from "@starside-io/nightside-carrier-file";
import { open, seal } from "@starside-io/nightside";

// Writing: a download of a sealed message.
const sealed = await seal(descriptor, { message: "Meet at nine." });
const blob = await toBlob(sealed.envelope); // application/cbor
const name = await fileName(sealed.envelope); // "{id}.nightside"

// Reading: a file the person picked, whatever its name.
const file = await readFile(new Uint8Array(await picked.arrayBuffer()), { expect: "message" });
const opened = await open(file.bytes, keys);
```

## API

- `fileKind(bytes)`: `"envelope"`, `"descriptor"` or `"armor"`, by the first byte alone (E3): 0x80 to 0x9B is a binary envelope, 0xA0 to 0xBB a descriptor, anything else (an empty file included) armor text. Never by the name or the media type.
- `readFile(bytes, { expect?, compactCap? })`: `{ kind: "envelope", form, bytes }` with the envelope's exact bytes (the binary file, or the decoded armor block, text around it and a byte order mark included), or `{ kind: "descriptor", bytes }`. `expect` (`"message"` or `"descriptor"`) refuses a file of another kind with a `FileKindError`. `compactCap` refuses a larger envelope with `armor-too-large`; by default there is no cap, as for a local reader. Nothing is decoded: `open` decodes the envelope strictly, and `readDescriptor` of `@starside-io/nightside/seal` verifies a descriptor's signatures (E6).
- `fileName(envelope)`: `{id}.nightside` (E2), from an envelope's bytes (its id computed by `envelopeId` of `@starside-io/nightside/armor`), or from the 32-byte envelope id, a sealed message (`{ id }`, as `seal` returns it), or the id's 52-character text form. Nothing else goes in the name.
- `toBlob(envelope, form = "binary")`: a `Blob` of the envelope as `application/cbor`, or of its canonical armor block as `text/plain; charset=us-ascii` (E2).
- `MESSAGE_EXTENSION`, `DESCRIPTOR_FILE_NAME` (`nightside-descriptor.cbor`), `BINARY_MEDIA_TYPE`, `ARMOR_MEDIA_TYPE`, `DESCRIPTOR_MEDIA_TYPE`.
- `FileKindError`: a `NightsideError` with code `file-wrong-kind`, and `expected` and `found`. Armor failures are `NightsideError`s with code `armor-invalid` or `armor-too-large`.

A file carries nothing but the envelope (E1): no header, no metadata. A reader never relies on the media type a medium reports, and the file's name and times say nothing a reader uses (E7). Deduplicating by envelope id (E7 step 4) is the owner's: `open` returns the `id`.

## License

Licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or [MIT license](LICENSE-MIT), at your option.
