# @starside-io/nightside-carrier-folder

The folder carrier for Nightside, for Node: senders write sealed messages into a shared folder (a network share, a synced folder, a mounted bucket, a USB stick) as `{id}.nightside`, and the owner reads, stores and removes them. There is no server: the file system is the carrier. See [spec/carriers/folder.md](https://github.com/starside-io/nightside/blob/main/spec/carriers/folder.md).

Built for 0.5, not yet released: the package is private in this repository and not on npm yet.

ESM only, Node only (it uses `node:fs`), no side effects at import. Its only runtime dependency is `@starside-io/nightside`, whose WebAssembly build decodes envelopes and computes envelope ids (the public `envelopeId` of `@starside-io/nightside/armor`): nothing is decoded or hashed in JavaScript.

## Sending

Seal with `@starside-io/nightside` (which verifies the descriptor and keeps to its `limits.message`), then write the envelope into the folder:

```js
import { seal, readDescriptor } from "@starside-io/nightside/seal";
import { writeMessage } from "@starside-io/nightside-carrier-folder";

const drop = await readDescriptor(descriptorBytes);
const { envelope } = await seal(drop, { message: "Meet at nine.", receipt: false });
const { id, written } = await writeMessage("/mnt/share/inbox", envelope);
```

`writeMessage(dir, envelope)` follows F3:

1. computes `{id}` from the envelope's header and stops if `{id}.nightside` is already there (`written: false`: a message written twice is one file);
2. writes `.{id}.{r}.tmp` with 8 fresh random characters `{r}`, and flushes it with `fsync`;
3. sets its modification time to the start of the current hour;
4. gives it its name with `link`, which fails when the target exists, then unlinks the temporary name. Node's `rename` would replace an existing file, so it is used only where links are not supported, after checking the name again.

It never writes anything else into the folder, and refuses armor text and any bytes that are not one compact envelope. A receipt only works through a drop (F8), so seal folder messages with `receipt: false`.

A descriptor found in the folder (`nightside-descriptor.cbor`) can be replaced by anyone who can write there: verify it with `readDescriptor` and check its fingerprint against one you have from elsewhere before sealing to it (F6).

## Reading

```js
import { listMessages, readMessage, removeMessage } from "@starside-io/nightside-carrier-folder";
import { open } from "@starside-io/nightside/open";

const { messages } = await listMessages(dir);
for (const { name, id } of messages) {
  const result = await readMessage(dir, name, { held: alreadyHave(id) });
  if (result.decision === "open") {
    store(id, result.envelope);
    await open(result.envelope, keys);
    await removeMessage(dir, id);
  } else if (result.decision === "skip") {
    await removeMessage(dir, id);
  }
}
```

`readMessage` makes the decision of F4:

| Decision | When                                                                    | What to do                                                                               |
| -------- | ----------------------------------------------------------------------- | ---------------------------------------------------------------------------------------- |
| `skip`   | you already hold this id (`held`)                                       | remove it, do not open it again                                                          |
| `leave`  | the bytes do not decode strictly as an envelope, perhaps still arriving | leave it, try again next run; report it once it is older than 86,400 seconds (`isStale`) |
| `report` | the bytes are another envelope (`found`) than the name says             | leave it, report it, never open it                                                       |
| `open`   | the bytes are the envelope the name says                                | store it, open it, then `removeMessage`                                                  |

Keep your own record of the ids you hold, so that a message written again after you removed it is not opened twice. Use file times only for display, and for the two rules that need them: a file that still does not decode after 86,400 seconds is reported (`leave` above), and a temporary name (`listMessages(dir).temporaries`) more than 86,400 seconds old was never finished and may be removed.

## API

- `writeMessage(dir, envelope)`: `{ id, name, written }`.
- `listMessages(dir)`: `{ messages, temporaries, descriptor, ignored }`, the top level only, links not followed; each message and temporary file with its `name`, `id`, `size` and `modified` (Unix seconds).
- `readMessage(dir, name, { held })`: the decision above, with the envelope when it is `open`.
- `removeMessage(dir, id)`: `true` if `{id}.nightside` was removed, `false` if it was not there.
- `envelopeId(bytes)`: the envelope id text, or `undefined` if the bytes are not one compact envelope.
- The rules, with no I/O: `messageName`, `tempName`, `randomChars`, `idText`, `classify(name, kind)`, `firstByteOk`, `decide(nameId, held, found)`, `removes(decision)`, `isStale(modified, now)`, `startOfHour(now)`, and the constants `MESSAGE_SUFFIX`, `TEMP_SUFFIX`, `DESCRIPTOR_NAME`, `ID_TEXT_LENGTH`, `RANDOM_LENGTH`, `STALE_AFTER`, `HOUR`.

## What a folder cannot promise

Whoever can write to the folder can usually fill it, delete or replace other senders' files, and list what is waiting. The file system records who wrote each file and when, and cloud drives keep removed files. See F9 and the threat notes of the spec.

## License

Licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or [MIT license](LICENSE-MIT), at your option.
