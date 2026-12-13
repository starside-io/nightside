# File carrier

File carrier for wire version 1. Sections E1 to E8 below are normative for wire version 1 and built in 0.5. Normative together with [spec/schema.md](../schema.md), [spec/sealing.md](../sealing.md) and [spec/armor.md](../armor.md).

## Scope

A sealed message as a file a person moves by any means that carries a file: a USB stick, an email attachment, a chat app, AirDrop, a shared drive, a printed page scanned back. The `.nightside` file already exists: it is exactly the bytes of a compact envelope ([spec/schema.md, Compact envelope](../schema.md#compact-envelope), decision 33), or one armor block ([spec/armor.md, A5](../armor.md#file-form-a5)). This document makes the file a carrier of its own: which extension and media type go with which form, how a reader tells them apart (from each other and from a descriptor file), how a writer names and writes the file, how large messages travel, and what a person who receives a file does with it. It adds no field to any object and changes no byte of the envelope.

The descriptor as a file is defined here too (E6), because a sender with no network needs the owner's keys the same way.

Out of scope: a folder that several senders write into and the owner reads from, which is [spec/carriers/folder.md](folder.md); a message as one or more QR codes, which is [spec/carriers/qr.md](qr.md).

## Notation

- MUST, MUST NOT, SHOULD, SHOULD NOT and MAY are used as in RFC 2119 and RFC 8174 when in capitals.
- `{id}` is an envelope id (SHA-256 of the header bytes, [spec/sealing.md, S3](../sealing.md#envelope-id-s3)) in its 52-character text form: lowercase base32 without padding ([spec/carriers/http.md, H3](http.md#encodings-and-media-types-h3)).
- A writer is anything that writes a file: the CLI's `seal`, a library, a form that offers a download. A reader is anything that reads one: the owner's client (`nightside open`, `nightside inspect`), a drop's `POST {addr}/file` (H18), a sender's client reading a descriptor file.

## The invariant (E1)

Whatever the medium, the bytes the owner opens are byte for byte the compact envelope. For a file:

- A binary file's bytes are the envelope, with nothing before or after it.
- An armored file decodes, under [spec/armor.md, A3](../armor.md#decoding-a3), to exactly the envelope's bytes.
- A writer MUST NOT add, change or drop any byte of the envelope, and a reader MUST NOT either. The envelope id a reader computes from the file is the id the sender's `seal` returned.

The file carries nothing but the envelope. There is no file header, no magic number, no trailer and no checksum (schema decision 33, armor decision 4): the envelope is authenticated by the AEAD tag on every chunk and by the envelope id every part key depends on ([spec/sealing.md, S4 and S5](../sealing.md#part-keys-s4)), so a damaged file fails the strict decode or fails to open (S8).

## Forms, names and media types (E2)

| Form | Content | Extension | Media type | When a writer uses it |
|---|---|---|---|---|
| Binary | The compact envelope's bytes | `.nightside` | `application/cbor` | By default, for every size |
| Armored | One armor block, exactly as [spec/armor.md, A2](../armor.md#encoding-a2) encodes it | `.nightside` | `text/plain; charset=us-ascii` | Only when the person asks for text (the CLI's `--armor`) |
| Descriptor | The signed descriptor's bytes (E6) | `.cbor` | `application/cbor` | When the owner hands out its keys as a file |

- **One extension for both message forms** (decision 1). A5 already says a `.nightside` file holds either form, and a reader never decides by the extension (E3).
- **Media types** (decision 2). Where a medium asks for a media type (an email attachment's `Content-Type`, a download's response header), a writer labels the binary form `application/cbor`, registered by RFC 8949, section 9.3, as every envelope body of [spec/carriers/http.md, H3](http.md#encodings-and-media-types-h3) is; the armored form `text/plain; charset=us-ascii`, since a block is ASCII text; and a descriptor file `application/cbor`. This document registers nothing. A reader MUST NOT rely on the media type a medium reports: mail clients and operating systems often replace it with `application/octet-stream` for a name they do not know.
- **Default name** (decision 3). When the writer picks the name, a message file is named `{id}.nightside`: unique per message, the same for two copies of one message, and derived from the header, which every carrier sees anyway, so the name says nothing about the content, the profile, the sender or the time. A writer MUST NOT put the profile, the message type, a part's file name, a date or any sender detail in a name it picks. A person may rename the file; nothing depends on the name (E3, E7). A descriptor file is named `nightside-descriptor.cbor`, the name the no-script page already uses for its download ([spec/carriers/http.md, H20](http.md#the-no-script-page-get-addrpaste-h20)).

## Telling files apart (E3)

A reader decides what a file holds by its first byte, never by its name or media type (decision 4):

| First byte | The file is | Read as |
|---|---|---|
| 0x80 to 0x9B (a CBOR array head) | A binary envelope | Its bytes are the envelope ([spec/armor.md, A5](../armor.md#file-form-a5)) |
| 0xA0 to 0xBB (a CBOR map head) | A descriptor | E6 |
| Any other byte, and an empty file | Armor text | [spec/armor.md, A3](../armor.md#decoding-a3), text before `BEGIN` included; an empty file is invalid |

Every compact envelope starts with an array head and every descriptor with a map head (spec/schema.md), and no UTF-8 text starts with a byte from 0x80 to 0xBF, so the three cases never overlap. A reader that expects one kind (`nightside open` expects a message, `nightside seal --to` expects a descriptor) MUST refuse a file of another kind with an error that names what it found, and MUST NOT try to read it as the kind it expected.

## Writing a file (E4)

- **Whole or nothing.** A writer SHOULD write the file under a temporary name in the same directory and rename it to its final name once every byte is written and flushed, so a reader, a sync tool or a person copying the file never takes a partial file for a message. A medium that is removed while a file is written (a USB stick pulled out) then leaves a temporary file, never a short `.nightside` file. A partial file that does reach a reader fails the strict decode and is not a message (E5).
- **Nothing else in the file.** No extended attribute, resource fork, alternate data stream or embedded metadata is part of the format. A writer SHOULD NOT set any. A reader MUST ignore any it finds.
- **File times.** A writer SHOULD set the file's modification time to the start of the current hour (a multiple of 3,600 seconds of Unix time), the same precision a drop keeps ([spec/carriers/http.md, H14](http.md#what-a-drop-stores-and-logs-h14)). It cannot change the times the file system and the medium record on their own (see Threat notes).

## Large messages (E5)

- **One file per message, whatever its size** (decision 5). The compact envelope of a multi-part message is still one CBOR array of byte strings ([spec/schema.md, Part and chunks](../schema.md#part-and-chunks)), so a file of a gigabyte is one envelope, and a reader reads it chunk by chunk in file order with no more memory than a few chunks, as the streaming opener of [spec/carriers/http.md, H30](http.md#streaming-h30) does. A message is never split over several files: no volumes, no parts in separate files.
- **No size limit in this document.** A medium sets its own (a mail service's attachment cap, a file system's largest file). When the medium cannot take the file, the sender uses another carrier, such as the HTTP upload API ([spec/carriers/http.md, H23](http.md#multi-part-messages-h23)) or a medium that takes large files (a USB stick).
- **Armor is for text.** A writer armors only when the person asks for text to paste. An armored file is 4/3 the size of the envelope plus its line breaks ([spec/armor.md, A2](../armor.md#encoding-a2)) and cannot be read chunk by chunk without decoding it first, so a writer SHOULD NOT armor an envelope larger than the compact cap of the drop it is meant for, and a reader MAY refuse an armored file over the armor cap `A(C)` for a compact cap `C` it chooses (A4). A local reader that sets no cap reads any armored file.
- **Readers MAY cap.** A reader MAY refuse a file larger than a limit it chooses. A drop does (H18); the owner's client MAY use its own descriptor's `limits.message`.

## The descriptor file (E6)

A descriptor file holds exactly the bytes of one signed descriptor, as `GET /.well-known/nightside` serves them ([spec/carriers/http.md, H5](http.md#descriptor-get-well-knownnightside-h5)): nothing before, nothing after, no armor (decision 6). A sender's client reading one:

- MUST decode it strictly and verify both owner signatures (spec/schema.md, "Owner key, signature and fingerprint"), as H5 requires of every client, before it uses any key or limit in it;
- MUST check its owner fingerprint against a fingerprint the sender has from somewhere other than the file (a key address, a printed card, the CLI's `--fingerprint`) when the sender has one, and refuse to seal on a mismatch;
- SHOULD show the fingerprint and say it is unpinned when the sender has none: a file that came with the message channel can come from whoever controls that channel.

A sealed message does not need any address from the descriptor to travel as a file: the carriers list is not read for the file carrier (E8).

## Reading a message file (E7)

The owner's client, given a file:

1. Reads its first byte and refuses anything but a message (E3).
2. Gets the envelope: the binary bytes, or the result of A3 for armor.
3. Decodes it strictly as an `envelope` (spec/schema.md), and computes the envelope id from the exact header bytes.
4. If it already holds a message with that id, it says so and does not open the file again: a file can be copied any number of times, and deduplicating by envelope id is the owner's job ([spec/sealing.md, S9](../sealing.md#what-this-does-not-give-s9), "Replay").
5. Opens it as [spec/sealing.md, S8](../sealing.md#opening-a-message-s8) says.

It MUST NOT use the file's name, times or media type for anything but showing them to the owner. The public checks a drop makes (H6 steps 5 to 9: suite, profile, sealing marker, recipients, layout) are not a separate step: the strict decode and the opener reject what the owner's keys cannot open.

## In a descriptor (E8)

The file carrier has no carrier kind and is never listed in a descriptor's `carriers` ([spec/schema.md, decision 42](../schema.md#open-decisions)). A file has no address: a sender who holds a verified descriptor can seal a message and hand the file to the owner by any means, whatever the descriptor lists, and the owner opens it with the same keys. A descriptor that lists only `http` carriers still receives files.

## Receipts and replies

- **Receipts.** Not available on this carrier: a receipt is filed and checked by a drop ([spec/carriers/http.md, H32](http.md#receipts-get-addrreceiptstoken-h32)), and a file reaches no drop. A file that later reaches a drop that offers receipts (the sender uploads it with `POST {addr}/file`, or posts it with `POST {addr}/messages`) has its receipt filed there as for any message. A writer that sets a receipt on a message it writes to a file MUST say, when it shows the phrase, that the receipt works only once the file reaches a drop, and which drop. The reference CLI's `seal` does so on standard error, right after the phrase: a note that the receipt works only once the file reaches a drop that offers receipts, then the drop address to ask with, which is the drop the file is given to, with the descriptor's first http (else onion) address as a hint.
- **Replies.** Not available on this carrier, for the same reason: a reply is filed under a receipt on a drop (H33).

## Threat notes

A file carries the same sealed envelope as every other carrier, so what [spec/sealing.md, S9](../sealing.md#what-this-does-not-give-s9) says the carrier sees (suite, profile, kids, number of recipients, padded part sizes, the manifest's length, the receipt id) is in the clear in the file. On top of that the medium reveals:

- **File system times.** A file system records creation, change and access times to the second or better. A writer can set the modification time (E4), not the others, and copying the file to a new medium usually stamps new ones.
- **Ownership.** On a shared drive the file's owner is the account that wrote it, which can name the sender.
- **Names.** The default name says nothing (E2); a name a person types can say a lot.
- **Platform metadata.** Operating systems attach their own: on macOS a downloaded file gets a quarantine attribute and often the URL it came from in an extended attribute; Windows marks downloads with a zone identifier stream. FAT32 and exFAT hold neither natively. A copy from Windows to such a volume loses the stream. A copy from a Mac keeps the extended attributes in a hidden companion file, `._` followed by the file's name, so they travel with the volume. A sender on a Mac who cares SHOULD remove the attributes first (`xattr -d`, `xattr -c`), copy with a tool that writes none (`cp -X`, `ditto --norsrc`), or delete the `._` files on the volume afterwards (`dot_clean -m`). On recent macOS a provenance attribute is reported to be protected by System Integrity Protection, so that it cannot be removed directly; a copy that writes no extended attributes leaves it behind. What an attachment keeps depends on the mail or chat client.
- **The channel.** An email attachment travels with the sender's address, the recipient's address, a send time and often a client name in the headers. A chat app records who sent what to whom and when. Many services scan or index attachments: they see ciphertext only, and they keep a copy.
- **Size.** The file's size is the envelope's size, padded per part (S6), and the armored size follows from it.
- **Copies.** Every copy is the same bytes with the same envelope id, so two copies seen by two parties are known to be one message.

What a file does not reveal: the content, any part's name or type, the sender's name unless typed into the sealed manifest, and the owner, unless the channel names them.

## Packages (informative)

- Rust: a `file` feature of `nightside-carriers`, with no I/O and no dependency: the first-byte rule of E3 (taking `nightside-armor` for A3, as the drop feature already does), the default name of E2, and the reader steps of E7. The CLI does the file I/O: `seal --out` writes `{id}.nightside` by temporary name and rename when given a directory, `open` and `inspect` read any form, and `seal --to` takes a descriptor file.
- npm: `@starside-io/nightside-carrier-file`, ESM only, `"sideEffects": false`, no runtime dependency beyond `@starside-io/nightside`: `fileKind(bytes)` (E3), `readFile(bytes, {expect, compactCap})` returning `{kind: "envelope", form, bytes}` or `{kind: "descriptor", bytes}`, `fileName(envelope)` (E2, with the public `envelopeId` of `@starside-io/nightside/armor`), and `toBlob(envelope, form)` for a browser download with the media types of E2. It reads and writes no file system itself: the caller passes bytes.

## Test vectors

Test vectors for the file carrier are under `test-vectors/v1/file/`, with an `index.json` in the style of the other sets: for each vector a name, the input file, and either what it must read as (`envelope` with the envelope file it equals, or `descriptor` with the descriptor file it equals) or the failure it must give and the rule it breaks. They MUST cover at least:

- E3, kinds: a binary envelope (`sealed/xwing-one-recipient.cbor`); the same envelope armored (`armor/` canonical block); a signed descriptor (`signed/minimal.cbor`); an empty file; a file that starts with a byte order mark and an armor block; a file whose first byte is 0x9C to 0x9F (an array head of indefinite length or reserved: read as armor, and invalid); a file whose first byte is 0xBF (an indefinite map: read as armor, and invalid).
- E3, expected kind: a descriptor given where a message is expected, and a message given where a descriptor is expected, each refused.
- E2, names: for each sealed vector, the default name `{id}.nightside`, byte for byte.
- E5: a multi-part envelope (`sealed/xwing-large-part.cbor`) read chunk by chunk gives the same parts as read whole.
- E7: the same envelope given twice is opened once; a truncated binary file (the envelope less its last byte) fails the strict decode; an envelope with trailing bytes fails.
- E6: a descriptor file with one signature byte changed is refused; a valid descriptor checked against a wrong pinned fingerprint is refused.

## Decisions

The owner answers by number. Taken as defaults for 0.5 under the owner's standing instruction; each can be overturned by number.

| # | Decision | Draft proposes | Alternatives | Why |
|---|---|---|---|---|
| 1 | Extension | `.nightside` for both message forms | `.nightside` for binary, `.nightside.txt` or `.nsa` for armor | A5 already says one file holds either form, and the reader decides by the first byte, so a second extension adds a name to learn and nothing to check |
| 2 | Media types | Binary `application/cbor`, armored `text/plain; charset=us-ascii`, descriptor `application/cbor`; registered types only, nothing new | `application/octet-stream`; new types such as `application/nightside` | Same choice as the HTTP carrier (H3, decision 5 there); a new type needs a registration for a draft specification; readers ignore the type anyway |
| 3 | Default name | `{id}.nightside` for a message, `nightside-descriptor.cbor` for a descriptor | `message.nightside`; a name with the date or the profile | Unique, the same for every copy, and it says nothing the header does not; the descriptor name is the one H20 already uses |
| 4 | Telling files apart | By the first byte: array head is a message, map head is a descriptor, anything else is armor | By extension; try each decoder in turn | Deterministic, needs no name, and extends A5 by one row without changing it |
| 5 | Large messages | One file per message at any size, read chunk by chunk; no splitting into several files | Volumes of a fixed size, as archive tools do | The compact envelope already streams; volumes would need a new format and a way to put them back together, and a medium that cannot take the file has the HTTP upload API |
| 6 | Descriptor file | The exact signed descriptor bytes, binary only | An armored descriptor; a descriptor inside a `.nightside` file | Same bytes as H5, so the same verification; armor for a descriptor would be a second text format for something a person rarely pastes |

## Sources

| What | Document | Section | Link |
|---|---|---|---|
| `application/cbor` media type | RFC 8949 | 9.3 | [rfc8949](https://www.rfc-editor.org/rfc/rfc8949.html) |
| `text/plain` and the `charset` parameter | RFC 2046 | 4.1 | [rfc2046](https://www.rfc-editor.org/rfc/rfc2046.html) |
| Base32 text form of ids | RFC 4648 | 6 | [rfc4648](https://www.rfc-editor.org/rfc/rfc4648.html) |
| Streams and extended attributes on FAT32 and exFAT (informative) | Microsoft, File System Functionality Comparison | Functionality | [learn.microsoft.com](https://learn.microsoft.com/en-us/windows/win32/fileio/filesystem-functionality-comparison) |
| `._` AppleDouble files on FAT volumes (informative) | Apple Developer Forums, thread 690457, Apple DTS post | | [developer.apple.com](https://developer.apple.com/forums/thread/690457) |
| Removing extended attributes and `._` files (informative) | macOS 26.6 man pages | `xattr(1)`, `dot_clean(1)`, `cp(1)`, `ditto(1)` | on the machine, `man xattr` and so on |

Fetched on 14 December 2026 and read through a summary of each page, not word for word:

- RFC 8949: section 9.3, "Media Types Registry", names `application/cbor` for a single encoded CBOR data item. The page shows no "Obsoleted by".
- RFC 2046: section 4.1, "Text Media Type", holds the `charset` parameter (4.1.2, which makes US-ASCII the default) and `text/plain` (4.1.3).
- RFC 4648: section 6, "Base 32 Encoding", gives the alphabet in upper case (`A` to `Z`, `2` to `7`) with `=` padding; section 3.2 lets a referring specification leave padding out, as H3 does. The RFC does not define a lower case alphabet; it calls base32 suited to a form that needs to be case insensitive.
- The Windows zone identifier: Microsoft's [MS-FSCC], "Zone.Identifier Stream Name" ([learn.microsoft.com](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-fscc/6e3f7352-d11c-4d76-8c39-2516a9df36e8)), describes the `Zone.Identifier` stream holding a `ZoneId` (3 for the Internet zone).

The citations above were found right; none is changed.

Re-read on 14 December 2026 for Threat notes, "Platform metadata", which was corrected from them. The man pages were read word for word on macOS 26.6 (`man xattr`, `man dot_clean`, `man cp`, `man ditto`); the web pages were fetched and read through a summary, not word for word, and the words quoted from them are as the summary gave them:

- FAT32 and exFAT: Microsoft's "File System Functionality Comparison" ([learn.microsoft.com](https://learn.microsoft.com/en-us/windows/win32/fileio/filesystem-functionality-comparison)), table "Functionality", gives "No" for named streams, alternate data streams and extended attributes on exFAT and FAT32, "Yes" on NTFS. No Microsoft page read says in words what Windows does with the stream on such a copy; that it is lost follows from the table.
- `._` files: Apple's Developer Forums, thread 690457, "Extended Attributes and Zip Archives" ([developer.apple.com](https://developer.apple.com/forums/thread/690457)), a post by an Apple DTS engineer (September 2021): macOS "will create and use AppleDouble files when working with a volume format that doesn't support Mac metadata, like FAT32", and extended attributes are kept there too; for a file `foo` the companion is `._foo`. `man ditto`: `--rsrc`, the default, stores resource forks and metadata "in Carbon-compatible ._ AppleDouble files on filesystems that do not natively support resource forks"; `--norsrc` disables the copy of resource forks, extended attributes, ACLs and quarantine bits.
- Avoiding them: `man cp`: `-X` does "not copy Extended Attributes (EAs) or resource forks". `man dot_clean`: it merges `._` files with their native files, and `-m` deletes the `._` files always. `man xattr`: `-d` removes a named attribute, `-c` removes all.
- Quarantine and provenance: no Apple page with the text could be read. Eclectic Light, "Quarantine, MACL and provenance: what are they up to?" ([eclecticlight.co](https://eclecticlight.co/2025/12/05/quarantine-macl-and-provenance-what-are-they-up-to/)), a secondary source: `com.apple.quarantine` is attached to downloaded files and is not protected, so easy to remove; the provenance attribute "is now normally protected by SIP, so can't be removed directly". Apple Developer Forums thread 723397 ([developer.apple.com](https://developer.apple.com/forums/thread/723397)) holds user reports, none from Apple, of `xattr -d` failing on `com.apple.provenance`. The note therefore says "reported".
- Attachments: no source was found on what mail and chat clients keep of these attributes, so the note no longer says that an attachment drops them.
