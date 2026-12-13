# Folder carrier

Folder carrier for wire version 1. Sections F1 to F9 below are normative for wire version 1 and built in 0.5. Normative together with [spec/schema.md](../schema.md) and [spec/sealing.md](../sealing.md).

## Scope

A drop that is a directory. Senders write sealed messages into a folder: a shared network folder, a synced folder (Syncthing, a cloud drive), a mounted bucket, a USB stick passed around. The owner reads them from the same folder, on its own machine, and removes what it has read. There is no server: the file system is the carrier. This document defines how a message file is named, how it is written so a reader never sees half of it, how the owner lists, reads and removes, what the folder may hold besides messages, and what a folder cannot promise.

Useful inside companies, labs and newsrooms, where everyone already shares a folder, and offline, where a USB stick goes from hand to hand.

## Notation

- MUST, MUST NOT, SHOULD, SHOULD NOT and MAY are used as in RFC 2119 and RFC 8174 when in capitals.
- The folder is one directory. Only its top level is read: subdirectories are ignored.
- `{id}` is an envelope id (SHA-256 of the header bytes, [spec/sealing.md, S3](../sealing.md#envelope-id-s3)) in its 52-character text form: lowercase base32 without padding (RFC 4648, section 6), as [spec/carriers/http.md, H3](http.md#encodings-and-media-types-h3) defines it.
- A sender's client writes into the folder. The owner's client reads from it.

## The invariant (F1)

Whatever the medium, the bytes the owner opens are byte for byte the compact envelope ([spec/schema.md, Compact envelope](../schema.md#compact-envelope)). For a folder: a message file's bytes are exactly the envelope, with nothing before or after it, and the name of the file is the envelope id computed from those bytes. A sender's client MUST NOT add, change or drop any byte, and the owner's client checks the name against the bytes before it opens anything (F4).

## Names (F2)

A folder holds, at its top level (decision 1):

| Name | What | Written by |
|---|---|---|
| `{id}.nightside` | One message: the compact envelope in binary form | A sender |
| `.{id}.{r}.tmp`, where `{r}` is 8 random characters of the same base32 alphabet | A message being written (F3) | A sender |
| `nightside-descriptor.cbor` | The owner's signed descriptor, optional (F6) | The owner |

- Names are all lowercase ASCII, so they mean the same on case-insensitive file systems (macOS and Windows by default).
- The name comes from the header and nothing else, so it reveals nothing the bytes do not: not the profile, the type, a part's name, the time or the sender. Two copies of one message get one name, so a message written twice is one file (decision 2).
- A reader ignores every other name: files a sync tool adds (conflict copies such as `{id} (1).nightside` or `{id}.sync-conflict-...`), files a person drops in, other directories. It MAY show the owner that they exist.
- A message file holds the binary form only. A sender MUST NOT write armor text into the folder (decision 3). A reader that finds a file starting with anything but a CBOR array head (0x80 to 0x9B) treats it as a file that fails to decode (F4).

## Writing (F3)

A sender's client, given a verified descriptor and a sealed envelope `E`:

1. Computes `{id}` from the header bytes of `E`.
2. If `{id}.nightside` already exists in the folder, stops: the message is there (decision 2). This needs only the right to look up a name, not to list the folder (F9).
3. Writes `E` to `.{id}.{r}.tmp` in the same folder, with a fresh `{r}`, and flushes it to the medium (`fsync` or the platform's equivalent).
4. Renames it to `{id}.nightside` with a rename that fails when the target exists: `renameat2` with `RENAME_NOREPLACE` on Linux, `renamex_np` with `RENAME_EXCL` on macOS, `MoveFileEx` without `MOVEFILE_REPLACE_EXISTING` on Windows. If the target exists, it deletes its temporary file and stops: another copy of the same message got there first. A file system that has no such rename (some network and FUSE file systems) gets a plain rename after the check of step 2, and the race between the two is accepted, as the store contract of [spec/carriers/http.md, H13](http.md#storage-h13) accepts it for a store with no conditional write.
5. SHOULD set the file's modification time to the start of the current hour (a multiple of 3,600 seconds of Unix time), the precision a drop keeps ([spec/carriers/http.md, H14](http.md#what-a-drop-stores-and-logs-h14)).

A rename within one directory is atomic on a local POSIX file system: a reader sees no file, or all of it (POSIX `rename()`). It is not atomic everywhere: a mounted bucket copies and deletes, and some sync tools deliver a file in pieces. That is why the reader checks every file in full before it trusts it (F4), and why a temporary name starts with a dot and ends in `.tmp`, which most sync tools and file browsers treat as hidden or temporary.

A sender's client MUST NOT write anything else to the folder: no receipt, no log, no index, no lock file. It MAY delete its own temporary file after a failure; it MUST NOT delete or rename any other file.

**Size.** A folder has no size limit of its own. A sender MUST NOT write an envelope larger than the descriptor's `limits.message` ([spec/schema.md, decision 38](../schema.md#open-decisions)), the largest message the owner takes by any carrier. A message of any size up to that is one file: a multi-part envelope is still one compact envelope, which the owner reads chunk by chunk.

## Reading and removing (F4)

The owner's client, on each run (decision 4):

1. Lists the top level of the folder and keeps the names that are exactly `{id}.nightside` with a 52-character `{id}` of the base32 alphabet.
2. For each, skips it if the owner already holds a message with that id, and goes to step 6 for it.
3. Reads the file, decodes it strictly as an `envelope` (spec/schema.md), and computes the envelope id from the exact header bytes. A file that fails to decode (it may still be arriving through a sync tool or a slow mount) is left alone and tried again on the next run. The client SHOULD report a file that still fails after 86,400 seconds, and the owner MAY then remove it.
4. If the computed id is not the `{id}` of the name, the file is not a message of this folder: the client leaves it, reports it to the owner, and does not open it. Someone wrote it under a name that is not its own.
5. Stores the envelope locally and opens it as [spec/sealing.md, S8](../sealing.md#opening-a-message-s8) says. A message that fails to open is stored and reported like any other, as an owner acknowledges a bad message on a drop ([spec/carriers/http.md, H10](http.md#ack-post-addrinboxack-h10)).
6. **Removes** the file once the envelope is stored locally, unless the owner keeps an archive in the folder. Removing is the folder's only acknowledgement. The owner's client also removes a temporary name (`.{id}.{r}.tmp`) whose modification time is more than 86,400 seconds old: a sender that never finished it.

The owner's client keeps its own record of the envelope ids it holds, as for any carrier ([spec/sealing.md, S9](../sealing.md#what-this-does-not-give-s9), "Replay"), so a message written again after it was removed is recognized and not opened twice. It MUST NOT use a file's times, owner or other metadata for anything but showing them, with two exceptions: the modification time decides the two 86,400-second rules of steps 3 (reporting a file that still fails to decode) and 6 (removing an unfinished temporary file) (decision 8).

**Expiry.** A folder enforces no expiry. The profile ttls of [spec/carriers/http.md, H11](http.md#profiles-expiry-and-archive-h11) are a drop's to enforce; in a folder a message stays until the owner removes it.

**Profiles.** A folder checks nothing on write, so any profile can be written. The owner's client opens any message its keys open; the sender rules a drop enforces (H11) do not apply, because nobody between the sender and the owner could check them.

## Checks before writing (F5)

A sender's client SHOULD make the public checks of [spec/carriers/http.md, H6](http.md#sending-post-addrmessages-h6) steps 4 to 9 on its own envelope against the descriptor before it writes (decode, suite, profile offered, no sealing marker, recipients, layout): there is no drop to turn a bad envelope away, so the owner would find it only when it fails to open. A sealer that follows spec/sealing.md passes them by construction.

## The descriptor in the folder (F6)

The owner MAY put its signed descriptor in the folder as `nightside-descriptor.cbor`: exactly the bytes `GET /.well-known/nightside` would serve ([spec/carriers/http.md, H5](http.md#descriptor-get-well-knownnightside-h5)), so senders who can reach the folder find the owner's keys there (decision 5). Anyone who can write to the folder can replace that file, so a sender's client:

- MUST decode it strictly and verify both owner signatures before it uses any key or limit in it;
- MUST check its owner fingerprint against a fingerprint the sender has from somewhere other than the folder (a key address, a printed card, the CLI's `--fingerprint`) when it has one, and refuse to seal on a mismatch;
- SHOULD show the fingerprint and say it is unpinned when it has none.

## In a descriptor (F7)

The folder carrier has no carrier kind and is never listed in a descriptor's `carriers` ([spec/schema.md, decision 42](../schema.md#open-decisions)). A folder's path means something only on the network or the machines that mount it, and a path published in a signed public descriptor would show an internal server name or share to everyone. The people who can write to the folder already know where it is; the owner tells them the same way it gives them the folder (decision 6).

## Receipts and replies (F8)

- **Receipts.** Not available on this carrier: a receipt is filed and checked by a drop ([spec/carriers/http.md, H32](http.md#receipts-get-addrreceiptstoken-h32)), and a folder has no drop. A sender's client SHOULD NOT set a receipt on a message it writes to a folder, and MUST tell the person, if it does, that the receipt works only if the file also reaches a drop. The medium has a weaker signal of its own: a sender who can look up `{id}.nightside` and finds it gone knows the owner removed it, which usually means it was read. That is a property of the file system, not a protocol receipt, and anyone else who knows the id can see it too (F9).
- **Replies.** Not available on this carrier.

## What a folder cannot promise (F9)

- **No quota and no rate limit.** Anyone who can write can fill the folder or the disk under it. The owner's only defenses are the file system's quotas and permissions.
- **No authentication beyond the file system's.** Whoever the file system lets write can write, whatever the descriptor says.
- **Whoever can write can usually delete.** On most shared folders, a writer can delete or replace other senders' messages before the owner reads them. On a POSIX file system the owner SHOULD make the folder write-only and sticky for senders (mode `1733`, owned by the owner: senders can create files and look up names they know, but cannot list the folder or delete files they do not own). On a Windows share the equivalent is a create-files-only permission without list or delete. Sync tools and buckets usually have nothing like it.
- **Whoever can list sees every message.** A sender who can list the folder sees how many messages are waiting, their sizes and their times, and can copy them. They stay sealed, but their headers (suite, profile, number of recipients, padded part sizes, receipt id, [spec/sealing.md, S9](../sealing.md#what-this-does-not-give-s9)) are readable.
- **No delivery guarantee.** A sync tool may never deliver a file, deliver it late, or deliver a conflict copy; a USB stick may be lost.

## Threat notes

What the medium reveals, beyond the sealed envelope's header (S9):

- **Who wrote it.** The file's owner, on a shared or network file system, is the account that wrote it. A folder carrier does not hide the sender from whoever administers the file system, or from anyone who can see file ownership. A sender who needs that hidden uses another carrier, or writes from an account that is not theirs to name.
- **When.** The creation and change times are set by the file system and cannot be coarsened by the sender (F3 coarsens only the modification time). Sync tools record their own times, often with the device that made the change.
- **Audit logs.** File servers, cloud drives and endpoint security tools often log every file created, with the account, the device and the time.
- **Removal is not deletion.** Cloud drives and sync tools keep deleted files and old versions (often for weeks), file servers keep snapshots, and a flash drive keeps deleted blocks. Removing a message file (F4 step 6) takes it out of the folder, not off every disk that held it. It stays sealed.
- **Sizes and counts.** Anyone who can list the folder sees each message's size and how many there are.
- **Presence of a known message.** Anyone who knows an envelope id (a party that saw the header) can check whether `{id}.nightside` is still there, and so whether the owner has read it.

What a folder does not reveal: the content, any part's name or type, or the sender's name unless typed into the sealed manifest.

## Packages (informative)

- Rust: a `folder` feature of `nightside-carriers`, with no I/O and no dependency: the names of F2 (making `{id}.nightside` and `.{id}.{r}.tmp`, telling a message name from anything else), and the reader decisions of F4 (given a name and bytes: open, skip, leave for later, or report). The file system calls are in the CLI, which already reads and writes files: `nightside send --folder PATH`, and `nightside inbox --folder PATH`, which reads, stores and removes. No new crate.
- npm: `@starside-io/nightside-carrier-folder`, ESM only, `"sideEffects": false`, Node only (it uses `node:fs`), with `@starside-io/nightside` as its only runtime dependency: `writeMessage(folder, envelope)` (F3), `listMessages(folder)` (F4 step 1), `readMessage(folder, name, {held})` (F4 steps 2 to 4), `removeMessage(folder, id)` (F4 step 6) and `envelopeId(bytes)`, which computes the id with the public `envelopeId` of `@starside-io/nightside/armor`, plus the pure rules of F2 and F4 (names, classes, the stale rule). Node's `fs.rename` overwrites an existing target, so the package uses `fs.link` followed by `fs.unlink` of the temporary name, which fails when the target exists, and falls back to the check and rename of F3 step 4 where links are not supported. A browser has no folder to write to without a person choosing one, so there is no browser entry point.

## Test vectors

Test vectors for the folder carrier are under `test-vectors/v1/folder/`, with an `index.json` in the style of the other sets: each vector is a folder listing (names and file contents, referring to existing envelope files) and the decisions the owner's reader must make for each name (open, skip, leave, report, remove), or for a sender, an envelope and the name it must write. They MUST cover at least:

- F2: for each sealed vector in `test-vectors/v1/sealed/`, the name `{id}.nightside`, byte for byte.
- F2: names that are ignored: uppercase `{id}`, a 51- or 53-character id, a `1`, `8` or `9` in the id, `{id}.nightside.tmp`, `{id} (1).nightside`, `{id}.NIGHTSIDE`, a directory named `{id}.nightside`.
- F4: a valid file (open, then remove); the same file when the owner already holds its id (skip, remove); a truncated file (leave); armor text under a message name (leave); a valid envelope under another envelope's name (report, do not open); a temporary name older and younger than 86,400 seconds (remove, keep).
- F3: a sender finding `{id}.nightside` already present writes nothing.
- F6: `nightside-descriptor.cbor` that verifies, one with a changed signature byte (refused), and one that verifies against a fingerprint other than the pinned one (refused).

## Decisions

The owner answers by number. Taken as defaults for 0.5 under the owner's standing instruction; each can be overturned by number.

| # | Decision | Draft proposes | Alternatives | Why |
|---|---|---|---|---|
| 1 | Layout | One flat directory: `{id}.nightside`, `.{id}.{r}.tmp`, an optional `nightside-descriptor.cbor`; everything else ignored | Subdirectories per day or per profile; an index file | Nothing to keep consistent between files; per-day folders would record the date; an index would be a second thing two writers fight over |
| 2 | Name | The envelope id; a file already there means the message is there | A random name; a name with the time | Duplicates collapse to one file, and the name says nothing the header does not |
| 3 | Form in the folder | Binary only | Binary or armor | One form to write and to check; armor is for pasting, and a folder is not pasted into |
| 4 | Acknowledgement | The owner removes the file once stored locally; no ack file, no move to a "read" folder | An ack file next to the message; moving read files to a subfolder | A removed file is the plainest signal a file system has and leaves nothing behind in the folder; an ack file is one more file that says when the owner read it |
| 5 | Descriptor in the folder | Optional `nightside-descriptor.cbor`, verified and pinned like any descriptor | No descriptor in the folder; a descriptor required | Lets people who share a folder find the keys where they write, without trusting the folder for them |
| 6 | Folder in the descriptor | Not listed; no carrier kind | A `folder` carrier kind with a path or URL address | A path in a public descriptor shows internal names to everyone; a new kind would make every 0.4 decoder reject the whole descriptor (spec/schema.md, decision 42) |
| 7 | Replies on a folder | None in 0.5 | The owner writes a sealed reply file into the folder under the receipt id | A folder has no receipt to file a reply under |
| 8 | File times in F4 | Shown only, except the modification time in the two 86,400-second rules (steps 3 and 6) | No age rules; a creation time | A reader needs some age to tell a file still arriving from one that never will, and the modification time is the one every file system and sync tool keeps |

## Sources

| What | Document | Section | Link |
|---|---|---|---|
| `rename()` is atomic for a reader within one file system | POSIX.1-2024, `rename` | Description | [pubs.opengroup.org](https://pubs.opengroup.org/onlinepubs/9799919799/functions/rename.html) |
| `link()` fails with `EEXIST` when the target exists | POSIX.1-2024, `link` | Errors | [pubs.opengroup.org](https://pubs.opengroup.org/onlinepubs/9799919799/functions/link.html) |
| `renameat2` and `RENAME_NOREPLACE` | Linux man-pages, rename(2) | Description | [man7.org](https://man7.org/linux/man-pages/man2/rename.2.html) |
| `renamex_np` and `RENAME_EXCL` | macOS rename(2) manual page (`man 2 rename`) | Description | Installed with macOS, no stable public URL |
| `MoveFileEx` and `MOVEFILE_REPLACE_EXISTING` | Microsoft Learn, MoveFileExW | Parameters | [learn.microsoft.com](https://learn.microsoft.com/en-us/windows/win32/api/winbase/nf-winbase-movefileexw) |
| Sticky directories | POSIX.1-2024, Base Definitions, `<sys/stat.h>`, `S_ISVTX` | Description | [pubs.opengroup.org](https://pubs.opengroup.org/onlinepubs/9799919799/basedefs/sys_stat.h.html) |
| Base32 | RFC 4648 | 6 | [rfc4648](https://www.rfc-editor.org/rfc/rfc4648.html) |

Fetched on 14 December 2026 and read through a summary of each page, except where said:

- POSIX.1-2024 (IEEE Std 1003.1-2024, Issue 8), `rename`: the DESCRIPTION requires that a directory entry named `new` stay visible to other threads throughout the rename, naming the old or the new file; the RATIONALE says the action must be atomic. The word "atomic" is in the RATIONALE, not the DESCRIPTION.
- POSIX.1-2024, `link`, ERRORS: `[EEXIST]` when the second path resolves to an existing directory entry.
- POSIX.1-2024, `<sys/stat.h>`, DESCRIPTION: `S_ISVTX` is "On directories, restricted deletion flag", under the XSI option. The page gives the name only; who may then delete or rename an entry is in the ERRORS of `unlink()` and `rename()`.
- Linux man-pages, rename(2), DESCRIPTION, `renameat2()`: `RENAME_NOREPLACE` returns an error if the new path exists (`EEXIST` under ERRORS), Linux 3.15 and later, supported per file system (ext4 from 3.15, btrfs, tmpfs and cifs from 3.17, xfs from 4.0, more from 4.9); a file system that does not support a flag gives `EINVAL`.
- macOS rename(2), read word for word with `man 2 rename` on macOS 26.6.2: `RENAME_EXCL` (with `renamex_np`, under DESCRIPTION) returns `EEXIST` when the destination exists, on file systems that support it (`VOL_CAP_INT_RENAME_EXCL`).
- Microsoft Learn, MoveFileExW, read word for word: under Parameters, `dwFlags`, `MOVEFILE_REPLACE_EXISTING` (0x1) replaces an existing `lpNewFileName`. The page does not name the error the call gives without that flag when the target exists. Its Remarks describe a directory where a sender can create files but not delete them (no delete and delete child permission), the Windows counterpart of the sticky folder.
- RFC 4648: section 6, "Base 32 Encoding", upper case alphabet with padding; section 3.2 lets a referring specification leave padding out.

The citations above were found right; none is changed. Not checked: the behavior of particular sync tools and cloud drives (conflict copy names, how long they keep deleted files), which is stated from general knowledge and varies by product and plan.
