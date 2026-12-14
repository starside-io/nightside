# nightside-cli

The `nightside` binary. Every cryptographic step and all CBOR encoding and decoding happen in `nightside-core`, and every HTTP carrier request and response check in `nightside-carriers`; this crate adds file I/O, OS entropy (`getrandom`), argument parsing, the key file, the `inspect` printer, the armor text form through `nightside-armor`, key and name addresses through `nightside-discovery` and, for the commands that reach a drop (`send`, `inbox`, `receipt`, `reply`), an HTTP client that moves bytes, directly or through a Tor the user runs. Every other command works on local files only.

The released packages are 1.0.0, which carries the 0.7 work and the 0.8 work together (there was no 0.7.0 or 0.8.0 release, only release candidates). The 0.3 work and the 0.4 work were released together in 0.4.0 (there was no 0.3.0 release). Large messages, resume and streaming (0.3), and key and name addresses, receipts and replies (0.4) ship from 0.4.0 on, and so does anything in sections marked "from 0.3" or "from 0.4". The file, QR, DNS and folder carriers ship from 0.5.0 on: sections marked "0.5" describe them.

## Commands

| Command | Does |
|---|---|
| `nightside init [--dir DIR]` | Generates owner keys (Ed25519 and ML-DSA-87) and one device key with a key pair for each launch suite (mlkem1024-p384 and xwing) under a random 8-byte kid. Writes them to a new key file `DIR/key.cbor` (mode 0600, directory 0700) and prints the owner fingerprint and the key file path. |
| `nightside descriptor --out FILE [--key KEYFILE] ...` | Builds a descriptor from the key file's public keys and the options, signs it, verifies the result and writes it. `--print-dns DESCRIPTOR` prints the DNS record of a name address instead. |
| `nightside seal --to DESCRIPTOR --out FILE\|DIR ...` | Verifies the descriptor, then seals a message and files to every recipient with a key for the chosen suite. `--armor` writes the envelope as armor text. Given a directory, writes `DIR/<id>.nightside`. |
| `nightside open ENVELOPE --out-dir DIR [--key KEYFILE]` | Opens an envelope, binary or armored, with every device key in the key file, prints the manifest and writes part n to `DIR/part-n`. |
| `nightside send --to WHERE ...` | Fetches and verifies a drop's descriptor, seals as `seal` does, and posts the envelope to the drop. Prints the envelope id. `--via dns` sends it as DNS queries; `--folder DIR` writes it into a folder instead. |
| `nightside inbox --at WHERE --out-dir DIR [--key KEYFILE]` | Lists, fetches, opens and acknowledges the owner's messages at a drop, writing each as `open` does. `--list` only lists. `--folder FOLDER` reads a folder instead of a drop. |
| `nightside receipt --at WHERE [WORD...]` | The sender asks the drop about a message sent with a receipt, with its ten words, and reads the owner's verified reply. |
| `nightside reply --at WHERE --to-message DIR --message FILE` | The owner answers a fetched message: seals a reply to its reply key, signs it with both owner keys and posts it. |
| `nightside inspect FILE [--as KIND] [--full]` | Prints an object in CBOR diagnostic notation with field names as comments. |
| `nightside fingerprint FILE` | Prints the owner fingerprint of a descriptor or key file. |
| `nightside qr FILE [--svg DIR \| --text]` | Shows a sealed message or a descriptor as QR codes on the terminal, as SVG files or as frame texts. `--read --out FILE` reads frames back. |

`nightside <command> --help` lists every option of a command. `--version` prints the version.

Conventions:

- Errors go to standard error as one line, `nightside: <message>`. Exit codes: 0 success, 1 failure, 2 usage error.
- `-` means standard input or output where a file is expected, except for key files. Standard input is read at most once per command.
- No command overwrites a file: every output is created new, and an existing file is an error.
- No color and no prompts, except the one line `receipt` asks for when the words are not given as arguments. Progress of large messages goes to standard error.
- Standard output carries what a script reads (an envelope id, an envelope, a manifest, a receipt status); everything said to a person, a receipt phrase included, goes to standard error.

### descriptor

Every required descriptor field that the key file does not give has a required option, and nothing has an invented default:

| Option | Field |
|---|---|
| `--carrier KIND=ADDR` (repeatable) | A carrier of KIND (`http`, `onion`, `dns`, `relay`) with its first address. `--carrier-addr ADDR` adds an address and `--carrier-max BYTES` sets `max` on the carrier given just before. |
| `--limit-compact BYTES`, `--limit-message BYTES` | `limits` |
| `--accept TYPE` (repeatable) | `accepts` |
| `--profile NAME` (repeatable) | `profiles`. `--profile-ttl SECONDS` and `--profile-archive` apply to the profile given just before. `--profile-archive` is refused on any profile but `tip`. |
| `--suite NAME` (repeatable, optional) | `suites`, in order of preference. Default: mlkem1024-p384, then xwing. |
| `--form SHA256` (optional) | `form`, 64 hex digits. |

`owner` and `recipients` come from the key file. Each device publishes its public keys for the listed suites only.

`nightside descriptor --print-dns DESCRIPTOR` verifies a signed descriptor and prints the TXT record that makes it reachable at a name address (spec/discovery.md D3 and D7), for the owner to paste into its DNS provider:

```
LOCAL._nightside.DOMAIN.  3600  IN  TXT  "v=ns1; k=<fingerprint>; d=https://drop.example.net/v1; o=http://exampleabcxyz.onion/v1"
```

LOCAL and DOMAIN are left for the owner to fill in (`tips` and `example.com` for `tips@example.com`; a wildcard `*` for every local part). `k` is the owner fingerprint, `d` the first `https` address of the first `http` carrier and `o` the first onion address, each when the descriptor has one. The TTL is 3,600 seconds, the most D5 recommends. Text over 255 bytes is split into several quoted strings, which clients join. The text is checked with the same parser a sender uses before it is printed. Nothing else is needed at the domain: no website, no certificate.

### seal

The descriptor is decoded and its owner signatures verified before anything is sealed. With `--fingerprint FP` the descriptor's fingerprint must equal FP; without it, the fingerprint is printed on standard error with a note that it was not checked.

- Suite: `--suite`, else the first entry of the descriptor's `suites`.
- `--type` and `--profile`: required unless the descriptor offers exactly one. A type, profile or suite the descriptor does not list is refused.
- `--message FILE` becomes part 1, of kind `text`, and the manifest `body`. Each `--file PATH` becomes the next part, of kind `file`, with `name` set to the last component of PATH (standard input gives no name). No `media` is set. `size` and `sha256` are computed by the core.
- `--from TEXT` sets the manifest `from`, the sender details, free text sealed for the owner only. An empty or blank value sets nothing, so the manifest has a `from` only when the sender typed one. The spec sets no length limit, and none is added. `open` and `inbox` show it in the printed manifest (`/ from / 2: "..."`).
- A message over the descriptor's `limits.message` is refused before anything is sealed. Each file is read in slices of one chunk (1 MiB), never whole; its size is taken first (it goes in the header), and a file that changes size while it is sealed stops the seal and removes the output. Standard input is read whole into memory.
- An envelope over the descriptor's `limits.compact` is written only to a file: with `--armor` (an armor block holds a compact envelope, spec/armor.md) or to standard output it is refused before sealing.
- `--armor` writes the envelope as one armor text block (spec/armor.md, A2) instead of the binary envelope, to `--out` as usual: `-----BEGIN NIGHTSIDE MESSAGE-----`, the base64 of the envelope in lines of 64 characters, `-----END NIGHTSIDE MESSAGE-----`, each line ending with LF. It is the same envelope, with the same envelope id: paste it into a drop's page, an email or a chat. Every envelope has exactly one such block.

### Receipts

For a message of the `tip` or `contact` profile, `seal` and `send` draw a receipt by default (spec/carriers/http.md decision 77): ten words drawn uniformly from the EFF large wordlist (about 129 bits), from OS entropy. The header carries only the receipt id derived from them, and the manifest the one-time reply public key (spec/sealing.md S17, S18). `--no-receipt` skips it. No other profile ever gets one: `secret`, `file`, `report` and `hook` take no replies, and `agent` is not among the defaults. There is no `--receipt` option.

- **Shown once.** `send` prints the words after the last drop address has its outcome, when at least one committed the message (even when the send fails for want of `--min-drops`, H38); when any address takes the message as an upload, they are shown before the uploads start instead (see Large messages below). `seal` prints them when it has written the file, on standard error, with the drop address to ask with and the instruction to write both down. Standard error, not standard output, so that `id=$(nightside send ...)` or `seal --out - --armor` still capture only the id or the envelope. spec/carriers/http.md H35 says standard output; standard error is a deliberate difference, kept so scripts are not broken.
- **Stored nowhere.** The words are never written to a file, a log or an error message: not to `--out`, not to the state directory of a pending upload, not to anything `inbox` writes. In memory they live in wiping types only.
- **Large messages.** A message sent as an upload shows the words once it is sealed, before the upload starts, because a resumed upload (`send --resume`) has nothing to show them from. Write them down then, even if the upload is interrupted.
- **Drops without receipts.** A drop may not keep receipts, and a 0.3 drop knows nothing of them. The send still succeeds, the words are still shown, and `receipt` later answers `status: nothing known` with that explanation (H35).

`nightside receipt --at WHERE [--fingerprint FP] [--out-dir DIR] [WORD...]` is the sender coming back. WHERE is the address the message was sent to, in any form, resolved and verified as for `send`. The words come as arguments or, without them, as one line of standard input after a prompt. nightside cannot turn off terminal echo without unsafe code or a new dependency, so the words show as they are typed; words given as arguments are also visible in the process list and the shell history, so standard input is preferred. From the words it derives the receipt token, asks `GET {addr}/receipts/{token}` (H32) at every drop address the route allows, as `send` chooses them, and reads the answers together (H41): `status: acknowledged` if any address says so, else `status: held` if any does, and `status: nothing known` only when every address answers 404 or cannot be reached (an address that cannot be reached is reported). Then `reply: none` or the reply. A reply's owner signature is checked first, with both owner keys of the verified descriptor over the receipt id and every byte of the reply (S19); the first reply that verifies, from any address, is the reply, and one that does not verify is discarded unopened without stopping the others. When replies were found and none verifies, that is an error, and nothing of them is opened or written. A verified reply is opened with the reply key the words give (S18): its text body is printed (control characters as `?`), or with `--out-dir DIR` part n is written to `DIR/part-n` exactly as `open` writes parts. The request ties whoever asks to the message: ask through Tor if the message went through Tor.

### Replies

`inbox` and `open` write, next to the parts of every message that can be answered, a file `reply-to`, mode 0600:

```
nightside reply target 1
receipt <the receipt id, 52 characters of base32>
profile <tip or contact>
suite <mlkem1024-p384 or xwing>
key <the reply public key, hex>
```

These are public facts of the message's header and manifest: the receipt id is in the header every carrier sees, and the reply key is a public key. The file holds no private key, no content key, no plaintext and nothing of the sender's words.

`nightside reply --at WHERE --to-message DIR [--key KEYFILE] [--message FILE] [--file PATH]...` reads `DIR/reply-to`, checks that the drop's verified descriptor is the key file's own, seals the reply to the reply key (one wrap, kid `reply`, the message's profile, type `reply/v1`), signs it with both owner keys (S19), and posts the same reply bytes to `{addr}/replies/{receipt-id}` (H33) at every drop address the route allows (H41), signed as an owner request. It prints the reply's envelope id once at least one address filed it. A message without `reply-to` (no receipt, or a profile without replies) is refused before any request. A reply is compact only (decision 74): files larger than the smallest compact cap of the addresses are refused before anything is read or sealed, and a sealed reply over that cap is refused before it is sent. A message takes one reply: a second, different one gets 409 from the drop, shown as such (an earlier run whose answer was lost may be the one filed). A 404 means the drop keeps no receipts, never got the message, or the message expired there. With several addresses, a 404 or a 409 at one of them is reported on standard error and the reply counts as posted when at least one address filed it. The owner may reply after acknowledging the message, until it expires.

### Armor and the .nightside file

A `.nightside` file holds either form of one envelope, told apart by its first byte (spec/armor.md, A5): a CBOR array head (0x80 to 0x9B) is a binary envelope, anything else is read as armor text. `open` and `inspect` take both. Armor text is read as a text editor, a textarea or an email leaves it: any line ending, a byte order mark, spaces and tabs around lines, any line width, and any text before `BEGIN` or after `END`. Anything else is refused with one line, `not a valid Nightside armor block`, and nothing is written. A local file has no drop limit, so no size cap applies beyond reading the file.

### open

ENVELOPE is a binary envelope or an armor block (see above). A binary envelope file is read chunk by chunk, never whole, whatever its size: each part's plaintext goes to a temporary file in DIR as its chunks verify, and all temporary files get their names only once every part is accepted (spec/sealing.md S15), so a message that fails anywhere leaves no part file. A part of kind `secret` is held in memory until accepted, as S15 requires. Standard input and armor text are read whole. Part files are named `part-<n>` by part number and created with mode 0600. The sender's `name` is shown in the printed manifest only; it is never used as a path. On failure the error is the core's one-line reason, for example `nightside: cannot open the envelope: open failed`.

### Addresses and DNS

Wherever a command takes a drop (`send --to`, `inbox --at`, `receipt --at`, `reply --at`), it takes any of the three forms of spec/discovery.md D1, told apart by their first characters:

| Form | Example | What happens |
|---|---|---|
| Drop URL | `https://drop.example.com/v1` | The descriptor is fetched from `/.well-known/nightside` on its origin (H2, H5), as in 0.1. |
| Key address | `ns1:<fingerprint>@drop.example.com` | The descriptor is fetched from `https://HOST/.well-known/nightside` (`http` for an onion host, through Tor) and refused unless its owner fingerprint is the one in the address (D2). No DNS record is needed. |
| Name address | `tips@example.com` | The TXT record `tips._nightside.example.com` is looked up (D3, D5), and the descriptor fetched from the record's `o` (an onion address, used when a Tor proxy is given or onion is asked for) or `d` (an `https` address), and refused unless its owner fingerprint is the record's `k`. |

Anything else is read as a local descriptor file, as before; a file whose name has exactly one `@` and no `/` is given with a directory (`./a@b.cbor`). A value that starts like one form but breaks its grammar is an error, never tried as another form. Letters are folded to lowercase; a domain with characters outside ASCII is refused with a request to give its A-label form (`xn--...`): the CLI carries no IDNA tables. `seal --to` takes a descriptor file only, since `seal` makes no network request.

With `--fingerprint FP` (on `send` and `receipt`) and a key or name address, FP is compared with the address's fingerprint or the record's `k` before anything else is fetched: if they differ, the command stops, sends nothing, and shows both, since it cannot tell which source is wrong (D3 step 4, decision 6). Without `--fingerprint`, the descriptor's fingerprint is printed, as checked against the key address or the record.

**The lookup.** A name address is looked up only with DNS over HTTPS (RFC 8484), at the server `--doh URL` names: an `https` URL, or an `http` URL with an onion host through `--tor-proxy`. There is no built-in server, no system resolver and no plain DNS: a name address without `--doh` fails before any network request, with an error that says what to pass and that the choice of resolver is the user's (D5, decision 7). `--doh` is an option only, as `--tor-proxy` is: no configuration file or environment variable sets it. The query (message ID 0, TXT only, the DNSSEC OK bit set) goes as the body of a `POST`, so the name never appears in a URL, over the run's own client: with `--tor-proxy`, through Tor with the run's SOCKS username and password, on the same circuit as the descriptor fetch and the send. One lookup per run, kept nowhere after it.

**What the DNS server learns.** The server `--doh` names sees every name it is asked, so it learns that someone is about to write to `tips@example.com`. Without Tor it also sees this computer's address, and the host name in the `--doh` URL is itself resolved by the system resolver (give an IP address in the URL to avoid that). Through Tor the server sees a Tor exit, or nothing at all for an onion server, and the host names are resolved by Tor.

**What the record can be trusted for** (D6). Without DNSSEC, the record is only as trustworthy as the DNS server, the path to it and the DNS provider of the domain: whoever controls the answer can publish their own `k` and `d`, and nightside will then verify a descriptor signed by their key. The `k` protects against a hostile drop host or website, which can change the descriptor but cannot sign it with the owner's keys; it does not protect against a hostile DNS provider. The run says whether the server reported the answer validated with DNSSEC (the AD bit); an answer it found bogus (SERVFAIL) is never used. A sender who can should use the key address, or pass a fingerprint obtained elsewhere (printed, read aloud, on a separate site) with `--fingerprint`.

### send

`nightside send --to WHERE [--fingerprint FP] [--type T] [--profile P] [--suite S] [--from TEXT] [--message FILE] [--file PATH]... [--no-receipt] [--out FILE] [--state-dir DIR] [--min-drops N] [--doh URL] [--tor-proxy socks5h://HOST:PORT] [--via onion|http]`, `nightside send --resume ID [--state-dir DIR] [--tor-proxy ...]`, `nightside send --pending [--state-dir DIR]`, `nightside send --discard ID [--state-dir DIR]`

- WHERE is a drop URL, a key address or a name address (see Addresses and DNS), or a local descriptor file (`-` for standard input). Plain `http` is taken for an onion host only. An onion WHERE needs `--tor-proxy`; without it the command fails before any request.
- The descriptor's owner signatures are verified, and its fingerprint checked against `--fingerprint` (or printed unchecked, as `seal` does), before any address, key or limit in it is used.
- Sealing is the `seal` command's own code, with the same options and rules. The message is sealed once, and that one envelope, with its one envelope id, goes to every address (H38).
- The drop addresses are every well-formed address of the descriptor's `http` and `onion` carriers, in descriptor order, that the route of spec/carriers/onion.md, O4, allows (spec/carriers/http.md, H36 and H37). Each is printed on standard error:
  - an onion WHERE, or `--via onion`: every onion address, through Tor. If there is none, nothing is sent: an `http` address is never used instead.
  - `--tor-proxy` and no `--via`: every onion address and every `http` carrier address, all through Tor.
  - no `--tor-proxy`: every `http` carrier address that is a well-formed `https` address; `onion` addresses are skipped with a note, and a descriptor with only onion addresses fails with an error naming `--tor-proxy`, before any request.
  - `--via http`: every `http` carrier address, through Tor when `--tor-proxy` is given.
- Per address, with that address's own caps: an envelope up to its compact cap `C` (the smaller of `limits.compact` and the carrier's `max`) is posted in one request. A larger one, up to its message cap `M` (the smaller of `limits.message` and the carrier's `max`), is uploaded: see Large messages. Over `M`, or over `C` at an address whose `M` is not larger than its `C` (a drop that takes no uploads), it is not sent there, and that address counts as failed. When that is every address, nothing is sealed or sent.
- Envelopes sent whole go to every address at once, one thread each, so a dead or slow address holds the others no longer than its own timeout. Each address has its own outcome: committed (any 2xx, H6), refused (a 4xx, with the status and the error code from the body), or failed (no answer, a timeout, a 5xx). One address never stops the others. Response bytes are never printed.
- With several addresses, each address that did not commit is printed on standard error with its reason, then `N of M addresses committed`. Addresses are counted, not drops: two addresses of one drop count twice, and the drop keeps one copy. With one address the output is as before 0.6: no count, and a failure is that address's error.
- `--min-drops N` (1 by default; 0 is refused): the send succeeds when at least N addresses committed. When fewer did, it exits with 1 and its last line names the addresses that committed: those copies stay there until the owner reads them or they expire. `min` is local only; nothing about it is sent.
- `--out FILE` saves the envelope (never overwriting) before it is posted, so a failed post can be retried with the same bytes.
- Standard output carries the envelope id in its 52-character text form, nothing else, once at least one address committed it. A receipt's words go to standard error (see Receipts).

Example, three drops, one of them down:

```
$ nightside send --to https://a.example/v1 --message note.txt
nightside: sending to https://a.example/v1
nightside: sending to https://b.example/v1
nightside: sending to https://c.example/v1
nightside: https://b.example/v1: cannot reach https://b.example: io: Peer disconnected
nightside: 2 of 3 addresses committed
6oael7oj22eurvcfuz5kqbj7pfs6drcfrcdd6x6rhrlggg4rknna
```

### Large messages

A message whose envelope is larger than an address's compact cap (256 KiB by default) and at most its message cap (the descriptor's `limits.message`, which the drop operator sets; up to many GiB) travels to that address as an upload (spec/carriers/http.md H23 to H27, H38):

1. The upload is opened with the header first at each such address, so a drop that would refuse the message (no uploads, too large, full) costs one small request there; when every address refuses, nothing is sealed.
2. The message is sealed once, chunk by chunk, into `<id>.sealing` in the state directory, then renamed `<id>.nightside` once complete. `<id>` is the envelope id. Memory stays at a few chunks of 1 MiB whatever the size. Addresses that take it whole get it from that file.
3. It is uploaded from that file to each address in turn, a complete upload each: the chunks the drop does not hold, four at a time, each retried up to six times on a broken connection or a 429, 500, 502, 503 or 504 answer (waiting 0.25 s, then twice as long each time, or the drop's `Retry-After`, at most 60 s). Then the commit, with the sealed manifest. Three addresses cost three times the bytes. Progress (bytes of the total) goes to standard error: one line rewritten on a terminal, one line per tenth otherwise.
4. Each address is taken off the pending list once it has its outcome (committed, refused, or a conflict); one that failed otherwise stays for `--resume`. Once no address is left, the sealed file and its address file are deleted. The state directory is then empty.

**Where.** `--state-dir DIR`, else `$XDG_STATE_HOME/nightside/uploads`, else `~/.local/state/nightside/uploads`. It is created with mode 0700 and its files with 0600. On Tails or another amnesic system, point `--state-dir` at a RAM disk (nothing survives a restart, so an interrupted upload cannot be resumed after one) or at a removable or persistent disk (to resume after a restart).

**What is kept on disk, and what is not.** For each pending upload exactly two files:

- `<id>.nightside`: the sealed message, its compact envelope, the same bytes `seal` writes. Ciphertext and the public header only.
- `<id>.drop`: `nightside pending upload 1`, one line `addr ` and a drop address for each address the upload is still pending at, and `fingerprint ` and the owner fingerprint. Both are public facts of the owner's signed descriptor; the sealed header already names the owner's recipients by kid, so the only thing these lines add is which of the descriptor's addresses have not committed the message yet. With one address it is the three lines 0.5 wrote, and a file 0.5 wrote is read as one pending address. It is replaced at once (written beside it as `<id>.drop-next`, then renamed).

Never a key (no content key, no part key), never plaintext, never a file name or path of the inputs, never a receipt phrase. A resume therefore never seals again: it uploads the very same sealed bytes, with the same envelope id.

**Resume.** If an upload is interrupted (the network, Ctrl-C, a crash), the run says so, and `nightside send --resume ID` continues it: it opens the upload again with the same header, the drop answers with the chunks it already holds, and only the rest is sent. `--resume` takes `--state-dir`, `--tor-proxy` and the test-only switch, nothing else; it goes only to the addresses still pending, never again to one that committed. It succeeds when at least one of them commits; any still pending stay for the next `--resume`. `nightside send --pending` lists pending uploads, one line per pending address (id, size, address, fingerprint); `nightside send --discard ID` deletes one. While an upload to an address is pending, a new large message to that address (same address and fingerprint) is refused with the commands to resume or discard it, so running the same `send` again never seals a second copy. An upload the drop no longer holds (it expires 24 to 25 hours after it was opened) is opened again by `--resume` as a new, empty upload of the same message, and every chunk is sent again (H27). A seal that was interrupted leaves an unlocked `<id>.sealing`, which can never be resumed (its content key is gone) and is removed by the next `send` that looks at the state directory.

**Failures.** A 409 `conflict` on a chunk means another party that saw the upload's id filled that slot first (H23): the message can never be completed at that address, so the run says so and takes the address off the pending upload; if no address committed it, the message must be sent again (a new seal, a new id).

**Tor.** Every request of one run, the descriptor fetch, the opens, every chunk and the commit, goes through the same SOCKS username and password, so one circuit (O3); the next message gets a new pair. A `--resume` is a new run with a new pair.

### inbox

`nightside inbox --at WHERE [--key KEYFILE] --out-dir DIR [--no-ack | --ack-failed] [--tor-proxy socks5h://HOST:PORT] [--via onion|http]`, or `--list` instead of `--out-dir`.

- WHERE, `--tor-proxy`, `--via` and the drop addresses are as for `send`. The descriptor must verify and its owner key must equal the key file's owner key; otherwise the key file cannot authenticate at that drop and nothing is sent.
- Every request (inbox pages, fetches, acks) is signed with both owner keys (H7): the time from the system clock, 32 fresh bytes of OS entropy per request.
- Every address is listed (H39). One that does not answer, or answers with an error, is reported on standard error as `ADDRESS: reason` and skipped for this run; the run fails only when no address could be listed. The listings are merged into one entry per envelope id, with the addresses that listed it.
- `--list` follows `more` until each drop has no more and prints one line per message: the envelope id, the size in bytes, the commit hour (`2026-12-07T10:00:00Z`), as the first address that listed it gave them.
- Otherwise each listed message is fetched from one of the addresses that listed it (its computed id must equal the listed id), opened with the key file's device keys, and written as `part-<n>` files as `open` does, with `reply-to` for a message that can be answered (see Replies): all parts verified first, `create_new`, mode 0600, sender names never used as paths, the manifest printed in the `inspect` format. From 0.8 it is written into `DIR/<id>.partial` (emptied first) and gets the name `DIR/<id>` by one rename once whole, so a run killed between two part writes leaves no half-written `DIR/<id>` (spec/plugins.md, P10). If another writer (the MCP server's `nightside_collect`) stored the message first, the rename loses: the CLI removes its `DIR/<id>.partial`, prints `message <id> is already in DIR/<id>; another writer stored it first, and this copy is not kept`, and counts the message as stored, so it is acknowledged as below. A copy whose id check fails or that does not open is discarded, with a line naming the address, and the next address's copy is tried; the message fails only when every copy reached failed. Then each address is sent the ids it listed whose message is now stored, at most 256 ids per request, and says `acknowledged N message(s) at ADDRESS` (with one address, as before 0.6, without ` at ADDRESS`). An acknowledgement that fails at one address is reported and not retried; the next run that reaches that address acknowledges it there.
- A message larger than the drop's compact cap is read in pieces (H28): its head (the header and the sealed manifest), checked against the id and opened, then every part chunk by chunk, each chunk's length checked against the header and its tag verified as it arrives, its plaintext written to `DIR/<id>.partial/part-<n>.tmp`. A part gets its name `part-<n>` only once accepted (S15), and `DIR/<id>.partial` becomes `DIR/<id>` only once every part is; only then is the message acknowledged. Every part is fetched: there is no option yet to fetch only some parts. Memory stays at a few chunks. Chunks are read one at a time, so reading a large message over a bad link is slower than sending it, which sends four at a time.
- An interrupted download keeps `DIR/<id>.partial`: the sealed chunks received so far for the part in progress (`part-<n>.sealed`, ciphertext only) and the parts already accepted. The next run opens the cached chunks again from the first one through a new opener, so every byte is verified again and nothing is trusted for having been on disk, then fetches only the rest. A chunk that fails to verify (a hostile or broken drop) rejects that copy: `DIR/<id>.partial` is deleted, nothing is acknowledged for it, and the next address's copy is tried. DIR needs room for about twice the largest part while it downloads.
- A message whose `DIR/<id>` already holds files was stored by an earlier run or another writer: it is not fetched again, at any address (`message <id> is already in DIR/<id>; not fetched again`), a `DIR/<id>.partial` left for it is removed, and it is acknowledged at every address that lists it. An empty `DIR/<id>` (what a failed write of an older version leaves) is replaced by the rename. These directories are the record of ids taken of H39 (decision 88): a message gets its `DIR/<id>` only once it has opened, and nothing else is kept. Keep `DIR/<id>` at least until the message would have expired on every drop (its profile's `ttl` after the hour it was committed, plus 90,000 seconds); a copy listed after it is gone (from a drop that was unreachable until then) is delivered again.
- A message that fails to open is reported on standard error with its id and the core error and is not written. It is not acknowledged unless `--ack-failed` is given: by default it stays on the drop until it expires, so it can be tried again, for example with another key file. H10 says an owner MAY acknowledge a message that failed to open, and that with several drops leaving it unacknowledged is the safer default; `--ack-failed` acknowledges it (and so deletes it from the drop), only at the addresses whose own copy was fetched and failed, never at another (H40). A message that does not open only because the key file holds no key for its suite, or none that a recipient entry of its header names, is not a failed copy: it is reported as not for this key file and never acknowledged, not even with `--ack-failed` (H39). A wrong private key under a matching kid cannot be told from a changed copy, and counts as a failed copy. Any message not written makes the command exit with 1 after the others are done.
- `--no-ack` acknowledges nothing.
- A 401 is often a clock more than 300 seconds off: the error shows the drop's `Date` and this computer's clock.

### The HTTP client

- ureq with rustls, the ring provider and the bundled webpki-roots trust anchors. `https` only, except plain `http` to an onion host through Tor (H15). TLS is transport only: a descriptor is trusted for its owner signatures, never for TLS.
- No redirect is followed, no `User-Agent`, `Accept` or `Accept-Encoding` is sent, no cookies are kept, and no proxy is taken from the environment. Of the response fields only `Date` and `Retry-After` (a number of seconds, for retries of uploads and chunk reads) are read: `Onion-Location` is ignored (O7), and addresses come from the signed descriptor only.
- Timeouts: 30 seconds to connect, 120 seconds per call. Through a Tor proxy: 120 seconds to connect (the SOCKS handshake and Tor's circuit included) and 300 seconds per call (O5). Response bodies are capped: 1 MiB for a descriptor, 64 KiB for an inbox page, the compact cap for an envelope, twice the compact cap for an envelope head, one chunk (1,048,592 bytes) for a chunk, 1 MiB for an upload state, 1 KiB for an error or an empty answer.
- A DNS over HTTPS answer is read up to 65,535 bytes, a receipt state up to the compact cap plus 16 KiB.
- `--insecure-plain-http-loopback` (test only, on `send`, `inbox`, `receipt` and `reply`): requests for an `https` address whose host is a loopback address (`127.0.0.0/8`, `[::1]`, `localhost`) go as plain `http`, for a drop without TLS in tests. Any other host is refused, and a warning is printed. The descriptor still says `https`; nothing else changes. It covers a `--doh` URL on a loopback host too, so tests run a DNS over HTTPS server without TLS.

### Sending through Tor

The CLI has no Tor inside it. It reaches onion addresses, and can send all its traffic, through the SOCKS port of a Tor you already run, given with `--tor-proxy socks5h://HOST:PORT` on `send`, `inbox`, `receipt` and `reply` (spec/carriers/onion.md). Three common setups:

- Tor Browser running on the same computer: it offers a SOCKS port while it is open.
- The `tor` daemon, installed from your system's packages: its `SocksPort` setting in torrc says where it listens.
- Tails: it runs Tor for the whole system, with a SOCKS port.

Check the SOCKS port in your Tor's own settings or documentation; the CLI does not guess one and has no default.

```
nightside send --to http://exampleabcxyz.onion/v1 --fingerprint FP \
    --tor-proxy socks5h://127.0.0.1:PORT --message note.txt --file report.pdf
```

- Only `socks5h://` is taken: the host name is always sent to Tor as a name (RFC 1928 address type 3) and Tor resolves it. An onion name never reaches this computer's resolver or DNS (RFC 7686). `socks5://` is refused with an explanation.
- HOST must be on this computer: `127.0.0.1` (any 127.0.0.0/8 address), `[::1]` or `localhost` (taken as 127.0.0.1 without a lookup). A proxy on another machine would see every destination, and is refused.
- With `--tor-proxy`, every request of the run goes through Tor, the DNS over HTTPS lookup of a name address and the descriptor fetch included; nothing goes around it, and nothing falls back to the clearnet when Tor fails.
- Each run (one message sent, or one `inbox` run) offers Tor a fresh SOCKS username and password, each 32 lowercase hex characters of 16 random bytes from OS entropy. Tor keeps streams with different credentials on different circuits by default, so two messages never share a circuit, and an owner's `inbox` run never shares one with a message sent from the same machine. The requests of one run share theirs. If the proxy accepts only "no authentication", the run still works and a warning says its connections may share a circuit.
- An `https` address through Tor runs TLS over the tunnel, with the certificate checked as for any other address.
- `--insecure-plain-http-loopback` and `--tor-proxy` exclude each other.
- The proxy is never taken from environment variables such as `ALL_PROXY`.

### The file carrier (0.5)

`seal --out DIR`, given an existing directory, writes `DIR/<id>.nightside`, `<id>` the envelope id (spec/carriers/file.md, E2), under a hidden temporary name that is renamed once every byte is written and synced, with its modification time set to the start of the hour (E4). An existing `<id>.nightside` is never overwritten. With `--armor` the file holds the armor block. A file's kind is read from its first byte (E3): `open` refuses a descriptor, and `seal --to` and a descriptor file given to `send`, `inbox`, `receipt` or `reply` refuse a message, with an error that names what was found. A message sealed with a receipt to a file gets a note that the receipt works only once the file reaches a drop.

```sh
nightside seal --to descriptor.cbor --out outbox/ --message note.txt
```

### qr (0.5)

`nightside qr FILE [--svg DIR | --text] [--frame-bytes N] [--level L|M|Q|H]` shows FILE, a sealed message (binary or armor) or a signed descriptor, as numbered QR codes (spec/carriers/qr.md), drawn on the terminal for a dark background. `--svg DIR` writes one SVG file per code instead, `--text` prints the frame texts, one per line. `--frame-bytes` (16 to 2667, default 1000) and `--level` (default M; Q for print) set the payload per code and the error correction. A message that carries a receipt gets a note that the receipt cannot be checked over QR codes.

`nightside qr --read --out FILE` reads frames as lines of text from standard input (from a scanner that types, or pasted), in any order, and writes the message or descriptor once every frame of its set is read and its tag checks (Q4). Progress and the missing codes go to standard error; a line that holds an address is named as one.

```sh
nightside qr message.nightside --text > frames.txt
nightside qr --read --out message.nightside < frames.txt
```

### DNS (0.5)

`nightside send --to WHERE --via dns [--dns-server ADDR:PORT] [--doh URL]` seals as usual and sends the envelope as DNS queries for names under the zone of the descriptor's first `dns` carrier (spec/carriers/dns.md, N3), which the drop answers as the zone's name server. The queries go through the system resolver (the `nameserver` lines of `/etc/resolv.conf`; there is none on Windows), to the server `--dns-server` names over UDP (TCP after a truncated answer), or with `--doh` as DNS over HTTPS. One frame at a time, each resent after 10 seconds without an answer, up to 5 times; after `busy` or `full` the same frame waits at least 60 seconds, up to 5 times. Only when asked, never as a fallback, and never with `--tor-proxy`: every resolver on the way sees the whole sealed message. An envelope over the zone's cap (at most 4,096 bytes) is refused before anything is sealed. A message with a receipt gets a note that the receipt is checked over the web or Tor, and makes more queries.

```sh
nightside send --to https://drop.example.com/v1 --via dns --message note.txt --no-receipt
```

`nightside descriptor` refuses to sign a `dns` carrier without an `http` or `onion` carrier (N2): the owner reads messages sent by DNS over HTTP.

### Folders (0.5)

`nightside send --folder DIR [--to DESCRIPTOR] [--fingerprint FP] ...` seals to the descriptor file `--to` gives, or else to `DIR/nightside-descriptor.cbor` (verified, and pinned with `--fingerprint` or shown as unpinned, spec/carriers/folder.md F6), checks the envelope as a drop would (F5), and writes it as `DIR/<id>.nightside` (F3): a hidden temporary name, then a hard link that fails when the name exists, or a plain rename where links are not supported. A message already there is not written again. It carries no receipt. Nothing goes over the network.

`nightside inbox --folder FOLDER --out-dir DIR [--key KEYFILE] [--no-ack]` reads every `<id>.nightside` in FOLDER whose bytes give that id (F4), opens and writes it to `DIR/<id>` as `inbox` does for a drop, then removes it from FOLDER. From 0.8 it writes each message into its own working directory `DIR/.<id>.opening`, emptied before each attempt, and renames it to `DIR/<id>` once whole; the message file stays in FOLDER until then. If another writer stored `DIR/<id>` first, it prints `message <id> is already in DIR/<id>; another writer stored it first, and this copy is not kept`, counts the message as held and removes the message file (unless `--no-ack`); a `.<id>.opening` an interrupted run left is removed when the id is found already held. A message that fails to open is stored as `DIR/<id>.nightside` and removed too; unfinished temporary files more than a day old are removed; a file that does not decode yet is left for the next run; a file under another envelope's name is left and reported. `--no-ack` removes nothing. DIR must not be inside FOLDER.

```sh
nightside send --folder /mnt/share/tips --fingerprint FP --message note.txt
nightside inbox --folder /mnt/share/tips --out-dir ~/tips
```

### inspect

An envelope may also be an armor block: `inspect` shows the envelope inside, with `/ envelope, from an armor block /` as the first line. Without `--as`, tries `descriptor`, `unsigned-descriptor`, `descriptor-to-sign`, `envelope`, `header`, `manifest`, then `key`, and prints the match as the first line, for example `/ descriptor /`. Field names are comments before their integer keys (`/ v / 1: 1`), and registry values carry their name (`81 / mlkem1024-p384 /`), so the output is still diagnostic notation. Byte strings longer than 32 bytes are shortened to their first 16 bytes, `...` and their length, unless `--full`. For a descriptor the output ends with the owner fingerprint and whether the signatures verify. A binary envelope file over 16 MiB is read chunk by chunk, with the same output. For a key file only public facts are printed: the fingerprint, kids and suites, never a seed, with or without `--full`.

## Key file

The key file is private to this CLI. It is not a wire object and not part of the protocol. It is deterministic CBOR written and read with the core codec, as strictly as the wire objects: unknown keys, missing keys and trailing bytes are rejected.

```cddl
key-file = {
  1 => 1,                                ; version of this format
  2 => { -19 => bstr .size 32,           ; owner Ed25519 seed (RFC 8032 private key)
         -50 => bstr .size 32 },         ; owner ML-DSA-87 seed xi (FIPS 204)
  3 => [+ device],                       ; device (recipient) keys
}

device = {
  1 => bstr .size (1..16),               ; kid
  2 => { + suite-id => bstr .size 32 },  ; private KEM seed per suite
  3 => { + suite-id => bstr },           ; public key per suite
}
```

- The owner public key is derived from the two seeds. Device public keys are stored beside their private seeds, because `nightside-core` has no call that derives a recipient public key from its private key.
- Kids are unique, and keys 2 and 3 of a device hold the same suites.
- Default location: `$XDG_CONFIG_HOME/nightside/key.cbor` when `XDG_CONFIG_HOME` is an absolute path, else `~/.config/nightside/key.cbor`. `init --dir DIR` and `--key KEYFILE` override it.
- Created with `create_new` and mode 0600 (the directory 0700 if missing). An existing key file is never overwritten.
- On unix, a key file that group or others can access is refused, with the `chmod 600` command that fixes it.
- No passphrase and no keychain. Anyone who can read the file holds the keys.

## Entropy

Each operation reads exactly the randomness it needs from the operating system through `getrandom`: 32 bytes per core operation (owner key generation, each device key pair, signing a descriptor or an owner request, sealing) and 8 bytes for a new kid. A failed read is an error; there is no fallback.

## Install

```
cargo install nightside-cli
```

## License

Licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or [MIT license](LICENSE-MIT), at your option.
