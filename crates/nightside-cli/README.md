# nightside-cli

The `nightside` binary. Every cryptographic step and all CBOR encoding and decoding happen in `nightside-core`, and every HTTP carrier request and response check in `nightside-carriers`; this crate adds file I/O, OS entropy (`getrandom`), argument parsing, the key file, the `inspect` printer, the armor text form through `nightside-armor` and, for `send` and `inbox` only, an HTTP client that moves bytes, directly or through a Tor the user runs. Every other command works on local files only.

## Commands

| Command | Does |
|---|---|
| `nightside init [--dir DIR]` | Generates owner keys (Ed25519 and ML-DSA-87) and one device key with a key pair for each launch suite (mlkem1024-p384 and xwing) under a random 8-byte kid. Writes them to a new key file `DIR/key.cbor` (mode 0600, directory 0700) and prints the owner fingerprint and the key file path. |
| `nightside descriptor --out FILE [--key KEYFILE] ...` | Builds a descriptor from the key file's public keys and the options, signs it, verifies the result and writes it. |
| `nightside seal --to DESCRIPTOR --out FILE ...` | Verifies the descriptor, then seals a message and files to every recipient with a key for the chosen suite. `--armor` writes the envelope as armor text. |
| `nightside open ENVELOPE --out-dir DIR [--key KEYFILE]` | Opens an envelope, binary or armored, with every device key in the key file, prints the manifest and writes part n to `DIR/part-n`. |
| `nightside send --to WHERE ...` | Fetches and verifies a drop's descriptor, seals as `seal` does, and posts the envelope to the drop. Prints the envelope id. |
| `nightside inbox --at WHERE --out-dir DIR [--key KEYFILE]` | Lists, fetches, opens and acknowledges the owner's messages at a drop, writing each as `open` does. `--list` only lists. |
| `nightside inspect FILE [--as KIND] [--full]` | Prints an object in CBOR diagnostic notation with field names as comments. |
| `nightside fingerprint FILE` | Prints the owner fingerprint of a descriptor or key file. |

`nightside <command> --help` lists every option of a command. `--version` prints the version.

Conventions:

- Errors go to standard error as one line, `nightside: <message>`. Exit codes: 0 success, 1 failure, 2 usage error.
- `-` means standard input or output where a file is expected, except for key files. Standard input is read at most once per command.
- No command overwrites a file: every output is created new, and an existing file is an error.
- No color, no progress output, no prompts.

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

### seal

The descriptor is decoded and its owner signatures verified before anything is sealed. With `--fingerprint FP` the descriptor's fingerprint must equal FP; without it, the fingerprint is printed on standard error with a note that it was not checked.

- Suite: `--suite`, else the first entry of the descriptor's `suites`.
- `--type` and `--profile`: required unless the descriptor offers exactly one. A type, profile or suite the descriptor does not list is refused.
- `--message FILE` becomes part 1, of kind `text`, and the manifest `body`. Each `--file PATH` becomes the next part, of kind `file`, with `name` set to the last component of PATH (standard input gives no name). No `media` is set. `size` and `sha256` are computed by the core.
- `--from TEXT` sets the manifest `from`, the sender details, free text sealed for the owner only. An empty or blank value sets nothing, so the manifest has a `from` only when the sender typed one. The spec sets no length limit, and none is added. `open` and `inbox` show it in the printed manifest (`/ from / 2: "..."`).
- A message over the descriptor's `limits.message` is refused before anything is sealed. Each file is read in slices of one chunk (1 MiB), never whole; its size is taken first (it goes in the header), and a file that changes size while it is sealed stops the seal and removes the output. Standard input is read whole into memory.
- An envelope over the descriptor's `limits.compact` is written only to a file: with `--armor` (an armor block holds a compact envelope, spec/armor.md) or to standard output it is refused before sealing.
- `--armor` writes the envelope as one armor text block (spec/armor.md, A2) instead of the binary envelope, to `--out` as usual: `-----BEGIN NIGHTSIDE MESSAGE-----`, the base64 of the envelope in lines of 64 characters, `-----END NIGHTSIDE MESSAGE-----`, each line ending with LF. It is the same envelope, with the same envelope id: paste it into a drop's page, an email or a chat. Every envelope has exactly one such block.

### Armor and the .nightside file

A `.nightside` file holds either form of one envelope, told apart by its first byte (spec/armor.md, A5): a CBOR array head (0x80 to 0x9B) is a binary envelope, anything else is read as armor text. `open` and `inspect` take both. Armor text is read as a text editor, a textarea or an email leaves it: any line ending, a byte order mark, spaces and tabs around lines, any line width, and any text before `BEGIN` or after `END`. Anything else is refused with one line, `not a valid Nightside armor block`, and nothing is written. A local file has no drop limit, so no size cap applies beyond reading the file.

### open

ENVELOPE is a binary envelope or an armor block (see above). A binary envelope file is read chunk by chunk, never whole, whatever its size: each part's plaintext goes to a temporary file in DIR as its chunks verify, and all temporary files get their names only once every part is accepted (spec/sealing.md S15), so a message that fails anywhere leaves no part file. A part of kind `secret` is held in memory until accepted, as S15 requires. Standard input and armor text are read whole. Part files are named `part-<n>` by part number and created with mode 0600. The sender's `name` is shown in the printed manifest only; it is never used as a path. On failure the error is the core's one-line reason, for example `nightside: cannot open the envelope: open failed`.

### send

`nightside send --to WHERE [--fingerprint FP] [--type T] [--profile P] [--suite S] [--from TEXT] [--message FILE] [--file PATH]... [--out FILE] [--state-dir DIR] [--tor-proxy socks5h://HOST:PORT] [--via onion|http]`, `nightside send --resume ID [--state-dir DIR] [--tor-proxy ...]`, `nightside send --pending [--state-dir DIR]`, `nightside send --discard ID [--state-dir DIR]`

- WHERE is a carrier address or an origin (`https://drop.example.com/v1`, or `http://exampleabcxyz.onion/v1` for an onion address), from whose origin the descriptor is fetched at `/.well-known/nightside` (H2, H5); or a local descriptor file (`-` for standard input). Plain `http` is taken for an onion host only. An onion WHERE needs `--tor-proxy`; without it the command fails before any request.
- The descriptor's owner signatures are verified, and its fingerprint checked against `--fingerprint` (or printed unchecked, as `seal` does), before any address, key or limit in it is used.
- Sealing is the `seal` command's own code, with the same options and rules.
- The address is chosen as spec/carriers/onion.md, O4, says, and printed on standard error:
  - an onion WHERE, or `--via onion`: the first address of the descriptor's first `onion` carrier, through Tor. If there is none, nothing is sent: an `http` address is never used instead.
  - `--tor-proxy` and no `--via`: the first onion address, else the first `http` carrier address, both through Tor.
  - no `--tor-proxy`: the first `http` carrier address that is a well-formed `https` address; `onion` addresses are skipped with a note, and a descriptor with only onion addresses fails with an error naming `--tor-proxy`.
  - `--via http`: the first `http` carrier address, through Tor when `--tor-proxy` is given.
- An envelope up to the drop's compact cap `C` (the smaller of `limits.compact` and the carrier's `max`) is posted in one request. A larger one, up to the message cap `M` (the smaller of `limits.message` and the carrier's `max`), is uploaded: see Large messages. Over `M`, or over `C` at a drop whose `limits.message` is not larger than its `limits.compact` (a drop that takes no uploads), it is refused before anything is sealed or sent.
- `--out FILE` saves the envelope (never overwriting) before it is posted, so a failed post can be retried with the same bytes.
- Any 2xx answer means committed (H6). Otherwise the error names the status and the error code from the body; response bytes are never printed.
- Standard output carries the envelope id in its 52-character text form, nothing else.

### Large messages

A message whose envelope is larger than the drop's compact cap (256 KiB by default) and at most its message cap (the descriptor's `limits.message`, which the drop operator sets; up to many GiB) travels as an upload (spec/carriers/http.md H23 to H27):

1. The upload is opened with the header first, so a drop that would refuse the message (no uploads, too large, full) costs one small request and nothing is sealed.
2. The message is sealed chunk by chunk into `<id>.sealing` in the state directory, then renamed `<id>.nightside` once complete. `<id>` is the envelope id. Memory stays at a few chunks of 1 MiB whatever the size.
3. It is uploaded from that file: the chunks the drop does not hold, four at a time, each retried up to six times on a broken connection or a 429, 500, 502, 503 or 504 answer (waiting 0.25 s, then twice as long each time, or the drop's `Retry-After`, at most 60 s). Then the commit, with the sealed manifest. Progress (bytes of the total) goes to standard error: one line rewritten on a terminal, one line per tenth otherwise.
4. Once the drop has committed it, the sealed file and its address file are deleted. The state directory is then empty.

**Where.** `--state-dir DIR`, else `$XDG_STATE_HOME/nightside/uploads`, else `~/.local/state/nightside/uploads`. It is created with mode 0700 and its files with 0600. On Tails or another amnesic system, point `--state-dir` at a RAM disk (nothing survives a restart, so an interrupted upload cannot be resumed after one) or at a removable or persistent disk (to resume after a restart).

**What is kept on disk, and what is not.** For each pending upload exactly two files:

- `<id>.nightside`: the sealed message, its compact envelope, the same bytes `seal` writes. Ciphertext and the public header only.
- `<id>.drop`: three lines, `nightside pending upload 1`, `addr ` and the carrier address, `fingerprint ` and the owner fingerprint. Both are public facts of the owner's signed descriptor; the sealed header already names the owner's recipients by kid, so the only thing these lines add is which of the descriptor's addresses was chosen.

Never a key (no content key, no part key), never plaintext, never a file name or path of the inputs. A resume therefore never seals again: it uploads the very same sealed bytes, with the same envelope id.

**Resume.** If an upload is interrupted (the network, Ctrl-C, a crash), the run says so, and `nightside send --resume ID` continues it: it opens the upload again with the same header, the drop answers with the chunks it already holds, and only the rest is sent. `--resume` takes `--state-dir`, `--tor-proxy` and the test-only switch, nothing else; the address is the one the message was sealed for. `nightside send --pending` lists pending uploads (id, size, address, fingerprint); `nightside send --discard ID` deletes one. While an upload to a drop is pending, a new large message to the same drop (same address and fingerprint) is refused with the commands to resume or discard it, so running the same `send` again never seals a second copy. An upload the drop no longer holds (it expires 24 to 25 hours after it was opened) is opened again by `--resume` as a new, empty upload of the same message, and every chunk is sent again (H27). A seal that was interrupted leaves an unlocked `<id>.sealing`, which can never be resumed (its content key is gone) and is removed by the next `send` that looks at the state directory.

**Failures.** A 409 `conflict` on a chunk means another party that saw the upload's id filled that slot first (H23): the message can never be completed, so the run says so, deletes the pending upload, and the message must be sent again (a new seal, a new id).

**Tor.** Every request of one run, the descriptor fetch, the opens, every chunk and the commit, goes through the same SOCKS username and password, so one circuit (O3); the next message gets a new pair. A `--resume` is a new run with a new pair.

### inbox

`nightside inbox --at WHERE [--key KEYFILE] --out-dir DIR [--no-ack | --ack-failed] [--tor-proxy socks5h://HOST:PORT] [--via onion|http]`, or `--list` instead of `--out-dir`.

- WHERE, `--tor-proxy`, `--via` and the address choice are as for `send`. The descriptor must verify and its owner key must equal the key file's owner key; otherwise the key file cannot authenticate at that drop and nothing is sent.
- Every request (inbox pages, fetches, acks) is signed with both owner keys (H7): the time from the system clock, 32 fresh bytes of OS entropy per request.
- `--list` follows `more` until the drop has no more and prints one line per message: the envelope id, the size in bytes, the commit hour (`2026-12-07T10:00:00Z`).
- Otherwise each listed message is fetched (its computed id must equal the listed id), opened with the key file's device keys, and written to `DIR/<id>/part-<n>` exactly as `open` does: all parts verified first, `create_new`, mode 0600, sender names never used as paths, the manifest printed in the `inspect` format. Then the messages written are acknowledged, at most 256 ids per request.
- A message larger than the drop's compact cap is read in pieces (H28): its head (the header and the sealed manifest), checked against the id and opened, then every part chunk by chunk, each chunk's length checked against the header and its tag verified as it arrives, its plaintext written to `DIR/<id>.partial/part-<n>.tmp`. A part gets its name `part-<n>` only once accepted (S15), and `DIR/<id>.partial` becomes `DIR/<id>` only once every part is; only then is the message acknowledged. Every part is fetched: there is no option yet to fetch only some parts. Memory stays at a few chunks.
- An interrupted download keeps `DIR/<id>.partial`: the sealed chunks received so far for the part in progress (`part-<n>.sealed`, ciphertext only) and the parts already accepted. The next run opens the cached chunks again from the first one through a new opener, so every byte is verified again and nothing is trusted for having been on disk, then fetches only the rest. A chunk that fails to verify (a hostile or broken drop) rejects the message: `DIR/<id>.partial` is deleted and nothing is acknowledged. DIR needs room for about twice the largest part while it downloads.
- A message whose `DIR/<id>` already holds files was written by an earlier run: it is not fetched again and is acknowledged. An empty `DIR/<id>` (what a failed write leaves) is written into.
- A message that fails to open is reported on standard error with its id and the core error and is not written. It is not acknowledged unless `--ack-failed` is given: by default it stays on the drop until it expires, so it can be tried again, for example with another key file. H10 says an owner should acknowledge a message once stored, including one that failed to open; `--ack-failed` does so (and so deletes it from the drop). Any message not written makes the command exit with 1 after the others are done.
- `--no-ack` acknowledges nothing.
- A 401 is often a clock more than 300 seconds off: the error shows the drop's `Date` and this computer's clock.

### The HTTP client

- ureq with rustls, the ring provider and the bundled webpki-roots trust anchors. `https` only, except plain `http` to an onion host through Tor (H15). TLS is transport only: a descriptor is trusted for its owner signatures, never for TLS.
- No redirect is followed, no `User-Agent`, `Accept` or `Accept-Encoding` is sent, no cookies are kept, and no proxy is taken from the environment. Of the response fields only `Date` and `Retry-After` (a number of seconds, for retries of uploads and chunk reads) are read: `Onion-Location` is ignored (O7), and addresses come from the signed descriptor only.
- Timeouts: 30 seconds to connect, 120 seconds per call. Through a Tor proxy: 120 seconds to connect (the SOCKS handshake and Tor's circuit included) and 300 seconds per call (O5). Response bodies are capped: 1 MiB for a descriptor, 64 KiB for an inbox page, the compact cap for an envelope, twice the compact cap for an envelope head, one chunk (1,048,592 bytes) for a chunk, 1 MiB for an upload state, 1 KiB for an error or an empty answer.
- `--insecure-plain-http-loopback` (test only, on `send` and `inbox`): requests for an `https` address whose host is a loopback address (`127.0.0.0/8`, `[::1]`, `localhost`) go as plain `http`, for a drop without TLS in tests. Any other host is refused, and a warning is printed. The descriptor still says `https`; nothing else changes.

### Sending through Tor

The CLI has no Tor inside it. It reaches onion addresses, and can send all its traffic, through the SOCKS port of a Tor you already run, given with `--tor-proxy socks5h://HOST:PORT` on `send` and `inbox` (spec/carriers/onion.md). Three common setups:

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
- With `--tor-proxy`, every request of the run goes through Tor, the descriptor fetch included; nothing goes around it, and nothing falls back to the clearnet when Tor fails.
- Each run (one message sent, or one `inbox` run) offers Tor a fresh SOCKS username and password, each 32 lowercase hex characters of 16 random bytes from OS entropy. Tor keeps streams with different credentials on different circuits by default, so two messages never share a circuit, and an owner's `inbox` run never shares one with a message sent from the same machine. The requests of one run share theirs. If the proxy accepts only "no authentication", the run still works and a warning says its connections may share a circuit.
- An `https` address through Tor runs TLS over the tunnel, with the certificate checked as for any other address.
- `--insecure-plain-http-loopback` and `--tor-proxy` exclude each other.
- The proxy is never taken from environment variables such as `ALL_PROXY`.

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
