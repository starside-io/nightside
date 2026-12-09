# nightside-cli

The `nightside` binary. Every cryptographic step and all CBOR encoding and decoding happen in `nightside-core`, and every HTTP carrier request and response check in `nightside-carriers`; this crate adds file I/O, OS entropy (`getrandom`), argument parsing, the key file, the `inspect` printer and, for `send` and `inbox` only, an HTTP client that moves bytes. Every other command works on local files only.

## Commands

| Command | Does |
|---|---|
| `nightside init [--dir DIR]` | Generates owner keys (Ed25519 and ML-DSA-87) and one device key with a key pair for each launch suite (mlkem1024-p384 and xwing) under a random 8-byte kid. Writes them to a new key file `DIR/key.cbor` (mode 0600, directory 0700) and prints the owner fingerprint and the key file path. |
| `nightside descriptor --out FILE [--key KEYFILE] ...` | Builds a descriptor from the key file's public keys and the options, signs it, verifies the result and writes it. |
| `nightside seal --to DESCRIPTOR --out FILE ...` | Verifies the descriptor, then seals a message and files to every recipient with a key for the chosen suite. |
| `nightside open ENVELOPE --out-dir DIR [--key KEYFILE]` | Opens an envelope with every device key in the key file, prints the manifest and writes part n to `DIR/part-n`. |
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
- The descriptor's `limits` are not enforced.

### open

All parts are opened and verified in memory before any file is written, so a message that fails anywhere leaves no part file. Part files are named `part-<n>` by part number and created with mode 0600. The sender's `name` is shown in the printed manifest only; it is never used as a path. On failure the error is the core's one-line reason, for example `nightside: cannot open the envelope: open failed`.

### send

`nightside send --to WHERE [--fingerprint FP] [--type T] [--profile P] [--suite S] [--from TEXT] [--message FILE] [--file PATH]... [--out FILE]`

- WHERE is a carrier address or an origin (`https://drop.example.com/v1`), from whose origin the descriptor is fetched at `/.well-known/nightside` (H2, H5); or a local descriptor file (`-` for standard input). Only `https` URLs are taken; an `http://...onion` URL is refused because this build has no Tor.
- The descriptor's owner signatures are verified, and its fingerprint checked against `--fingerprint` (or printed unchecked, as `seal` does), before any address, key or limit in it is used.
- Sealing is the `seal` command's own code, with the same options and rules.
- The envelope goes to the descriptor's first `http` carrier address that is a well-formed `https` address; `onion` addresses are skipped with a note. The address chosen is printed on standard error.
- An envelope over the drop's compact cap (the smaller of `limits.compact` and the carrier's `max`) is refused before anything is sent or saved.
- `--out FILE` saves the envelope (never overwriting) before it is posted, so a failed post can be retried with the same bytes.
- Any 2xx answer means committed (H6). Otherwise the error names the status and the error code from the body; response bytes are never printed.
- Standard output carries the envelope id in its 52-character text form, nothing else.

### inbox

`nightside inbox --at WHERE [--key KEYFILE] --out-dir DIR [--no-ack | --ack-failed]`, or `--list` instead of `--out-dir`.

- WHERE is as for `send`. The descriptor must verify and its owner key must equal the key file's owner key; otherwise the key file cannot authenticate at that drop and nothing is sent.
- Every request (inbox pages, fetches, acks) is signed with both owner keys (H7): the time from the system clock, 32 fresh bytes of OS entropy per request.
- `--list` follows `more` until the drop has no more and prints one line per message: the envelope id, the size in bytes, the commit hour (`2026-12-07T10:00:00Z`).
- Otherwise each listed message is fetched (its computed id must equal the listed id), opened with the key file's device keys, and written to `DIR/<id>/part-<n>` exactly as `open` does: all parts verified first, `create_new`, mode 0600, sender names never used as paths, the manifest printed in the `inspect` format. Then the messages written are acknowledged, at most 256 ids per request.
- A message whose `DIR/<id>` already holds files was written by an earlier run: it is not fetched again and is acknowledged. An empty `DIR/<id>` (what a failed write leaves) is written into.
- A message that fails to open is reported on standard error with its id and the core error and is not written. It is not acknowledged unless `--ack-failed` is given: by default it stays on the drop until it expires, so it can be tried again, for example with another key file. H10 says an owner should acknowledge a message once stored, including one that failed to open; `--ack-failed` does so (and so deletes it from the drop). Any message not written makes the command exit with 1 after the others are done.
- `--no-ack` acknowledges nothing.
- A 401 is often a clock more than 300 seconds off: the error shows the drop's `Date` and this computer's clock.

### The HTTP client

- ureq with rustls, the ring provider and the bundled webpki-roots trust anchors. `https` only. TLS is transport only: a descriptor is trusted for its owner signatures, never for TLS.
- No redirect is followed, no `User-Agent`, `Accept` or `Accept-Encoding` is sent, no cookies are kept, and no proxy is taken from the environment.
- Timeouts: 30 seconds to connect, 120 seconds per call. Response bodies are capped: 1 MiB for a descriptor, 64 KiB for an inbox page, the compact cap for an envelope, 1 KiB for an error or an empty answer.
- `--insecure-plain-http-loopback` (test only, on `send` and `inbox`): requests for an `https` address whose host is a loopback address (`127.0.0.0/8`, `[::1]`, `localhost`) go as plain `http`, for a drop without TLS in tests. Any other host is refused, and a warning is printed. The descriptor still says `https`; nothing else changes.

### inspect

Without `--as`, tries `descriptor`, `unsigned-descriptor`, `descriptor-to-sign`, `envelope`, `header`, `manifest`, then `key`, and prints the match as the first line, for example `/ descriptor /`. Field names are comments before their integer keys (`/ v / 1: 1`), and registry values carry their name (`81 / mlkem1024-p384 /`), so the output is still diagnostic notation. Byte strings longer than 32 bytes are shortened to their first 16 bytes, `...` and their length, unless `--full`. For a descriptor the output ends with the owner fingerprint and whether the signatures verify. For a key file only public facts are printed: the fingerprint, kids and suites, never a seed, with or without `--full`.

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
