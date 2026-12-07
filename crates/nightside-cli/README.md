# nightside-cli

The `nightside` binary. It works on local files only: no network and no carriers. Every cryptographic step and all CBOR encoding and decoding happen in `nightside-core`; this crate adds file I/O, OS entropy (`getrandom`), argument parsing, the key file and the `inspect` printer.

## Commands

| Command | Does |
|---|---|
| `nightside init [--dir DIR]` | Generates owner keys (Ed25519 and ML-DSA-87) and one device key with a key pair for each launch suite (mlkem1024-p384 and xwing) under a random 8-byte kid. Writes them to a new key file `DIR/key.cbor` (mode 0600, directory 0700) and prints the owner fingerprint and the key file path. |
| `nightside descriptor --out FILE [--key KEYFILE] ...` | Builds a descriptor from the key file's public keys and the options, signs it, verifies the result and writes it. |
| `nightside seal --to DESCRIPTOR --out FILE ...` | Verifies the descriptor, then seals a message and files to every recipient with a key for the chosen suite. |
| `nightside open ENVELOPE --out-dir DIR [--key KEYFILE]` | Opens an envelope with every device key in the key file, prints the manifest and writes part n to `DIR/part-n`. |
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
| `--profile NAME` (repeatable) | `profiles`. `--profile-ttl SECONDS` and `--profile-archive` apply to the profile given just before. |
| `--suite NAME` (repeatable, optional) | `suites`, in order of preference. Default: mlkem1024-p384, then xwing. |
| `--form SHA256` (optional) | `form`, 64 hex digits. |

`owner` and `recipients` come from the key file. Each device publishes its public keys for the listed suites only.

### seal

The descriptor is decoded and its owner signatures verified before anything is sealed. With `--fingerprint FP` the descriptor's fingerprint must equal FP; without it, the fingerprint is printed on standard error with a note that it was not checked.

- Suite: `--suite`, else the first entry of the descriptor's `suites`.
- `--type` and `--profile`: required unless the descriptor offers exactly one. A type, profile or suite the descriptor does not list is refused.
- `--message FILE` becomes part 1, of kind `text`, and the manifest `body`. Each `--file PATH` becomes the next part, of kind `file`, with `name` set to the last component of PATH (standard input gives no name). No `media` is set. `size` and `sha256` are computed by the core.
- The descriptor's `limits` are not enforced.

### open

All parts are opened and verified in memory before any file is written, so a message that fails anywhere leaves no part file. Part files are named `part-<n>` by part number and created with mode 0600. The sender's `name` is shown in the printed manifest only; it is never used as a path. On failure the error is the core's one-line reason, for example `nightside: cannot open the envelope: open failed`.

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

Each operation reads exactly the randomness it needs from the operating system through `getrandom`: 32 bytes per core operation (owner key generation, each device key pair, signing, sealing) and 8 bytes for a new kid. A failed read is an error; there is no fallback.
