# Armor: text block and .nightside file

Source: Nightside Protocol design artifact, draft 2, December 2026 (`docs/design/nightside-protocol.html`).

The `.nightside` file is built in 0.1: it is exactly the bytes of a compact envelope ([spec/schema.md, Compact envelope](schema.md#compact-envelope), decision 33). The armor text block (A1 to A6 and [Decisions](#decisions)) is normative for wire version 1 and built in 0.2. The sections under [Design intent](#design-intent) (key addresses, receipts, sending without a website) are not specified: they may change. Key addresses and receipts are specified and built in 0.4, in [spec/discovery.md](discovery.md) and [spec/sealing.md, S17](sealing.md#receipt-phrase-receipt-token-and-receipt-id-s17).

## Scope

The armor text block carries one compact envelope as plain text, so a sender can paste it into a textarea, an email or a chat, and a person can see where it starts and ends. Armor is a wrapping of existing bytes, nothing more: decoding a block gives back exactly the bytes of the compact envelope that was encoded, so the envelope id (SHA-256 of the header bytes, [spec/sealing.md, S3](sealing.md#envelope-id-s3)) and every check of spec/sealing.md and [spec/carriers/http.md, H6](carriers/http.md#sending-post-addrmessages-h6) are unchanged. Armor changes no byte of the envelope, the header or the manifest, and adds no field to any object.

Where a block is pasted or uploaded is in [spec/carriers/http.md, H17 to H20](carriers/http.md#no-script-paths-h17).

## Notation

- MUST, MUST NOT, SHOULD, SHOULD NOT and MAY are used as in RFC 2119 and RFC 8174 when in capitals.
- `LF` is the byte 0x0A, `CR` is 0x0D. Whitespace means the bytes 0x20 (space), 0x09 (tab), 0x0D and 0x0A, and nothing else.
- `BEGIN` is the 33 ASCII characters `-----BEGIN NIGHTSIDE MESSAGE-----`. `END` is the 31 ASCII characters `-----END NIGHTSIDE MESSAGE-----`.
- Base64 is the encoding of RFC 4648, section 4: the standard alphabet `A` to `Z`, `a` to `z`, `0` to `9`, `+` and `/`, with `=` padding (section 3.2).
- `C` is a compact cap in bytes: the largest envelope the reader takes. For a drop it is the compact cap of [spec/carriers/http.md, H6](carriers/http.md#sending-post-addrmessages-h6) step 3.

## Block format (A1)

A block is, in this order (decisions 1 and 2):

1. The line `BEGIN`.
2. The base64 encoding of the compact envelope's bytes, in lines.
3. The line `END`.

There are no header lines (no `Version:`, `to:`, `suite:` or other `Name: value` lines), no blank line after `BEGIN`, and no checksum line (decision 4). The suite, the profile and the recipients' kids are already in the envelope's header, which the drop reads after decoding. Armor adds no integrity of its own: the envelope is authenticated by the AEAD tag on every chunk and by the envelope id that every part key depends on ([spec/sealing.md, S4 and S5](sealing.md#part-keys-s4)), so a block damaged in transit fails the strict decode of H6 step 4 or fails to open (S8), and a checksum would catch nothing those do not. This follows RFC 7468, which defines no checksum; RFC 9580, section 6.1, now says OpenPGP's CRC24 footer SHOULD NOT be generated, because it provides "no meaningful integrity protection".

## Encoding (A2)

An encoder MUST produce exactly these bytes, and no others, for an envelope `E` of `n` bytes (decisions 3 and 5):

- `BEGIN`, then `LF`.
- `S = base64(E)`, with padding, `4 * ceil(n / 3)` characters, written as lines of exactly 64 characters, except the last line, which has 1 to 64 characters. Each line is followed by `LF`. This is the strict form of RFC 7468, section 3 (64 characters per line, as RFC 7468, section 2, requires of generators).
- `END`, then `LF`.

Nothing before `BEGIN`, nothing after the final `LF`, no `CR`, no trailing spaces. The pad bits of the last base64 group are zero (RFC 4648, section 3.5). So every envelope has exactly one encoding, and its length is `n_armor = 34 + B + L + 32` bytes, where `B = 4 * ceil(n / 3)` and `L = ceil(B / 64)`.

An encoder refuses input that does not decode as an `envelope` under spec/schema.md, so it never armors anything but an envelope.

## Decoding (A3)

A decoder takes the text (bytes) and a compact cap `C`, and returns the envelope bytes or fails. It MUST behave exactly as follows (decisions 6 to 8).

**Size first.** If the input is longer than the armor cap `A(C)` (A4), it fails without reading further.

**Lines.** The input is split into lines at every `CR LF`, `CR` or `LF`, so a block works whatever line ending a textarea, a file or an email gives it (RFC 7468, section 2: lines may be divided with CRLF, CR or LF). A UTF-8 byte order mark (EF BB BF) at the very start of the input is ignored. Each line is compared with leading and trailing spaces and tabs removed.

**Boundaries.**

- The begin line is the first line equal to `BEGIN`. Any lines before it, with any bytes, are ignored (text before the block, as RFC 7468, section 2, allows). If there is none, decoding fails.
- The end line is the first line after the begin line equal to `END`. Any lines after it are ignored. If there is none, decoding fails.
- The labels are compared exactly, byte for byte: case, the five hyphens and the single spaces all count (RFC 7468, section 2: labels are case-sensitive). A line `-----BEGIN NIGHTSIDE MESSAGE-----` with an extra space inside, or `-----begin nightside message-----`, is not a begin line.
- If a line between the begin line and the end line, compared as above, starts with `-----`, decoding fails. That catches a second block pasted inside the first, and a missing end line followed by another block.

**Body.** The body is the lines strictly between the begin line and the end line, joined, with every whitespace byte removed (RFC 7468, section 2: parsers ignore whitespace; line lengths other than 64 are accepted). Decoding fails if the body:

- is empty;
- contains any byte that is not in the base64 alphabet or `=`, including the `-` and `_` of base64url, a `:` (a header line), and any byte at or above 0x80;
- has a length that is not a multiple of 4;
- has `=` anywhere but as the last one or two characters (so a separate checksum line such as OpenPGP's `=` followed by four characters fails, because it puts `=` inside the body);
- has a last group whose pad bits are not zero (RFC 4648, section 3.5: decoders MAY reject this; Nightside requires it, so a block has one body per envelope).

**Result.** The decoded bytes are the envelope. If they are longer than `C`, decoding fails as too large. The decoder does not decode the CBOR: the caller does, strictly, as spec/schema.md and H6 say. A decoder MUST NOT change, add or drop any byte of the result.

Every failure above is one result, "not a valid block", except the two size failures, which are "too large". A drop maps them to 400 `malformed` and 413 `too-large` ([spec/carriers/http.md, H18](carriers/http.md#paste-and-file-post-addrpaste-and-post-addrfile-h18)).

## Size (A4)

For a compact cap `C` (decision 8):

```
B(C) = 4 * ceil(C / 3)          ; base64 characters of the largest envelope
L(C) = ceil(B(C) / 64)          ; its lines
A(C) = B(C) + 2 * L(C) + 1,024  ; armor cap, bytes
```

`A(C)` fits the largest envelope armored with `CR LF` line endings (the form a browser sends from a textarea, which normalizes every line break to CR LF, HTML standard, section 4.10.22.6), with its two boundary lines, and leaves at least 956 bytes for whitespace and text around the block. Text that rewraps the body into lines much shorter than 64 characters, or that adds more than that around the block, can go over `A(C)` for an envelope near `C`; the sender then pastes the block as the CLI printed it.

With the schema example's `limits.compact` of 262,144: `B` = 349,528, `L` = 5,462, `A` = 361,476 bytes.

## File form (A5)

A `.nightside` file holds either form of one envelope: the binary compact envelope (schema decision 33), or one armor block. A reader tells them apart by the first byte (decision 9):

- If the first byte is 0x80 to 0x9B (a CBOR array head, as the first byte of every compact envelope is), the file is binary: its bytes are the envelope.
- Otherwise the file is read as armor text under A3, text before `BEGIN` included.

A UTF-8 text never starts with a byte from 0x80 to 0xBF, so no armored file is taken for binary, and a binary envelope never starts with whitespace, `-` or a byte order mark. Any tool that reads a `.nightside` file (a drop's `POST {addr}/file`, `nightside open`, `nightside inspect`) SHOULD accept both forms this way.

## Example (A6)

The 1,332 bytes of `test-vectors/v1/sealed/xwing-one-recipient.cbor` (the envelope of the H6 example; it starts `83 a5 01 01 02 19 64 7a`: an array of three, then the header map with `v` 1 and suite 25722) encode to 1,776 base64 characters in 28 lines, the last of 48 characters, ending `vINw` with no padding because 1,332 is a multiple of 3. The block is 1,870 bytes (34 + 1,776 + 28 + 32), SHA-256 `181b8d730f3dd1c9d9965231b95d96e7c7079f4d4c1d0c76ee94a77fb2d8c642`, each line below followed by one `LF`:

```
-----BEGIN NIGHTSIDE MESSAGE-----
g6UBAQIZZHoEAQWBowFCazECWQRg8A3i6lQH6Q4kyoSvtmTJY2mrzi8l/XHHhlY4
M5AF/p07y/61UxoYFafjS5RvNEYCxhRCbYUvgj9JiTPy0bgFPC5T08JcJxeUdzNl
F+IJEOp8xOxkzXeLAVbJr6K/7wnii/da9nhak+bfdcQSoA0X3hsXKOt9AwGIe5Zp
sjIadJwo0V4GDLdU6oVnDYSAM9v2a42sH1dxXpD7BzdXQCxrfOBJ/KtpBJYarvSh
VUUUc3L+DzQrIQWO98BMZEQa+kuaTdq7/IxaZGYucMAH3Tl0bwPqpVG0B9CpVIOM
5vDPlZ0Mjg7q3osjR1KMooS86RxXmxpvoqXn1tiOJxzQkIV9SBk+WlqYNe/GyGaS
aZsS30jLAOtaPSw5wlZ9lWl9xIzPmKpui9Vkt25SJhw3obTjSQ+ddFPe3TfPlPoH
ntfCEFiMkSXxl7eTEmRyG9GtTafKwkrWJ32oLSB6AxSK6A3Od1YH5wqUkIN2YqIq
Y2fk0Y6dttfwl8n8HcXytDxNfNu5v1H8r3Ukm3Ze+FSoWa+JDvk8+PnLC8p2acmk
B6RJOd2gz/6dmILVTp2l/uoGNVbO7TqjFmHX+T7Ce8qMfxT7eZVEDFKXuSOl9YKB
WqdMMZ5apH6+bDZIyty7RybQmwiLJ9mwjpMBw7I/M1RvfunNlRS1DKO9uOHkBXFI
SxLQME6ugpTMbUMmn9sYfavO2T1RUuvPlsc1gxTLdo8DGuQhuSRdpWpPHOmzWyNZ
KAjxpbAC4IUonBaiH43a7KbjNiYdCzGDkGYDFxvGZCfTNzjHORLRQfkMrF70WIp5
roOFLT3222wVfvSuZRgN/GHeFTiQS/cAlSQ3TCdCBzz7k9e6dx9jwUgpm6M4tkJ2
Qb5z1HYWH/LHZulP01LvCxDEUUNZCauripHj6QRKzKCTDe778VvcENpGDqANIEx6
Cs7+5OlNGtbTdAyG19dT5qvxc4PlK8SbWf/X7kVcEMT0knL4PLbgwr2zCPqP6u1S
y6vtVPHXOWjy1A10VrPBagiTNLQ2i251RT7LFHuLhE5u7+iyGnS1bfYRgFQ29eGg
ei8Nky+6FASh5HvJFSJXCKNgk6htff52xD8cssHkOZozDDPpSrjN5/EjK/i/IEAh
BUDn+c8BvxRcRJXSDz9SFYmZn0sQf2ITDb0T8KPg1rLGfLMlllmA636YnH1jsHq2
0Zc/uTh1t+34yWWUkPrQtJJM26J/KO7lwWRn47g9t4oGy1xnIwOqRT54OCAapLl9
+KYHhKTASycfdlt974bxQQoVjmmp6PgMXOTMfnGao0ZHAWoaMhRUgf0qxjHLWDqt
thb9kw4YAs3meXT+DXfu2aS0SKp5ap0A3aBzftwe+kI7DeuZBRJTgoYFfplzuOg+
BxWYtPvswc5AEP0cHMTCDkjkERrOJcNcRbXirW9eDT9eROsSbfl3ucN+IZz/5d1V
xTCoW1R68e41QOyM6Ko1PPhJKN33SeyeJOcC6o7h1l2XqZOPaANYMIkzwfHEfSe1
Cg1yP5vseMez5hNOeZGc8IKpLTsQDiVXQvnz4s1uvSArvVftAoY90waBGCCBWFKm
aW+wkuAxJQuhnrdtk7E9n65ov0TXGnFQilcMfwN84KiyjxuoJ9dPtoFA+WaUe2ED
DnllY9ANLeZUBmW6CuUc4y6w+GQ/ZuSbyMH3ubFrSCfCgVgwG05ZQyiEbwecIlQR
X2Vt16G3fNUNuiW8b77Lc5zlZy3HjZV8jjMxeIFqgdDTvINw
-----END NIGHTSIDE MESSAGE-----
```

Decoding this block, or the same block pasted with `CR LF` line endings, indented, rewrapped or with a note above it, gives back the 1,332 bytes, whose envelope id is `h'2c60b69aac845481d16d59bf3a8ab8562a18f864d190dc1e52627374f06ebba5'` as in H6.

### Test vectors

Test vectors for armor go under `test-vectors/v1/armor/`, with an `index.json` in the style of the other sets: for each vector a name, the input file, the compact cap `C` to decode with, and either the envelope it must decode to (a file under `test-vectors/v1/sealed/` or `test-vectors/v1/http/envelopes/`) or the failure it must give (`invalid` or `too-large`) and the rule it breaks. They are in the repository, at `test-vectors/v1/armor/index.json`. They MUST cover at least:

Encoder, byte for byte:

- The block above, from `sealed/xwing-one-recipient.cbor`.
- Envelopes whose length gives 0, 1 and 2 padding characters, and one whose last line is exactly 64 characters (base64 length a multiple of 64).

Decoder, valid (each decodes to the same envelope as its canonical block):

- The canonical block.
- `CR LF` line endings; `CR` only line endings; no line ending after `END`.
- Leading and trailing spaces and tabs on every line, boundary lines included.
- Blank lines before `BEGIN`, inside the body and after `END`.
- Text before `BEGIN` and after `END`, including non-ASCII UTF-8 text and another tool's `-----BEGIN ...-----` block after `END`.
- A UTF-8 byte order mark before `BEGIN`.
- The body rewrapped at 76 characters; the whole body on one line; spaces inside a body line.
- An armored block exactly `A(C)` bytes long with an envelope of exactly `C` bytes.

Decoder, invalid:

- No `BEGIN`; no `END`; an empty body.
- `BEGIN` in lower case; with four hyphens; with two spaces; another label (`-----BEGIN NIGHTSIDE FILE-----`, `-----BEGIN PGP MESSAGE-----`).
- `BEGIN` followed by `-----END PGP MESSAGE-----` and no `END`.
- A second `BEGIN` before `END`.
- A header line (`Version: 1`) after `BEGIN`; an OpenPGP style checksum line (`=` and four characters) before `END`.
- A base64url character (`-` or `_`); a `.`; a byte at or above 0x80 in the body.
- A body length that is not a multiple of 4; missing padding; `=` in the middle; three `=`.
- Non-zero pad bits in the last group.
- Input longer than `A(C)`.
- A valid block whose envelope is `C + 1` bytes (too large).

File form (A5): a binary envelope; the canonical block as a file; a block with text before `BEGIN` as a file; a file that starts with a byte order mark; an empty file (invalid); a binary file that is not an envelope (it starts with no CBOR array head, so it is read as armor and is invalid).

## Decisions

The owner answers by number. Taken as defaults for 0.2 under the owner's standing instruction; each can be overturned by number.

| # | Decision | Draft proposes | Alternatives | Why |
|---|---|---|---|---|
| 1 | Labels | `-----BEGIN NIGHTSIDE MESSAGE-----` and `-----END NIGHTSIDE MESSAGE-----` | `NIGHTSIDE ENVELOPE`; a versioned label such as `NIGHTSIDE MESSAGE V1` | The label the design sketch uses and a sender reads; the version is in the header, so the label needs none |
| 2 | Header lines | None | The sketch's `to:`, `suite:`, `pow:`; OpenPGP style `Name: value` armor headers | Suite and recipients are in the envelope header, which the drop reads anyway; proof of work does not exist (H12); an unauthenticated text line could contradict the authenticated header; RFC 7468 has none |
| 3 | Body encoding | Base64, RFC 4648 section 4, standard alphabet with padding, 64 characters per line, as RFC 7468 (PEM) | base64url; base32 (case-insensitive, 60% larger than the bytes instead of 33%); 76 characters as OpenPGP (RFC 9580, section 6) | The encoding PEM and OpenPGP use and every platform has; the smallest common text form |
| 4 | Checksum | None | OpenPGP's CRC24 line | The envelope is authenticated; RFC 7468 has none; RFC 9580, section 6.1, says CRC24 SHOULD NOT be generated and gives "no meaningful integrity protection" |
| 5 | Canonical encoding | One output per envelope: `LF` line endings, 64-character lines, `LF` after `END`, zero pad bits | `CR LF`; no final line ending | Byte-exact encoder vectors; decoders accept every line ending anyway |
| 6 | Parser tolerance | Any line ending, a leading byte order mark, spaces and tabs around lines, whitespace anywhere in the body, any line width, any text before `BEGIN` and after `END` | RFC 7468 strict parsing only | What a textarea, an email client or a text editor does to pasted text |
| 7 | Parser strictness | Reject every non-whitespace byte outside the base64 alphabet, bad padding, non-zero pad bits, a header line, a second block inside the first | Ignore non-base64 characters as RFC 7468, section 2, suggests for lax parsers | One body per envelope; a silently skipped character would turn corruption into a different, still undecodable, envelope and hide where it went wrong |
| 8 | Size | `A(C) = 4 * ceil(C / 3) + 2 * ceil(that / 64) + 1,024` bytes of input, checked before parsing; decoded bytes at most `C` | A fixed cap; no cap on the text, only on the result | Bounds the work before parsing, follows the drop's own compact cap, and fits a block pasted with `CR LF` |
| 9 | Binary or armored file | By the first byte: 0x80 to 0x9B is binary, anything else is armor | By file extension; try a CBOR decode first | Deterministic, needs no name (a drop must not use the file name, H18), and no valid text starts with those bytes |

## Sources

| What | Document | Section | Link |
|---|---|---|---|
| Textual encoding of binary structures: 64-character lines for generators, CRLF, CR or LF, whitespace and text before the boundary, case-sensitive labels, no headers, no checksum, strict and lax grammars | RFC 7468 | 2, 3 | [rfc7468](https://www.rfc-editor.org/rfc/rfc7468.html) |
| Base64 alphabet, padding, no line feeds unless the referring specification says so, rejecting characters outside the alphabet, canonical encoding and pad bits | RFC 4648 | 3.1, 3.2, 3.3, 3.5, 4 | [rfc4648](https://www.rfc-editor.org/rfc/rfc4648.html) |
| OpenPGP armor: 76-character lines, armor headers, CRC24 optional, SHOULD NOT be generated, MUST NOT cause rejection | RFC 9580 | 6, 6.1, 6.2 | [rfc9580](https://www.rfc-editor.org/rfc/rfc9580.html) |
| Form submission normalizes every line break to CR LF | HTML Living Standard | 4.10.22.6, Converting an entry list to a list of name-value pairs | [html.spec.whatwg.org](https://html.spec.whatwg.org/multipage/form-control-infrastructure.html) |

Fetched and checked in December 2026: RFC 7468 sections 2 and 3, RFC 4648 sections 3 and 4, RFC 9580 sections 6 to 6.2, and HTML section 4.10.22.6.

## Design intent

Not specified. What follows is the design artifact's sketch, kept for the later steps it describes, and may change. Where it differs from A1 to A6 or from [spec/carriers/onion.md](carriers/onion.md), those win.

### Without JavaScript: seal locally

Most Tor users won't run an onion service. They use Tor to reach sites run by someone else: a newsroom's drop, a shared community drop, a public archive. Those drops may serve a script that seals in the browser. For people with scripts off, the work moves to a small program on their own machine.

> Diagram: Sealing decision. If scripts are on, the browser seals and any drop site works. If not, and the sender can run the CLI, the CLI seals offline and the sender pastes, uploads or sends over Tor. If not, only an onion service on the owner's own machine may seal for them. Any other site refuses plaintext and shows the CLI steps.

*A shared or third-party drop never receives plaintext. Only an onion service on the owner's own machine may seal for a sender.*

#### What the sender does

In 0.2 (informative; the drop's no-script page shows these steps, [spec/carriers/http.md, H20](carriers/http.md#the-no-script-page-get-addrpaste-h20)):

```
# 1. Get the CLI and check it against the release (once)

# 2. Download the signed descriptor from the drop's page, then seal.
#    The CLI verifies both owner signatures and the fingerprint first.
nightside seal --to nightside-descriptor.cbor --fingerprint <52 characters> \
    --message note.txt --file report.pdf --armor --out message.txt

# 3a. Paste message.txt into the page's textarea, or upload it with the file input.
# 3b. Or send it through a Tor the sender already runs (spec/carriers/onion.md):
nightside send --to http://exampleabcxyz.onion/v1 --fingerprint <52 characters> \
    --tor-proxy socks5h://127.0.0.1:9050 --message note.txt --file report.pdf
```

Later (key addresses and receipts, 0.4), the sketch is the one below. Key addresses and name addresses are specified in [spec/discovery.md, D1 to D3](discovery.md#addresses-a-person-shares-d1), and the receipt is ten words ([spec/sealing.md, S17](sealing.md#receipt-phrase-receipt-token-and-receipt-id-s17)), not the six of this sketch:

```
nightside send ns1:4fqk…@exam…xyz.onion --file report.pdf --message note.txt --armor
nightside send ns1:4fqk…@exam…xyz.onion --file report.pdf --via tor
receipt: anchor-velvet-orbit-mango-tidal-crane
```

#### What the drop checks

That the block is well formed, addressed to a key it serves, and under the size limit: in 0.2, exactly the checks of `POST {addr}/messages` after de-armoring ([spec/carriers/http.md, H18](carriers/http.md#paste-and-file-post-addrpaste-and-post-addrfile-h18)). It cannot check more, because it cannot read it. There is no proof of work check until a gate specification exists ([spec/carriers/http.md, H12](carriers/http.md#sender-gate-in-01-h12), decision 19).

#### Getting the descriptor

The recipient keys are too long for a link (an ML-KEM-1024 with P-384 key is 1,665 bytes), so the CLI fetches the descriptor over Tor or reads a descriptor file the page offers as a plain download. Either way it verifies both owner signatures and checks the owner fingerprint against the one the sender has, later the one in the key address ([spec/schema.md, Owner key, signature and fingerprint](schema.md#owner-key-signature-and-fingerprint)).

#### Leaving no trace

One static binary that runs from a USB stick or Tails, works in memory, writes nothing but its output, and keeps no history. The receipt (0.4) is printed once, to write down.

### Who runs the onion

| Setup | Scripts on | Scripts off |
|---|---|---|
| **Shared or third-party drop** | Browser seals | CLI seals, paste or upload. No service-sealed form, ever. |
| **Newsroom drop on rented servers** | Browser seals | CLI seals, paste or upload. Same rule: the server is not the owner's machine. |
| **Owner's own machine as an onion service** | Browser seals | Plain form, sealed by the owner's service on arrival (not scheduled, [spec/carriers/http.md, Deferred](carriers/http.md#deferred)), or CLI as above |
| **No website at all** | Not needed | CLI sends to the drop that the key address or DNS record leads to |

### Deploying on hidden networks

- One Docker image or binary with the drop. Tor runs next to it, as its own process or container, and is never compiled into the drop ([spec/carriers/onion.md](carriers/onion.md)). The machine never needs a public IP.
- Runs on a VPS, a home server, a Raspberry Pi or Tails with persistence.
- Built in 0.6: a descriptor that lists several onion drops lets each hold a copy, so a seized server loses no messages ([spec/archive.md](archive.md#several-drops-one-inbox-06)).
