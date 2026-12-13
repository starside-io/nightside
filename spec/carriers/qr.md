# QR carrier

QR carrier for wire version 1. Sections Q1 to Q9 below are normative for wire version 1 and built in 0.5. Normative together with [spec/schema.md](../schema.md) and [spec/sealing.md](../sealing.md).

## Scope

A sealed message, or a signed descriptor, as one QR code or a short sequence of QR codes, for handing something across a table, from a screen to a camera, or on paper, with no network. This document defines the text each code holds (a frame), how a payload is split into numbered frames and put back together in any order, the size limit, what a reader does with a damaged or incomplete set, and how a code that holds an address (spec/discovery.md, D1) is told apart from a frame. It adds no field to any object and changes no byte of the envelope or the descriptor.

QR is for short messages and descriptors. A message larger than the limit of Q6 travels by another carrier: a file, a folder or a drop.

Out of scope: the QR symbol itself (its versions, masks and Reed-Solomon codes), which ISO/IEC 18004 defines and every QR library implements, and how a device turns a camera image into text.

## Notation

- MUST, MUST NOT, SHOULD, SHOULD NOT and MAY are used as in RFC 2119 and RFC 8174 when in capitals.
- ABNF is RFC 5234, with its core rule `DIGIT`.
- Base32 here is RFC 4648, section 6, with the standard alphabet in upper case (`A` to `Z`, `2` to `7`) and no padding. A frame's base32 has zero pad bits in its last character, so each byte string has one encoding.
- A payload is the byte string a set of frames carries: a compact envelope ([spec/schema.md, Compact envelope](../schema.md#compact-envelope)) or a signed descriptor ([spec/schema.md, Descriptor](../schema.md#descriptor)).
- A writer makes frames and shows or prints the codes. A reader scans codes, gets their text, and rebuilds the payload. On a QR carrier the reader of a message is the owner's client, and the reader of a descriptor is a sender's client.

## The invariant (Q1)

Whatever the medium, the bytes the owner opens are byte for byte the compact envelope. For QR: the payload a reader rebuilds from a complete set of frames is exactly the envelope's bytes (or the descriptor's), with nothing added, changed or dropped. The tag of Q3 makes a reader check this before it uses the payload. The frames add no integrity of their own beyond that check: the envelope is authenticated by the AEAD tag on every chunk and by the envelope id every part key depends on ([spec/sealing.md, S4 and S5](../sealing.md#part-keys-s4)), and the descriptor by both owner signatures.

## Frame (Q2)

Each QR code holds the text of one frame (decision 1):

```abnf
frame  = "NS1" kind "/" index "/" count "/" tag "/" data
kind   = "M" / "D"                 ; M: a message, D: a descriptor
index  = num                       ; 1 to count
count  = num                       ; 1 to 99
num    = %x31-39 [DIGIT]           ; 1 to 99, no leading zero
tag    = 16b32                     ; Q3
data   = 1*b32                     ; this frame's slice of the payload, base32
b32    = %x41-5A / %x32-37         ; A to Z, 2 to 7
```

- Every character of a frame is in the QR alphanumeric character set (`0` to `9`, `A` to `Z`, space, `$`, `%`, `*`, `+`, `-`, `.`, `/`, `:`), so a writer MUST encode the whole frame as one alphanumeric segment (ISO/IEC 18004, section 7.4.4), which stores 11 bits for every two characters. Base32 in alphanumeric mode costs 10% more symbol space than the same bytes in byte mode, and in exchange the text survives every scanner and every copy and paste: it has no lowercase, no space, and nothing a scanner app or a text field would change (decision 2).
- A reader folds lowercase ASCII letters to uppercase in the whole text before parsing, and removes spaces, tabs, `CR` and `LF` at its start and end. It does not remove anything inside it.
- One frame has 28 characters of framing at most (`NS1M/99/99/` and the tag and its `/`). A writer puts at most 4,296 characters in a frame, the capacity of the largest QR symbol (version 40) at error correction level L in alphanumeric mode (ISO/IEC 18004, table 7), so at most 4,268 characters of data, which is 2,667 bytes of payload.

## Splitting and the tag (Q3)

A writer turns a payload `P` of `n` bytes into frames as follows, so the frames for a payload are byte for byte the same in every implementation (decision 3):

1. `F` is the most payload bytes per frame. It is 1,000 by default; a writer MAY choose any value from 16 to 2,667. An `F` of 2,667 fits one version 40 symbol only at error correction level L. A writer that uses another level MUST lower `F` to what one version 40 symbol holds at that level, or lower the level: at level M a version 40 symbol holds 3,391 alphanumeric characters (ISO/IEC 18004, table 7), so `F` is at most 2,101.
2. `count = ceil(n / F)`. If `count` is over 99, or `n` is over 32,768, the payload is too large for QR (Q6) and the writer refuses.
3. `L = ceil(n / count)`. Frame `i`, for `i` from 1 to `count`, holds the bytes of `P` from offset `(i - 1) * L` up to, not including, `min(i * L, n)`. Every slice is non-empty.
4. `tag` is the first 10 bytes of SHA-256 of `P`, as 16 characters of base32.
5. Each frame is `"NS1" kind "/" i "/" count "/" tag "/" base32(slice i)`.

The tag groups frames: two payloads that differ have different tags, so a reader that scans codes from two messages, or from a message and a descriptor, keeps them apart. It is also the check that the payload was rebuilt right. It is not a security check: anyone who changes the payload can recompute the tag. What makes a message or a descriptor trustworthy is Q5.

A reader MUST take frames of any slice length, as long as every slice is non-empty, so a writer that splits differently is still read; the byte-exact rule above is what a writer MUST follow.

## Reading (Q4)

A reader keeps, in memory only, one set per (kind, count, tag) it has seen. It MUST NOT write frames, partial sets or camera images to disk or to any storage that outlives the scan. For each scanned text:

1. **Not a frame.** If the text, folded as Q2 says, does not start with `NS1M/` or `NS1D/`, it is not a frame. A reader that also takes addresses passes the original text to [spec/discovery.md, D1](../discovery.md#addresses-a-person-shares-d1): a QR code that holds a key address, a name address or a drop URL holds that address as plain text, with no frame (decision 4). Anything else is "not a Nightside code".
2. **Grammar.** A text that starts with `NS1M/` or `NS1D/` and does not match `frame`, or whose `index` is greater than its `count`, or whose data is not valid base32 (a length whose remainder modulo 8 is 1, 3 or 6, or non-zero pad bits), is a damaged frame: the reader says so and keeps scanning. It is never read as an address.
3. **Duplicates.** A frame whose set already has that index with the same data is ignored. One with different data is kept aside: the first one stays in the set.
4. **Progress.** The reader SHOULD show, for each set, how many of `count` frames it has and which indices are missing, so the person knows which codes to scan again.
5. **Complete.** When a set has every index from 1 to `count`, the reader joins the slices in index order, and checks that the first 10 bytes of SHA-256 of the result equal the tag. If they do not, the reader drops the whole set, including any frame kept aside, says the set was damaged, and starts it over. If they do, the result is the payload, and the reader goes to Q5. A set over 32,768 bytes is dropped as too large as soon as its slices pass that size.

Frames may be scanned in any order, more than once, and mixed with frames of other sets. A reader that has rebuilt a payload drops its set; a frame of it scanned later starts a new set, which the reader MAY recognize and ignore by its tag.

QR symbols carry their own Reed-Solomon error correction, so a smudged or partly hidden code usually fails to scan rather than giving wrong text. A writer uses error correction level M by default, and SHOULD use Q for print that may be folded or worn (decision 5). A reader takes any level.

## What the payload is used for (Q5)

**A message** (`kind` `M`). The owner's client:

1. Decodes the payload strictly as an `envelope` (spec/schema.md), and computes the envelope id from the exact header bytes.
2. If it already holds a message with that id, it says so and does not open it again ([spec/sealing.md, S9](../sealing.md#what-this-does-not-give-s9), "Replay").
3. Opens it as [spec/sealing.md, S8](../sealing.md#opening-a-message-s8) says.

A payload that is a descriptor in a `M` set, or a message in a `D` set, fails the strict decode and is refused.

**A descriptor** (`kind` `D`). A sender's client decodes it strictly and verifies both owner signatures before it uses any key or limit in it, as [spec/carriers/http.md, H5](http.md#descriptor-get-well-knownnightside-h5) requires of every client. A code on a poster, a screen or a card can be swapped by whoever can reach it, so the client MUST check the owner fingerprint against one the sender has from somewhere else when it has one, MUST refuse to seal on a mismatch, and SHOULD show the fingerprint and say it is unpinned when it has none. An owner who prints a descriptor code SHOULD print its 52-character fingerprint next to it, or a key address code, which carries its own pin (spec/discovery.md, D2).

## Size (Q6)

- **Limit** (decision 6). A payload is at most 32,768 bytes and at most 99 frames. A writer refuses anything larger, and a reader drops a set that grows past it (Q4).
- **In practice.** With the default `F` of 1,000 bytes, the smallest messages take two codes: a short text message to one recipient is 1,332 bytes with `xwing` and 1,876 bytes with `mlkem1024-p384` (the H6 example and its `mlkem1024-p384` twin, [spec/carriers/http.md, H8](http.md#inbox-get-addrinbox-h8)), most of it the encapsulated key. A signed descriptor with one recipient is about 8,600 bytes (the 8,637 bytes of `test-vectors/v1/signed/minimal.cbor`), so nine codes, most of it the ML-DSA-87 owner key and signature. A writer that raises `F` to 2,667 puts the smallest messages in one code and a descriptor in four, at the cost of codes a phone camera reads less easily. Each extra recipient adds an encapsulated key of 1,120 (`xwing`) or 1,665 (`mlkem1024-p384`) bytes, so a message to several devices grows by a code or more per device.
- **Larger messages** use another carrier: a file, a folder or a drop.

## In a descriptor (Q7)

The QR carrier has no carrier kind and is never listed in a descriptor's `carriers` ([spec/schema.md, decision 42](../schema.md#open-decisions)). A code has no address: a sender who holds a verified descriptor can seal a message and show its codes to the owner, whatever the descriptor lists, and the owner opens it with the same keys.

## Receipts and replies (Q8)

- **Receipts.** Not available on this carrier: a receipt is filed and checked by a drop ([spec/carriers/http.md, H32](http.md#receipts-get-addrreceiptstoken-h32)), and a QR code reaches no drop. A writer SHOULD NOT set a receipt on a message sealed for QR unless the person asks: the reply key it implies ([spec/sealing.md, S18](../sealing.md#reply-key-s18)) adds about 1,200 bytes with `xwing` and 1,700 with `mlkem1024-p384` to the sealed manifest, one or two more codes, for a receipt nobody can check. This is the one place where a sender's client departs from the receipt default of [spec/carriers/http.md, H35](http.md#receipts-and-replies-in-clients-h35) (decision 7). The reference CLI seals first and shows codes second (`nightside seal`, then `nightside qr`), so it cannot leave the receipt out for QR on its own: when `nightside qr` is given a message that carries a receipt, it prints one note on standard error, that the receipt cannot be checked over QR codes and that sealing with `--no-receipt` gives fewer codes, and still draws the codes.
- **Replies.** Not available on this carrier.

## Threat notes (Q9)

A QR code carries the same sealed envelope as every other carrier, so what [spec/sealing.md, S9](../sealing.md#what-this-does-not-give-s9) says the carrier sees (suite, profile, kids, number of recipients, padded part sizes, the manifest's length, the receipt id) is readable by anyone who scans it. On top of that the medium reveals:

- **Who was there.** The medium is physical: a code shown on a screen or handed on paper ties the sender and the reader to a place and a time, and a camera that films the exchange records it, codes included.
- **Copies in photo libraries.** A code shown from a screenshot, or a photo taken of a code, stays in the device's photo library and often in its cloud backup. A writer SHOULD show codes on screen without saving them as images, and a reader SHOULD scan from the camera without saving a photo.
- **Generic scanner apps.** A phone's built-in camera or a scanner app may send what it scans to a search or translation service. A frame is ciphertext and does not look like a link, but the service still learns that a code was scanned, and when. A reader SHOULD be the Nightside client's own scanner.
- **Swapped codes.** A printed descriptor code can be covered by another sticker. Q5's fingerprint check is the defense.
- **Size.** The number of codes and their density show the payload's size to anyone who sees them.

What a QR code does not reveal: the content, any part's name or type, or the sender's name unless typed into the sealed manifest.

## Packages (informative)

- Rust: a `qr` feature of `nightside-carriers`, with no I/O and no dependency: the frame codec of Q2 and Q3 (frames from a payload, a set builder that takes frame texts and returns progress, a damaged frame, or the payload), and the project's own QR encoder. SHA-256 for the tag is passed in by the caller, so the feature links no hash; the CLI passes nightside-core's. The CLI prints codes to a terminal or an SVG file with that encoder, alphanumeric mode only, with no dependency (decision 8), or with `--text` the frame texts, one per line. The CLI reads frames as lines of text (from a scanner that types, or pasted from a phone), so it needs no camera code.
- npm: `@starside-io/nightside-carrier-qr`, ESM only, `"sideEffects": false`, no runtime dependency: the same frame codec, and the project's own QR encoder, alphanumeric mode only, that returns the module matrix and an SVG string (decision 8). SHA-256 comes from the platform's Web Crypto (`crypto.subtle`), used for the frame tag only, which is a checksum and not a security check (Q3). It does not read images: a page uses the platform's barcode reader where there is one (the `BarcodeDetector` interface in some browsers) or an application supplies the scanned text.

## Test vectors

Test vectors for the QR carrier are under `test-vectors/v1/qr/`, with an `index.json` in the style of the other sets: for each vector a name, the payload file, `F`, and the exact frame texts; or a list of frame texts in scan order and the result it must give (the payload file, or a named failure and the rule it breaks). They MUST cover at least:

Writer, byte for byte:

- `sealed/xwing-one-recipient.cbor` (1,332 bytes) with `F` 1,000 (two frames) and with `F` 2,667 (one frame).
- `signed/minimal.cbor` with `F` 1,000 (nine frames).
- Payloads whose length gives each base32 remainder (0, 2, 4, 5 and 7 characters in the last group).
- A payload of exactly 32,768 bytes at `F` 2,667, and one of 32,769 bytes (refused); a payload that needs 100 frames at a small `F` (refused).

Reader, valid:

- The frames of each writer vector in order, in reverse, shuffled, and interleaved with the frames of another set; for a writer vector of more than one frame, also with repeats.
- Frames in lowercase; with leading and trailing whitespace.
- A set whose slices have unequal lengths that the writer rule would not produce.
- A plain key address text (spec/discovery.md, D2), passed through as an address.

Reader, invalid:

- `NS1X/1/1/...` (unknown kind); `NS1M/0/1/...`; `NS1M/2/1/...`; `NS1M/01/2/...`; `NS1M/1/100/...`; a tag of 15 characters; an empty data field; a `1`, `8`, `9` or `=` in data; a data length with remainder 1, 3 or 6; non-zero pad bits.
- A set with one frame's data changed (tag check fails, set dropped).
- Two frames with the same index and different data, where the second is the right one (set dropped, then completed on a rescan).
- A complete `M` set whose payload is a descriptor, and a `D` set whose payload is an envelope.

## Decisions

The owner answers by number. Taken as defaults for 0.5 under the owner's standing instruction; each can be overturned by number. Decision 9 was taken the same way for 0.8, as a default under the owner's standing instruction, not confirmed by the owner.

| # | Decision | Draft proposes | Alternatives | Why |
|---|---|---|---|---|
| 1 | Frame shape | `NS1{M,D}/index/count/tag/data`, plain numbered frames, every code the same shape, a single code included | A separate form for one code; a binary frame header; fountain codes | One parser; a person can read "3 of 9" off the text; fountain and erasure codes are not planned |
| 2 | Payload text | Uppercase base32 in one alphanumeric segment | Raw bytes in byte mode (10% denser); base45 (RFC 9285, 3% over raw) in alphanumeric mode; base64 in byte mode | Scanner apps and text fields mangle raw bytes; base45 has spaces, `/` and `:` that apps trim or split on, and would be a second codec; base32 is already the project's text form for ids and fingerprints |
| 3 | Splitting | `F` 1,000 bytes by default, 16 to 2,667; equal slices of `ceil(n / count)`; tag the first 10 bytes of SHA-256 of the payload | Fixed `F`; slices by QR version; the envelope id as tag | Byte-exact frames for vectors; the reader takes any split anyway; SHA-256 of the whole payload checks the chunks too, which the envelope id does not, and works the same for a descriptor |
| 4 | Addresses in a QR code | The plain address text of D1, no frame | A third frame kind for addresses | An address is short text any scanner reads; D1 already tells its forms apart |
| 5 | Error correction | Level M by default, Q for print; readers take any | Always L for capacity; always H | M is the common default and survives ordinary wear; Q for paper |
| 6 | Size limit | 32,768 bytes and 99 frames | No limit; one code only | Covers a descriptor with several recipients and short messages; a set past it is not something people will scan, and larger messages have other carriers |
| 7 | Receipts on QR | Not set unless the person asks | The H35 default (on for `tip` and `contact`) | No drop can be asked, and the reply key alone adds one or two codes |
| 8 | QR rendering | The project's own QR encoder, alphanumeric mode only, in Rust and in JavaScript, with no dependency | A QR library in each language | Frames use one mode only, so the encoder stays small, and the no-dependency rule holds |
| 9 | Repeats in the reader vectors | Repeats only for a writer vector of more than one frame | Repeats for every writer vector | A one-frame set completes on its first scan, so a repeat comes after completion and starts a new set that a reader MAY ignore by its tag (Q4): no vector can pin either result |

## Sources

| What | Document | Section | Link |
|---|---|---|---|
| QR code symbology: alphanumeric mode, character set, capacities, error correction levels | ISO/IEC 18004:2015 | 7.3.4, 7.4.4, 7.5, table 7 | [iso.org](https://www.iso.org/standard/62021.html) |
| Base32 | RFC 4648 | 6 | [rfc4648](https://www.rfc-editor.org/rfc/rfc4648.html) |
| Base45 (the alternative) | RFC 9285 | 4 | [rfc9285](https://www.rfc-editor.org/rfc/rfc9285.html) |
| ABNF | RFC 5234 | whole | [rfc5234](https://www.rfc-editor.org/rfc/rfc5234.html) |
| `BarcodeDetector` | WICG Shape Detection API | 2.3 | [wicg.github.io](https://wicg.github.io/shape-detection-api/) |

Fetched on 14 December 2026 and read through a summary of each page, not word for word:

- ISO/IEC 18004:2015: ISO's committee page ([committee.iso.org](https://committee.iso.org/standard/62021.html)) gives it as withdrawn on 15 August 2024, replaced by ISO/IEC 18004:2024 (the iso.org page above refused the request). Neither edition is freely available, so its section and table numbers were not checked, against either edition. The capacities this document uses (version 40 in alphanumeric mode: 4,296 characters at level L, 3,391 at level M) match the commonly published table ([thonky.com](https://www.thonky.com/qr-code-tutorial/character-capacities)), not the standard itself.
- RFC 4648: section 6, "Base 32 Encoding", upper case alphabet with padding; section 3.2 lets a referring specification leave padding out, as this one does.
- RFC 9285: section 4, "The Base45 Encoding"; its alphabet (4.2, "The Alphabet Used in Base45") is the 45 characters of QR alphanumeric mode, space, `/` and `:` among them.
- RFC 5234: the core rule `DIGIT` is in appendix B.1, "Core Rules".
- WICG Shape Detection API (Draft Community Group Report, 21 November 2026, not a W3C Standard): `BarcodeDetector` is section 2.3, "Barcode Detection API", and `qr_code` a `BarcodeFormat` of 2.3.3. Section 3 is "Security and Privacy Considerations".

Corrected: the `BarcodeDetector` row named section 3; it is section 2.3. The others were found right.
