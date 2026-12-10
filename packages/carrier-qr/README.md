# @starside-io/nightside-carrier-qr

The QR carrier for Nightside: a sealed message or a signed descriptor split into numbered frames, one per QR code, put back together in any order, with the project's own QR encoder (alphanumeric mode only) that returns the module matrix and an SVG string. See [spec/carriers/qr.md](https://github.com/starside-io/nightside/blob/main/spec/carriers/qr.md).

Built for 0.5, not yet released: the package is private in this repository and not on npm yet.

It does not read images: a page uses the platform's barcode reader where there is one (`BarcodeDetector`), or the application supplies the scanned text. ESM only, no runtime dependency. The tag of a set is SHA-256 from Web Crypto (`crypto.subtle`), in browsers and in Node: a checksum that the set was put back together right, not a security check (Q3).

```js
import { encode, frames, Reader, toSvg } from "@starside-io/nightside-carrier-qr";

// Writer: a compact envelope (kind "M") or a signed descriptor ("D").
const texts = await frames("M", envelopeBytes); // F 1,000 bytes by default
const svgs = texts.map((t) => toSvg(encode(t, "M"))); // level M by default

// Reader: scanned texts in any order, repeats and other sets mixed in.
const reader = new Reader();
const scan = await reader.scan(text);
if (scan.type === "complete") {
  // scan.payload: decode it strictly as scan.kind before using it (Q5).
} else if (scan.type === "not-a-frame") {
  // Perhaps an address (spec/discovery.md, D1).
}
```

- `frames(kind, payload, frameBytes?)`: the frames of Q3, byte for byte. Rejects with a `QrError` with `code` `frame-bytes`, `empty` or `too-large` (over 32,768 bytes or 99 frames).
- `Reader`: `scan(text)` resolves to `not-a-frame`, `damaged-frame` (with a `reason`), `added`, `repeat` or `conflict` (with `progress`: `have`, `count`, `missing`), `complete` (with `payload`), `set-damaged` or `too-large`. `progress()` lists the sets not complete yet. Frames are kept in memory only.
- `parseFrame(text)`, `fold(text)`, `tag(payload)`.
- `encode(text, level?)`: the smallest symbol that holds `text` at `level` (`L`, `M`, `Q` or `H`), as `{ version, level, mask, size, modules }`, `modules` row by row with 1 for dark. Throws a `QrError` with `code` `not-alphanumeric` or `too-long`.
- `maxFrameBytes(level)`: the largest `F` whose frame fits one code at `level` (2,667 at L, 2,101 at M, 1,495 at Q, 1,140 at H). `alphanumericCapacity(version, level)`.
- Receipts (Q8): a receipt cannot be checked over QR codes, and the reply key it implies adds one or two codes. Seal a message meant for QR without a receipt unless the person asks for one. This package does not decode envelopes, so it cannot tell whether a payload carries a receipt id: check the header (key 3, `receipt`) with the sealing library before showing the codes.
- `toSvg(symbol)`: a standalone SVG with a quiet zone of four modules, the same string the Rust encoder writes.

## License

Licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or [MIT license](LICENSE-MIT), at your option.
