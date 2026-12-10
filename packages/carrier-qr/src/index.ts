// SPDX-License-Identifier: Apache-2.0 OR MIT
// @starside-io/nightside-carrier-qr: the QR carrier (spec/carriers/qr.md).
// The frame codec (Q2, Q3), the set builder (Q4) and the project's own QR
// encoder, alphanumeric mode only, returning the module matrix and an SVG
// string (decision 8). It does not read images: a page uses the platform's
// barcode reader, or the application supplies the scanned text.

export {
  DEFAULT_FRAME_BYTES,
  type Frame,
  type FrameErrorReason,
  fold,
  frames,
  type Kind,
  MAX_FRAME_BYTES,
  MAX_FRAMES,
  MAX_FRAMING,
  MAX_PAYLOAD,
  MIN_FRAME_BYTES,
  type Parsed,
  type Progress,
  parseFrame,
  QrError,
  type QrErrorCode,
  Reader,
  type Scan,
  tag,
} from "./frame.js";
export { QUIET_ZONE, toSvg } from "./render.js";
export {
  alphanumericCapacity,
  encode,
  type Level,
  maxFrameBytes,
  type QrSymbol,
} from "./symbol.js";
