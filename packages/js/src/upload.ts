// SPDX-License-Identifier: Apache-2.0 OR MIT
// @starside-io/nightside/upload: large messages (spec/carriers/http.md H23 to
// H27, H30). Seal by streaming, chunk by chunk, and send a message of any
// size the drop takes: compactly up to the compact cap, as an upload above
// it. Loads the sender build on the first call, never at import, and never
// the owner build. A separate entry point so that a page that only sends
// small messages (`/seal`, `/carrier`) does not load the upload client.

export type { EnvelopeId, SendResult } from "./carrier/sender.js";
export {
  createUpload,
  createUploads,
  type RetryOptions,
  type SendAnyOptions,
  type SendAnyResult,
  sendMessage,
  Upload,
  type UploadCallOptions,
  type UploadOptions,
  type UploadProgress,
} from "./carrier/upload.js";
export type { Drop, DropCarrier, DropLimits } from "./internal/drop.js";
export {
  type AddressOptions,
  type AddressOutcome,
  dropAddresses,
  type Outcomes,
  SendError,
} from "./internal/drop.js";
export { NightsideError } from "./internal/errors.js";
export { type CallOptions, CarrierError } from "./internal/http.js";
export {
  type SealedChunk,
  SealStream,
  type SizedStream,
  type StreamSealFile,
  type StreamSealOptions,
  sealStream,
} from "./internal/seal-stream.js";
