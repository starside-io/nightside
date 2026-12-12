// SPDX-License-Identifier: Apache-2.0 OR MIT
// @starside-io/nightside/carrier: the HTTP carrier alone (spec/carriers/http.md), as
// @starside-io/nightside-carrier-http re-exports it. getDescriptor and send load the
// sender build; inbox, fetchMessage, ack and postReply load the owner
// build; checkReceipt loads the sender build, and the reply build only when
// the drop holds a reply; each on its first call. @starside-io/nightside/seal and @starside-io/nightside/open export the same
// functions next to seal and open.

export {
  ack,
  fetchChunk,
  fetchHead,
  fetchMessage,
  type InboxEntry,
  type InboxOptions,
  type InboxPage,
  inbox,
  type OwnerCallOptions,
  type OwnerSigningKey,
  type PostReplyOptions,
  postReply,
  type ReplyToPost,
} from "./carrier/owner.js";
export {
  type CheckReceiptOptions,
  checkReceipt,
  type OpenedReply,
  type ReceiptCheck,
} from "./carrier/receipt.js";
export {
  type DescriptorOptions,
  type EnvelopeId,
  getDescriptor,
  type SendOptions,
  type SendResult,
  send,
} from "./carrier/sender.js";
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
export type { OpenedPart } from "./internal/opened.js";
export type { ReceiptPhrase } from "./internal/phrase.js";
export { parsePhrase } from "./internal/receipt.js";
export { setReplyWasm } from "./internal/reply-wasm.js";
