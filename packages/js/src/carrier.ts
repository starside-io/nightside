// SPDX-License-Identifier: Apache-2.0 OR MIT
// @starside-io/nightside/carrier: the HTTP carrier alone (spec/carriers/http.md), as
// @starside-io/nightside-carrier-http re-exports it. getDescriptor and send load the
// sender build; inbox, fetchMessage and ack load the owner build; each on
// its first call. @starside-io/nightside/seal and @starside-io/nightside/open export the same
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
} from "./carrier/owner.js";
export {
  type DescriptorOptions,
  getDescriptor,
  type SendOptions,
  type SendResult,
  send,
} from "./carrier/sender.js";
export type { Drop, DropCarrier, DropLimits } from "./internal/drop.js";
export { NightsideError } from "./internal/errors.js";
export { type CallOptions, CarrierError } from "./internal/http.js";
