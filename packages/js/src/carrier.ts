// SPDX-License-Identifier: Apache-2.0 OR MIT
// @nightside/js/carrier: the HTTP carrier alone (spec/carriers/http.md), as
// @nightside/carrier-http re-exports it. getDescriptor and send load the
// sender build; inbox, fetchMessage and ack load the owner build; each on
// its first call. @nightside/js/seal and @nightside/js/open export the same
// functions next to seal and open.

export {
  ack,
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
