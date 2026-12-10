// SPDX-License-Identifier: Apache-2.0 OR MIT
// @starside-io/nightside-form: <nightside-form>, a web component that seals in the
// browser and posts one compact envelope to a drop (spec/carriers/http.md
// H16), and from 0.4 <nightside-receipt>, which checks a receipt and shows
// the owner's reply (H35). Importing it registers nothing: call `define()`.
// The one-file script dist/nightside-form.js registers both elements itself.

export { type DefineOptions, define, NightsideForm, TAG } from "./element.js";
export { type CheckState, NightsideReceipt, RECEIPT_TAG } from "./receipt-element.js";
export { defaultStrings, type Strings } from "./strings.js";
export type { WasmPin } from "./wasm.js";
