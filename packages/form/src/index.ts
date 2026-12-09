// SPDX-License-Identifier: Apache-2.0 OR MIT
// @starside-io/nightside-form: <nightside-form>, a web component that seals in the
// browser and posts one compact envelope to a drop (spec/carriers/http.md
// H16). Importing it registers nothing: call `define()`. The one-file
// script dist/nightside-form.js registers the element itself.

export { type DefineOptions, define, NightsideForm, TAG } from "./element.js";
export { defaultStrings, type Strings } from "./strings.js";
export type { WasmPin } from "./wasm.js";
