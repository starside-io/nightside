// SPDX-License-Identifier: Apache-2.0 OR MIT
// Every visible string of <nightside-form>, in one table. A page replaces
// any of them through the element's `strings` property.

export const defaultStrings = {
  messageLabel: "Message",
  fromLabel: "Your contact details (optional)",
  filesLabel: "Files (optional)",
  submit: "Seal and send",
  working: "Sealing and sending...",
  sent: "Your message was sent.",
  // Refusals before anything is fetched or sealed.
  messageMissing: "Write a message first.",
  toMissing: "This form has no drop address (the to attribute is missing).",
  toInvalid: "This form's drop address is not an https URL (or http on a .onion host).",
  fingerprintInvalid: "This form's fingerprint attribute is not 52 characters of lowercase base32.",
  wasmInvalid: "This form's wasm attribute points to another origin than the form script.",
  // Failures, one per cause.
  unreachable: "The drop could not be reached. Check your connection and try again.",
  descriptor: "The drop's descriptor could not be fetched or does not verify. Nothing was sent.",
  fingerprint: "The drop's owner fingerprint is not the one this form expects. Nothing was sent.",
  profile: "The drop does not offer the profile this form uses. Nothing was sent.",
  type: "The drop does not accept the message type this form uses. Nothing was sent.",
  onionMissing:
    "This form's drop address is an onion address, but the drop lists none. Nothing was sent.",
  tooLarge: "The message and files are too large for this drop. Nothing was sent.",
  refused: "The drop refused the message ({code}). Nothing was stored.",
  busy: "The drop is busy. Try again in a few minutes.",
  full: "The drop is full. Try again later.",
  integrity: "The form's sealing code failed its integrity check. Nothing was sealed.",
  failed: "The message could not be sealed or sent. Nothing was sent.",
};

export type Strings = typeof defaultStrings;

/** The defaults with every string of `overrides` that is a string. */
export function mergeStrings(overrides: Partial<Strings> | undefined): Strings {
  const out = { ...defaultStrings };
  if (overrides !== undefined) {
    for (const key of Object.keys(defaultStrings) as (keyof Strings)[]) {
      const value = overrides[key];
      if (typeof value === "string") {
        out[key] = value;
      }
    }
  }
  return out;
}
