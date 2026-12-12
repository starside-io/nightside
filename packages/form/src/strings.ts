// SPDX-License-Identifier: Apache-2.0 OR MIT
// Every visible string of <nightside-form> and <nightside-receipt>, in one
// table. A page replaces any of them through either element's `strings`
// property.

export const defaultStrings = {
  messageLabel: "Message",
  fromLabel: "Your contact details (optional)",
  filesLabel: "Files (optional)",
  submit: "Seal and send",
  working: "Sealing and sending...",
  sent: "Your message was sent.",
  // Several drops (from 0.6): shown in place of sent when some addresses did not take it.
  sentSome: "Your message was sent to {committed} of {tried} drop addresses.",
  // Large messages, sent as an upload (from 0.3).
  largeNotice:
    "Large files are sent in pieces. Keep this page open until the upload finishes: if you close or reload it, the upload is lost and you have to send again.",
  progressLabel: "Upload progress",
  uploading: "Uploading: {percent}% sent. Keep this page open until it finishes.",
  cancel: "Cancel upload",
  resume: "Continue upload",
  // Refusals before anything is fetched or sealed.
  messageMissing: "Write a message first.",
  toMissing: "This form has no drop address (the to attribute is missing).",
  toInvalid:
    "This form's drop address is not an https URL (or http on a .onion host), a key address (ns1:...) or a name address.",
  fingerprintInvalid: "This form's fingerprint attribute is not 52 characters of lowercase base32.",
  wasmInvalid: "This form's wasm attribute points to another origin than the form script.",
  // Addresses (from 0.4).
  dohMissing:
    "This form's drop address is a name address, which needs a DNS over HTTPS server in the doh attribute. There is no default. Nothing was looked up.",
  dohInvalid: "This form's doh attribute is not an https URL.",
  receiptInvalid: "This form's receipt attribute is neither empty nor off.",
  // Failures, one per cause.
  unreachable: "The drop could not be reached. Check your connection and try again.",
  descriptor: "The drop's descriptor could not be fetched or does not verify. Nothing was sent.",
  fingerprint: "The drop's owner fingerprint is not the one this form expects. Nothing was sent.",
  fingerprintPair:
    "The drop's owner fingerprint does not match. Expected {expected}, found {found}. One of the two sources is wrong or hostile, and this page cannot tell which. Nothing was sent.",
  lookup: "The name address could not be looked up. Nothing was sent.",
  record: "The name address has no usable Nightside record. Nothing was sent.",
  profile: "The drop does not offer the profile this form uses. Nothing was sent.",
  type: "The drop does not accept the message type this form uses. Nothing was sent.",
  onionMissing:
    "This form's drop address is an onion address, but the drop lists none. Nothing was sent.",
  tooLarge: "The message and files are too large for this drop. Nothing was sent.",
  overMessageCap:
    "The message and files are larger than the most this drop takes, even in pieces. Nothing was sent.",
  interrupted:
    "The upload was interrupted. Check your connection, then choose Continue upload: it goes on from where it stopped, as long as this page stays open.",
  cancelled:
    "The upload is paused. Choose Continue upload to go on from where it stopped, as long as this page stays open.",
  conflict: "This upload cannot be completed. Send the message again to start a new one.",
  refused: "The drop refused the message ({code}). Nothing was stored.",
  busy: "The drop is busy. Try again in a few minutes.",
  full: "The drop is full. Try again later.",
  integrity: "The form's sealing code failed its integrity check. Nothing was sealed.",
  failed: "The message could not be sealed or sent. Nothing was sent.",
  // The receipt, shown once after a send (from 0.4).
  receiptHeading: "Your receipt: ten words",
  receiptIntro:
    "Write these ten words down, in order, with the drop address below. With them you can come back later to check whether your message arrived and to read the owner's reply.",
  receiptOnce:
    "They are shown only now: this page keeps nothing, and once you choose Done they are gone. Anyone who has the words can read the reply, so keep them private.",
  receiptAddress: "Drop address: {address}",
  receiptDone: "Done, I wrote them down",
  // <nightside-receipt>: checking a receipt (from 0.4).
  wordsLabel: "Your ten receipt words",
  check: "Check",
  checking: "Checking...",
  clear: "Clear",
  statusUnknown:
    "Nothing known. The drop knows no receipt for these words: it may not keep receipts, the receipt may have expired with the message, or the message never arrived.",
  statusHeld: "Held. The drop has your message, and the owner has not acknowledged it yet.",
  statusAcknowledged: "Acknowledged. The owner has your message.",
  noReply: "No reply yet.",
  replyHeading: "The owner's reply",
  replyVerified: "Verified: this reply is signed by the owner keys of this drop.",
  replyFrom: "From the owner: {from}",
  replyFile: "Download {name}",
  wordsMissing: "Type your ten receipt words first.",
  wordsInvalid:
    "These are not ten receipt words. Check each word against what you wrote down, and try again.",
  checkIntegrity:
    "The page's receipt code failed its integrity check. Nothing from the drop is shown.",
  replyInvalid:
    "The drop returned a reply that does not verify against the owner's keys. It was discarded unread.",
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
