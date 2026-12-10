// SPDX-License-Identifier: Apache-2.0 OR MIT
// What both elements share in the DOM: the base class, building a node
// with its `part`, and telling the page author about a configuration error.

import { type FormFailure, messageFor } from "./logic.js";
import { mergeStrings } from "./strings.js";

/** A new element with its `part` and attributes. Text goes in with textContent only. */
export function make<K extends keyof HTMLElementTagNameMap>(
  tag: K,
  part: string,
  attributes: Record<string, string> = {},
): HTMLElementTagNameMap[K] {
  const node = document.createElement(tag);
  node.setAttribute("part", part);
  for (const [name, value] of Object.entries(attributes)) {
    node.setAttribute(name, value);
  }
  return node;
}

// Outside a browser (a server render, a test) there is no HTMLElement: the
// classes are then defined over an empty one and never registered.
export const Base: typeof HTMLElement =
  typeof HTMLElement === "undefined" ? (class {} as unknown as typeof HTMLElement) : HTMLElement;

/**
 * Tells the page author, on the console, that a name address has no
 * usable `doh` attribute: the element shows the same text, and this makes
 * it visible while the page is built. Only these attribute errors go to
 * the console, never anything a person typed or received.
 */
export function authorError(tag: string, failure: FormFailure): void {
  if (failure.reason === "dohMissing" || failure.reason === "dohInvalid") {
    console.error(`<${tag}>: ${messageFor(failure, mergeStrings(undefined))}`);
  }
}
