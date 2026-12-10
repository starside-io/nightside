// SPDX-License-Identifier: Apache-2.0 OR MIT
// <nightside-receipt>: a sender comes back with the ten words they wrote
// down, sees whether the owner has the message, and reads the owner's reply
// (spec/carriers/http.md H32, H35). The DOM around the logic in check.ts.
// Every node is built with createElement and textContent: a reply is shown
// as text, never as markup, and its files are offered as downloads from
// object URLs that are revoked when the result is cleared. The words are
// taken out of the field when the check ends, and never written anywhere.

import type { ReceiptCheck } from "@starside-io/nightside/carrier";
import { Checker, replyView } from "./check.js";
import { authorError, Base, make } from "./dom.js";
import { FormFailure, messageFor, readTarget } from "./logic.js";
import { mergeStrings, type Strings } from "./strings.js";
import { pinModules } from "./wasm.js";

/** The tag name. */
export const RECEIPT_TAG = "nightside-receipt";

/** The states of the receipt check: idle, working, done (a result shown) or failed. */
export type CheckState = "idle" | "working" | "done" | "failed";

const STYLE = `
:host { display: block; color: var(--nightside-form-color, inherit); font: inherit; }
:host([hidden]) { display: none; }
form, fieldset, section { display: grid; gap: var(--nightside-form-gap, 0.75rem); }
fieldset { border: 0; margin: 0; padding: 0; min-width: 0; }
label, [part="reply-heading"] { font-weight: var(--nightside-form-label-weight, 600); }
input, button { font: inherit; color: inherit; }
input {
  box-sizing: border-box; width: 100%; padding: 0.5rem;
  border: var(--nightside-form-border, 1px solid #8a8a8a);
  border-radius: var(--nightside-form-radius, 4px);
  background: var(--nightside-form-field-background, transparent);
}
button {
  justify-self: start; padding: 0.5rem 1rem; cursor: pointer;
  border: var(--nightside-form-border, 1px solid #8a8a8a);
  border-radius: var(--nightside-form-radius, 4px);
  background: var(--nightside-form-button-background, #f0f0f0);
  color: var(--nightside-form-button-color, #111);
}
button:disabled { cursor: default; opacity: 0.6; }
[hidden] { display: none !important; }
:focus-visible { outline: 2px solid var(--nightside-form-focus-color, currentColor); outline-offset: 2px; }
p, ul { margin: 0; }
[part="reply-text"] { white-space: pre-wrap; overflow-wrap: anywhere; }
form[data-state="failed"] [part="status"] { color: var(--nightside-form-error-color, #b00020); }
`;

interface Parts {
  form: HTMLFormElement;
  fieldset: HTMLFieldSetElement;
  label: HTMLLabelElement;
  words: HTMLInputElement;
  submit: HTMLButtonElement;
  status: HTMLParagraphElement;
  result: HTMLElement;
  receiptStatus: HTMLParagraphElement;
  reply: HTMLElement;
  replyHeading: HTMLParagraphElement;
  replyVerified: HTMLParagraphElement;
  replyFrom: HTMLParagraphElement;
  replyTexts: HTMLDivElement;
  replyFiles: HTMLUListElement;
  clear: HTMLButtonElement;
}

const STATUS_KEY = {
  unknown: "statusUnknown",
  held: "statusHeld",
  acknowledged: "statusAcknowledged",
} as const;

export class NightsideReceipt extends Base {
  static readonly observedAttributes = ["to", "fingerprint", "doh", "wasm"];

  #strings: Strings = mergeStrings(undefined);
  #parts: Parts | undefined;
  #state: CheckState = "idle";
  #failure: FormFailure | undefined;
  #refused = false;
  #checker: Checker | undefined;
  #controller: AbortController | undefined;
  /** Counts checks and clears: an answer that arrives after a clear is dropped. */
  #generation = 0;
  /** The status of the last check, while it is shown. */
  #status: ReceiptCheck["status"] | undefined;
  /** The object URLs of the reply's files, revoked on clear. */
  #urls: string[] = [];

  /** Every visible string. Assign an object with some keys to replace those. */
  get strings(): Strings {
    return this.#strings;
  }

  set strings(value: Partial<Strings>) {
    this.#strings = mergeStrings(value);
    this.#render();
  }

  /** The current state: idle, working, done or failed. */
  get state(): CheckState {
    return this.#state;
  }

  connectedCallback(): void {
    if (this.#parts === undefined) {
      this.#parts = this.#build();
    }
    this.#configure();
  }

  /** Leaving the page stops a running check and clears what is shown. */
  disconnectedCallback(): void {
    this.#clear();
  }

  attributeChangedCallback(): void {
    if (this.#parts !== undefined) {
      this.#clear();
      this.#configure();
    }
  }

  #build(): Parts {
    const root = this.attachShadow({ mode: "open" });
    const style = document.createElement("style");
    style.textContent = STYLE;
    const form = make("form", "form", { autocomplete: "off" });
    const fieldset = make("fieldset", "fieldset");
    const label = make("label", "label", { for: "words" });
    // No form history, no autocorrection, no spelling service: the words
    // go nowhere but into the check.
    const words = make("input", "words", {
      id: "words",
      type: "text",
      autocomplete: "off",
      autocapitalize: "off",
      autocorrect: "off",
      spellcheck: "false",
    });
    const submit = make("button", "submit", { type: "submit" });
    const status = make("p", "status", { role: "status", "aria-live": "polite" });
    const result = make("section", "result");
    result.hidden = true;
    const receiptStatus = make("p", "receipt-status");
    const reply = make("section", "reply", { "aria-labelledby": "reply-heading" });
    reply.hidden = true;
    const replyHeading = make("p", "reply-heading", { id: "reply-heading" });
    const replyVerified = make("p", "reply-verified");
    const replyFrom = make("p", "reply-from");
    replyFrom.hidden = true;
    const replyTexts = make("div", "reply-texts");
    const replyFiles = make("ul", "reply-files");
    replyFiles.hidden = true;
    reply.append(replyHeading, replyVerified, replyFrom, replyTexts, replyFiles);
    const clear = make("button", "clear", { type: "button" });
    clear.hidden = true;
    result.append(receiptStatus, reply);
    fieldset.append(label, words, submit);
    form.append(fieldset, status, result, clear);
    root.append(style, form);
    form.addEventListener("submit", (event) => {
      event.preventDefault();
      void this.#check();
    });
    clear.addEventListener("click", () => {
      this.#clear();
      this.#parts?.words.focus();
    });
    return {
      form,
      fieldset,
      label,
      words,
      submit,
      status,
      result,
      receiptStatus,
      reply,
      replyHeading,
      replyVerified,
      replyFrom,
      replyTexts,
      replyFiles,
      clear,
    };
  }

  #configure(): void {
    const target = readTarget({
      to: this.getAttribute("to"),
      fingerprint: this.getAttribute("fingerprint"),
      doh: this.getAttribute("doh"),
    });
    this.#checker = undefined;
    if (target instanceof FormFailure) {
      authorError(RECEIPT_TAG, target);
      this.#refuse(target);
      return;
    }
    if (!pinModules(this.getAttribute("wasm"), document.baseURI)) {
      this.#refuse(new FormFailure("wasmInvalid"));
      return;
    }
    this.#refused = false;
    this.#failure = undefined;
    this.#state = "idle";
    this.#checker = new Checker(target);
    this.#render();
  }

  #refuse(failure: FormFailure): void {
    this.#refused = true;
    this.#failure = failure;
    this.#state = "failed";
    this.#render();
  }

  async #check(): Promise<void> {
    const parts = this.#parts;
    const checker = this.#checker;
    if (
      parts === undefined ||
      checker === undefined ||
      this.#refused ||
      this.#state === "working"
    ) {
      return;
    }
    this.#clearResult();
    const generation = ++this.#generation;
    const controller = new AbortController();
    this.#controller = controller;
    const focused = this.shadowRoot?.activeElement !== null;
    this.#state = "working";
    this.#failure = undefined;
    this.#render();
    let words: string | undefined = parts.words.value;
    let result: ReceiptCheck | undefined;
    let failure: FormFailure | undefined;
    try {
      result = await checker.check(words, controller.signal);
    } catch (e) {
      failure = e instanceof FormFailure ? e : new FormFailure("failed", undefined, { cause: e });
    } finally {
      // The check is over: the words leave the field and this function.
      words = undefined;
      parts.words.value = "";
      if (this.#controller === controller) {
        this.#controller = undefined;
      }
    }
    if (generation !== this.#generation) {
      // Cleared, or the element left the page, while the check ran: the
      // answer is dropped, and the reply's bytes zeroed.
      for (const p of result?.reply?.parts ?? []) {
        p.bytes.fill(0);
      }
      return;
    }
    if (failure !== undefined) {
      this.#state = "failed";
      this.#failure = failure;
    } else if (result !== undefined) {
      this.#state = "done";
      this.#show(result);
    }
    this.#render();
    if (focused) {
      (this.#state === "done" ? parts.clear : parts.words).focus();
    }
  }

  /** Shows the status and the reply, as text and downloads only. */
  #show(result: ReceiptCheck): void {
    const parts = this.#parts;
    if (parts === undefined) {
      return;
    }
    this.#status = result.status;
    if (result.reply === undefined) {
      return;
    }
    // The library verified the owner's signature before opening it (S19);
    // a reply that did not verify never reaches here.
    const view = replyView(result.reply);
    parts.replyFrom.hidden = view.from === undefined;
    if (view.from !== undefined) {
      parts.replyFrom.textContent = this.#strings.replyFrom.replace("{from}", view.from);
    }
    parts.replyTexts.replaceChildren(
      ...view.texts.map((text) => {
        const p = make("p", "reply-text");
        p.textContent = text;
        return p;
      }),
    );
    const items = view.files.map((file) => {
      const url = URL.createObjectURL(new Blob([file.bytes], { type: file.type }));
      file.bytes.fill(0);
      this.#urls.push(url);
      const item = make("li", "reply-file");
      const link = make("a", "reply-download", {
        href: url,
        download: file.name,
        rel: "noopener noreferrer",
      });
      link.textContent = this.#strings.replyFile.replace("{name}", file.name);
      item.append(link);
      return item;
    });
    parts.replyFiles.replaceChildren(...items);
    parts.replyFiles.hidden = items.length === 0;
    parts.reply.hidden = false;
  }

  /** Removes the result from the tree and revokes the reply's object URLs. */
  #clearResult(): void {
    const parts = this.#parts;
    for (const url of this.#urls) {
      URL.revokeObjectURL(url);
    }
    this.#urls = [];
    this.#status = undefined;
    if (parts === undefined) {
      return;
    }
    parts.receiptStatus.textContent = "";
    parts.replyFrom.textContent = "";
    parts.replyTexts.replaceChildren();
    parts.replyFiles.replaceChildren();
    parts.reply.hidden = true;
    parts.result.hidden = true;
  }

  /** Stops a running check, clears the field and the result. */
  #clear(): void {
    this.#generation++;
    this.#controller?.abort();
    this.#controller = undefined;
    this.#clearResult();
    if (this.#parts !== undefined) {
      this.#parts.words.value = "";
    }
    if (!this.#refused) {
      this.#state = "idle";
      this.#failure = undefined;
    }
    this.#render();
  }

  #render(): void {
    const parts = this.#parts;
    if (parts === undefined) {
      return;
    }
    const s = this.#strings;
    const working = this.#state === "working";
    parts.label.textContent = s.wordsLabel;
    parts.submit.textContent = s.check;
    parts.clear.textContent = s.clear;
    parts.replyHeading.textContent = s.replyHeading;
    parts.replyVerified.textContent = s.replyVerified;
    parts.fieldset.disabled = working || this.#refused;
    parts.form.dataset.state = this.#state;
    parts.form.setAttribute("aria-busy", working ? "true" : "false");
    parts.result.hidden = this.#status === undefined;
    parts.receiptStatus.textContent = this.#status === undefined ? "" : s[STATUS_KEY[this.#status]];
    if (this.#status !== undefined && parts.reply.hidden) {
      parts.receiptStatus.textContent += ` ${s.noReply}`;
    }
    parts.clear.hidden = this.#state !== "done" && this.#state !== "failed";
    if (this.#refused) {
      parts.clear.hidden = true;
    }
    let status = "";
    if (working) {
      status = s.checking;
    } else if (this.#state === "failed" && this.#failure !== undefined) {
      status = messageFor(this.#failure, s);
    }
    parts.status.textContent = status;
  }
}
