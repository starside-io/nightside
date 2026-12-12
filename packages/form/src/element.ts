// SPDX-License-Identifier: Apache-2.0 OR MIT
// <nightside-form>: the DOM around the logic in logic.ts. The shadow root
// replaces the element's own children (the fallback shown with scripts
// off). Every node is built with createElement and textContent. A message
// over the compact cap goes as an upload, with a native <progress>, a
// cancel button and a continue button (spec/carriers/http.md H31). From
// 0.4 a message sealed with a receipt shows its ten words once, until the
// sender chooses Done (H35).

import type { ReceiptPhrase } from "@starside-io/nightside/seal";
import { authorError, Base, make } from "./dom.js";
import {
  type Config,
  FormFailure,
  type Input,
  messageFor,
  next,
  type Progress,
  percent,
  progressText,
  readConfig,
  Sender,
  type State,
  type SubmitOptions,
} from "./logic.js";
import { NightsideReceipt, RECEIPT_TAG } from "./receipt-element.js";
import { mergeStrings, type Strings } from "./strings.js";
import { pinModules, pins, type WasmPin } from "./wasm.js";

/** The tag name. */
export const TAG = "nightside-form";

const STYLE = `
:host { display: block; color: var(--nightside-form-color, inherit); font: inherit; }
:host([hidden]) { display: none; }
form, fieldset { display: grid; gap: var(--nightside-form-gap, 0.75rem); }
fieldset { border: 0; margin: 0; padding: 0; min-width: 0; }
label { font-weight: var(--nightside-form-label-weight, 600); }
textarea, input, button { font: inherit; color: inherit; }
textarea, input {
  box-sizing: border-box; width: 100%; padding: 0.5rem;
  border: var(--nightside-form-border, 1px solid #8a8a8a);
  border-radius: var(--nightside-form-radius, 4px);
  background: var(--nightside-form-field-background, transparent);
}
textarea { min-height: var(--nightside-form-message-height, 8rem); resize: vertical; }
button {
  justify-self: start; padding: 0.5rem 1rem; cursor: pointer;
  border: var(--nightside-form-border, 1px solid #8a8a8a);
  border-radius: var(--nightside-form-radius, 4px);
  background: var(--nightside-form-button-background, #f0f0f0);
  color: var(--nightside-form-button-color, #111);
}
button:disabled { cursor: default; opacity: 0.6; }
[hidden] { display: none !important; }
progress { width: 100%; accent-color: var(--nightside-form-progress-color, auto); }
:focus-visible { outline: 2px solid var(--nightside-form-focus-color, currentColor); outline-offset: 2px; }
p { margin: 0; }
form[data-state="failed"] [part="status"] { color: var(--nightside-form-error-color, #b00020); }
section { display: grid; gap: var(--nightside-form-gap, 0.75rem); }
[part="receipt-heading"] { font-weight: var(--nightside-form-label-weight, 600); }
ol {
  margin: 0; padding-left: 2.5rem; user-select: text;
  font-family: var(--nightside-form-words-font, ui-monospace, SFMono-Regular, Menlo, Consolas, monospace);
  columns: var(--nightside-form-words-columns, 2);
}
[part="receipt-address"] { overflow-wrap: anywhere; }
`;

/** Options of `define`. */
export interface DefineOptions {
  /**
   * The sender WebAssembly module and its SHA-256 in hex. The one-file
   * script sets it; with it the module is checked before it is
   * instantiated, and an element's `wasm` attribute may move it on the
   * same origin. Without it, @starside-io/nightside loads its own module.
   */
  wasm?: WasmPin;
  /**
   * The reply module (opening an owner's reply) and its SHA-256 in hex,
   * loaded by <nightside-receipt> only when a drop returns a reply. Found
   * next to the sender module. The one-file script sets it.
   */
  replyWasm?: WasmPin;
  /**
   * The discovery module (key and name addresses) and its SHA-256 in hex,
   * loaded only for a `to` that is a key or name address. Found next to
   * the sender module. The one-file script sets it.
   */
  discoveryWasm?: WasmPin;
}

interface Parts {
  form: HTMLFormElement;
  fieldset: HTMLFieldSetElement;
  messageLabel: HTMLLabelElement;
  message: HTMLTextAreaElement;
  fromLabel: HTMLLabelElement;
  from: HTMLInputElement;
  filesLabel: HTMLLabelElement;
  files: HTMLInputElement;
  submit: HTMLButtonElement;
  notice: HTMLParagraphElement;
  progressLabel: HTMLLabelElement;
  progress: HTMLProgressElement;
  cancel: HTMLButtonElement;
  resume: HTMLButtonElement;
  status: HTMLParagraphElement;
  receipt: HTMLElement;
  receiptHeading: HTMLParagraphElement;
  receiptIntro: HTMLParagraphElement;
  receiptOnce: HTMLParagraphElement;
  receiptAddress: HTMLParagraphElement;
  receiptWords: HTMLOListElement;
  receiptDone: HTMLButtonElement;
}

export class NightsideForm extends Base {
  static readonly observedAttributes = [
    "to",
    "fingerprint",
    "profile",
    "type",
    "wasm",
    "doh",
    "receipt",
  ];

  #strings: Strings = mergeStrings(undefined);
  #parts: Parts | undefined;
  #state: State = "idle";
  #failure: FormFailure | undefined;
  /** Set when the attributes are refused: the form stays disabled. */
  #refused = false;
  #sender: Sender | undefined;
  /** Aborts the running send, if any. */
  #controller: AbortController | undefined;
  /** Set while the message goes, or went, as an upload. */
  #uploading = false;
  #progress: Progress = { sent: 0, total: 0 };
  /** Set when the chosen input will go as an upload: the notice is shown. */
  #large = false;
  /** The receipt phrase of the message just sent, while its words are shown. */
  #receipt: ReceiptPhrase | undefined;
  /** The address shown with the words: the `to` the message went to. */
  #receiptTo = "";

  /** Every visible string. Assign an object with some keys to replace those. */
  get strings(): Strings {
    return this.#strings;
  }

  set strings(value: Partial<Strings>) {
    this.#strings = mergeStrings(value);
    this.#render();
  }

  /** The current state: idle, working, sent or failed. */
  get state(): State {
    return this.#state;
  }

  connectedCallback(): void {
    if (this.#parts === undefined) {
      this.#parts = this.#build();
    }
    this.#configure();
  }

  /**
   * Leaving the page stops a running upload and releases what it holds: the
   * sealer, any buffered chunk and a whole envelope (H31: nothing outlives
   * the page, and nothing is kept elsewhere).
   */
  disconnectedCallback(): void {
    this.#controller?.abort();
    this.#sender?.release();
    this.#clearReceipt();
  }

  attributeChangedCallback(): void {
    if (this.#parts !== undefined) {
      this.#configure();
    }
  }

  #build(): Parts {
    const root = this.attachShadow({ mode: "open" });
    const style = document.createElement("style");
    style.textContent = STYLE;
    // No form history: browsers keep typed values of text fields otherwise.
    const form = make("form", "form", { autocomplete: "off" });
    const fieldset = make("fieldset", "fieldset");
    const messageLabel = make("label", "label", { for: "message" });
    const message = make("textarea", "message", {
      id: "message",
      name: "message",
      autocomplete: "off",
    });
    message.required = true;
    const fromLabel = make("label", "label", { for: "from" });
    const from = make("input", "from", {
      id: "from",
      name: "from",
      type: "text",
      autocomplete: "off",
    });
    const filesLabel = make("label", "label", { for: "files" });
    const files = make("input", "files", { id: "files", name: "files", type: "file" });
    files.multiple = true;
    const submit = make("button", "submit", { type: "submit" });
    const notice = make("p", "notice", { id: "notice" });
    notice.hidden = true;
    const progressLabel = make("label", "label", { for: "progress" });
    progressLabel.hidden = true;
    const progress = make("progress", "progress", { id: "progress" });
    progress.hidden = true;
    // Outside the fieldset, which is disabled while the message is sent.
    const cancel = make("button", "cancel", { type: "button" });
    cancel.hidden = true;
    const resume = make("button", "resume", { type: "button" });
    resume.hidden = true;
    const status = make("p", "status", { role: "status", "aria-live": "polite" });
    // The receipt words, shown once after a send (H35). Not inside the live
    // region: the words are read where they are, not announced.
    const receipt = make("section", "receipt", { "aria-labelledby": "receipt-heading" });
    receipt.hidden = true;
    const receiptHeading = make("p", "receipt-heading", { id: "receipt-heading" });
    const receiptIntro = make("p", "receipt-intro");
    const receiptOnce = make("p", "receipt-once");
    const receiptWords = make("ol", "receipt-words");
    const receiptAddress = make("p", "receipt-address");
    const receiptDone = make("button", "receipt-done", { type: "button" });
    receipt.append(
      receiptHeading,
      receiptIntro,
      receiptWords,
      receiptAddress,
      receiptOnce,
      receiptDone,
    );
    fieldset.append(messageLabel, message, fromLabel, from, filesLabel, files, submit);
    form.append(fieldset, notice, progressLabel, progress, cancel, resume, status, receipt);
    root.append(style, form);
    form.addEventListener("submit", (event) => {
      event.preventDefault();
      void this.#submit();
    });
    form.addEventListener("input", () => this.#edit());
    files.addEventListener("change", () => this.#checkLarge());
    cancel.addEventListener("click", () => this.#controller?.abort());
    resume.addEventListener("click", () => void this.#resume());
    receiptDone.addEventListener("click", () => this.#done());
    // The descriptor is fetched when the sender first moves into the form,
    // not on page load: a visitor who never touches it contacts no drop.
    form.addEventListener("focusin", () => this.#prefetch());
    return {
      form,
      fieldset,
      messageLabel,
      message,
      fromLabel,
      from,
      filesLabel,
      files,
      submit,
      notice,
      progressLabel,
      progress,
      cancel,
      resume,
      status,
      receipt,
      receiptHeading,
      receiptIntro,
      receiptOnce,
      receiptAddress,
      receiptWords,
      receiptDone,
    };
  }

  /** Reads the attributes again; a change starts over with a new descriptor. */
  #configure(): void {
    const config = readConfig({
      to: this.getAttribute("to"),
      fingerprint: this.getAttribute("fingerprint"),
      profile: this.getAttribute("profile"),
      type: this.getAttribute("type"),
      doh: this.getAttribute("doh"),
      receipt: this.getAttribute("receipt"),
    });
    this.#controller?.abort();
    this.#sender?.release();
    this.#sender = undefined;
    this.#large = false;
    if (config instanceof FormFailure) {
      authorError(TAG, config);
      this.#refuse(config);
      return;
    }
    if (!pinModules(this.getAttribute("wasm"), document.baseURI)) {
      this.#refuse(new FormFailure("wasmInvalid"));
      return;
    }
    this.#start(config);
  }

  #start(config: Config): void {
    this.#refused = false;
    this.#sender = new Sender(config);
    this.#failure = undefined;
    this.#state = this.#state === "working" ? "working" : "idle";
    this.#render();
  }

  #refuse(failure: FormFailure): void {
    this.#refused = true;
    this.#failure = failure;
    this.#state = "failed";
    this.#render();
  }

  #prefetch(): void {
    const sender = this.#sender;
    if (sender === undefined || this.#state !== "idle") {
      return;
    }
    sender.descriptor().catch((e: unknown) => {
      if (sender === this.#sender && this.#state !== "working") {
        this.#fail(e);
      }
    });
  }

  #fail(e: unknown): void {
    const to = next(this.#state, "fail");
    if (to !== undefined) {
      this.#state = to;
      this.#failure =
        e instanceof FormFailure ? e : new FormFailure("failed", undefined, { cause: e });
      this.#render();
    }
  }

  /** What the sender typed and chose, read from the fields. */
  #input(parts: Parts): Input {
    return {
      message: parts.message.value,
      from: parts.from.value,
      files: Array.from(parts.files.files ?? []),
    };
  }

  /**
   * Shows the notice before a large send starts: the files chosen will go
   * as an upload, and closing the page loses it. Reads sizes only.
   */
  #checkLarge(): void {
    const parts = this.#parts;
    const sender = this.#sender;
    if (parts === undefined || sender === undefined || this.#refused) {
      return;
    }
    void sender.needsUpload(this.#input(parts)).then((large) => {
      if (sender === this.#sender && this.#large !== large) {
        this.#large = large;
        this.#render();
      }
    });
  }

  #edit(): void {
    if (this.#refused || this.#state === "working" || this.#receipt !== undefined) {
      return;
    }
    // What was typed changed: an interrupted upload of the old input is dropped.
    this.#sender?.release();
    this.#uploading = false;
    const to = next(this.#state, "edit");
    if (to !== undefined) {
      this.#state = to;
      this.#failure = undefined;
      this.#render();
    }
  }

  async #submit(): Promise<void> {
    const parts = this.#parts;
    const sender = this.#sender;
    const to = next(this.#state, "submit");
    if (
      parts === undefined ||
      sender === undefined ||
      this.#refused ||
      to === undefined ||
      this.#receipt !== undefined
    ) {
      return;
    }
    this.#uploading = false;
    this.#progress = { sent: 0, total: 0 };
    await this.#run(to, (options) => sender.submit(this.#input(parts), options));
  }

  /** Continues an interrupted upload: same envelope id, nothing sealed again. */
  async #resume(): Promise<void> {
    const sender = this.#sender;
    const to = next(this.#state, "resume");
    if (sender === undefined || !sender.resumable || this.#refused || to === undefined) {
      return;
    }
    await this.#run(to, (options) => sender.resume(options));
  }

  async #run(
    to: State,
    send: (options: SubmitOptions) => Promise<ReceiptPhrase | undefined>,
  ): Promise<void> {
    const parts = this.#parts;
    if (parts === undefined) {
      return;
    }
    // Disabling the fieldset drops focus; it comes back to a button after.
    const focused = this.shadowRoot?.activeElement !== null;
    const sender = this.#sender;
    const controller = new AbortController();
    this.#controller = controller;
    this.#state = to;
    this.#failure = undefined;
    this.#render();
    let receipt: ReceiptPhrase | undefined;
    try {
      receipt = await send({
        signal: controller.signal,
        onUpload: () => {
          this.#uploading = true;
          this.#render();
        },
        onProgress: (progress) => {
          this.#progress = progress;
          this.#renderProgress();
        },
      });
      // Clears the message, the sender details and the file list. Nothing
      // typed is kept, and no envelope id is shown. A receipt's words are
      // shown once, until Done (H35); without one, the success is as in 0.3.
      parts.form.reset();
      this.#state = "sent";
      this.#uploading = false;
      this.#large = false;
      if (receipt !== undefined) {
        if (sender !== undefined && this.isConnected && this.#sender === sender) {
          this.#showReceipt(receipt, sender.config.to);
        } else {
          receipt.wipe();
        }
      }
    } catch (e) {
      this.#state = "failed";
      this.#failure =
        e instanceof FormFailure ? e : new FormFailure("failed", undefined, { cause: e });
      if (!(this.#sender?.resumable ?? false)) {
        this.#uploading = false;
      }
    } finally {
      if (this.#controller === controller) {
        this.#controller = undefined;
      }
    }
    this.#render();
    if (focused) {
      const resumable = this.#state === "failed" && (this.#sender?.resumable ?? false);
      if (this.#receipt !== undefined) {
        parts.receiptDone.focus();
      } else {
        (resumable ? parts.resume : parts.submit).focus();
      }
    }
  }

  /**
   * Shows the ten words, numbered, as plain selectable text: nothing else
   * holds them (no attribute, title, label, URL, clipboard, console or
   * storage). The phrase is kept only to be wiped on Done or on leaving.
   */
  #showReceipt(receipt: ReceiptPhrase, to: string): void {
    const parts = this.#parts;
    if (parts === undefined) {
      receipt.wipe();
      return;
    }
    this.#receipt = receipt;
    this.#receiptTo = to;
    const items = receipt
      .words()
      .split(" ")
      .map((word) => {
        const item = make("li", "receipt-word");
        item.textContent = word;
        return item;
      });
    parts.receiptWords.replaceChildren(...items);
  }

  /** Removes every word from the tree and wipes the phrase. */
  #clearReceipt(): void {
    this.#parts?.receiptWords.replaceChildren();
    this.#receipt?.wipe();
    this.#receipt = undefined;
    this.#receiptTo = "";
  }

  /** Done: the sender wrote the words down; they leave the page. */
  #done(): void {
    this.#clearReceipt();
    this.#render();
    this.#parts?.message.focus();
  }

  /** The progress bar and its text, after every change of an upload's progress. */
  #renderProgress(): void {
    const parts = this.#parts;
    if (parts === undefined) {
      return;
    }
    const text = progressText(this.#progress, this.#strings);
    parts.progress.max = Math.max(1, this.#progress.total);
    parts.progress.value = Math.min(this.#progress.sent, parts.progress.max);
    parts.progress.setAttribute("aria-valuetext", `${percent(this.#progress)}%`);
    parts.progress.textContent = `${percent(this.#progress)}%`;
    if (this.#state === "working" && this.#uploading) {
      parts.status.textContent = text;
    }
  }

  #render(): void {
    const parts = this.#parts;
    if (parts === undefined) {
      return;
    }
    const s = this.#strings;
    const working = this.#state === "working";
    parts.messageLabel.textContent = s.messageLabel;
    parts.fromLabel.textContent = s.fromLabel;
    parts.filesLabel.textContent = s.filesLabel;
    parts.submit.textContent = s.submit;
    parts.notice.textContent = s.largeNotice;
    parts.progressLabel.textContent = s.progressLabel;
    parts.cancel.textContent = s.cancel;
    parts.resume.textContent = s.resume;
    parts.receiptHeading.textContent = s.receiptHeading;
    parts.receiptIntro.textContent = s.receiptIntro;
    parts.receiptOnce.textContent = s.receiptOnce;
    parts.receiptAddress.textContent = s.receiptAddress.replace("{address}", this.#receiptTo);
    parts.receiptDone.textContent = s.receiptDone;
    const showing = this.#receipt !== undefined;
    parts.receipt.hidden = !showing;
    if (!showing) {
      parts.receiptAddress.textContent = "";
    }
    // While the words are shown, nothing else can be sent: Done comes first.
    parts.fieldset.disabled = working || this.#refused || showing;
    parts.form.dataset.state = this.#state;
    parts.form.setAttribute("aria-busy", working ? "true" : "false");
    const resumable =
      this.#state === "failed" && !this.#refused && (this.#sender?.resumable ?? false);
    const showProgress = this.#uploading && (working || resumable);
    parts.notice.hidden = !(this.#large || showProgress);
    parts.progressLabel.hidden = !showProgress;
    parts.progress.hidden = !showProgress;
    parts.cancel.hidden = !(working && this.#uploading);
    parts.resume.hidden = !resumable;
    let status = "";
    if (working) {
      status = this.#uploading ? progressText(this.#progress, s) : s.working;
    } else if (this.#state === "sent") {
      const count = this.#sender?.count;
      status =
        count === undefined || count.committed >= count.tried
          ? s.sent
          : s.sentSome
              .replace("{committed}", String(count.committed))
              .replace("{tried}", String(count.tried));
    } else if (this.#state === "failed" && this.#failure !== undefined) {
      status = messageFor(this.#failure, s);
    }
    parts.status.textContent = status;
    if (showProgress) {
      this.#renderProgress();
    }
  }
}

/**
 * Registers <nightside-form> and <nightside-receipt>, once each. Importing
 * this package registers nothing; the one-file script calls this for you.
 */
export function define(options: DefineOptions = {}): void {
  if (options.wasm !== undefined) {
    pins.sender = options.wasm;
  }
  if (options.replyWasm !== undefined) {
    pins.reply = options.replyWasm;
  }
  if (options.discoveryWasm !== undefined) {
    pins.discovery = options.discoveryWasm;
  }
  if (customElements.get(TAG) === undefined) {
    customElements.define(TAG, NightsideForm);
  }
  if (customElements.get(RECEIPT_TAG) === undefined) {
    customElements.define(RECEIPT_TAG, NightsideReceipt);
  }
}
