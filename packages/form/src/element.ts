// SPDX-License-Identifier: Apache-2.0 OR MIT
// <nightside-form>: the DOM around the logic in logic.ts. The shadow root
// replaces the element's own children (the fallback shown with scripts
// off). Every node is built with createElement and textContent.

import {
  type Config,
  FormFailure,
  messageFor,
  next,
  readConfig,
  Sender,
  type State,
} from "./logic.js";
import { mergeStrings, type Strings } from "./strings.js";
import { pinSenderWasm, type WasmPin, wasmUrl } from "./wasm.js";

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
:focus-visible { outline: 2px solid var(--nightside-form-focus-color, currentColor); outline-offset: 2px; }
p { margin: 0; }
form[data-state="failed"] p { color: var(--nightside-form-error-color, #b00020); }
`;

let wasmPin: WasmPin | undefined;

/** Options of `define`. */
export interface DefineOptions {
  /**
   * The sender WebAssembly module and its SHA-256 in hex. The one-file
   * script sets it; with it the module is checked before it is
   * instantiated, and an element's `wasm` attribute may move it on the
   * same origin. Without it, @starside-io/nightside loads its own module.
   */
  wasm?: WasmPin;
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
  status: HTMLParagraphElement;
}

function make<K extends keyof HTMLElementTagNameMap>(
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
// class is then defined over an empty one and never registered.
const Base: typeof HTMLElement =
  typeof HTMLElement === "undefined" ? (class {} as unknown as typeof HTMLElement) : HTMLElement;

export class NightsideForm extends Base {
  static readonly observedAttributes = ["to", "fingerprint", "profile", "type", "wasm"];

  #strings: Strings = mergeStrings(undefined);
  #parts: Parts | undefined;
  #state: State = "idle";
  #failure: FormFailure | undefined;
  /** Set when the attributes are refused: the form stays disabled. */
  #refused = false;
  #sender: Sender | undefined;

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
    const status = make("p", "status", { role: "status", "aria-live": "polite" });
    fieldset.append(messageLabel, message, fromLabel, from, filesLabel, files, submit);
    form.append(fieldset, status);
    root.append(style, form);
    form.addEventListener("submit", (event) => {
      event.preventDefault();
      void this.#submit();
    });
    form.addEventListener("input", () => this.#edit());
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
      status,
    };
  }

  /** Reads the attributes again; a change starts over with a new descriptor. */
  #configure(): void {
    const config = readConfig({
      to: this.getAttribute("to"),
      fingerprint: this.getAttribute("fingerprint"),
      profile: this.getAttribute("profile"),
      type: this.getAttribute("type"),
    });
    this.#sender = undefined;
    if (config instanceof FormFailure) {
      this.#refuse(config);
      return;
    }
    if (wasmPin !== undefined) {
      const url = wasmUrl(this.getAttribute("wasm"), document.baseURI, wasmPin);
      if (url === undefined) {
        this.#refuse(new FormFailure("wasmInvalid"));
        return;
      }
      pinSenderWasm(url, wasmPin.sha256);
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

  #edit(): void {
    if (this.#refused || this.#state === "working") {
      return;
    }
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
    if (parts === undefined || sender === undefined || this.#refused || to === undefined) {
      return;
    }
    // Disabling the fieldset drops focus; it comes back to the button after.
    const focused = this.shadowRoot?.activeElement !== null;
    this.#state = to;
    this.#failure = undefined;
    this.#render();
    try {
      await sender.submit({
        message: parts.message.value,
        from: parts.from.value,
        files: Array.from(parts.files.files ?? []),
      });
      // Clears the message, the sender details and the file list. Nothing
      // typed is kept.
      parts.form.reset();
      this.#state = "sent";
    } catch (e) {
      this.#state = "failed";
      this.#failure =
        e instanceof FormFailure ? e : new FormFailure("failed", undefined, { cause: e });
    }
    this.#render();
    if (focused) {
      parts.submit.focus();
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
    parts.fieldset.disabled = working || this.#refused;
    parts.form.dataset.state = this.#state;
    parts.form.setAttribute("aria-busy", working ? "true" : "false");
    let status = "";
    if (working) {
      status = s.working;
    } else if (this.#state === "sent") {
      status = s.sent;
    } else if (this.#state === "failed" && this.#failure !== undefined) {
      status = messageFor(this.#failure, s);
    }
    parts.status.textContent = status;
  }
}

/**
 * Registers <nightside-form>, once. Importing this package registers
 * nothing; the one-file script calls this for you.
 */
export function define(options: DefineOptions = {}): void {
  if (options.wasm !== undefined) {
    wasmPin = options.wasm;
  }
  if (customElements.get(TAG) === undefined) {
    customElements.define(TAG, NightsideForm);
  }
}
