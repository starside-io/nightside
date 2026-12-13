// SPDX-License-Identifier: Apache-2.0 OR MIT
// A small stand-in for the DOM, enough to run <nightside-form> and
// <nightside-receipt> under `node --test`: elements with attributes,
// children, text, shadow roots, events that bubble, forms that reset, and
// a custom element registry. Also records every touch of browser storage
// (cookies, localStorage, sessionStorage, IndexedDB, the Cache API), and
// can dump a whole tree as text to look for what must not be in it.
// Install it before importing the elements: they pick their base class at
// import.

class FakeNode {
  constructor() {
    this.childNodes = [];
    this.parentNode = null;
    this.listeners = new Map();
  }

  append(...nodes) {
    for (const n of nodes) {
      const node = typeof n === "string" ? new FakeText(n) : n;
      node.parentNode?.removeChild(node);
      node.parentNode = this;
      this.childNodes.push(node);
    }
  }

  removeChild(node) {
    const i = this.childNodes.indexOf(node);
    if (i >= 0) {
      this.childNodes.splice(i, 1);
    }
    node.parentNode = null;
  }

  replaceChildren(...nodes) {
    for (const child of [...this.childNodes]) {
      this.removeChild(child);
    }
    this.append(...nodes);
  }

  get textContent() {
    return this.childNodes.map((c) => c.textContent).join("");
  }

  set textContent(value) {
    this.replaceChildren();
    if (value !== null && value !== undefined && value !== "") {
      this.append(new FakeText(String(value)));
    }
  }

  addEventListener(type, listener) {
    const list = this.listeners.get(type) ?? [];
    list.push(listener);
    this.listeners.set(type, list);
  }

  removeEventListener(type, listener) {
    const list = this.listeners.get(type) ?? [];
    this.listeners.set(
      type,
      list.filter((l) => l !== listener),
    );
  }

  dispatchEvent(event) {
    event.target ??= this;
    for (let node = this; node !== null; node = node.parentNode) {
      for (const listener of node.listeners.get(event.type) ?? []) {
        listener.call(node, event);
      }
      if (!event.bubbles) {
        break;
      }
    }
    return !event.defaultPrevented;
  }

  /** The shadow root or document this node is in. */
  get rootNode() {
    let node = this;
    while (node.parentNode !== null) {
      node = node.parentNode;
    }
    return node;
  }
}

class FakeText extends FakeNode {
  constructor(data) {
    super();
    this.data = data;
  }

  get textContent() {
    return this.data;
  }

  set textContent(value) {
    this.data = String(value);
  }
}

class FakeEvent {
  constructor(type, { bubbles = false } = {}) {
    this.type = type;
    this.bubbles = bubbles;
    this.defaultPrevented = false;
    this.target = undefined;
  }

  preventDefault() {
    this.defaultPrevented = true;
  }
}

const BOOLEAN = ["hidden", "disabled", "required", "multiple"];

class FakeElement extends FakeNode {
  constructor(tagName = "div") {
    super();
    this.tagName = tagName.toUpperCase();
    this.attributes = new Map();
    this.value = "";
    this.files = null;
    this.dataset = new Proxy(
      {},
      {
        set: (_t, key, value) => {
          this.setAttribute(`data-${String(key)}`, value);
          return true;
        },
        get: (_t, key) => this.getAttribute(`data-${String(key)}`) ?? undefined,
      },
    );
  }

  setAttribute(name, value) {
    const old = this.getAttribute(name);
    this.attributes.set(name, String(value));
    const observed = this.constructor.observedAttributes;
    if (Array.isArray(observed) && observed.includes(name)) {
      this.attributeChangedCallback?.(name, old, String(value));
    }
  }

  getAttribute(name) {
    return this.attributes.has(name) ? this.attributes.get(name) : null;
  }

  hasAttribute(name) {
    return this.attributes.has(name);
  }

  removeAttribute(name) {
    const old = this.getAttribute(name);
    this.attributes.delete(name);
    const observed = this.constructor.observedAttributes;
    if (Array.isArray(observed) && observed.includes(name)) {
      this.attributeChangedCallback?.(name, old, null);
    }
  }

  focus() {
    const root = this.rootNode;
    if (root instanceof FakeShadowRoot) {
      root.activeElement = this;
    }
  }

  /** Disabled itself or inside a disabled fieldset. */
  get inert() {
    for (let node = this; node !== null; node = node.parentNode) {
      if (node instanceof FakeElement && node.disabled) {
        return true;
      }
    }
    return false;
  }

  /** A click: a submit button submits its form, as a browser does. */
  click() {
    if (this.inert) {
      return;
    }
    this.dispatchEvent(new FakeEvent("click", { bubbles: true }));
    if (this.tagName === "BUTTON" && this.getAttribute("type") === "submit") {
      let form = this.parentNode;
      while (form !== null && form.tagName !== "FORM") {
        form = form.parentNode;
      }
      form?.dispatchEvent(new FakeEvent("submit", { bubbles: true }));
    }
  }

  reset() {
    for (const node of walk(this)) {
      if (
        node instanceof FakeElement &&
        (node.tagName === "INPUT" || node.tagName === "TEXTAREA")
      ) {
        node.value = "";
        node.files = null;
      }
    }
  }
}

for (const name of BOOLEAN) {
  Object.defineProperty(FakeElement.prototype, name, {
    get() {
      return this.hasAttribute(name);
    },
    set(value) {
      if (value) {
        this.attributes.set(name, "");
      } else {
        this.attributes.delete(name);
      }
    },
  });
}

class FakeShadowRoot extends FakeNode {
  constructor(host) {
    super();
    this.host = host;
    this.activeElement = null;
  }
}

class FakeHTMLElement extends FakeElement {
  constructor() {
    super("custom");
    this.shadowRoot = null;
    this.connected = false;
  }

  attachShadow() {
    this.shadowRoot = new FakeShadowRoot(this);
    return this.shadowRoot;
  }

  get isConnected() {
    return this.connected;
  }
}

/** Every node under `root`, `root` included, through shadow roots. */
export function* walk(root) {
  yield root;
  if (root.shadowRoot) {
    yield* walk(root.shadowRoot);
  }
  for (const child of root.childNodes ?? []) {
    yield* walk(child);
  }
}

/**
 * Everything a tree holds as text: every text node, every attribute name
 * and value, and the value of every field. What must never be in the page
 * must not be in this.
 */
export function dump(root) {
  const out = [];
  for (const node of walk(root)) {
    if (node instanceof FakeText) {
      out.push(node.data);
    }
    if (node instanceof FakeElement) {
      for (const [name, value] of node.attributes) {
        out.push(`${name}=${value}`);
      }
      out.push(node.value);
    }
  }
  return out.join("\n");
}

/** The first node under `root` whose `part` is `part`. */
export function part(root, name) {
  for (const node of walk(root)) {
    if (node instanceof FakeElement && node.getAttribute("part") === name) {
      return node;
    }
  }
  return undefined;
}

/** Every node under `root` whose `part` is `part`. */
export function parts(root, name) {
  return [...walk(root)].filter(
    (node) => node instanceof FakeElement && node.getAttribute("part") === name,
  );
}

const STORAGE = ["localStorage", "sessionStorage", "indexedDB", "caches"];

/**
 * Installs the fake DOM on globalThis, and storage objects that count every
 * touch. Returns the registry and the storage counter.
 */
export function installDom({ baseURI = "https://www.example.org/contact/" } = {}) {
  const registry = new Map();
  const storage = { touches: [] };
  globalThis.HTMLElement = FakeHTMLElement;
  globalThis.customElements = {
    get: (name) => registry.get(name),
    define: (name, Class) => registry.set(name, Class),
  };
  globalThis.document = {
    baseURI,
    createElement: (tag) => new FakeElement(tag),
    get cookie() {
      storage.touches.push("document.cookie read");
      return "";
    },
    set cookie(_value) {
      storage.touches.push("document.cookie written");
    },
  };
  for (const name of STORAGE) {
    Object.defineProperty(globalThis, name, {
      configurable: true,
      get() {
        storage.touches.push(name);
        return new Proxy(
          {},
          {
            get(_t, key) {
              storage.touches.push(`${name}.${String(key)}`);
              return () => undefined;
            },
          },
        );
      },
    });
  }
  return { registry, storage };
}

/** Puts an element on the page, as a browser does when it is inserted. */
export function connect(element) {
  element.connected = true;
  element.connectedCallback?.();
  return element;
}

/** Takes an element off the page. */
export function disconnect(element) {
  element.connected = false;
  element.disconnectedCallback?.();
}

/** Resolves once `test()` is true; fails after `ms`. */
export async function until(test, ms = 20_000) {
  const start = Date.now();
  while (!test()) {
    if (Date.now() - start > ms) {
      throw new Error(`timed out after ${ms} ms waiting for ${test}`);
    }
    await new Promise((done) => setTimeout(done, 2));
  }
}

/**
 * The text of every text node under `root`, through shadow roots, joined
 * with nothing between, as a page's text content reads: the items of a list
 * run together.
 */
export function text(root) {
  return [...walk(root)]
    .filter((node) => node instanceof FakeText)
    .map((node) => node.data)
    .join("");
}
