// SPDX-License-Identifier: Apache-2.0 OR MIT
// The wasm hash check of the one-file script (spec/carriers/http.md H16,
// "Form hash"): a module whose SHA-256 is not the pinned one is never
// instantiated, and the form fails before it contacts any drop.

import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import { readConfig, Sender } from "../dist/logic.js";
import {
  fetchVerified,
  IntegrityError,
  pinSenderWasm,
  sha256Hex,
  siblingUrl,
  wasmUrl,
} from "../dist/wasm.js";

const moduleBytes = new Uint8Array(
  readFileSync(
    new URL(
      "wasm/sender/nightside_wasm_bg.wasm",
      import.meta.resolve("@starside-io/nightside/seal"),
    ),
  ),
);
const moduleHash = createHash("sha256").update(moduleBytes).digest("hex");
const PIN_URL = new URL("https://www.example.org/assets/nightside-form.wasm");

const serve = (bytes, seen = []) => {
  const f = async (url, init) => {
    seen.push({ url: String(url), init });
    return new Response(bytes.slice(), { status: 200 });
  };
  return f;
};

test("sha256Hex is SHA-256", async () => {
  assert.equal(
    await sha256Hex(new TextEncoder().encode("abc")),
    "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
  );
  assert.equal(await sha256Hex(moduleBytes), moduleHash);
});

test("fetchVerified returns the bytes only when their hash is the pinned one", async () => {
  const seen = [];
  const bytes = await fetchVerified({ url: PIN_URL, sha256: moduleHash }, serve(moduleBytes, seen));
  assert.deepEqual(bytes, moduleBytes);
  assert.equal(seen[0].url, PIN_URL.href);
  assert.equal(seen[0].init.credentials, "omit");
  assert.equal(seen[0].init.redirect, "error");
  assert.equal(seen[0].init.referrerPolicy, "no-referrer");

  const tampered = moduleBytes.slice();
  tampered[100] ^= 1;
  await assert.rejects(
    fetchVerified({ url: PIN_URL, sha256: moduleHash }, serve(tampered)),
    IntegrityError,
  );
  await assert.rejects(
    fetchVerified(
      { url: PIN_URL, sha256: moduleHash },
      async () => new Response(null, { status: 404 }),
    ),
    /could not be fetched \(404\)/,
  );
});

test("the wasm attribute may move the module only on the script's origin", () => {
  const pin = { url: PIN_URL, sha256: moduleHash };
  const page = "https://www.example.org/contact/";
  assert.equal(wasmUrl(null, page, pin), PIN_URL);
  assert.equal(wasmUrl("", page, pin), PIN_URL);
  assert.equal(
    wasmUrl("/static/form.wasm", page, pin).href,
    "https://www.example.org/static/form.wasm",
  );
  assert.equal(wasmUrl("form.wasm", page, pin).href, "https://www.example.org/contact/form.wasm");
  assert.equal(wasmUrl("https://cdn.example.net/form.wasm", page, pin), undefined);
  assert.equal(wasmUrl("//cdn.example.net/form.wasm", page, pin), undefined);
  assert.equal(wasmUrl("http://www.example.org/form.wasm", page, pin), undefined);
});

test("the reply and discovery modules sit next to the sender module, wherever it is", () => {
  const reply = { url: new URL("https://www.example.org/assets/nightside-form-reply.wasm") };
  assert.equal(siblingUrl(PIN_URL, reply).href, reply.url.href);
  const moved = wasmUrl("/static/v2/form.wasm", "https://www.example.org/", {
    url: PIN_URL,
    sha256: moduleHash,
  });
  assert.equal(
    siblingUrl(moved, reply).href,
    "https://www.example.org/static/v2/nightside-form-reply.wasm",
  );
});

test("a module that fails the hash check is never instantiated and no drop is contacted", async () => {
  let instantiated = 0;
  const instantiate = WebAssembly.instantiate;
  WebAssembly.instantiate = (...args) => {
    instantiated++;
    return instantiate(...args);
  };
  try {
    const tampered = moduleBytes.slice();
    tampered[tampered.length - 1] ^= 1;
    pinSenderWasm(PIN_URL, moduleHash, serve(tampered));
    let dropContacted = 0;
    const sender = new Sender(
      readConfig({ to: "https://drop.example.com/v1" }),
      undefined,
      async () => {
        dropContacted++;
        return new Response(null, { status: 500 });
      },
    );
    await assert.rejects(sender.submit({ message: "hello", files: [] }), (e) => {
      assert.equal(e.reason, "integrity");
      return true;
    });
    await assert.rejects(sender.descriptor(), (e) => e.reason === "integrity");
    // A file over the compact cap: no upload client loaded, nothing sent.
    let loads = 0;
    const large = new Sender(
      readConfig({ to: "https://drop.example.com/v1" }),
      {
        loadUpload: async () => {
          loads++;
          throw new Error("not expected");
        },
      },
      async () => {
        dropContacted++;
        return new Response(null, { status: 500 });
      },
    );
    await assert.rejects(
      large.submit({ message: "hello", files: [new Blob([new Uint8Array(3 * 1024 * 1024)])] }),
      (e) => e.reason === "integrity",
    );
    assert.equal(loads, 0);
    assert.equal(instantiated, 0);
    assert.equal(dropContacted, 0);
  } finally {
    WebAssembly.instantiate = instantiate;
  }
});
