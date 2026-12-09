// SPDX-License-Identifier: Apache-2.0 OR MIT
// The JS binding: nightside-core compiled to WebAssembly, through the built
// @starside-io/nightside (packages/js/dist) and @starside-io/nightside-drop (packages/drop/dist),
// imported by path (run `pnpm install` and `pnpm build` first). The drop
// runs as a child process from its own dist/serve.js.

import { existsSync, readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { pathToFileURL } from "node:url";
import { chunkFiles, startServer } from "../lib/util.mjs";

/** Why checks 8 to 10 do not apply to this binding yet. */
/** The bytes of a fileStore name: lower-case base32hex without padding. */
function base32hex(name) {
  const alphabet = "0123456789abcdefghijklmnopqrstuv";
  const out = [];
  let bits = 0;
  let value = 0;
  for (const c of name) {
    value = ((value << 5) | alphabet.indexOf(c)) & 0xfff;
    bits += 5;
    if (bits >= 8) {
      out.push((value >>> (bits - 8)) & 255);
      bits -= 8;
    }
  }
  return new Uint8Array(out);
}

const LATER = "JavaScript bindings for receipts, replies and discovery arrive with the 0.4 library work";

export function create(root) {
  const jsDist = join(root, "packages/js/dist/index.js");
  const dropDist = join(root, "packages/drop/dist/index.js");
  const serveJs = join(root, "packages/drop/dist/serve.js");
  let js;
  let drop;
  const load = async () => {
    js ??= await import(pathToFileURL(jsDist).href);
    drop ??= await import(pathToFileURL(dropDist).href);
  };

  const normalize = (opened) => ({
    id: opened.id,
    type: opened.type,
    from: opened.from,
    parts: opened.parts.map((p) => ({
      kind: p.kind,
      name: p.name,
      media: p.media,
      bytes: p.bytes,
    })),
  });

  const sealOptions = (message, suite) => ({
    message: message.text,
    files: message.files.map((f) => ({ name: f.name, bytes: f.bytes })),
    ...(message.from === undefined ? {} : { from: message.from }),
    ...(suite === undefined ? {} : { suite }),
  });

  /**
   * Runs a call that may be refused. A refusal is a NightsideError; any
   * other error means this adapter called the package wrongly, so it is
   * marked `harness` and does not count as a rejection.
   */
  const refusable = async (call) => {
    try {
      return await call();
    } catch (e) {
      if (!(e instanceof js.NightsideError)) {
        e.harness = true;
      }
      throw e;
    }
  };

  /** An armor call, with the failure class of a refusal as `armorClass`. */
  const ARMOR_CLASSES = {
    "armor-invalid": "invalid",
    "armor-too-large": "too-large",
    "envelope-invalid": "not-an-envelope",
  };
  const armorCall = (call) =>
    refusable(call).catch((e) => {
      if (!e.harness) {
        e.armorClass = ARMOR_CLASSES[e.code];
        e.harness = e.armorClass === undefined;
      }
      throw e;
    });

  /** The drops listen on plain http; their addresses say https on loopback. */
  const plainFetch = (url, init) => fetch(String(url).replace(/^https:/, "http:"), init);

  return {
    name: "js",

    available() {
      for (const path of [jsDist, dropDist, serveJs]) {
        if (!existsSync(path)) {
          return `${path} not found; run "pnpm install" and "pnpm build"`;
        }
      }
      return null;
    },

    decode:
      "@starside-io/nightside has no decode-only call: readDescriptor also verifies both signatures, " +
      "which the placeholder signatures of the encoding vectors cannot pass, and there is no " +
      "header, manifest or envelope decoder",

    async readDescriptor(path) {
      await load();
      const d = await refusable(() => js.readDescriptor(new Uint8Array(readFileSync(path))));
      return { fingerprint: d.fingerprint };
    },

    async open(envelope, keys) {
      await load();
      const opened = await refusable(() =>
        js.open(
          envelope,
          keys.map((k) => ({ kid: k.kid, suite: k.suite, privateKey: k.privateKey })),
        ),
      );
      return normalize(opened);
    },

    // Check 5. @starside-io/nightside/armor. A refusal carries the A3
    // failure class: `invalid`, `too-large`, or `not-an-envelope` (armor).
    armor: {
      async encode(envelope) {
        await load();
        return new TextEncoder().encode(await armorCall(() => js.armor(envelope)));
      },
      async decode(path, compactCap) {
        await load();
        return armorCall(() => js.dearmor(new Uint8Array(readFileSync(path)), compactCap));
      },
      async readFile(path, compactCap) {
        await load();
        return armorCall(() =>
          js.readNightsideFile(new Uint8Array(readFileSync(path)), compactCap),
        );
      },
    },

    // Checks 8 to 10.
    receipts: LATER,
    replies: LATER,
    discovery: LATER,

    deterministicSeal:
      "seal() reads its 32 bytes of entropy from crypto.getRandomValues and has no option to " +
      "supply them; the sealed vectors also set media text/plain on the text part, which " +
      "seal() never sets",

    async seal(owner, message, suite) {
      await load();
      const sealed = await js.seal(owner.descriptor, {
        ...sealOptions(message, suite),
        fingerprint: owner.fingerprint,
      });
      return sealed.envelope;
    },

    async dropStarts(path) {
      await load();
      await drop.createDrop({
        descriptor: new Uint8Array(readFileSync(path)),
        store: drop.memoryStore(),
      });
    },

    async startDrop(
      descriptorPath,
      {
        port = 0,
        room = true,
        dir,
        noScript = false,
        clock,
        uploads = true,
        maxOpenUploads,
        receipts = true,
      },
    ) {
      return startServer(process.execPath, [
        serveJs,
        "--descriptor",
        descriptorPath,
        "--store",
        join(dir, "store"),
        "--listen",
        `127.0.0.1:${port}`,
        ...(room ? [] : ["--quota", "0"]),
        ...(noScript ? ["--no-script"] : []),
        ...(clock === undefined ? [] : ["--insecure-test-clock", String(clock)]),
        ...(uploads ? [] : ["--no-uploads"]),
        ...(maxOpenUploads === undefined ? [] : ["--max-open-uploads", String(maxOpenUploads)]),
        ...(receipts ? [] : ["--no-receipts"]),
      ]);
    },
    /** Chunk files of the drop's store in `dir` (fileStore: store/c/GROUP/SLOT). */
    chunkFiles: (dir) => chunkFiles(join(dir, "store")),
    /**
     * Every entry of the drop's store in `dir`, `{ key, value }`: fileStore
     * keeps one file per entry named by its key in base32hex (a chunk in
     * store/c/GROUP/SLOT), holding be(expiry, 8) and the value.
     */
    storeEntries(dir) {
      const store = join(dir, "store");
      const out = [];
      const add = (name, path) => {
        out.push({ key: base32hex(name), value: new Uint8Array(readFileSync(path).subarray(8)) });
      };
      for (const name of readdirSync(store)) {
        if (name.startsWith(".")) {
          continue;
        }
        if (name === "c") {
          for (const group of readdirSync(join(store, "c"))) {
            for (const slot of readdirSync(join(store, "c", group))) {
              const key = new Uint8Array([...base32hex(group), ...base32hex(slot)]);
              out.push({
                key,
                value: new Uint8Array(readFileSync(join(store, "c", group, slot)).subarray(8)),
              });
            }
          }
        } else {
          add(name, join(store, name));
        }
      }
      return out;
    },
    dropVia: "serve.js passes no carrier address to the drop, so a request cannot come `via` one",

    client: {
      steps: {},
      async session(owner, address) {
        await load();
        const options = { fetch: plainFetch };
        const ids = new Map();
        let d;
        return {
          async descriptor() {
            d = await js.getDescriptor(address, {
              fetch: plainFetch,
              fingerprint: owner.fingerprint,
            });
            return d.fingerprint;
          },
          async send(message) {
            const sealed = await js.seal(d, sealOptions(message));
            const sent = await js.send(d, sealed, options);
            ids.set(sent.idText, sent.id);
            return sent.idText;
          },
          async list() {
            const page = await js.inbox(d, owner.signing, options);
            for (const e of page.entries) {
              ids.set(e.idText, e.id);
            }
            return page.entries.map((e) => e.idText);
          },
          async fetchOpen(id) {
            const envelope = await js.fetchMessage(d, owner.signing, ids.get(id), options);
            return normalize(await js.open(envelope, owner.keys));
          },
          async ack(id) {
            await js.ack(d, owner.signing, [ids.get(id)], options);
          },
        };
      },
    },
  };
}
