// SPDX-License-Identifier: Apache-2.0 OR MIT
// The JS binding: nightside-core compiled to WebAssembly, through the built
// @starside-io/nightside (packages/js/dist) and @starside-io/nightside-drop (packages/drop/dist),
// imported by path (run `pnpm install` and `pnpm build` first). The drop
// runs as a child process from its own dist/serve.js.

import { existsSync, readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { pathToFileURL } from "node:url";
import { decode } from "../lib/cbor.mjs";
import { chunkFiles, startServer } from "../lib/util.mjs";
import { bundleFlags } from "./rust.mjs";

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

/** Reads a length-prefixed (u32 little-endian) field of a module layout at `at`. */
function field(bytes, at) {
  const n = new DataView(bytes.buffer, bytes.byteOffset).getUint32(at, true);
  return n === 0xffff_ffff ? [null, at + 4] : [bytes.subarray(at + 4, at + 4 + n), at + 4 + n];
}

const hexOf = (bytes) => Buffer.from(bytes).toString("hex");
const fromHex = (text) => new Uint8Array(Buffer.from(text, "hex"));
const textOf = (bytes) => new TextDecoder().decode(bytes);

/** The suite name of a compact envelope's header (key 2). */
function decodeHeader(envelope) {
  const suite = decode(envelope)[0].get(2);
  return { suite: { 0x0051: "mlkem1024-p384", 0x647a: "xwing" }[suite] };
}

export function create(root) {
  const jsDist = join(root, "packages/js/dist/index.js");
  const dropDist = join(root, "packages/drop/dist/index.js");
  const serveJs = join(root, "packages/drop/dist/serve.js");
  let js;
  let drop;
  // Internal modules of the built package, for what the public API keeps
  // out of reach on purpose: deriving from phrase bytes that are not on
  // the list (the S17 example), checking a reply against bare owner keys
  // (the reply vectors have no descriptor), and the raw DNS calls.
  let internal;
  const load = async () => {
    js ??= await import(pathToFileURL(jsDist).href);
    drop ??= await import(pathToFileURL(dropDist).href);
    const dist = (path) => import(pathToFileURL(join(root, "packages/js/dist", path)).href);
    internal ??= {
      receipt: await dist("internal/receipt.js"),
      reply: await dist("carrier/receipt.js"),
      discovery: await (await dist("internal/discovery-wasm.js")).discoveryWasm(),
      owner: await (await dist("internal/owner-wasm.js")).ownerWasm(),
      sender: await (await dist("internal/sender-wasm.js")).senderWasm(),
    };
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

  /**
   * A receipt, reply or discovery call: a refusal carries the
   * nightside-core or nightside-discovery error name, the NightsideError's
   * `reason`, as `errorName`.
   */
  const named = (call) =>
    refusable(call).catch((e) => {
      if (!e.harness) {
        e.errorName = e.reason;
        e.harness = e.reason === undefined;
      }
      throw e;
    });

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
    // Every operation this adapter offers: a check that finds one of
    // these not applicable fails (README.md, "Not applicable").
    supports: [
      "readDescriptor",
      "open",
      "seal",
      "deterministicSeal",
      "dropStarts",
      "startDrop",
      "chunkFiles",
      "storeEntries",
      "dropNoRoom",
      "armor",
      "receipts",
      "receipts.seal",
      "receipts.reply",
      "replies",
      "discovery",
      "client",
      "glue:file",
      "glue:qr",
      "glue:dns",
      "glue:folder",
    ],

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

    // Check 8, and check 11's round trip. PRK_r and the reply seeds are
    // secrets that @starside-io/nightside never hands out, so `derived`
    // names the values this binding reports; the token, the receipt id and
    // both reply public keys come from them, so a wrong PRK_r or seed fails
    // there.
    receipts: {
      derived: [
        "token",
        "token_text",
        "receipt_id",
        "receipt_id_text",
        "reply_public_mlkem1024_p384",
        "reply_public_xwing",
      ],
      async derive(phraseHex) {
        await load();
        const phrase = internal.receipt.canonicalPhrase(fromHex(phraseHex));
        const d = await named(() => internal.receipt.deriveReceipt(phrase));
        return {
          token: hexOf(d.token),
          token_text: d.tokenText,
          receipt_id: hexOf(d.receiptId),
          receipt_id_text: d.receiptIdText,
          reply_public_mlkem1024_p384: hexOf(
            await internal.receipt.replyPublicKey(phrase, "mlkem1024-p384"),
          ),
          reply_public_xwing: hexOf(await internal.receipt.replyPublicKey(phrase, "xwing")),
        };
      },
      async parse(text) {
        await load();
        const phrase = await named(() => js.parsePhrase(text));
        return { canonical: hexOf(new TextEncoder().encode(phrase.words())) };
      },
      // `seal` draws its own phrase (the library takes none from its
      // caller, S17: a fresh phrase per message), so the phrase it drew is
      // returned for the round trip to open the reply with. The entropy is
      // the library's own (crypto.getRandomValues).
      async seal(descriptorPath, _phraseHex, text) {
        await load();
        const descriptor = new Uint8Array(readFileSync(descriptorPath));
        const sealed = await refusable(() =>
          js.seal(descriptor, { message: text, type: "tip/v1", profile: "tip", receipt: true }),
        );
        const d = await internal.receipt.deriveReceipt(sealed.receipt);
        const opened = decodeHeader(sealed.envelope);
        return {
          envelope: sealed.envelope,
          suite: opened.suite,
          envelope_id_text: textOf(internal.sender.envelope_pieces(sealed.envelope).subarray(32, 84)),
          receipt_id: hexOf(d.receiptId),
          receipt_id_text: d.receiptIdText,
          token_text: d.tokenText,
          phrase_hex: hexOf(new TextEncoder().encode(sealed.receipt.words())),
        };
      },
      // Opens `message` with `key`, seals and signs the reply with
      // sealReply, and signs its POST for `addr` at `time` with the owner
      // build, as postReply does.
      async reply(message, key, signing, text, _entropyHex, addr, time, descriptor) {
        await load();
        const opened = await js.open(message, [key]);
        if (!opened.canReply) {
          throw Object.assign(new Error("the message carries no reply target"), {
            harness: true,
          });
        }
        const sealed = await js.sealReply(descriptor, signing, opened.replyTarget, {
          message: text,
        });
        const call = [];
        const u32 = (n) => {
          const b = new Uint8Array(4);
          new DataView(b.buffer).setUint32(0, n, true);
          call.push(b);
        };
        const bytes = (b) => {
          u32(b.length);
          call.push(b);
        };
        u32(5);
        bytes(new TextEncoder().encode(addr));
        const t = new Uint8Array(8);
        new DataView(t.buffer).setBigUint64(0, BigInt(time), true);
        call.push(t);
        bytes(sealed.receiptId);
        bytes(sealed.body);
        const seeds = new Uint8Array([...signing.ed25519Seed, ...signing.mlDsa87Seed]);
        const random = new Uint8Array(32);
        crypto.getRandomValues(random);
        const out = internal.owner.owner_request(
          descriptor,
          new Uint8Array(Buffer.concat(call)),
          seeds,
          random,
        );
        // method, URL, header fields, then the body.
        let at = 0;
        [, at] = field(out, at);
        [, at] = field(out, at);
        const count = new DataView(out.buffer, out.byteOffset).getUint32(at, true);
        at += 4;
        let authorization;
        for (let i = 0; i < count; i++) {
          let name;
          let value;
          [name, at] = field(out, at);
          [value, at] = field(out, at);
          if (textOf(name).toLowerCase() === "authorization") {
            authorization = textOf(value);
          }
        }
        return { body: sealed.body, receipt_id_text: sealed.receiptIdText, authorization };
      },
    },

    // Check 9.
    replies: {
      async verify(path, receiptId, ed25519, mlDsa87) {
        await load();
        const got = await named(() =>
          internal.reply.verifyReplyWithKeys(
            fromHex(ed25519),
            fromHex(mlDsa87),
            fromHex(receiptId),
            new Uint8Array(readFileSync(path)),
          ),
        );
        return { verified: "true", envelope_sha256: hexOf(got.sha256) };
      },
      async open(path, phraseHex) {
        await load();
        const phrase = internal.receipt.canonicalPhrase(fromHex(phraseHex));
        const r = await named(() =>
          internal.reply.openReplyEnvelope(phrase, new Uint8Array(readFileSync(path))),
        );
        return {
          suite: r.suite,
          profile: r.profile,
          type: r.type,
          parts: String(r.parts.length),
          part1: r.parts[0] === undefined ? "-" : hexOf(r.parts[0].bytes),
        };
      },
      // The module decodes the state strictly and gives its status and
      // its reply encoded again; the state is rebuilt from them here.
      async receiptState(path) {
        await load();
        const body = new Uint8Array(readFileSync(path));
        const out = await named(() => internal.sender.read_receipt(200, body));
        const view = new DataView(out.buffer, out.byteOffset);
        const status = view.getUint32(4, true);
        const [reply] = field(out, 8);
        const again =
          reply === null
            ? new Uint8Array([0xa1, 0x01, status])
            : new Uint8Array([0xa2, 0x01, status, 0x02, ...reply]);
        return {
          status: ["unknown", "held", "acknowledged"][status],
          reencoded_same: String(Buffer.compare(Buffer.from(again), Buffer.from(body)) === 0),
          reply: reply === null ? "none" : hexOf(reply),
        };
      },
    },

    // Check 10. Addresses through the public parseAddress; records, the
    // query and answers through the discovery build that resolve uses.
    discovery: {
      async address(text) {
        await load();
        const a = await named(() => js.parseAddress(text));
        if (a.kind === "drop-url") {
          return { kind: a.kind, url: a.url };
        }
        if (a.kind === "key") {
          return {
            kind: "key",
            canonical: a.address,
            fingerprint: a.fingerprint,
            host: a.host,
            descriptor_url: a.descriptorUrl,
          };
        }
        return { kind: "name", canonical: a.address, record_name: a.recordName };
      },
      async records(records) {
        await load();
        const parts = [];
        const u32 = (n) => {
          const b = new Uint8Array(4);
          new DataView(b.buffer).setUint32(0, n, true);
          parts.push(b);
        };
        u32(records.length);
        for (const r of records) {
          u32(r.length);
          for (const s of r) {
            const b = new TextEncoder().encode(s);
            u32(b.length);
            parts.push(b);
          }
        }
        const out = await named(() =>
          internal.discovery.select_record(new Uint8Array(Buffer.concat(parts))),
        );
        let at = 52;
        let d;
        let o;
        [d, at] = field(out, at);
        [, at] = field(out, at);
        [o, at] = field(out, at);
        return {
          k: textOf(out.subarray(0, 52)),
          d_origin: d === null ? "-" : textOf(d),
          o_origin: o === null ? "-" : textOf(o),
        };
      },
      async query(name) {
        await load();
        return { query: hexOf(await named(() => internal.discovery.dns_query(name))) };
      },
      async response(path, name) {
        await load();
        const out = await named(() =>
          internal.discovery.dns_answer(new Uint8Array(readFileSync(path)), name),
        );
        const view = new DataView(out.buffer, out.byteOffset);
        const authenticated = view.getUint32(0, true) === 1;
        let [ttl, at] = field(out, 4);
        const n = view.getUint32(at, true);
        at += 4;
        const records = [];
        for (let i = 0; i < n; i++) {
          const k = view.getUint32(at, true);
          at += 4;
          const strings = [];
          for (let j = 0; j < k; j++) {
            let s;
            [s, at] = field(out, at);
            strings.push(hexOf(s));
          }
          records.push(strings.join(","));
        }
        ttl = ttl === null ? "-" : String(new DataView(ttl.buffer, ttl.byteOffset).getUint32(0, true));
        return {
          records: records.length === 0 ? "-" : records.join(";"),
          authenticated: String(authenticated),
          ttl,
        };
      },
    },

    // Check 2. The sealed vectors cannot be reproduced: seal() takes no
    // entropy, and the build export that does (below) seals to a
    // descriptor's keys with no media type on the text part.
    sealVector:
      "no entry point seals a sealed vector's message: seal() reads its 32 bytes of entropy from " +
      "crypto.getRandomValues and has no option to supply them, and the sender WebAssembly " +
      "build's `seal`, which takes entropy, seals to a descriptor's keys, while the sealed " +
      "vectors seal to bare recipient keys with media text/plain on the text part",
    // Check 2, one message with given entropy: the `seal` export of the
    // sender WebAssembly build (an internal module of the built package),
    // the call seal() makes with its own entropy, given the request layout
    // seal() writes (packages/js/src/seal.ts, internal/layout.ts).
    async deterministicSeal(owner, { phraseHex, text, entropyHex }) {
      await load();
      const parts = [];
      const u32 = (n) => {
        const b = new Uint8Array(4);
        new DataView(b.buffer).setUint32(0, n, true);
        parts.push(b);
      };
      const bytes = (b) => {
        u32(b.length);
        parts.push(b);
      };
      const absent = () => u32(0xffff_ffff);
      absent(); // fingerprint
      bytes(new TextEncoder().encode("tip/v1"));
      bytes(new TextEncoder().encode("tip"));
      bytes(new TextEncoder().encode("xwing"));
      absent(); // from
      bytes(new TextEncoder().encode(text));
      u32(0); // files
      bytes(fromHex(phraseHex));
      const request = new Uint8Array(Buffer.concat(parts));
      const out = await refusable(() =>
        internal.sender.seal(new Uint8Array(owner.descriptor), request, fromHex(entropyHex)),
      );
      return new Uint8Array(out.subarray(32));
    },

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
        formBundle,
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
        ...bundleFlags(formBundle),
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
