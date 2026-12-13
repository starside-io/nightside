// SPDX-License-Identifier: Apache-2.0 OR MIT
// The Rust binding: nightside-core through the `nightside` CLI and the
// `nightside-drop` server, both run as built binaries
// (cargo build -p nightside-cli -p nightside-drop). Everything goes through
// their command lines; nothing is linked.
//
// Armor (check 5) goes through `armor-tool`, an example binary of
// nightside-armor (crates/nightside-armor/examples/armor-tool.rs), until the
// CLI reads and writes armor itself. If it is not built, the adapter builds
// it once with cargo.
//
// Receipts, replies and discovery (checks 8 to 10) go through two more
// example binaries, `receipt-tool` of nightside-core
// (crates/nightside-core/examples/receipt-tool.rs) and `discovery-tool` of
// nightside-discovery (crates/nightside-discovery/examples/discovery-tool.rs),
// until the CLI has receipts and resolves addresses itself. Each is built
// once with cargo if missing.
//
// The CLI opens with a key file, its own private format (documented in
// crates/nightside-cli/src/keyfile.rs). To open with a vector's keys, this
// adapter writes a key file holding them, one device per key.

import { existsSync, mkdirSync, readdirSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { decode, encode } from "../lib/cbor.mjs";
import { chunkFiles, makeTemp, run, startServer, utf8 } from "../lib/util.mjs";

/**
 * The drop flags of a form bundle `{ script, wasm, replyWasm?, discoveryWasm? }`
 * of file paths (spec/carriers/http.md H21, decision 78), the same for both
 * drops.
 */
export function bundleFlags(bundle) {
  if (bundle === undefined) {
    return [];
  }
  return [
    "--form-script",
    bundle.script,
    "--form-wasm",
    bundle.wasm,
    ...(bundle.replyWasm === undefined ? [] : ["--form-reply-wasm", bundle.replyWasm]),
    ...(bundle.discoveryWasm === undefined ? [] : ["--form-discovery-wasm", bundle.discoveryWasm]),
  ];
}

const ARMOR_TOOL_BUILD = ["build", "-p", "nightside-armor", "--example", "armor-tool"];
const RECEIPT_TOOL_BUILD = [
  "build",
  "-p",
  "nightside-core",
  "--example",
  "receipt-tool",
  "--features",
  "seal,open,receipt,hazmat",
];
const DISCOVERY_TOOL_BUILD = ["build", "-p", "nightside-discovery", "--example", "discovery-tool"];

const SUITE_IDS = { "mlkem1024-p384": 0x0051, xwing: 0x647a };
const SUITE_NAMES = Object.fromEntries(Object.entries(SUITE_IDS).map(([k, v]) => [v, k]));
const KINDS = { 1: "text", 2: "json", 3: "file", 4: "secret", 5: "ref" };
const PLAIN = "--insecure-plain-http-loopback";

export function create(root) {
  const cli = process.env.NIGHTSIDE_CLI ?? join(root, "target/debug/nightside");
  const dropBin = process.env.NIGHTSIDE_DROP ?? join(root, "target/debug/nightside-drop");
  const armorTool =
    process.env.NIGHTSIDE_ARMOR_TOOL ?? join(root, "target/debug/examples/armor-tool");
  let armorBuilt;
  const receiptTool =
    process.env.NIGHTSIDE_RECEIPT_TOOL ?? join(root, "target/debug/examples/receipt-tool");
  const discoveryTool =
    process.env.NIGHTSIDE_DISCOVERY_TOOL ?? join(root, "target/debug/examples/discovery-tool");
  const toolBuilds = new Map();
  let scratch;
  let counter = 0;
  const fresh = (label) => {
    scratch ??= makeTemp("rust");
    const dir = join(scratch, `${label}-${++counter}`);
    mkdirSync(dir, { recursive: true });
    return dir;
  };

  /**
   * Runs the CLI. Exit 1 is a refusal; exit 2 is a usage error, which
   * means this adapter called it wrongly, so it is marked `harness` and a
   * check that expects a rejection does not count it as one.
   */
  async function nightside(args, what) {
    const out = await run(cli, args);
    if (out.code !== 0) {
      const error = new Error(`nightside ${what} failed (exit ${out.code}): ${out.stderr.trim()}`);
      error.harness = out.code !== 1;
      throw error;
    }
    return out;
  }

  /** Builds armor-tool once if it is missing; a failed build is a harness error. */
  function ensureArmorTool() {
    armorBuilt ??= (async () => {
      if (existsSync(armorTool)) {
        return;
      }
      const out = await run("cargo", ARMOR_TOOL_BUILD, { cwd: root });
      if (out.code !== 0 || !existsSync(armorTool)) {
        const error = new Error(`cargo ${ARMOR_TOOL_BUILD.join(" ")} failed: ${out.stderr.trim()}`);
        error.harness = true;
        throw error;
      }
    })();
    return armorBuilt;
  }

  /**
   * Runs armor-tool. Exit 1 is a refusal, whose class starts its stderr;
   * anything else that is not 0 is a harness error.
   */
  async function runArmorTool(args) {
    await ensureArmorTool();
    const out = await run(armorTool, args);
    if (out.code === 0) {
      return new Uint8Array(out.stdout);
    }
    const error = new Error(`armor-tool ${args[0]} (exit ${out.code}): ${out.stderr.trim()}`);
    if (out.code === 1) {
      error.armorClass = out.stderr.split(":")[0];
    } else {
      error.harness = true;
    }
    throw error;
  }

  /** Builds an example binary once if it is missing; a failed build is a harness error. */
  function ensureTool(path, build) {
    if (!toolBuilds.has(path)) {
      toolBuilds.set(
        path,
        (async () => {
          if (existsSync(path)) {
            return;
          }
          const out = await run("cargo", build, { cwd: root });
          if (out.code !== 0 || !existsSync(path)) {
            const error = new Error(`cargo ${build.join(" ")} failed: ${out.stderr.trim()}`);
            error.harness = true;
            throw error;
          }
        })(),
      );
    }
    return toolBuilds.get(path);
  }

  /**
   * Runs receipt-tool or discovery-tool and reads its `name value` lines.
   * Exit 1 is a refusal, whose error name starts its stderr and is set as
   * `errorName`; anything else that is not 0 is a harness error.
   */
  async function runTool(path, build, args) {
    await ensureTool(path, build);
    const out = await run(path, args);
    if (out.code === 0) {
      const fields = {};
      for (const line of out.stdout.toString("utf8").split("\n")) {
        const at = line.indexOf(" ");
        if (at > 0) {
          fields[line.slice(0, at)] = line.slice(at + 1);
        }
      }
      return fields;
    }
    const error = new Error(`${args[0]} (exit ${out.code}): ${out.stderr.trim()}`);
    if (out.code === 1) {
      error.errorName = out.stderr.split(":")[0];
    } else {
      error.harness = true;
    }
    throw error;
  }
  const receiptTool$ = (args) => runTool(receiptTool, RECEIPT_TOOL_BUILD, args);
  const discoveryTool$ = (args) => runTool(discoveryTool, DISCOVERY_TOOL_BUILD, args);
  const inFile = (label, contents) => {
    const path = join(fresh(label), "input");
    writeFileSync(path, contents);
    return path;
  };

  /** Writes a key file (mode 0600) holding `keys`, one device per kid. */
  function writeKeyFile(dir, keys, owner) {
    const byKid = new Map();
    for (const k of keys) {
      const id = Buffer.from(k.kid).toString("hex");
      if (!byKid.has(id)) {
        byKid.set(
          id,
          new Map([
            [1, k.kid],
            [2, new Map()],
            [3, new Map()],
          ]),
        );
      }
      byKid.get(id).get(2).set(SUITE_IDS[k.suite], k.privateKey);
      byKid.get(id).get(3).set(SUITE_IDS[k.suite], k.publicKey);
    }
    const devices = [...byKid.values()];
    const file = new Map([
      [1, 1],
      [
        2,
        new Map([
          [-19, owner?.ed25519Seed ?? new Uint8Array(32).fill(1)],
          [-50, owner?.mlDsa87Seed ?? new Uint8Array(32).fill(2)],
        ]),
      ],
      [3, devices],
    ]);
    const path = join(dir, "key.cbor");
    writeFileSync(path, encode(file), { mode: 0o600 });
    return path;
  }

  /** The manifest `nightside open` and `inbox` print, as an opened message. */
  function parseManifest(text) {
    const str = (re, s) => {
      const m = s.match(re);
      return m ? JSON.parse(m[1]) : undefined;
    };
    const [top, ...blocks] = text.split(/\/ part \d+ \/ \{/);
    const parts = blocks.map((block) => {
      const kind = KINDS[Number(block.match(/\/ kind \/ 1: (\d+)/)[1])];
      return {
        kind,
        name: str(/\/ name \/ 2: ("(?:[^"\\]|\\.)*")/, block),
        media: str(/\/ media \/ 3: ("(?:[^"\\]|\\.)*")/, block),
      };
    });
    return {
      type: str(/\/ type \/ 1: ("(?:[^"\\]|\\.)*")/, top),
      from: str(/\/ from \/ 2: ("(?:[^"\\]|\\.)*")/, top),
      parts,
    };
  }

  /** Opened message from a printed manifest and the part-n files in `dir`. */
  function readOpened(manifest, dir) {
    const opened = parseManifest(manifest);
    opened.parts.forEach((part, i) => {
      part.bytes = new Uint8Array(readFileSync(join(dir, `part-${i + 1}`)));
    });
    return opened;
  }

  /** Writes a message's inputs as files and returns the seal options. */
  function messageArgs(dir, message) {
    const args = [];
    const text = join(dir, "message.txt");
    writeFileSync(text, utf8(message.text));
    args.push("--message", text);
    if (message.from !== undefined) {
      args.push("--from", message.from);
    }
    message.files.forEach((f, i) => {
      // The CLI names a part after the file's last path component.
      const sub = join(dir, `file-${i}`);
      mkdirSync(sub);
      writeFileSync(join(sub, f.name), f.bytes);
      args.push("--file", join(sub, f.name));
    });
    return args;
  }

  return {
    name: "rust",
    // Every operation this adapter offers: a check that finds one of
    // these not applicable fails (README.md, "Not applicable").
    supports: [
      "decode",
      "readDescriptor",
      "open",
      "seal",
      "deterministicSeal",
      "makeOwner",
      "dropStarts",
      "startDrop",
      "chunkFiles",
      "storeEntries",
      "dropVia",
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
      for (const [bin, crate] of [
        [cli, "nightside-cli"],
        [dropBin, "nightside-drop"],
      ]) {
        if (!existsSync(bin)) {
          return `${bin} not found; run "cargo build -p ${crate}"`;
        }
      }
      return null;
    },

    // Check 1. `inspect --as KIND` decodes strictly; for a descriptor it
    // also reports whether the signatures verify and the fingerprint.
    async decode(object, path) {
      await nightside(["inspect", path, "--as", object], "inspect");
    },

    async readDescriptor(path) {
      const out = await nightside(["inspect", path, "--as", "descriptor"], "inspect");
      const text = out.stdout.toString("utf8");
      const verdict = text.match(/\/ signatures: ([^/]*) \//)?.[1]?.trim();
      if (verdict !== "verify") {
        throw new Error(`signatures: ${verdict}`);
      }
      return { fingerprint: text.match(/\/ fingerprint: ([a-z2-7]{52}) \//)?.[1] };
    },

    async open(envelope, keys) {
      const dir = fresh("open");
      const key = writeKeyFile(dir, keys);
      const envelopePath = join(dir, "envelope.nightside");
      writeFileSync(envelopePath, envelope);
      const outDir = join(dir, "out");
      const out = await nightside(
        ["open", envelopePath, "--out-dir", outDir, "--key", key],
        "open",
      );
      return readOpened(out.stdout.toString("utf8"), outDir);
    },

    // Check 5, through armor-tool (see the top of this file).
    armor: {
      async encode(envelope) {
        const path = join(fresh("armor"), "envelope.nightside");
        writeFileSync(path, envelope);
        return runArmorTool(["armor", path]);
      },
      decode: (path, compactCap) => runArmorTool(["dearmor", path, String(compactCap)]),
      readFile: (path, compactCap) => runArmorTool(["file", path, String(compactCap)]),
    },

    // Check 8, through receipt-tool (see the top of this file).
    receipts: {
      derive: (phraseHex) => receiptTool$(["derive", phraseHex]),
      parse: (text) => receiptTool$(["parse", inFile("phrase", text)]),
      // Check 11's round trip, until the CLI seals with a receipt.
      async seal(descriptorPath, phraseHex, text, entropyHex) {
        const out = join(fresh("seal"), "message.nightside");
        const fields = await receiptTool$([
          "seal",
          descriptorPath,
          phraseHex,
          inFile("text", text),
          entropyHex,
          out,
        ]);
        return { ...fields, envelope: new Uint8Array(readFileSync(out)) };
      },
      // Check 11's round trip, until the CLI replies: opens `message` with
      // `key` (`{ kid, suite, privateKey }`), seals and signs the reply with
      // the owner's `signing` seeds, and signs its POST for `addr` at `time`.
      async reply(message, key, signing, text, entropyHex, addr, time) {
        const dir = fresh("reply");
        const path = join(dir, "message.nightside");
        writeFileSync(path, message);
        const out = join(dir, "reply.cbor");
        const fields = await receiptTool$([
          "reply",
          path,
          Buffer.from(key.kid).toString("hex"),
          key.suite,
          Buffer.from(key.privateKey).toString("hex"),
          Buffer.from(signing.ed25519Seed).toString("hex"),
          Buffer.from(signing.mlDsa87Seed).toString("hex"),
          inFile("text", text),
          entropyHex,
          addr,
          String(time),
          out,
        ]);
        return { ...fields, body: new Uint8Array(readFileSync(out)) };
      },
    },

    // Check 9, through receipt-tool.
    replies: {
      verify: (path, receiptId, ed25519, mlDsa87) =>
        receiptTool$(["verify-reply", path, receiptId, ed25519, mlDsa87]),
      open: (path, phraseHex) => receiptTool$(["open-reply", path, phraseHex]),
      receiptState: (path) => receiptTool$(["receipt-state", path]),
    },

    // Check 10, through discovery-tool.
    discovery: {
      address: (text) => discoveryTool$(["address", inFile("address", text)]),
      records: (records) =>
        discoveryTool$([
          "records",
          inFile(
            "records",
            records.map((r) => r.map((s) => Buffer.from(s, "utf8").toString("hex")).join(" ")).join("\n"),
          ),
        ]),
      query: (name) => discoveryTool$(["query", name]),
      response: (path, name) => discoveryTool$(["response", path, name]),
    },

    // Check 2. The sealed vectors cannot be reproduced: the CLI reads its
    // entropy from the OS and takes none from its caller, and the one entry
    // point that takes entropy (receipt-tool `seal`) seals a tip with a
    // receipt to a descriptor, never to bare keys or with a media type.
    sealVector:
      "no entry point seals a sealed vector's message: the CLI reads its entropy from the OS " +
      "(getrandom) and has no option to supply it, and receipt-tool `seal`, which takes entropy, " +
      "seals a tip with a receipt to a descriptor's keys, while the sealed vectors seal to bare " +
      "recipient keys, with no receipt and media text/plain on the text part",
    // Check 2, one message with given entropy, through receipt-tool `seal`
    // (crates/nightside-core/examples/receipt-tool.rs), which sets the last
    // entropy byte to 0x01 itself; check 2 gives entropy that ends in 0x01.
    async deterministicSeal(owner, { phraseHex, text, entropyHex }) {
      if (!entropyHex.endsWith("01")) {
        throw Object.assign(new Error("receipt-tool seal replaces the last entropy byte with 01"), {
          harness: true,
        });
      }
      const dir = fresh("deterministic");
      const descriptor = join(dir, "descriptor.cbor");
      writeFileSync(descriptor, owner.descriptor);
      const out = join(dir, "message.nightside");
      await receiptTool$(["seal", descriptor, phraseHex, inFile("text", text), entropyHex, out]);
      return new Uint8Array(readFileSync(out));
    },

    // Check 3.
    async seal(owner, message, suite) {
      const dir = fresh("seal");
      const descriptor = join(dir, "descriptor.cbor");
      writeFileSync(descriptor, owner.descriptor);
      const envelope = join(dir, "envelope.nightside");
      await nightside(
        [
          "seal",
          "--to",
          descriptor,
          "--fingerprint",
          owner.fingerprint,
          "--suite",
          suite,
          ...messageArgs(dir, message),
          "--out",
          envelope,
        ],
        "seal",
      );
      return new Uint8Array(readFileSync(envelope));
    },

    // Owner keys and a descriptor: `init`, then `descriptor` with an http
    // carrier at `address`. The key file is read back so that every other
    // binding gets the same keys.
    async makeOwner(address, { form } = {}) {
      const dir = fresh("owner");
      await nightside(["init", "--dir", join(dir, "keys")], "init");
      const keyPath = join(dir, "keys", "key.cbor");
      const descriptorPath = join(dir, "descriptor.cbor");
      await nightside(
        [
          "descriptor",
          "--key",
          keyPath,
          "--out",
          descriptorPath,
          "--carrier",
          `http=${address}`,
          "--limit-compact",
          "262144",
          "--limit-message",
          "100000000",
          "--accept",
          "tip/v1",
          "--profile",
          "tip",
          ...(form === undefined ? [] : ["--form", form]),
        ],
        "descriptor",
      );
      const file = decode(new Uint8Array(readFileSync(keyPath)));
      const ownerSeeds = file.get(2);
      const keys = file.get(3).flatMap((device) =>
        [...device.get(2)].map(([suite, privateKey]) => ({
          kid: device.get(1),
          suite: SUITE_NAMES[suite],
          privateKey,
          publicKey: device.get(3).get(suite),
        })),
      );
      const fingerprint = (await nightside(["fingerprint", descriptorPath], "fingerprint")).stdout
        .toString("utf8")
        .trim();
      return {
        descriptor: new Uint8Array(readFileSync(descriptorPath)),
        descriptorPath,
        // Check 16 signs more descriptors with these keys.
        keyPath,
        fingerprint,
        signing: { ed25519Seed: ownerSeeds.get(-19), mlDsa87Seed: ownerSeeds.get(-50) },
        keys,
      };
    },

    // Drops.
    async dropStarts(path) {
      const server = await startServer(dropBin, [
        "--descriptor",
        path,
        "--store",
        join(fresh("drop"), "store"),
        "--listen",
        "127.0.0.1:0",
      ]);
      await server.stop();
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
      return startServer(dropBin, [
        "--descriptor",
        descriptorPath,
        "--store",
        join(dir, "store"),
        "--listen",
        `127.0.0.1:${port}`,
        // No quota when the drop has room: the vectors assume none, and
        // the default of 1 GiB is less than an upload of 1,024 chunks.
        "--quota",
        room ? "18446744073709551615" : "0",
        ...(noScript ? ["--no-script"] : []),
        ...(clock === undefined ? [] : ["--insecure-test-clock", String(clock)]),
        ...(uploads ? [] : ["--no-uploads"]),
        ...(maxOpenUploads === undefined ? [] : ["--max-open-uploads", String(maxOpenUploads)]),
        ...(receipts ? [] : ["--no-receipts"]),
        ...bundleFlags(formBundle),
      ]);
    },
    /** Chunk files of the drop's store in `dir` (the folder store: store/c/GROUP/SLOT). */
    chunkFiles: (dir) => chunkFiles(join(dir, "store")),
    /**
     * Every entry of the drop's store in `dir`, `{ key, value }`: the folder
     * store keeps one directory per key prefix, one file per entry named by
     * the rest of its key in hex, holding be(expiry, 8) and the value.
     */
    storeEntries(dir) {
      const store = join(dir, "store");
      const out = [];
      const add = (prefix, rest, path) => {
        out.push({
          key: new Uint8Array(Buffer.concat([Buffer.from(`${prefix}/`), Buffer.from(rest, "hex")])),
          value: new Uint8Array(readFileSync(path).subarray(8)),
        });
      };
      for (const prefix of readdirSync(store)) {
        for (const name of readdirSync(join(store, prefix))) {
          const path = join(store, prefix, name);
          if (name.startsWith(".")) {
            continue;
          }
          if (prefix === "c") {
            for (const slot of readdirSync(path)) {
              add(prefix, name + slot, join(path, slot));
            }
          } else {
            add(prefix, name, path);
          }
        }
      }
      return out;
    },

    // Check 4, the client side. `inbox` signs with the key file's owner keys.
    client: {
      steps: {
        descriptor: "`inbox --list` fetches it and checks its owner key against the key file",
        send: "`send --fingerprint` fetches and verifies the descriptor again before sealing",
        fetch: "`inbox --out-dir --no-ack` fetches and opens in one command",
        ack: "`inbox --out-dir` again acknowledges what the first run stored",
      },
      async session(owner, address) {
        const dir = fresh("client");
        const key = writeKeyFile(dir, owner.keys, owner.signing);
        const outDir = join(dir, "inbox");
        return {
          async descriptor() {
            await nightside(
              ["inbox", "--at", address, "--key", key, "--list", PLAIN],
              "inbox --list",
            );
          },
          async send(message) {
            const out = await nightside(
              [
                "send",
                "--to",
                address,
                "--fingerprint",
                owner.fingerprint,
                ...messageArgs(fresh("send"), message),
                PLAIN,
              ],
              "send",
            );
            return out.stdout.toString("utf8").trim().split("\n").at(-1);
          },
          async list() {
            const out = await nightside(
              ["inbox", "--at", address, "--key", key, "--list", PLAIN],
              "inbox --list",
            );
            return out.stdout
              .toString("utf8")
              .split("\n")
              .filter(Boolean)
              .map((line) => line.split(" ")[0]);
          },
          async fetchOpen(id) {
            const out = await nightside(
              ["inbox", "--at", address, "--key", key, "--out-dir", outDir, "--no-ack", PLAIN],
              "inbox --no-ack",
            );
            return readOpened(out.stdout.toString("utf8"), join(outDir, id));
          },
          async ack() {
            await nightside(
              ["inbox", "--at", address, "--key", key, "--out-dir", outDir, PLAIN],
              "inbox",
            );
          },
        };
      },
    },
  };
}
