// SPDX-License-Identifier: Apache-2.0 OR MIT
// A minimal adapter, loaded from its path with --adapter, as an adapter
// for a third implementation would be:
//
//   node conformance/run.mjs --adapter conformance/examples/adapter.mjs --only example
//
// It wraps the built @starside-io/nightside (packages/js/dist, run
// `pnpm install` and `pnpm build` first) and offers the four operations of
// checks 1, 3 and 5: reading descriptors, opening, sealing and armor. Every
// other member is a reason string, so each check that needs it reports
// "not applicable" with that reason. The interface is described in
// conformance/README.md, "Adapters".
//
// It imports nothing from conformance/: an adapter kept outside this
// repository has only the `root` that create() is given.

import { existsSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { pathToFileURL } from "node:url";

/** Why this example does not offer a member; the same text for each. */
const MINIMAL = "this example offers only readDescriptor, open, seal and armor";

export function create(root) {
  const dist = join(root, "packages/js/dist/index.js");
  let nightside;
  const load = async () => {
    nightside ??= await import(pathToFileURL(dist).href);
    return nightside;
  };

  /**
   * A refusal is a NightsideError; anything else means this adapter called
   * the package wrongly, so it carries `harness` and never counts as the
   * rejection an invalid vector expects.
   */
  const refusable = async (call) => {
    const js = await load();
    try {
      return await call(js);
    } catch (e) {
      if (!(e instanceof js.NightsideError)) {
        e.harness = true;
      }
      throw e;
    }
  };

  /** An armor refusal carries its class (A3) as `armorClass`. */
  const CLASSES = {
    "armor-invalid": "invalid",
    "armor-too-large": "too-large",
    "envelope-invalid": "not-an-envelope",
  };
  const armorCall = (call) =>
    refusable(call).catch((e) => {
      if (!e.harness) {
        e.armorClass = CLASSES[e.code];
        e.harness = e.armorClass === undefined;
      }
      throw e;
    });

  return {
    name: "example",
    // What this adapter says it offers. A check that finds one of these
    // not applicable fails the run.
    supports: ["readDescriptor", "open", "seal", "armor"],

    available() {
      return existsSync(dist) ? null : `${dist} not found; run "pnpm install" and "pnpm build"`;
    },

    // Check 1: a signed descriptor, decoded and verified.
    async readDescriptor(path) {
      const d = await refusable((js) => js.readDescriptor(new Uint8Array(readFileSync(path))));
      return { fingerprint: d.fingerprint };
    },

    // Checks 1 and 3: open with the given keys, to the message's fields.
    async open(envelope, keys) {
      const opened = await refusable((js) =>
        js.open(
          envelope,
          keys.map((k) => ({ kid: k.kid, suite: k.suite, privateKey: k.privateKey })),
        ),
      );
      return {
        id: opened.id,
        type: opened.type,
        from: opened.from,
        parts: opened.parts.map((p) => ({ kind: p.kind, name: p.name, media: p.media, bytes: p.bytes })),
      };
    },

    // Check 3: seal a message to the owner's descriptor in one suite.
    async seal(owner, message, suite) {
      const sealed = await refusable((js) =>
        js.seal(owner.descriptor, {
          message: message.text,
          files: message.files.map((f) => ({ name: f.name, bytes: f.bytes })),
          ...(message.from === undefined ? {} : { from: message.from }),
          suite,
          fingerprint: owner.fingerprint,
        }),
      );
      return sealed.envelope;
    },

    // Check 5.
    armor: {
      encode: async (envelope) =>
        new TextEncoder().encode(await armorCall((js) => js.armor(envelope))),
      decode: (path, compactCap) =>
        armorCall((js) => js.dearmor(new Uint8Array(readFileSync(path)), compactCap)),
      readFile: (path, compactCap) =>
        armorCall((js) => js.readNightsideFile(new Uint8Array(readFileSync(path)), compactCap)),
    },

    // Not offered: each is the reason a check prints as "not applicable".
    decode: `${MINIMAL} (and @starside-io/nightside has no decode-only call)`,
    sealVector: MINIMAL,
    deterministicSeal: MINIMAL,
    dropStarts: MINIMAL,
    startDrop: MINIMAL,
    chunkFiles: MINIMAL,
    storeEntries: MINIMAL,
    client: MINIMAL,
    receipts: MINIMAL,
    replies: MINIMAL,
    discovery: MINIMAL,
  };
}
