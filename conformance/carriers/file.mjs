// SPDX-License-Identifier: Apache-2.0 OR MIT
// Check 12: the file carrier (spec/carriers/file.md), against
// test-vectors/v1/file/.
//
// The interface every carrier case file exports, which run.mjs and
// lib/vectors.mjs use:
//
// - `check`: `{ key, title }`. `key` names the check in results and the
//   vector directory (`KEY/index.json` under the vectors root); `title` is
//   its column in the summary.
// - `loadVectors({ readJson, name })`: reads this carrier's index.
//   `readJson(rel)` reads a JSON file under the vectors root; `name(rel,
//   by)` marks a file an index names, so the check that every file on disk
//   is indexed accounts for it, and returns its absolute path. Whatever it
//   returns is `ctx.vectors` in `run`.
// - `run(ctx)`: registers the cases. `ctx` has `adapters` (the bindings
//   that are built), `maker` (the binding that makes owner keys and
//   descriptors, or undefined), `vectors`, `vectorsRoot`, `root` (the
//   repository), and `record`, `attempt`, `rejects` and `section` as
//   run.mjs defines them; record and attempt take `check.key` as their
//   check. `notApplicable(check, bindings, name, why)` records a case that
//   does not apply, with a reason lib/na.mjs accepts (a bare "na" through
//   `record` is a failure). Every binding in `adapters` gets cases or a
//   not applicable case with its reason: nothing is skipped silently.
//   A binding's glue for this carrier lives in this file, not in
//   adapters/.
//
// The glue of each binding:
//
// - rust: `file-vectors`, the example of nightside-carriers
//   (crates/nightside-carriers/examples/file-vectors.rs), for the first-byte
//   rule, the default name, the reader steps and the descriptor file,
//   built once with cargo if missing; and the adapter's `open` (the CLI,
//   which reads a binary file chunk by chunk) for the messages.
// - js: @starside-io/nightside-carrier-file (packages/carrier-file/dist)
//   for the first-byte rule and the name (from the envelope's bytes); the adapter's `open` and
//   `readDescriptor` (@starside-io/nightside) for the messages and the
//   descriptor file.
//
// Every vector gets one case per binding, checked against the index, and
// one case comparing the bindings' results with each other.

import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { pathToFileURL } from "node:url";
import { decode } from "../lib/cbor.mjs";
import { loadMessage } from "../lib/uploads.mjs";
import { hex, makeTemp, run as runProgram, sameBytes, toHex } from "../lib/util.mjs";

export const check = { key: "file", title: "12 file carrier" };

export function loadVectors({ readJson, name }) {
  const index = readJson("file/index.json");
  const at = (rel, list) => name(rel, `file/index.json (${list})`);
  return {
    kinds: index.kinds.map((v) => ({
      ...v,
      path: at(v.file, "kinds"),
      expectedPath: at(v.envelope ?? v.descriptor ?? v.file, "kinds"),
    })),
    expectedKind: index.expected_kind.map((v) => ({ ...v, path: at(v.file, "expected_kind") })),
    // `streamed:NAME` is a vector sealed/index.json defines by rule: no
    // file names it, and `run` builds it again.
    names: index.names.map((v) =>
      v.envelope.startsWith("streamed:") ? { ...v } : { ...v, path: at(v.envelope, "names") },
    ),
    streaming: index.streaming.map((v) => ({
      ...v,
      path: at(v.file, "streaming"),
      sidecarPath: at(v.sidecar, "streaming"),
    })),
    messages: index.messages.map((v) => ({
      ...v,
      paths: v.files.map((f) => at(f, "messages")),
      sidecarPath: at(v.sidecar, "messages"),
    })),
    descriptors: index.descriptors.map((v) => ({ ...v, path: at(v.file, "descriptors") })),
  };
}

const FILE_TOOL_BUILD = [
  "build",
  "-p",
  "nightside-carriers",
  "--example",
  "file-vectors",
  "--features",
  "file,drop",
];

const KINDS = { 1: "text", 2: "json", 3: "file", 4: "secret", 5: "ref" };

/** The recipient keys of a sealed vector's sidecar, as the adapters take them. */
const keysOf = (sidecar) =>
  sidecar.recipients.map((r) => ({
    kid: hex(r.kid),
    suite: sidecar.suite,
    privateKey: hex(r.private_key),
    publicKey: hex(r.public_key),
  }));

/** The parts a valid sealed vector opens to, from its sidecar. */
function partsOf(sidecar) {
  const manifest = decode(hex(sidecar.manifest));
  return manifest.get(5).map((p, i) => {
    const part = sidecar.parts[i];
    const bytes =
      part.plaintext === undefined
        ? Uint8Array.from({ length: part.size }, (_, j) => j % 251)
        : hex(part.plaintext);
    return { kind: KINDS[p.get(1)], bytes };
  });
}

function sameParts(got, want) {
  if (got.parts.length !== want.length) {
    throw new Error(`got ${got.parts.length} parts, expected ${want.length}`);
  }
  want.forEach((w, i) => {
    if (got.parts[i].kind !== w.kind) {
      throw new Error(`part ${i + 1} kind: got ${got.parts[i].kind}, expected ${w.kind}`);
    }
    sameBytes(`part ${i + 1} plaintext`, got.parts[i].bytes, w.bytes);
  });
}

/** A result as one comparable string. */
const show = (r) => (typeof r === "string" ? r : JSON.stringify(r));

/** The glue of the Rust binding: the file-vectors example and the CLI's open. */
function rustGlue(root, adapter) {
  const tool = process.env.NIGHTSIDE_FILE_TOOL ?? join(root, "target/debug/examples/file-vectors");
  let built;
  const ensure = () => {
    built ??= (async () => {
      if (existsSync(tool)) {
        return;
      }
      const out = await runProgram("cargo", FILE_TOOL_BUILD, { cwd: root });
      if (out.code !== 0 || !existsSync(tool)) {
        const error = new Error(`cargo ${FILE_TOOL_BUILD.join(" ")} failed: ${out.stderr.trim()}`);
        error.harness = true;
        throw error;
      }
    })();
    return built;
  };
  /** Runs the tool: `{ ok: stdout }`, or `{ fail: head }` for a refusal (exit 1). */
  const call = async (args) => {
    await ensure();
    const out = await runProgram(tool, args);
    if (out.code === 0) {
      return { ok: out.stdout.toString("utf8").trim() };
    }
    if (out.code === 1) {
      return { fail: out.stderr.split(":")[0] };
    }
    throw new Error(`file-vectors ${args[0]} (exit ${out.code}): ${out.stderr.trim()}`);
  };
  return {
    async read(path, cap) {
      const r = await call(["read", path, String(cap)]);
      if (r.fail !== undefined) {
        return { fail: r.fail };
      }
      const [kind, ...rest] = r.ok.split(" ");
      return kind === "envelope"
        ? { kind, form: rest[0], bytes: hex(rest[1]) }
        : { kind, bytes: hex(rest[0]) };
    },
    async expect(path, expected, cap) {
      const r = await call(["expect", path, expected, String(cap)]);
      if (r.fail === undefined) {
        return { ok: r.ok };
      }
      const [fail, found] = r.fail.split(" ");
      return { fail, found };
    },
    async name(path) {
      const r = await call(["name", path]);
      if (r.fail !== undefined) {
        throw new Error(`refused: ${r.fail}`);
      }
      return r.ok;
    },
    /** E7 steps 1 to 4 in the library, then the CLI's open for each opened file. */
    async messages(paths, keys) {
      const r = await call(["messages", ...paths]);
      if (r.fail !== undefined) {
        throw new Error(`refused: ${r.fail}`);
      }
      const lines = r.ok.split("\n");
      for (const [i, line] of lines.entries()) {
        const file = new Uint8Array(readFileSync(paths[i]));
        if (line.startsWith("opened ")) {
          await adapter.open(file, keys);
        } else if (line === "envelope") {
          await rejectsOpen(() => adapter.open(file, keys));
        }
      }
      return lines.map((l) => l.split(" ")[0]);
    },
    open: (file, keys) => adapter.open(file, keys),
    async descriptor(path, pinned) {
      const r = await call(["descriptor", path, ...(pinned === null ? [] : [pinned])]);
      if (r.fail !== undefined) {
        return { fail: r.fail };
      }
      const [, fingerprint, how] = r.ok.split(" ");
      return { fingerprint, pinned: how === "pinned" };
    },
  };
}

async function rejectsOpen(call) {
  try {
    await call();
  } catch (e) {
    if (e?.harness) {
      throw e;
    }
    return;
  }
  throw new Error("opened, but must be refused");
}

/** The glue of the JavaScript binding: @starside-io/nightside-carrier-file. */
function jsGlue(root, adapter) {
  const dist = join(root, "packages/carrier-file/dist/index.js");
  let pkg;
  const load = async () => {
    if (!existsSync(dist)) {
      const error = new Error(`${dist} not found; run "pnpm build"`);
      error.harness = true;
      throw error;
    }
    pkg ??= await import(pathToFileURL(dist).href);
    return pkg;
  };
  const failure = (e) => {
    const code = e?.code;
    if (code === "armor-invalid") return "invalid";
    if (code === "armor-too-large") return "too-large";
    if (code === "file-wrong-kind") return "wrong-kind";
    e.harness = true;
    throw e;
  };
  return {
    async read(path, cap) {
      const p = await load();
      try {
        const r = await p.readFile(new Uint8Array(readFileSync(path)), { compactCap: cap });
        return r.kind === "envelope"
          ? { kind: r.kind, form: r.form, bytes: r.bytes }
          : { kind: r.kind, bytes: r.bytes };
      } catch (e) {
        return { fail: failure(e) };
      }
    },
    async expect(path, expected, cap) {
      const p = await load();
      const bytes = new Uint8Array(readFileSync(path));
      try {
        await p.readFile(bytes, { expect: expected, compactCap: cap });
        return { ok: p.fileKind(bytes) };
      } catch (e) {
        return { fail: failure(e), found: e.found };
      }
    },
    async name(path) {
      const p = await load();
      return p.fileName(new Uint8Array(readFileSync(path)));
    },
    /** readFile, then open with the package's open; held by the envelope id it returns. */
    async messages(paths, keys) {
      const p = await load();
      const held = new Set();
      const out = [];
      for (const path of paths) {
        let envelope;
        try {
          envelope = (await p.readFile(new Uint8Array(readFileSync(path)), { expect: "message" }))
            .bytes;
        } catch (e) {
          out.push(failure(e));
          continue;
        }
        let opened;
        try {
          opened = await adapter.open(envelope, keys);
        } catch (e) {
          if (e?.harness) {
            throw e;
          }
          out.push("envelope");
          continue;
        }
        const id = toHex(opened.id);
        out.push(held.has(id) ? "already-held" : "opened");
        held.add(id);
      }
      return out;
    },
    async open(file, keys) {
      const p = await load();
      const r = await p.readFile(file, { expect: "message" });
      return adapter.open(r.bytes, keys);
    },
    async descriptor(path, pinned) {
      const p = await load();
      try {
        await p.readFile(new Uint8Array(readFileSync(path)), { expect: "descriptor" });
      } catch (e) {
        return { fail: failure(e) };
      }
      let found;
      try {
        found = (await adapter.readDescriptor(path)).fingerprint;
      } catch (e) {
        if (e?.harness) {
          throw e;
        }
        return { fail: "descriptor" };
      }
      if (pinned !== null && pinned !== found) {
        return { fail: "fingerprint" };
      }
      return { fingerprint: found, pinned: pinned !== null };
    },
  };
}

const GLUE = { rust: rustGlue, js: jsGlue };

export async function run(ctx) {
  const { adapters, vectors, notApplicable, attempt, section } = ctx;
  section(check.title);
  const able = [];
  for (const a of adapters) {
    if (GLUE[a.name] === undefined) {
      notApplicable(check.key, [a.name], "file carrier vectors", {
        suite: "glue-by-name",
        adapter: a,
        need: "glue:file",
      });
    } else {
      able.push({ name: a.name, glue: GLUE[a.name](ctx.root, a) });
    }
  }
  if (vectors === undefined) {
    return;
  }
  const names = able.map((a) => a.name);

  /** Runs `fn` for each binding, then compares their results. */
  async function each(caseName, fn) {
    const results = new Map();
    for (const a of able) {
      await attempt(check.key, [a.name], caseName, async () => {
        const r = await fn(a.glue);
        results.set(a.name, show(r.compare ?? r));
        return r.note;
      });
    }
    if (able.length > 1) {
      await attempt(check.key, names, `same result, ${caseName}`, () => {
        if (results.size !== able.length) {
          throw new Error("a binding gave no result");
        }
        const [first, ...rest] = [...results.entries()];
        for (const [name, r] of rest) {
          if (r !== first[1]) {
            throw new Error(`${name}: ${r}, ${first[0]}: ${first[1]}`);
          }
        }
      });
    }
  }

  // E3: the kind by the first byte, and what the file reads as.
  for (const v of vectors.kinds) {
    await each(`kind ${v.name}: ${v.expect}`, async (g) => {
      const r = await g.read(v.path, v.compact_cap);
      if (v.expect === "invalid") {
        if (r.fail !== "invalid") {
          throw new Error(`got ${show(r.fail ?? r.kind)}, expected invalid`);
        }
        return r.fail;
      }
      if (r.fail !== undefined) {
        throw new Error(`refused as ${r.fail}, expected ${v.expect}`);
      }
      if (r.kind !== v.expect || (v.form !== undefined && r.form !== v.form)) {
        throw new Error(`got ${r.kind} ${r.form ?? ""}, expected ${v.expect} ${v.form ?? ""}`);
      }
      sameBytes(v.expect, r.bytes, new Uint8Array(readFileSync(v.expectedPath)));
      return { compare: `${r.kind} ${r.form ?? ""} ${toHex(r.bytes)}` };
    });
  }

  // E3: a file of another kind than the reader expects.
  for (const v of vectors.expectedKind) {
    await each(`expected kind ${v.name}: ${v.found} refused`, async (g) => {
      const r = await g.expect(v.path, v.expected, v.compact_cap);
      if (r.fail !== "wrong-kind" || r.found !== v.found) {
        throw new Error(`got ${show(r)}, expected wrong-kind naming ${v.found}`);
      }
      return `${r.fail} ${r.found}`;
    });
  }

  // E2: the default name, computed from the envelope. A vector defined by
  // rule is built again (lib/uploads.mjs) and written to a temporary file.
  for (const v of vectors.names) {
    let path = v.path;
    if (path === undefined) {
      path = join(makeTemp("file"), `${v.name}.cbor`);
      writeFileSync(path, loadMessage(ctx.vectorsRoot, v.envelope).envelope);
    }
    await each(`name of sealed/${v.name}`, async (g) => {
      const got = await g.name(path);
      if (got !== v.file_name) {
        throw new Error(`got ${got}, expected ${v.file_name}`);
      }
      return got;
    });
  }

  // E5: a multi-part envelope. The CLI reads a binary file chunk by chunk;
  // the JavaScript open reads it whole. Both must give the sidecar's parts.
  for (const v of vectors.streaming) {
    const sidecar = JSON.parse(readFileSync(v.sidecarPath, "utf8"));
    const want = partsOf(sidecar);
    const file = new Uint8Array(readFileSync(v.path));
    await each(`large envelope ${v.name} opens to its parts`, async (g) => {
      const opened = await g.open(file, keysOf(sidecar));
      sameParts(opened, want);
      const n = opened.parts.length;
      const note = `${n} part${n === 1 ? "" : "s"}`;
      return { compare: note, note };
    });
  }

  // E7: the reader steps.
  for (const v of vectors.messages) {
    const sidecar = JSON.parse(readFileSync(v.sidecarPath, "utf8"));
    await each(`messages ${v.name}: ${v.expect.join(", ")}`, async (g) => {
      const got = await g.messages(v.paths, keysOf(sidecar));
      if (show(got) !== show(v.expect)) {
        throw new Error(`got ${got.join(", ")}, expected ${v.expect.join(", ")}`);
      }
      return { compare: got.join(", ") };
    });
  }

  // E6: the descriptor file.
  for (const v of vectors.descriptors) {
    await each(`descriptor ${v.name}: ${v.expect}`, async (g) => {
      const r = await g.descriptor(v.path, v.pinned);
      if (v.expect === "valid") {
        if (r.fail !== undefined) {
          throw new Error(`refused as ${r.fail}`);
        }
        if (r.fingerprint !== v.fingerprint || r.pinned !== (v.pinned !== null)) {
          throw new Error(`got ${show(r)}`);
        }
      } else if (r.fail !== v.expect) {
        throw new Error(`got ${show(r)}, expected ${v.expect}`);
      }
      return { compare: r };
    });
  }
}
