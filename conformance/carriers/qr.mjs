// SPDX-License-Identifier: Apache-2.0 OR MIT
// Check 13: the QR carrier (spec/carriers/qr.md), against
// test-vectors/v1/qr/, and the Rust and JavaScript encoders against each
// other.
//
// The interface is described in carriers/file.mjs.
//
// - js: @starside-io/nightside-carrier-qr (packages/carrier-qr/dist). Every
//   writer, reader, encoder and SVG vector. The package does not decode
//   payloads, so Q5 (a complete set whose payload is not its kind) is the
//   Rust binding's case only.
// - rust: the `nightside qr` command. Writer vectors whose payload is a
//   message or descriptor file (`--text`; a payload defined by rule is
//   neither, so the CLI refuses it, and cargo test covers those), every
//   reader vector (`--read`: the first complete set that decodes as its
//   kind is written, anything else writes nothing), and the SVG vectors
//   (`--svg`).
// - rust -> js: the frames and the SVG of every code of two payloads at
//   each level, from the CLI and from the package, must be identical.

import { spawn } from "node:child_process";
import { existsSync, readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { pathToFileURL } from "node:url";
import { makeTemp } from "../lib/util.mjs";

export const check = { key: "qr", title: "13 QR carrier" };

export function loadVectors({ readJson, name }) {
  const index = readJson("qr/index.json");
  const by = "qr/index.json";
  const payload = (p) => (typeof p === "string" ? { file: p, path: name(p, by) } : p);
  return {
    writer: index.writer.map((w) => ({ ...w, payload: payload(w.payload) })),
    reader: index.reader.map((r) => ({
      ...r,
      completed: r.completed.map((c) => ({ ...c, payload: payload(c.payload) })),
    })),
    encoder: index.encoder.map((e) => ({ ...e, path: name(e.file, by) })),
    svg: index.svg.map((s) => ({ ...s, path: name(s.file, by) })),
  };
}

function bytesOf(p) {
  if (p.path !== undefined) {
    return new Uint8Array(readFileSync(p.path));
  }
  return Uint8Array.from({ length: p.length }, (_, i) => i % 251);
}

const sameBytes = (a, b) => a.length === b.length && a.every((v, i) => v === b[i]);

/** Runs a program with `input` on standard input. */
function runWith(file, args, input) {
  return new Promise((resolve, reject) => {
    const child = spawn(file, args, { stdio: ["pipe", "pipe", "pipe"] });
    const out = [];
    const err = [];
    child.stdout.on("data", (d) => out.push(d));
    child.stderr.on("data", (d) => err.push(d));
    child.on("error", reject);
    child.on("close", (code) =>
      resolve({
        code,
        stdout: Buffer.concat(out),
        stderr: Buffer.concat(err).toString("utf8"),
      }),
    );
    child.stdin.on("error", () => {});
    child.stdin.end(input);
  });
}

const LEVELS = ["L", "M", "Q", "H"];

export async function run(ctx) {
  const { adapters, vectors, root, attempt, record, notApplicable, section } = ctx;
  section(check.title);
  if (vectors === undefined) {
    record(check.key, [], "vectors", "fail", "qr/index.json is missing");
    return;
  }
  const writers = new Map(vectors.writer.map((w) => [w.name, w]));
  const scanText = (s) => (typeof s === "string" ? s : writers.get(s[0]).frames[s[1] - 1]);
  const names = adapters.map((a) => a.name);
  for (const a of adapters.filter((a) => a.name !== "rust" && a.name !== "js")) {
    notApplicable(check.key, [a.name], "QR carrier vectors", {
      suite: "glue-by-name",
      adapter: a,
      need: "glue:qr",
    });
  }

  let qr;
  const qrDist = join(root, "packages/carrier-qr/dist/index.js");
  if (names.includes("js")) {
    if (existsSync(qrDist)) {
      qr = await import(pathToFileURL(qrDist).href);
    } else {
      record(check.key, ["js"], "package is built", "fail", `${qrDist} not found; run "pnpm build"`);
    }
  }
  const cli = process.env.NIGHTSIDE_CLI ?? join(root, "target/debug/nightside");
  let rust = false;
  if (names.includes("rust")) {
    if (existsSync(cli)) {
      rust = true;
    } else {
      record(check.key, ["rust"], "the CLI is built", "fail", `${cli} not found; run "cargo build -p nightside-cli"`);
    }
  }

  if (qr !== undefined) {
    for (const w of vectors.writer) {
      await attempt(check.key, ["js"], `writer ${w.name}`, async () => {
        const call = () => qr.frames(w.kind, bytesOf(w.payload), w.frame_bytes);
        if (w.error !== undefined) {
          try {
            await call();
          } catch (e) {
            if (e?.code === w.error) {
              return `refused: ${w.error}`;
            }
            throw e;
          }
          throw new Error("accepted, but must be refused");
        }
        const got = await call();
        if (JSON.stringify(got) !== JSON.stringify(w.frames)) {
          throw new Error("frames differ");
        }
      });
    }
    for (const r of vectors.reader) {
      await attempt(check.key, ["js"], `reader ${r.name}`, async () => {
        const reader = new qr.Reader();
        const completed = [...r.completed];
        const got = [];
        for (const s of r.scans) {
          const scan = await reader.scan(scanText(s));
          got.push(scan.type === "damaged-frame" ? `damaged-frame:${scan.reason}` : scan.type);
          if (scan.type === "complete") {
            const want = completed.shift();
            if (scan.kind !== want.kind || !sameBytes(scan.payload, bytesOf(want.payload))) {
              throw new Error("complete with the wrong payload");
            }
          }
        }
        if (JSON.stringify(got) !== JSON.stringify(r.results)) {
          throw new Error(`results ${got.join(",")}, want ${r.results.join(",")}`);
        }
      });
    }
    for (const e of vectors.encoder) {
      await attempt(check.key, ["js"], `encoder ${e.name}`, () => {
        const symbol = qr.encode(scanText(e.text), e.level);
        if (symbol.version !== e.version || symbol.mask !== e.mask) {
          throw new Error(`version ${symbol.version} mask ${symbol.mask}`);
        }
        let rows = "";
        for (let y = 0; y < symbol.size; y++) {
          rows += `${symbol.modules.subarray(y * symbol.size, (y + 1) * symbol.size).join("")}\n`;
        }
        if (rows !== readFileSync(e.path, "utf8")) {
          throw new Error("matrix differs");
        }
      });
    }
    for (const s of vectors.svg) {
      await attempt(check.key, ["js"], `svg ${s.file}`, () => {
        const frame = writers.get(s.writer).frames[s.index - 1];
        if (qr.toSvg(qr.encode(frame, s.level)) !== readFileSync(s.path, "utf8")) {
          throw new Error("SVG differs");
        }
      });
    }
  }

  if (rust) {
    const nightside = (args, input = "") => runWith(cli, ["qr", ...args], input);
    for (const w of vectors.writer) {
      if (w.payload.path === undefined) {
        notApplicable(check.key, ["rust"], `writer ${w.name}`, { suite: "qr-rule-payload" });
        continue;
      }
      await attempt(check.key, ["rust"], `writer ${w.name}`, async () => {
        // An F over 2,101 fits one code only at level L (Q3 step 1).
        const level = w.frame_bytes > 2101 ? "L" : "M";
        const out = await nightside([
          w.payload.path,
          "--text",
          "--frame-bytes",
          `${w.frame_bytes}`,
          "--level",
          level,
        ]);
        if (out.code !== 0) {
          throw new Error(out.stderr);
        }
        if (out.stdout.toString("utf8") !== `${w.frames.join("\n")}\n`) {
          throw new Error("frames differ");
        }
      });
    }
    for (const r of vectors.reader) {
      await attempt(check.key, ["rust"], `reader ${r.name}`, async () => {
        const dir = makeTemp("qr");
        const outFile = join(dir, "payload");
        const input = r.scans.map((s) => `${scanText(s)}\n`).join("");
        const out = await nightside(["--read", "--out", outFile], input);
        const want = r.completed.find((c) => c.q5 === "accepted");
        if (want === undefined) {
          if (out.code !== 1 || existsSync(outFile)) {
            throw new Error(`exit ${out.code}, must fail and write nothing`);
          }
          return "nothing written";
        }
        if (out.code !== 0) {
          throw new Error(out.stderr);
        }
        if (!sameBytes(new Uint8Array(readFileSync(outFile)), bytesOf(want.payload))) {
          throw new Error("written payload differs");
        }
      });
    }
    const svgSets = new Map();
    for (const s of vectors.svg) {
      const key = `${s.writer} ${s.level}`;
      svgSets.set(key, [...(svgSets.get(key) ?? []), s]);
    }
    for (const [key, list] of svgSets) {
      await attempt(check.key, ["rust"], `svg ${key}`, async () => {
        const w = writers.get(list[0].writer);
        const dir = join(makeTemp("qr"), "codes");
        const out = await nightside([
          w.payload.path,
          "--svg",
          dir,
          "--frame-bytes",
          `${w.frame_bytes}`,
          "--level",
          list[0].level,
        ]);
        if (out.code !== 0) {
          throw new Error(out.stderr);
        }
        for (const s of list) {
          const file = readdirSync(dir).find((f) => f.endsWith(`-${s.index}-of-${w.frames.length}.svg`));
          if (file === undefined || readFileSync(join(dir, file), "utf8") !== readFileSync(s.path, "utf8")) {
            throw new Error(`code ${s.index} differs`);
          }
        }
      });
    }
  }

  if (!(rust && qr !== undefined)) {
    const missing = ["rust", "js"].find((n) => !names.includes(n));
    if (missing !== undefined) {
      notApplicable(check.key, names, "rust and js frames and codes compared", {
        suite: "needs-rust-and-js",
        missing,
      });
    }
    // Otherwise a failure is already recorded above (the CLI or the package is not built).
    return;
  }
  {
    const payloads = [
      ["xwing-one-recipient", "M", join(ctx.vectorsRoot, "sealed/xwing-one-recipient.cbor")],
      ["minimal descriptor", "D", join(ctx.vectorsRoot, "signed/minimal.cbor")],
    ];
    for (const [label, kind, path] of payloads) {
      for (const level of LEVELS) {
        const f = Math.min(1000, qr.maxFrameBytes(level));
        await attempt(check.key, ["rust", "js"], `${label} at level ${level}: frames and codes`, async () => {
          const bytes = new Uint8Array(readFileSync(path));
          const frames = await qr.frames(kind, bytes, f);
          const text = await runWith(cli, ["qr", path, "--text", "--frame-bytes", `${f}`]);
          if (text.code !== 0 || text.stdout.toString("utf8") !== `${frames.join("\n")}\n`) {
            throw new Error(`frames differ: ${text.stderr}`);
          }
          const dir = join(makeTemp("qr"), "codes");
          const svg = await runWith(cli, ["qr", path, "--svg", dir, "--frame-bytes", `${f}`, "--level", level]);
          if (svg.code !== 0) {
            throw new Error(svg.stderr);
          }
          const tag = frames[0].split("/")[3].toLowerCase();
          let versions = "";
          for (const [i, frame] of frames.entries()) {
            const symbol = qr.encode(frame, level);
            const file = join(dir, `${tag}-${i + 1}-of-${frames.length}.svg`);
            if (readFileSync(file, "utf8") !== qr.toSvg(symbol)) {
              throw new Error(`code ${i + 1} differs`);
            }
            versions = `${frames.length} codes, version ${symbol.version}`;
          }
          return versions;
        });
      }
    }
  }
}
