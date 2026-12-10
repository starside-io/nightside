// SPDX-License-Identifier: Apache-2.0 OR MIT
// Check 12: the file carrier (spec/carriers/file.md), against
// test-vectors/v1/file/. Not built yet: it registers no case.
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
//   check. A binding's glue for this carrier lives in this file, not in
//   adapters/.

export const check = { key: "file", title: "12 file carrier" };

export function loadVectors({ readJson }) {
  return readJson("file/index.json");
}

export async function run(_ctx) {}
