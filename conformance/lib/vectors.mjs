// SPDX-License-Identifier: Apache-2.0 OR MIT
// Reads the vector indexes under a vectors root (test-vectors/v1 by
// default), armor/index.json and the receipt, reply and discovery
// indexes included, and the index of each 0.5 carrier through its own case
// file (conformance/carriers/), and checks that the indexes and the files
// on disk agree: every
// index entry points to a file that exists, and every file on disk is an
// index, the generator, a file an index names, or the .diag or .json
// companion of one.

import { existsSync, readdirSync, readFileSync, statSync } from "node:fs";
import { join, relative } from "node:path";

const readJson = (path) => JSON.parse(readFileSync(path, "utf8"));

function walk(dir, out = []) {
  for (const name of readdirSync(dir)) {
    const path = join(dir, name);
    if (statSync(path).isDirectory()) {
      walk(path, out);
    } else {
      out.push(path);
    }
  }
  return out;
}

/**
 * Loads every index. Returns the vectors by family, each with absolute
 * paths, and `problems`: one { name, detail } per index entry whose file is
 * missing and per file on disk that no index names. `carriers` are the case
 * files of conformance/carriers/: each reads its own `KEY/index.json` with
 * its `loadVectors`, and its result is `carriers[KEY]`.
 */
export function loadVectors(root, carriers = []) {
  const problems = [];
  const named = new Set();
  const name = (rel, by) => {
    const path = join(root, rel);
    named.add(path);
    if (!existsSync(path)) {
      problems.push({ name: rel, detail: `${by} names ${rel}, which does not exist` });
    }
    return path;
  };

  const top = readJson(join(root, "index.json"));
  const encoding = {
    valid: top.valid.map((v) => ({ ...v, path: name(v.file, "index.json") })),
    invalid: top.invalid.map((v) => ({ ...v, path: name(v.file, "index.json") })),
  };

  const signedIndex = readJson(join(root, "signed/index.json"));
  const signed = {
    valid: signedIndex.valid.map((v) => ({
      ...v,
      path: name(`signed/${v.file}`, "signed/index.json"),
      sidecar: name(`signed/${v.name}.json`, "signed/index.json"),
    })),
    invalid: signedIndex.invalid.map((v) => ({
      ...v,
      path: name(`signed/${v.file}`, "signed/index.json"),
    })),
  };

  const sealedIndex = readJson(join(root, "sealed/index.json"));
  const sealed = {};
  for (const kind of ["valid", "invalid"]) {
    sealed[kind] = sealedIndex[kind].map((v) => ({
      ...v,
      path: name(`sealed/${v.file}`, "sealed/index.json"),
      sidecar: name(`sealed/${v.file.replace(/\.cbor$/, ".json")}`, "sealed/index.json"),
    }));
  }

  const httpIndex = readJson(join(root, "http/index.json"));
  for (const list of ["examples", "envelopes", "owner_requests"]) {
    for (const v of httpIndex[list]) {
      name(`http/${v.file}`, `http/index.json (${list})`);
    }
  }
  const http = {
    descriptors: httpIndex.descriptors.map((v) => ({
      ...v,
      path: name(`http/${v.file}`, "http/index.json (descriptors)"),
    })),
    messages: httpIndex.messages.map((v) => ({
      ...v,
      descriptorPath: name(v.descriptor, `http/index.json (message ${v.name})`),
      bodyPath: name(v.body, `http/index.json (message ${v.name})`),
    })),
    errorBody: (code) => join(root, "http/examples", `error-${code}.cbor`),
  };

  // The upload scenarios: each a JSON file under http/uploads/, whose
  // descriptor path is relative to the vectors root.
  const uploads = (httpIndex.uploads ?? []).map((v) => ({
    ...v,
    path: name(`http/${v.file}`, "http/index.json (uploads)"),
    descriptorPath: name(v.descriptor, `http/index.json (upload ${v.name})`),
  }));

  // The receipt scenarios (0.4): each a JSON file under http/receipts/, in
  // the form of an upload scenario.
  const dropReceipts = (httpIndex.receipts ?? []).map((v) => ({
    ...v,
    path: name(`http/${v.file}`, "http/index.json (receipts)"),
    descriptorPath: name(v.descriptor, `http/index.json (receipt ${v.name})`),
  }));

  // The no-script paths: every path is relative to the vectors root.
  const nameOpt = (rel, by) => (rel === null ? undefined : name(rel, by));
  const noscript = {
    headers: (httpIndex.noscript_headers ?? []).map((h) => [h.name, h.value]),
    pages: (httpIndex.noscript_pages ?? []).map((v) => ({
      ...v,
      path: name(v.file, "http/index.json (noscript_pages)"),
    })),
    requests: (httpIndex.noscript_requests ?? []).map((v) => ({
      ...v,
      descriptorPath: name(v.descriptor, `http/index.json (noscript ${v.name})`),
      bodyPath: nameOpt(v.body, `http/index.json (noscript ${v.name})`),
      expectedPath: nameOpt(v.expected, `http/index.json (noscript ${v.name})`),
    })),
  };

  // Armor: every path in armor/index.json is relative to the vectors root.
  const armorIndexPath = join(root, "armor/index.json");
  const armorIndex = existsSync(armorIndexPath)
    ? readJson(armorIndexPath)
    : { encode: [], decode: [], file: [] };
  if (!existsSync(armorIndexPath)) {
    problems.push({ name: "armor/index.json", detail: "armor/index.json does not exist" });
  }
  const armor = {
    encode: armorIndex.encode.map((v) => ({
      ...v,
      path: name(v.file, "armor/index.json (encode)"),
      envelopePath: name(v.envelope, "armor/index.json (encode)"),
    })),
  };
  for (const list of ["decode", "file"]) {
    armor[list] = armorIndex[list].map((v) => ({
      ...v,
      path: name(v.file, `armor/index.json (${list})`),
      envelopePath:
        v.envelope === undefined ? undefined : name(v.envelope, `armor/index.json (${list})`),
    }));
  }

  // Receipts, replies and discovery (0.4): every path in their indexes is
  // relative to the vectors root. A missing index is a problem, as for
  // armor, and its set is then empty.
  const indexOr = (rel, empty) => {
    const path = join(root, rel);
    if (!existsSync(path)) {
      problems.push({ name: rel, detail: `${rel} does not exist` });
      return empty;
    }
    return readJson(path);
  };
  const one = (entry, by) =>
    entry === undefined || entry === null ? undefined : { ...entry, path: name(entry.file, by) };

  const receiptIndex = indexOr("receipt/index.json", { derive: [] });
  const receipt = {
    derive: receiptIndex.derive.map((v) => ({
      ...v,
      path: name(v.file, "receipt/index.json (derive)"),
    })),
    parse: one(receiptIndex.parse, "receipt/index.json (parse)"),
  };

  const replyIndex = indexOr("reply/index.json", { valid: [], invalid: [] });
  const reply = {
    valid: replyIndex.valid.map((v) => ({
      ...v,
      paths: Object.fromEntries(
        Object.entries(v.files).map(([key, rel]) => [key, name(rel, `reply/index.json (${v.name})`)]),
      ),
    })),
    invalid: replyIndex.invalid.map((v) => ({
      ...v,
      path: name(v.file, "reply/index.json (invalid)"),
    })),
  };

  const discoveryIndex = indexOr("discovery/index.json", { responses: [] });
  const discovery = {
    addresses: one(discoveryIndex.addresses, "discovery/index.json (addresses)"),
    records: one(discoveryIndex.records, "discovery/index.json (records)"),
    query: one(discoveryIndex.query, "discovery/index.json (query)"),
    responses: discoveryIndex.responses.map((v) => ({
      ...v,
      path: name(v.file, "discovery/index.json (responses)"),
    })),
  };

  const carrierVectors = {};
  for (const c of carriers) {
    const rel = `${c.check.key}/index.json`;
    if (existsSync(join(root, rel))) {
      carrierVectors[c.check.key] = c.loadVectors({
        readJson: (path) => readJson(join(root, path)),
        name,
      });
    } else {
      problems.push({ name: rel, detail: `${rel} does not exist` });
    }
  }

  // Every file on disk must be accounted for.
  const indexes = [
    ...carriers.map((c) => `${c.check.key}/index.json`),
    "index.json",
    "signed/index.json",
    "sealed/index.json",
    "http/index.json",
    "armor/index.json",
    "receipt/index.json",
    "reply/index.json",
    "discovery/index.json",
  ];
  const allowed = new Set([...indexes, "generate.py"].map((rel) => join(root, rel)));
  for (const path of walk(root)) {
    if (allowed.has(path) || named.has(path)) {
      continue;
    }
    const companion = path.replace(/\.(diag|json)$/, ".cbor");
    if (companion !== path && named.has(companion)) {
      continue;
    }
    const rel = relative(root, path);
    problems.push({ name: rel, detail: `${rel} is on disk but in no index` });
  }

  // An entry whose files are missing is reported above and not run, so
  // that a missing invalid vector cannot pass as "rejected".
  const present = (list) =>
    list.filter((v) =>
      [v.path, v.sidecar, v.descriptorPath, v.bodyPath, v.envelopePath, v.expectedPath].every(
        (p) => p === undefined || existsSync(p),
      ),
    );
  for (const set of [encoding, signed, sealed]) {
    set.valid = present(set.valid);
    set.invalid = present(set.invalid);
  }
  http.descriptors = present(http.descriptors);
  http.messages = present(http.messages);
  noscript.pages = present(noscript.pages);
  // Each scenario's own file: its message, options and steps.
  const presentUploads = present(uploads).map((v) => ({ ...readJson(v.path), ...v }));
  const presentReceipts = present(dropReceipts).map((v) => ({ ...readJson(v.path), ...v }));
  noscript.requests = present(noscript.requests);
  for (const list of ["encode", "decode", "file"]) {
    armor[list] = present(armor[list]);
  }

  receipt.derive = present(receipt.derive);
  reply.valid = reply.valid.filter((v) => Object.values(v.paths).every((p) => existsSync(p)));
  reply.invalid = present(reply.invalid);
  discovery.responses = present(discovery.responses);
  for (const key of ["addresses", "records", "query"]) {
    if (discovery[key] !== undefined && !existsSync(discovery[key].path)) {
      discovery[key] = undefined;
    }
  }
  if (receipt.parse !== undefined && !existsSync(receipt.parse.path)) {
    receipt.parse = undefined;
  }

  return {
    encoding,
    signed,
    sealed,
    http,
    noscript,
    armor,
    uploads: presentUploads,
    dropReceipts: presentReceipts,
    receipt,
    reply,
    discovery,
    carriers: carrierVectors,
    problems,
  };
}
