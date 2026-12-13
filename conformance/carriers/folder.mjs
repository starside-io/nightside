// SPDX-License-Identifier: Apache-2.0 OR MIT
// Check 15: the folder carrier (spec/carriers/folder.md), against
// test-vectors/v1/folder/, which nightside-carriers writes
// (examples/folder-vectors.rs). The interface is described in
// carriers/file.mjs.
//
// - js: @starside-io/nightside-carrier-folder (packages/carrier-folder/dist),
//   imported by path: names, classes, temporary names, the clock rules,
//   the reader's decision on every name of each listing, and the sender's
//   write. Descriptors (F6) through readDescriptor of @starside-io/nightside.
// - rust: the `nightside` CLI, run on real folders: each listing is laid
//   out in a fresh directory, `inbox --folder` runs once, and the files it
//   removed, opened and reported are compared with the vector; each F6 case
//   is `send --folder` with the descriptor in the folder.
// - Both ways across: the CLI writes and the package reads and opens, and
//   the package writes and the CLI reads and opens.

import { existsSync, mkdirSync, readdirSync, readFileSync, utimesSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { pathToFileURL } from "node:url";
import { encode } from "../lib/cbor.mjs";
import { loadMessage } from "../lib/uploads.mjs";
import { makeTemp, run as runProgram } from "../lib/util.mjs";

export const check = { key: "folder", title: "15 folder carrier" };

export function loadVectors({ readJson, name }) {
  const index = readJson("folder/index.json");
  const by = "folder/index.json";
  for (const v of index.names) {
    // `streamed:NAME` is a vector sealed/index.json defines by rule.
    if (!v.envelope.startsWith("streamed:")) {
      name(v.envelope, by);
    }
  }
  for (const v of index.temp_names) {
    name(v.envelope, by);
  }
  for (const listing of index.listings) {
    for (const e of listing.entries) {
      if (e.contents !== null) {
        name(e.contents, `${by} (listing ${listing.name})`);
      }
    }
  }
  for (const v of index.writes) {
    name(v.envelope, by);
  }
  for (const v of index.descriptors) {
    name(v.file, `${by} (descriptor ${v.name})`);
  }
  return index;
}

const SUITE_IDS = { "mlkem1024-p384": 0x0051, xwing: 0x647a };
const hex = (text) => new Uint8Array(Buffer.from(text, "hex"));

/**
 * A key file of the CLI's private format (crates/nightside-cli/src/
 * keyfile.rs), as the rust adapter writes it: one device per kid.
 */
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
  const file = new Map([
    [1, 1],
    [
      2,
      new Map([
        [-19, owner?.ed25519Seed ?? new Uint8Array(32).fill(1)],
        [-50, owner?.mlDsa87Seed ?? new Uint8Array(32).fill(2)],
      ]),
    ],
    [3, [...byKid.values()]],
  ]);
  const path = join(dir, "key.cbor");
  writeFileSync(path, encode(file), { mode: 0o600 });
  return path;
}

/** The keys of a sealed vector's sidecar. */
function sidecarKeys(vectorsRoot, envelope) {
  const sidecar = JSON.parse(
    readFileSync(join(vectorsRoot, envelope.replace(/\.cbor$/, ".json")), "utf8"),
  );
  return sidecar.recipients.map((r) => ({
    kid: hex(r.kid),
    suite: sidecar.suite,
    privateKey: hex(r.private_key),
    publicKey: hex(r.public_key),
  }));
}

/** Lays out a listing in a fresh folder, each time an age before now. */
function layOut(listing, vectorsRoot, dir) {
  const now = Math.floor(Date.now() / 1000);
  for (const e of listing.entries) {
    const path = join(dir, e.name);
    if (e.kind === "directory") {
      mkdirSync(path);
    } else {
      writeFileSync(path, readFileSync(join(vectorsRoot, e.contents)));
      utimesSync(path, now - e.age, now - e.age);
    }
  }
  return now;
}

const harness = (message) => Object.assign(new Error(message), { harness: true });

export async function run(ctx) {
  const { adapters, vectors, vectorsRoot, root, attempt, record, notApplicable, rejects, section } =
    ctx;
  section(check.title);
  if (vectors === undefined) {
    return;
  }
  const js = adapters.find((a) => a.name === "js");
  const rust = adapters.find((a) => a.name === "rust");
  for (const a of adapters.filter((a) => a !== js && a !== rust)) {
    notApplicable(check.key, [a.name], "folder carrier vectors", {
      suite: "glue-by-name",
      adapter: a,
      need: "glue:folder",
    });
  }
  const names = adapters.map((a) => a.name);
  const missing = ["rust", "js"].find((n) => !names.includes(n));
  if (missing !== undefined) {
    notApplicable(check.key, names, "CLI and package write and read each other's messages", {
      suite: "needs-rust-and-js",
      missing,
    });
  }
  const read = (rel) => new Uint8Array(readFileSync(join(vectorsRoot, rel)));
  const key = check.key;

  // ------------------------------------------------------------ js
  let folder;
  let nightside;
  if (js !== undefined) {
    const dist = join(root, "packages/carrier-folder/dist/index.js");
    if (!existsSync(dist)) {
      record(key, ["js"], "package is built", "fail", `${dist} not found; run "pnpm build"`);
    } else {
      folder = await import(pathToFileURL(dist).href);
      nightside = {
        seal: await import(pathToFileURL(join(root, "packages/js/dist/seal.js")).href),
        open: await import(pathToFileURL(join(root, "packages/js/dist/open.js")).href),
      };
    }
  }
  if (folder !== undefined) {
    await attempt(key, ["js"], "F2 names of every sealed vector", async () => {
      for (const v of vectors.names) {
        const envelope = v.envelope.startsWith("streamed:")
          ? loadMessage(vectorsRoot, v.envelope).envelope
          : read(v.envelope);
        const id = await folder.envelopeId(envelope);
        if (id !== v.id || folder.messageName(id) !== v.name) {
          throw new Error(`${v.envelope}: got ${id}, expected ${v.id}`);
        }
      }
      return `${vectors.names.length} names`;
    });
    await attempt(key, ["js"], "F2 classes and temporary names", async () => {
      for (const v of vectors.classify) {
        const got = folder.classify(v.name, v.kind).class;
        if (got !== v.class) {
          throw new Error(`${JSON.stringify(v.name)} (${v.kind}): ${got}, expected ${v.class}`);
        }
      }
      for (const v of vectors.temp_names) {
        const id = await folder.envelopeId(read(v.envelope));
        const got = folder.tempName(id, folder.randomChars(hex(v.random)));
        if (got !== v.name) {
          throw new Error(`${v.random}: ${got}, expected ${v.name}`);
        }
      }
      return `${vectors.classify.length} names, ${vectors.temp_names.length} temporary names`;
    });
    await attempt(key, ["js"], "F3 and F4 clock rules", async () => {
      for (const v of vectors.stale) {
        if (folder.isStale(v.modified, v.now) !== v.stale) {
          throw new Error(`stale ${v.modified} ${v.now}`);
        }
      }
      for (const v of vectors.start_of_hour) {
        if (folder.startOfHour(v.now) !== v.start) {
          throw new Error(`start of hour ${v.now}`);
        }
      }
    });
    for (const listing of vectors.listings) {
      await attempt(key, ["js"], `F4 listing ${listing.name}`, async () => {
        const dir = makeTemp("folder-js");
        const now = layOut(listing, vectorsRoot, dir);
        const listed = await folder.listMessages(dir);
        const classOf = new Map([
          ...listed.messages.map((m) => [m.name, ["message", m]]),
          ...listed.temporaries.map((m) => [m.name, ["temporary", m]]),
          ...listed.ignored.map((n) => [n, ["ignored"]]),
        ]);
        for (const e of listing.entries) {
          const [cls, file] = classOf.get(e.name) ?? [listed.descriptor ? "descriptor" : "none"];
          if (cls !== e.class) {
            throw new Error(`${e.name}: ${cls}, expected ${e.class}`);
          }
          let decision = "none";
          let reported = false;
          if (cls === "message") {
            const result = await folder.readMessage(dir, e.name, {
              held: listing.held.includes(file.id),
            });
            decision = result.decision;
            reported =
              decision === "report" || (decision === "leave" && folder.isStale(file.modified, now));
          } else if (cls === "temporary") {
            decision = folder.isStale(file.modified, now) ? "remove" : "keep";
          }
          const removed =
            cls === "message" ? folder.removes(decision) : cls === "temporary" && decision === "remove";
          if (decision !== e.decision || removed !== e.removed || reported !== e.reported) {
            throw new Error(
              `${e.name}: ${decision} removed ${removed} reported ${reported}, expected ${e.decision} removed ${e.removed} reported ${e.reported}`,
            );
          }
        }
        return `${listing.entries.length} names`;
      });
    }
    await attempt(key, ["js"], "F3 writes", async () => {
      for (const v of vectors.writes) {
        const dir = makeTemp("folder-write");
        if (v.present) {
          writeFileSync(join(dir, v.name), "already here");
        }
        const result = await folder.writeMessage(dir, read(v.envelope));
        const names = readdirSync(dir);
        if (result.written !== v.write || names.length !== 1 || names[0] !== v.name) {
          throw new Error(`${v.envelope} present ${v.present}: wrote ${result.written}, ${names}`);
        }
      }
      return `${vectors.writes.length} writes`;
    });
    await attempt(key, ["js"], "F6 descriptors in the folder", async () => {
      for (const v of vectors.descriptors) {
        let verdict;
        try {
          const drop = await nightside.seal.readDescriptor(read(v.file));
          verdict = v.pinned !== null && drop.fingerprint !== v.pinned ? "fingerprint" : "accept";
        } catch {
          verdict = "signature";
        }
        const want = v.result === "accept" ? "accept" : v.reason;
        if (verdict !== want) {
          throw new Error(`${v.name}: ${verdict}, expected ${want}`);
        }
      }
      return `${vectors.descriptors.length} descriptors`;
    });
  }

  // ------------------------------------------------------------ rust
  if (rust === undefined) {
    return;
  }
  const cli = process.env.NIGHTSIDE_CLI ?? join(root, "target/debug/nightside");
  const nightsideCli = async (args, cwd) => {
    const out = await runProgram(cli, args, {
      cwd,
      env: { ...process.env, HOME: join(cwd, "home"), XDG_CONFIG_HOME: join(cwd, "xdg") },
    });
    if (out.code !== 0 && out.code !== 1) {
      throw harness(`nightside ${args[0]} (exit ${out.code}): ${out.stderr.trim()}`);
    }
    return { ...out, stdout: out.stdout.toString("utf8") };
  };

  for (const listing of vectors.listings) {
    await attempt(key, ["rust"], `F4 listing ${listing.name}`, async () => {
      const work = makeTemp("folder-rust");
      const dir = join(work, "box");
      mkdirSync(dir);
      layOut(listing, vectorsRoot, dir);
      const out = join(work, "out");
      for (const id of listing.held) {
        mkdirSync(join(out, id), { recursive: true });
        writeFileSync(join(out, id, "part-1"), "held");
      }
      const opened = listing.entries.filter((e) => e.decision === "open");
      const keys = opened.flatMap((e) => sidecarKeys(vectorsRoot, e.contents));
      const keyPath = writeKeyFile(work, keys);
      const result = await nightsideCli(
        ["inbox", "--folder", dir, "--out-dir", out, "--key", keyPath],
        work,
      );
      const left = new Set(readdirSync(dir));
      for (const e of listing.entries) {
        if (left.has(e.name) === e.removed) {
          throw new Error(`${e.name}: removed ${!left.has(e.name)}, expected ${e.removed}`);
        }
        const id = e.name.slice(0, 52);
        const printed = result.stdout.includes(`message ${id}`);
        if (e.class === "message" && printed !== (e.decision === "open")) {
          throw new Error(`${e.name}: opened ${printed}, expected ${e.decision}`);
        }
        if (e.class === "message" && e.reported && !result.stderr.includes(e.name)) {
          throw new Error(`${e.name}: not reported`);
        }
      }
      const reports = listing.entries.filter((e) => e.reported).length;
      if ((result.code === 1) !== reports > 0) {
        throw new Error(`exit ${result.code} with ${reports} reports: ${result.stderr.trim()}`);
      }
      return `${listing.entries.length} names`;
    });
  }

  await attempt(key, ["rust"], "F6 descriptors in the folder", async () => {
    for (const v of vectors.descriptors) {
      const work = makeTemp("folder-f6");
      const dir = join(work, "box");
      mkdirSync(dir);
      writeFileSync(join(dir, "nightside-descriptor.cbor"), read(v.file));
      writeFileSync(join(work, "m.txt"), "hello");
      const pin = v.pinned === null ? [] : ["--fingerprint", v.pinned];
      const out = await nightsideCli(
        ["send", "--folder", dir, "--message", join(work, "m.txt"), ...pin],
        work,
      );
      const written = readdirSync(dir).length - 1;
      const accepted = out.code === 0 && written === 1;
      if (accepted !== (v.result === "accept") || (!accepted && written !== 0)) {
        throw new Error(`${v.name}: exit ${out.code}, ${written} written: ${out.stderr.trim()}`);
      }
    }
    return `${vectors.descriptors.length} descriptors`;
  });

  // ------------------------------------------------------------ across
  // Without js, its not applicable case is recorded above; without the
  // package or a maker, a failure is (the package is not built, or "owner
  // keys" in check 3).
  if (folder === undefined || ctx.maker === undefined) {
    return;
  }
  const owner = await ctx.maker.makeOwner("https://drop.example.com/v1");
  const text = "Meet at the north gate at nine.";

  await attempt(key, ["rust", "js"], "CLI writes, package reads and opens", async () => {
    const work = makeTemp("folder-cli-js");
    const dir = join(work, "box");
    mkdirSync(dir);
    const descriptor = join(work, "descriptor.cbor");
    writeFileSync(descriptor, owner.descriptor);
    writeFileSync(join(work, "m.txt"), text);
    const out = await nightsideCli(
      ["send", "--folder", dir, "--to", descriptor, "--message", join(work, "m.txt")],
      work,
    );
    if (out.code !== 0) {
      throw new Error(out.stderr.trim());
    }
    const id = out.stdout.trim();
    const { messages } = await folder.listMessages(dir);
    if (messages.length !== 1 || messages[0].id !== id) {
      throw new Error(`listed ${JSON.stringify(messages)}`);
    }
    const result = await folder.readMessage(dir, messages[0].name);
    if (result.decision !== "open") {
      throw new Error(`decision ${result.decision}`);
    }
    const opened = await nightside.open.open(result.envelope, owner.keys);
    if (new TextDecoder().decode(opened.parts[0].bytes) !== text) {
      throw new Error("the opened text differs");
    }
    // The same envelope written again by the package is one file.
    const again = await folder.writeMessage(dir, result.envelope);
    if (again.written || readdirSync(dir).length !== 1) {
      throw new Error("written twice");
    }
    if (!(await folder.removeMessage(dir, id)) || readdirSync(dir).length !== 0) {
      throw new Error("not removed");
    }
  });

  await attempt(key, ["js", "rust"], "package writes, CLI reads, opens and removes", async () => {
    const work = makeTemp("folder-js-cli");
    const dir = join(work, "box");
    mkdirSync(dir);
    const { envelope } = await nightside.seal.seal(owner.descriptor, {
      message: text,
      receipt: false,
    });
    const { id, written } = await folder.writeMessage(dir, envelope);
    if (!written) {
      throw new Error("not written");
    }
    const keyPath = writeKeyFile(work, owner.keys, owner.signing);
    const out = join(work, "out");
    const result = await nightsideCli(
      ["inbox", "--folder", dir, "--out-dir", out, "--key", keyPath],
      work,
    );
    if (result.code !== 0) {
      throw new Error(result.stderr.trim());
    }
    if (readFileSync(join(out, id, "part-1"), "utf8") !== text) {
      throw new Error("the opened text differs");
    }
    if (readdirSync(dir).length !== 0) {
      throw new Error("the file was not removed");
    }
  });

  // A message the package writes for a descriptor the CLI refuses never
  // exists: the package refuses armor and other bytes outright.
  await attempt(key, ["js"], "armor text is never written", async () => {
    const dir = makeTemp("folder-armor");
    await rejects(() => folder.writeMessage(dir, read("armor/encode/xwing-one-recipient.txt")));
    if (readdirSync(dir).length !== 0) {
      throw new Error("something was written");
    }
  });
}
