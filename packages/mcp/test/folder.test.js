// SPDX-License-Identifier: Apache-2.0 OR MIT
// Two writers on one messages folder (spec/plugins.md P10, "Two writers on
// one folder", and "How it is shown"): `nightside inbox --out-dir` and
// `nightside.collect` on the same folder. The folder's own rules first,
// on a temporary directory; then the CLI and the server against a Rust
// drop on 127.0.0.1 behind a proxy that can hold, refuse or pass each
// request. HOME and every XDG variable point at a temporary directory.

import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import {
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  renameSync,
  rmSync,
  statSync,
  utimesSync,
  writeFileSync,
} from "node:fs";
import { createServer, request } from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { after, before, test } from "node:test";
import { readDescriptor, seal, sendMessage } from "@starside-io/nightside";
import { Folder } from "../dist/folder.js";
import {
  Client,
  cli,
  freePort,
  plainFetch,
  runCli,
  rustDrop,
  serverArgs,
  skipWithoutBinaries,
  tempHome,
} from "./helpers.js";

const skip = skipWithoutBinaries;
const ID = /^[a-z2-7]{52}$/;
const contact = { type: "contact/v1", profile: "contact" };
const fakeId = (c) => c.repeat(52);

/** Every name in `dir`, sorted. */
const names = (dir) => readdirSync(dir).sort();

/** The names in `dir` that are not a message: working directories and anything else. */
const leftovers = (dir) => names(dir).filter((n) => !ID.test(n));

/** Every file under `dir` with its size and modification time. */
function files(dir) {
  return names(dir).map((n) => {
    const s = statSync(join(dir, n));
    return `${n} ${s.size} ${s.mtimeMs}`;
  });
}

// The folder's own rules, without any drop.

test("store writes into its own {id}.collect-{r}, renames it to {id}, and never touches the CLI's {id}.partial", async () => {
  const root = mkdtempSync(join(tmpdir(), "nightside-folder-"));
  try {
    const folder = new Folder(root);
    const id = fakeId("a");
    const partial = join(root, `${id}.partial`);
    mkdirSync(partial, { recursive: true });
    writeFileSync(join(partial, "part-1.sealed"), "cache");
    const before = files(partial);
    let work;
    const kept = await folder.store(id, async (dir) => {
      work = dir;
      assert.match(dir.slice(root.length + 1), new RegExp(`^${id}\\.collect-[0-9a-f]{16}$`));
      assert.equal(await folder.isStored(id), false);
      writeFileSync(join(dir, "part-1"), "whole");
    });
    assert.equal(kept, true);
    assert.deepEqual(names(join(root, id)), ["part-1"]);
    assert.deepEqual(files(partial), before);
    assert.deepEqual(names(root), [id, `${id}.partial`]);

    // A fresh {r} for each attempt.
    const id2 = fakeId("b");
    let work2;
    await folder.store(id2, async (dir) => {
      work2 = dir;
    });
    assert.notEqual(work.slice(-16), work2.slice(-16));

    // A failed write leaves neither its working directory nor {id}.
    const id3 = fakeId("c");
    await assert.rejects(
      folder.store(id3, async (dir) => {
        writeFileSync(join(dir, "part-1"), "half");
        throw new Error("disk full");
      }),
      /disk full/,
    );
    assert.deepEqual(names(root), [id, `${id}.partial`, id2].sort());
    assert.deepEqual(files(partial), before);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test("the first rename wins: the loser removes its working directory and keeps nothing", async () => {
  const root = mkdtempSync(join(tmpdir(), "nightside-folder-"));
  try {
    const folder = new Folder(root);
    const id = fakeId("d");
    // Another writer renames a whole message to {id} while this one writes.
    const kept = await folder.store(id, async (dir) => {
      writeFileSync(join(dir, "part-1"), "ours");
      const theirs = join(root, `${id}.partial`);
      mkdirSync(theirs);
      writeFileSync(join(theirs, "part-1"), "theirs");
      renameSync(theirs, join(root, id));
    });
    assert.equal(kept, false);
    assert.equal(readFileSync(join(root, id, "part-1"), "utf8"), "theirs");
    assert.deepEqual(names(root), [id]);

    // Two stores of one id at once: exactly one keeps its copy.
    const id2 = fakeId("e");
    const results = await Promise.all(
      ["one", "two"].map((text) =>
        folder.store(id2, async (dir) => {
          writeFileSync(join(dir, "part-1"), text);
        }),
      ),
    );
    assert.deepEqual(results.sort(), [false, true]);
    assert.deepEqual(names(join(root, id2)), ["part-1"]);
    assert.deepEqual(leftovers(root), []);

    // An empty {id}, as a failed write of an older version leaves, is replaced.
    const id3 = fakeId("f");
    mkdirSync(join(root, id3));
    assert.equal(
      await folder.store(id3, async (dir) => writeFileSync(join(dir, "part-1"), "x")),
      true,
    );
    assert.deepEqual(names(join(root, id3)), ["part-1"]);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test("sweep removes only {id}.collect-{r} older than 24 hours", async () => {
  const root = mkdtempSync(join(tmpdir(), "nightside-folder-"));
  try {
    const folder = new Folder(root);
    await folder.sweep();
    const id = fakeId("g");
    const old = Date.now() / 1000 - 25 * 3600;
    const make = (name, stale) => {
      const path = join(root, name);
      mkdirSync(path);
      writeFileSync(join(path, "part-1"), "x");
      if (stale) {
        utimesSync(path, old, old);
      }
    };
    make(`${id}.collect-0123456789abcdef`, true);
    make(`${id}.collect-fedcba9876543210`, false);
    make(`${id}.partial`, true);
    make(`${id}.collect-xyz`, true);
    make(id, true);
    await folder.sweep();
    assert.deepEqual(names(root), [
      id,
      `${id}.collect-fedcba9876543210`,
      `${id}.collect-xyz`,
      `${id}.partial`,
    ]);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

// The CLI and the server on one folder.

let home;
let drop;

/**
 * A key file, one Rust drop, and a proxy in front of it whose `rule`
 * decides each request: undefined passes it, a number answers with that
 * status, a promise holds it until it settles.
 */
async function startGatedDrop(h) {
  const keyDir = join(h.dir, "keys");
  const key = join(keyDir, "key.cbor");
  await runCli(["init", "--dir", keyDir], h.env);
  const port = await freePort();
  const inner = await freePort();
  const address = `https://127.0.0.1:${port}/v1`;
  const descriptor = join(h.dir, "descriptor.cbor");
  await runCli(
    [
      "descriptor",
      "--key",
      key,
      "--out",
      descriptor,
      "--carrier",
      `http=${address}`,
      "--limit-compact",
      "65536",
      "--limit-message",
      "10000000",
      "--accept",
      "contact/v1",
      "--profile",
      "contact",
    ],
    h.env,
  );
  const child = spawn(
    rustDrop,
    ["--descriptor", descriptor, "--store", join(h.dir, "store"), "--listen", `127.0.0.1:${inner}`],
    { stdio: ["ignore", "pipe", "pipe"], env: h.env },
  );
  await new Promise((resolve, reject) => {
    let output = "";
    const look = (chunk) => {
      output += chunk;
      if (/listening|127\.0\.0\.1:\d+/.test(output)) {
        resolve();
      }
    };
    child.stdout.on("data", look);
    child.stderr.on("data", look);
    child.on("exit", () => reject(new Error(`the drop did not start: ${output}`)));
  });
  const state = { rule: () => undefined, log: [] };
  const sockets = new Set();
  const server = createServer(async (req, res) => {
    const seen = { method: req.method, path: req.url, answered: false };
    state.log.push(seen);
    const decision = state.rule(seen);
    if (typeof decision === "number") {
      req.resume();
      res.writeHead(decision);
      res.end();
      return;
    }
    if (decision !== undefined) {
      await decision;
    }
    const up = request(
      { host: "127.0.0.1", port: inner, method: req.method, path: req.url, headers: req.headers },
      (answer) => {
        res.writeHead(answer.statusCode, answer.headers);
        answer.pipe(res);
        answer.on("end", () => {
          seen.answered = true;
        });
      },
    );
    up.on("error", () => {
      res.writeHead(502);
      res.end();
    });
    req.pipe(up);
  });
  server.on("connection", (s) => {
    sockets.add(s);
    s.on("close", () => sockets.delete(s));
  });
  await new Promise((resolve) => server.listen(port, "127.0.0.1", resolve));
  const bytes = new Uint8Array(readFileSync(descriptor));
  return {
    key,
    address,
    drop: await readDescriptor(bytes),
    state,
    /** The paths of the chunk requests seen (H28), in order. */
    chunks: (from = 0) =>
      state.log.slice(from).filter((s) => s.method === "GET" && s.path.split("/").length === 6),
    async stop() {
      for (const s of sockets) {
        s.destroy();
      }
      await new Promise((resolve) => server.close(resolve));
      if (child.exitCode === null) {
        const gone = new Promise((resolve) => child.on("exit", resolve));
        child.kill("SIGTERM");
        await gone;
      }
    },
  };
}

before(async () => {
  if (skip) {
    return;
  }
  home = tempHome("nightside-mcp-folder-");
  drop = await startGatedDrop(home);
});

after(async () => {
  await drop?.stop();
  home?.remove();
});

/** `nightside inbox --out-dir dir`, started; `done` resolves with its exit code and output. */
function inbox(dir) {
  const child = spawn(
    cli,
    [
      "inbox",
      "--at",
      drop.address,
      "--key",
      drop.key,
      "--out-dir",
      dir,
      "--insecure-plain-http-loopback",
    ],
    { env: home.env, stdio: ["ignore", "pipe", "pipe"] },
  );
  let stdout = "";
  let stderr = "";
  child.stdout.on("data", (c) => {
    stdout += c;
  });
  child.stderr.on("data", (c) => {
    stderr += c;
  });
  const done = new Promise((resolve) =>
    child.on("exit", (code, signal) => resolve({ code, signal, stdout, stderr })),
  );
  return { child, done };
}

/** A server on `dir`; `collect` resolves with the call's result. */
async function collect(dir) {
  const client = new Client(
    serverArgs({ key: drop.key, addresses: [drop.address] }, dir),
    home.env,
  );
  try {
    await client.initialize();
    return await client.ok("collect");
  } finally {
    await client.close();
    client.stop();
  }
}

/** Waits until `cond` holds, for at most a minute. */
async function waitFor(what, cond) {
  const start = Date.now();
  while (!cond()) {
    assert.ok(Date.now() - start < 60_000, `timed out: ${what}`);
    await new Promise((resolve) => setTimeout(resolve, 10));
  }
}

/** A message of a text and a file of `size` bytes, sent; its id and its two parts. */
async function sendOne(size, fill) {
  const text = `text ${fill}`;
  const file = new Uint8Array(size).fill(fill.charCodeAt(0));
  const sealed = await seal(drop.drop, {
    message: text,
    files: [{ name: "f.bin", bytes: file }],
    ...contact,
    receipt: false,
  });
  const sent = await sendMessage(drop.drop, sealed, { fetch: plainFetch });
  assert.equal(sent.committed, 1);
  return { id: sent.idText, parts: [new TextEncoder().encode(text), file] };
}

/** Asserts that `dir/id` holds the whole message. */
function assertWhole(dir, { id, parts }) {
  const m = join(dir, id);
  for (const [i, bytes] of parts.entries()) {
    assert.ok(Buffer.from(readFileSync(join(m, `part-${i + 1}`))).equals(Buffer.from(bytes)));
  }
  const extra = names(m).filter((n) => !/^part-\d+$/.test(n));
  assert.ok(
    extra.every((n) => n === "message.json" || n === "results.json"),
    extra.join(" "),
  );
}

test("P10: the CLI interrupted in a large message, then nightside.collect, then the CLI again, which fetches only the chunks it lacked", {
  skip,
}, async () => {
  const dir = join(home.dir, "interrupted");
  const large = await sendOne(3_500_000, "l");

  // Run 1: two chunks answered, the third held; the CLI is killed there.
  const start = drop.state.log.length;
  // Never settles: the held request is never answered.
  const hold = new Promise(() => undefined);
  let holding = false;
  drop.state.rule = (seen) => {
    if (seen.method === "GET" && seen.path.split("/").length === 6) {
      if (drop.chunks(start).length > 2) {
        holding = true;
        return hold;
      }
    }
    return undefined;
  };
  const first = inbox(dir);
  await waitFor("the third chunk request", () => holding);
  first.child.kill("SIGKILL");
  const killed = await first.done;
  assert.equal(killed.signal, "SIGKILL");
  const fetched = drop
    .chunks(start)
    .filter((s) => s.answered)
    .map((s) => s.path);
  assert.equal(fetched.length, 2);
  const partial = join(dir, `${large.id}.partial`);
  assert.deepEqual(names(dir), [`${large.id}.partial`]);
  const cache = files(partial);

  // The tools on the same folder while the drop serves no chunk: the
  // large message cannot be stored, a compact one is; the CLI's
  // working directory is untouched and no {id}.collect-{r} is left.
  const compact = await sendOne(100, "c");
  drop.state.rule = (seen) =>
    seen.method === "GET" && seen.path.split("/").length === 6 ? 404 : undefined;
  const result = await collect(dir);
  assert.deepEqual(
    result.stored.map((s) => s.id),
    [compact.id],
  );
  assert.equal(result.errors.length, 1, JSON.stringify(result));
  assert.deepEqual(files(partial), cache);
  assert.deepEqual(names(dir), [compact.id, `${large.id}.partial`].sort());

  // Run 2: only the chunks the first run lacked.
  drop.state.rule = () => undefined;
  const from = drop.state.log.length;
  const second = await inbox(dir).done;
  assert.equal(second.code, 0, second.stderr);
  const again = drop.chunks(from).map((s) => s.path);
  assert.ok(again.length > 0);
  assert.equal(new Set(again).size, again.length);
  for (const path of again) {
    assert.ok(!fetched.includes(path), `${path} fetched again`);
  }
  assert.match(second.stdout, new RegExp(`message ${large.id}`));
  assert.match(second.stderr, new RegExp(`message ${compact.id} is already in`));
  assertWhole(dir, large);
  assertWhole(dir, compact);
  assert.deepEqual(names(dir), [compact.id, large.id].sort());
});

/**
 * The CLI and the server started on one empty folder at once, the drop
 * holding the first request each makes for `id` until both have made it,
 * so that both fetch the message: exactly one keeps its copy.
 */
async function bothAtOnce(name, message, first) {
  const dir = join(home.dir, name);
  let release;
  const gate = new Promise((resolve) => {
    release = resolve;
  });
  let waiting = 0;
  drop.state.rule = (seen) => {
    if (seen.method === "GET" && seen.path === first) {
      waiting++;
      if (waiting === 2) {
        release();
      }
      return gate;
    }
    return undefined;
  };
  const timer = setTimeout(release, 30_000);
  const run = inbox(dir);
  const [result, out] = await Promise.all([collect(dir), run.done]);
  clearTimeout(timer);
  drop.state.rule = () => undefined;
  assert.equal(waiting, 2, "both writers fetched the message");
  assert.equal(out.code, 0, out.stderr);
  const byServer = result.stored.some((s) => s.id === message.id);
  const byCli = out.stdout.includes(`message ${message.id}`);
  assert.notEqual(byServer, byCli, `server ${byServer}, CLI ${byCli}`);
  if (byServer) {
    assert.match(out.stderr, new RegExp(`message ${message.id} is already in .*another writer`));
  } else {
    assert.equal(result.already, 1);
  }
  assertWhole(dir, message);
  assert.equal(names(join(dir, message.id)).includes("message.json"), byServer);
  assert.deepEqual(names(dir), [message.id]);
}

test("P10: the CLI and nightside.collect at once on one folder, a compact message: one whole {id}, nothing left over", {
  skip,
}, async () => {
  const message = await sendOne(1_000, "s");
  await bothAtOnce("both-compact", message, `/v1/messages/${message.id}`);
});

test("P10: the CLI and nightside.collect at once on one folder, a large message: one whole {id}, nothing left over", {
  skip,
}, async () => {
  const message = await sendOne(2_500_000, "b");
  await bothAtOnce("both-large", message, `/v1/messages/${message.id}/head`);
});
