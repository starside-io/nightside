// SPDX-License-Identifier: Apache-2.0 OR MIT
// Shared by the tests: a fake stdio MCP client that spawns the server,
// three loopback drops (two of the JS binding, one of the Rust binding)
// behind request-counting proxies, the CLI, temporary homes, and the key
// leak scanner of build check 2. Test code only. Everything runs on
// 127.0.0.1, with HOME and every XDG variable pointed at a temporary
// directory, so no real key file or messages folder is ever touched.

import assert from "node:assert/strict";
import { execFile, spawn } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, readdirSync, rmSync, statSync } from "node:fs";
import { readFile } from "node:fs/promises";
import { createServer, request } from "node:http";
import { createServer as createNetServer } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { readKeyFile } from "@starside-io/nightside/open";

export const root = fileURLToPath(new URL("../../../", import.meta.url));
export const bin = fileURLToPath(new URL("../dist/bin.js", import.meta.url));
export const cli = `${root}target/debug/nightside`;
export const rustDrop = `${root}target/debug/nightside-drop`;
export const serveJs = `${root}packages/drop/dist/serve.js`;
export const binariesPresent = existsSync(cli) && existsSync(rustDrop) && existsSync(serveJs);
export const skipWithoutBinaries = binariesPresent
  ? false
  : `needs ${cli}, ${rustDrop} and ${serveJs}: run "cargo build -p nightside-cli -p nightside-drop" and "pnpm build"`;

/** A temporary directory with a home and every XDG directory inside it, and the environment for it. */
export function tempHome(prefix = "nightside-mcp-") {
  const dir = mkdtempSync(join(tmpdir(), prefix));
  const env = {
    PATH: process.env.PATH,
    HOME: join(dir, "home"),
    XDG_CONFIG_HOME: join(dir, "home", ".config"),
    XDG_STATE_HOME: join(dir, "home", ".local", "state"),
    XDG_DATA_HOME: join(dir, "home", ".local", "share"),
    XDG_CACHE_HOME: join(dir, "home", ".cache"),
  };
  mkdirSync(env.HOME, { recursive: true });
  return { dir, env, remove: () => rmSync(dir, { recursive: true, force: true }) };
}

/** Runs the CLI; resolves with stdout, rejects with stderr. */
export function runCli(args, env, input) {
  return new Promise((resolve, reject) => {
    const child = execFile(cli, args, { env, encoding: "utf8" }, (error, stdout, stderr) => {
      if (error) {
        reject(new Error(`nightside ${args[0]} failed: ${stderr}`));
      } else {
        resolve({ stdout, stderr });
      }
    });
    if (input !== undefined) {
      child.stdin.end(input);
    }
  });
}

/** A port nothing listens on right now. */
export async function freePort() {
  const server = createNetServer();
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const { port } = server.address();
  await new Promise((resolve) => server.close(resolve));
  return port;
}

/** The fetch the tests send with: https on a loopback host goes as plain http, as the server's switch does. */
export const plainFetch = (url, init) => fetch(String(url).replace(/^https:/, "http:"), init);

/** Waits for `pattern` on a child's output; resolves false if it exits first. */
function waitFor(child, pattern) {
  return new Promise((resolve) => {
    let output = "";
    const timer = setTimeout(() => resolve(false), 20_000);
    const look = (chunk) => {
      output += chunk;
      if (pattern.test(output)) {
        clearTimeout(timer);
        resolve(true);
      }
    };
    child.stdout.on("data", look);
    child.stderr.on("data", look);
    child.on("exit", () => {
      clearTimeout(timer);
      resolve(false);
    });
  });
}

/** A proxy on `port` to drop `i` on `target`, recording `i METHOD /path` of every request, in order. */
async function proxy(port, target, i, log) {
  const server = createServer((req, res) => {
    log.push(`${i} ${req.method} ${req.url}`);
    const up = request(
      { host: "127.0.0.1", port: target, method: req.method, path: req.url, headers: req.headers },
      (answer) => {
        res.writeHead(answer.statusCode, answer.headers);
        answer.pipe(res);
      },
    );
    up.on("error", () => {
      res.writeHead(502);
      res.end();
    });
    req.pipe(up);
  });
  await new Promise((resolve) => server.listen(port, "127.0.0.1", resolve));
  return server;
}

/**
 * A key file (nightside init) and three drops serving one descriptor with
 * three http addresses and one onion address: A and C are the JS drop
 * (packages/drop serve.js), B is the Rust drop (nightside-drop). Each
 * address is a proxy that records the requests it passes on.
 */
export async function startDrops(home, { compact = 65_536 } = {}) {
  const keyDir = join(home.dir, "keys");
  const key = join(keyDir, "key.cbor");
  const init = await runCli(["init", "--dir", keyDir], home.env);
  const fingerprint = init.stdout.match(/^fingerprint ([a-z2-7]{52})$/m)[1];
  const ports = [await freePort(), await freePort(), await freePort()];
  const addresses = ports.map((p) => `https://127.0.0.1:${p}/v1`);
  const onion = `http://${"a".repeat(56)}.onion/v1`;
  const descriptor = join(home.dir, "descriptor.cbor");
  await runCli(
    [
      "descriptor",
      "--key",
      key,
      "--out",
      descriptor,
      "--carrier",
      `http=${addresses[0]}`,
      "--carrier-addr",
      addresses[1],
      "--carrier-addr",
      addresses[2],
      "--carrier",
      `onion=${onion}`,
      "--limit-compact",
      String(compact),
      "--limit-message",
      "10000000",
      "--accept",
      "contact/v1",
      "--accept",
      "tip/v1",
      "--profile",
      "contact",
      "--profile",
      "tip",
    ],
    home.env,
  );
  const children = [];
  const servers = [];
  const log = [];
  for (let i = 0; i < 3; i++) {
    const inner = await freePort();
    const store = join(home.dir, "stores", String(i));
    const rust = i === 1;
    const args = ["--descriptor", descriptor, "--store", store, "--listen", `127.0.0.1:${inner}`];
    const child = rust
      ? spawn(rustDrop, args, { stdio: ["ignore", "pipe", "pipe"], env: home.env })
      : spawn(process.execPath, [serveJs, ...args], {
          stdio: ["ignore", "pipe", "pipe"],
          env: home.env,
        });
    children.push(child);
    assert.ok(await waitFor(child, /listening|127\.0\.0\.1:\d+/), `drop ${i} did not start`);
    servers.push(await proxy(ports[i], inner, i, log));
  }
  const drop = await readFile(descriptor);
  return {
    key,
    keyDir,
    fingerprint,
    descriptor,
    descriptorBytes: new Uint8Array(drop),
    addresses,
    onion,
    /** Every request any drop received, in order, as `i METHOD /path`. */
    requests: () => [...log],
    async stop() {
      for (const s of servers) {
        s.closeAllConnections?.();
        await new Promise((resolve) => s.close(resolve));
      }
      for (const c of children) {
        if (c.exitCode === null) {
          const gone = new Promise((resolve) => c.on("exit", resolve));
          c.kill("SIGTERM");
          await gone;
        }
      }
    },
  };
}

/**
 * A fake MCP client: spawns the server with `args` and `env`, writes
 * requests as lines, and matches answers by id. Keeps every stdout line
 * and all of stderr.
 */
export class Client {
  constructor(args, env) {
    this.child = spawn(process.execPath, [bin, ...args], {
      env,
      stdio: ["pipe", "pipe", "pipe"],
    });
    this.lines = [];
    this.stderr = "";
    this.nextId = 1;
    this.waiting = new Map();
    let buffer = "";
    this.child.stdout.setEncoding("utf8");
    this.child.stdout.on("data", (chunk) => {
      buffer += chunk;
      for (let i = buffer.indexOf("\n"); i !== -1; i = buffer.indexOf("\n")) {
        const text = buffer.slice(0, i);
        buffer = buffer.slice(i + 1);
        this.lines.push(text);
        const message = JSON.parse(text);
        const done = this.waiting.get(message.id);
        if (done !== undefined) {
          this.waiting.delete(message.id);
          done(message);
        }
      }
    });
    this.child.stderr.setEncoding("utf8");
    this.child.stderr.on("data", (chunk) => {
      this.stderr += chunk;
    });
    this.exited = new Promise((resolve) => this.child.on("exit", (code) => resolve(code)));
  }

  /** Writes one raw line. */
  send(text) {
    this.child.stdin.write(`${text}\n`);
  }

  /** A request; resolves with the whole answer. */
  request(method, params, id = this.nextId++) {
    const message = { jsonrpc: "2.0", id, method };
    if (params !== undefined) {
      message.params = params;
    }
    const answer = new Promise((resolve) => this.waiting.set(id, resolve));
    this.send(JSON.stringify(message));
    return answer;
  }

  /** The 2025-11-25 handshake. */
  async initialize() {
    const answer = await this.request("initialize", {
      protocolVersion: "2025-11-25",
      capabilities: {},
      clientInfo: { name: "test", version: "0" },
    });
    this.child.stdin.write(
      `${JSON.stringify({ jsonrpc: "2.0", method: "notifications/initialized" })}\n`,
    );
    return answer;
  }

  /** `tools/call` of `nightside_<verb>`; resolves with the call's result object. */
  async call(verb, args = {}) {
    const answer = await this.request("tools/call", { name: `nightside_${verb}`, arguments: args });
    assert.ok(answer.result, `nightside_${verb}: ${JSON.stringify(answer)}`);
    return answer.result;
  }

  /** A call that must succeed: its structured result. */
  async ok(verb, args) {
    const result = await this.call(verb, args);
    assert.equal(result.isError, false, `nightside_${verb}: ${JSON.stringify(result)}`);
    assert.deepEqual(JSON.parse(result.content[0].text), result.structuredContent);
    return result.structuredContent;
  }

  /** A call that must fail as a tool error: its `error`. */
  async error(verb, args) {
    const result = await this.call(verb, args);
    assert.equal(result.isError, true, `nightside_${verb}: ${JSON.stringify(result)}`);
    assert.deepEqual(JSON.parse(result.content[0].text), result.structuredContent);
    return result.structuredContent.error;
  }

  /** Closes stdin; resolves with the exit code. */
  close() {
    this.child.stdin.end();
    return this.exited;
  }

  /** Ends the server if it still runs, so that a failed test never hangs. */
  stop() {
    if (this.child.exitCode === null && this.child.signalCode === null) {
      this.child.kill("SIGTERM");
    }
  }
}

/** The server's arguments for a run against `drops`, with a messages folder. */
export function serverArgs(drops, dir, ...more) {
  return [
    "--key",
    drops.key,
    "--at",
    drops.addresses[0],
    "--dir",
    dir,
    "--insecure-plain-http-loopback",
    ...more,
  ];
}

/**
 * Every secret of the key file at `path`, as byte sequences: the whole file,
 * the two owner seeds and every device private key.
 */
export async function keySecrets(path) {
  const bytes = new Uint8Array(await readFile(path));
  const key = await readKeyFile(bytes);
  const secrets = [
    bytes,
    key.owner.ed25519Seed.slice(),
    key.owner.mlDsa87Seed.slice(),
    ...key.keys.map((k) => k.privateKey.slice()),
  ];
  key.wipe();
  return secrets;
}

/** The text forms a byte sequence could leak in. */
function forms(bytes) {
  const b = Buffer.from(bytes);
  const out = [
    b.toString("hex"),
    b.toString("hex").toUpperCase(),
    b.toString("base64"),
    b.toString("base64").replace(/=+$/, ""),
    b.toString("base64url"),
    b.toString("latin1"),
  ];
  // Every 16-byte window in hex, to catch a part of a key.
  for (let i = 0; i + 16 <= b.length; i += 8) {
    out.push(b.subarray(i, i + 16).toString("hex"));
  }
  return out;
}

/**
 * Build check 2: asserts that no output holds any key byte sequence, in
 * hex, base64 or raw, nor any receipt phrase. `outputs` are strings.
 */
export function assertNoSecrets(outputs, secrets, phrases = []) {
  const all = outputs.join("\n");
  const lower = all.toLowerCase();
  for (const secret of secrets) {
    for (const form of forms(secret)) {
      assert.ok(!all.includes(form), "an output holds key bytes");
    }
  }
  for (const phrase of phrases) {
    assert.ok(!lower.includes(phrase.toLowerCase()), "an output holds a receipt phrase");
    assert.ok(!lower.includes(phrase.replaceAll(" ", "-")), "an output holds a receipt phrase");
  }
}

/** Every file under `dir` but those under `skip`, with its size and modification time. */
export function snapshot(dir, skip) {
  const out = [];
  const walk = (d) => {
    for (const name of readdirSync(d)) {
      const path = join(d, name);
      if (skip.some((s) => path === s || path.startsWith(`${s}/`))) {
        continue;
      }
      const s = statSync(path, { throwIfNoEntry: false });
      if (s === undefined) {
        continue;
      }
      if (s.isDirectory()) {
        walk(path);
      } else {
        out.push(`${path} ${s.size} ${s.mtimeMs}`);
      }
    }
  };
  walk(dir);
  return out.sort();
}

/** Every string in `value` with the path of members to it. */
export function strings(value, path = []) {
  if (typeof value === "string") {
    return [{ path, value }];
  }
  if (typeof value === "object" && value !== null) {
    return Object.entries(value).flatMap(([k, v]) => strings(v, [...path, k]));
  }
  return [];
}
