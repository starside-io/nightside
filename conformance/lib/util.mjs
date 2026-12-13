// SPDX-License-Identifier: Apache-2.0 OR MIT
// Small helpers shared by the runner and the adapters: bytes, processes,
// ports and temporary folders.

import { execFile, spawn } from "node:child_process";
import { mkdtempSync, readdirSync, rmSync } from "node:fs";
import { connect, createServer } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";

/**
 * NIGHTSIDE_REQUIRE_BINARIES=1 (CI sets it): nothing may be skipped or
 * declared not applicable because a binary or a build is missing; each
 * such case is a failure that names what is missing.
 */
export const requireBinaries = process.env.NIGHTSIDE_REQUIRE_BINARIES === "1";

export const hex = (text) => new Uint8Array(Buffer.from(text, "hex"));
export const toHex = (bytes) => Buffer.from(bytes).toString("hex");
export const utf8 = (text) => new TextEncoder().encode(text);

/** The first offset at which `a` and `b` differ, or -1 if they are equal. */
export function firstDiff(a, b) {
  const n = Math.min(a.length, b.length);
  for (let i = 0; i < n; i++) {
    if (a[i] !== b[i]) {
      return i;
    }
  }
  return a.length === b.length ? -1 : n;
}

/** Throws with the first differing byte offset unless `got` equals `want`. */
export function sameBytes(what, got, want) {
  const at = firstDiff(got, want);
  if (at !== -1) {
    throw new Error(
      `${what}: first differing byte at offset ${at} ` +
        `(got ${got.length} bytes${at < got.length ? `, 0x${hex2(got[at])}` : ""}; ` +
        `expected ${want.length} bytes${at < want.length ? `, 0x${hex2(want[at])}` : ""})`,
    );
  }
}

const hex2 = (b) => b.toString(16).padStart(2, "0");

/** Every temporary folder the suite made, removed by `removeTemp`. */
const temps = [];

export function makeTemp(label) {
  const dir = mkdtempSync(join(tmpdir(), `nightside-conformance-${label}-`));
  temps.push(dir);
  return dir;
}

export function removeTemp() {
  for (const dir of temps.splice(0)) {
    rmSync(dir, { recursive: true, force: true });
  }
}

/**
 * Runs a program to completion. Resolves { code, stdout, stderr } whatever
 * the exit code; stdout is a Buffer.
 */
export function run(file, args, options = {}) {
  return new Promise((resolve, reject) => {
    const child = execFile(
      file,
      args,
      { encoding: "buffer", maxBuffer: 64 * 1024 * 1024, ...options },
      (error, stdout, stderr) => {
        if (error && typeof error.code !== "number") {
          reject(error);
          return;
        }
        resolve({ code: error ? error.code : 0, stdout, stderr: stderr.toString("utf8") });
      },
    );
    // A child that exits before reading closes the pipe: an EPIPE here is
    // the child's own answer, read from its exit status above.
    child.stdin?.on("error", () => {});
    child.stdin?.end();
  });
}

/**
 * A TCP relay on 127.0.0.1, bound to a port the OS picks and held for as
 * long as the relay lives. A descriptor must name a drop's port before the
 * drop starts; the relay's port is that port, and the drop itself listens
 * on a port of its own choosing (port 0, read back from its output). `to`
 * points the relay at the drop; until then a connection is closed at
 * once. Bytes pass unchanged in both directions, half-closes included, so
 * every check sees exactly what the drop sent.
 */
export async function tcpRelay() {
  const sockets = new Set();
  let target = null;
  const track = (socket) => {
    sockets.add(socket);
    socket.on("close", () => sockets.delete(socket));
  };
  const server = createServer({ allowHalfOpen: true }, (client) => {
    track(client);
    client.on("error", () => {});
    if (target === null) {
      client.destroy();
      return;
    }
    const upstream = connect({ port: target, host: "127.0.0.1", allowHalfOpen: true });
    track(upstream);
    upstream.on("error", () => client.destroy());
    client.on("error", () => upstream.destroy());
    client.on("close", () => upstream.destroy());
    upstream.on("close", () => client.destroy());
    client.pipe(upstream);
    upstream.pipe(client);
  });
  await new Promise((resolve, reject) => {
    server.once("error", reject);
    server.listen(0, "127.0.0.1", resolve);
  });
  return {
    port: server.address().port,
    to(port) {
      target = port;
    },
    close: () =>
      new Promise((resolve) => {
        for (const s of sockets) {
          s.destroy();
        }
        server.close(() => resolve());
      }),
  };
}

/** Every server child still running, stopped by `stopAll`. */
const children = new Set();

/**
 * The port of the first line of `output` that says the server listens on
 * 127.0.0.1 (a drop's HTTP line; a `dns listening` line is not it).
 */
function listeningPort(output) {
  for (const line of output.split("\n")) {
    if (line.startsWith("dns ")) {
      continue;
    }
    const m = line.match(/listening\D*127\.0\.0\.1:(\d+)/);
    if (m && m[1] !== "0") {
      return Number(m[1]);
    }
  }
  return undefined;
}

/**
 * Spawns a server and resolves { port, stop, output, waitFor } once its
 * output names the port it listens on, or rejects with its output if it
 * exits first or does not listen within 20 seconds. `waitFor(re, ms)`
 * resolves the first match of `re` in the server's output as soon as it is
 * printed, and rejects when the server exits first or after `ms` (20
 * seconds by default): an event, not a poll.
 */
export function startServer(file, args) {
  const child = spawn(file, args, { stdio: ["ignore", "pipe", "pipe"] });
  children.add(child);
  const exited = new Promise((resolve) => child.once("exit", resolve));
  const stop = async () => {
    if (child.exitCode === null && child.signalCode === null) {
      child.kill("SIGTERM");
    }
    await exited;
    children.delete(child);
  };
  let output = "";
  let gone;
  const waiters = new Set();
  const waitFor = (re, ms = 20_000) =>
    new Promise((resolve, reject) => {
      const waiter = {
        check() {
          const m = output.match(re);
          if (m) {
            clearTimeout(waiter.timer);
            waiters.delete(waiter);
            resolve(m);
          }
        },
        fail(why) {
          clearTimeout(waiter.timer);
          waiters.delete(waiter);
          reject(new Error(`${why} before printing ${re}: ${output.trim()}`));
        },
      };
      waiters.add(waiter);
      waiter.timer = setTimeout(() => waiter.fail(`${ms} ms passed`), ms);
      waiter.check();
      if (waiters.has(waiter) && gone !== undefined) {
        waiter.fail(gone);
      }
    });
  return new Promise((resolve, reject) => {
    const timer = setTimeout(async () => {
      await stop();
      reject(new Error(`did not listen within 20 s: ${output.trim()}`));
    }, 20_000);
    let listening = false;
    const look = (chunk) => {
      output += chunk;
      for (const w of [...waiters]) {
        w.check();
      }
      const port = listening ? undefined : listeningPort(output);
      if (port !== undefined) {
        listening = true;
        clearTimeout(timer);
        resolve({ port, stop, output: () => output, waitFor });
      }
    };
    child.stdout.on("data", look);
    child.stderr.on("data", look);
    exited.then((code) => {
      clearTimeout(timer);
      children.delete(child);
      gone = `the server exited with ${code}`;
      for (const w of [...waiters]) {
        w.fail(gone);
      }
      reject(new Error(`exited with ${code}: ${output.trim()}`));
    });
  });
}

/** The chunk files of a drop store: STORE/c/GROUP/SLOT, in both drops' layouts. */
export function chunkFiles(store) {
  let groups;
  try {
    groups = readdirSync(join(store, "c"));
  } catch {
    return 0;
  }
  return groups.reduce((n, g) => n + readdirSync(join(store, "c", g)).length, 0);
}

export async function stopAll() {
  await Promise.all(
    [...children].map(
      (child) =>
        new Promise((resolve) => {
          if (child.exitCode !== null || child.signalCode !== null) {
            resolve();
            return;
          }
          child.once("exit", resolve);
          child.kill("SIGTERM");
        }),
    ),
  );
  children.clear();
}
