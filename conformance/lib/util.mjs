// SPDX-License-Identifier: Apache-2.0 OR MIT
// Small helpers shared by the runner and the adapters: bytes, processes,
// ports and temporary folders.

import { execFile, spawn } from "node:child_process";
import { mkdtempSync, readdirSync, rmSync } from "node:fs";
import { createServer } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";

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
    child.stdin?.end();
  });
}

/** A port the OS reports free right now (the server that uses it binds it next). */
export async function freePort() {
  const server = createServer();
  await new Promise((resolve, reject) => {
    server.once("error", reject);
    server.listen(0, "127.0.0.1", resolve);
  });
  const { port } = server.address();
  await new Promise((resolve) => server.close(resolve));
  return port;
}

/** Every server child still running, stopped by `stopAll`. */
const children = new Set();

/**
 * Spawns a server and resolves { port, stop } once its output names the
 * port it listens on, or rejects with its output if it exits first or does
 * not listen within 20 seconds.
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
  return new Promise((resolve, reject) => {
    const timer = setTimeout(async () => {
      await stop();
      reject(new Error(`did not listen within 20 s: ${output.trim()}`));
    }, 20_000);
    const look = (chunk) => {
      output += chunk;
      const m = output.match(/listening\D*127\.0\.0\.1:(\d+)/);
      if (m && m[1] !== "0") {
        clearTimeout(timer);
        resolve({ port: Number(m[1]), stop, output: () => output });
      }
    };
    child.stdout.on("data", look);
    child.stderr.on("data", look);
    exited.then((code) => {
      clearTimeout(timer);
      children.delete(child);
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
