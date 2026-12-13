// SPDX-License-Identifier: Apache-2.0 OR MIT
// Cross-implementation, when the native binaries exist: the @starside-io/nightside
// client against the Rust drop (target/debug/nightside-drop), and the Rust
// CLI (nightside send and inbox) against this package's serve.js. Their
// flags may still change; if a binary does not start with the ones below,
// the test is skipped with the reason. With NIGHTSIDE_REQUIRE_BINARIES=1 (CI)
// a missing binary, or one that does not start, fails the test instead.
// Children are stopped by their handle.

import assert from "node:assert/strict";
import { execFile, execFileSync, spawn } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { connect, createServer } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { promisify } from "node:util";
import { ack, fetchMessage, getDescriptor, inbox, open, seal, send } from "@starside-io/nightside";
import {
  assertBuilt,
  dropKeys,
  nightsideDrop,
  nightsideDropPresent,
  ONION,
  ownerKey,
  root,
  serveJs,
  skipOrFail,
  skipUnlessBuilt,
  vectors,
} from "./helpers.js";

const dropMissing = `native drop not found at ${nightsideDrop}; run "cargo build -p nightside-drop" to run this test`;
const skip = skipUnlessBuilt(nightsideDropPresent, dropMissing);

/** Starts the Rust drop and resolves its port, or undefined if it does not start. */
function start(dir) {
  const child = spawn(
    nightsideDrop,
    [
      "--descriptor",
      `${vectors}/http/descriptors/drop.cbor`,
      "--store",
      join(dir, "store"),
      "--listen",
      "127.0.0.1:0",
    ],
    { stdio: ["ignore", "pipe", "pipe"] },
  );
  let output = "";
  const port = new Promise((resolve) => {
    const timer = setTimeout(() => resolve(undefined), 10_000);
    const look = (chunk) => {
      output += chunk;
      const m = output.match(/127\.0\.0\.1:(\d+)/);
      if (m && m[1] !== "0") {
        clearTimeout(timer);
        resolve(Number(m[1]));
      }
    };
    child.stdout.on("data", look);
    child.stderr.on("data", look);
    child.on("exit", () => {
      clearTimeout(timer);
      resolve(undefined);
    });
  });
  return { child, port, output: () => output };
}

test("JS client against the Rust drop", { skip }, async (t) => {
  assertBuilt(nightsideDropPresent, dropMissing);
  const dir = mkdtempSync(join(tmpdir(), "nightside-cross-"));
  const drop = start(dir);
  try {
    const port = await drop.port;
    if (port === undefined) {
      skipOrFail(t, `nightside-drop did not start with the flags this test uses: ${drop.output()}`);
      return;
    }
    const origin = "http://exampleabcxyz.onion";
    const fetchOnion = (url, init) =>
      fetch(`http://127.0.0.1:${port}${String(url).slice(origin.length)}`, init);
    const owner = ownerKey();
    const options = { fetch: fetchOnion, address: ONION };
    const d = await getDescriptor(ONION, { fetch: fetchOnion });
    // contact, not tip: the drop descriptor archives tip, and this ack must delete.
    const sealed = await seal(d, { message: "cross", type: "contact/v1", profile: "contact" });
    const sent = await send(d, sealed, options);
    const page = await inbox(d, owner, options);
    assert.ok(page.entries.some((e) => e.idText === sent.idText));
    const opened = await open(await fetchMessage(d, owner, sent.id, options), dropKeys());
    assert.equal(new TextDecoder().decode(opened.parts[0].bytes), "cross");
    await ack(d, owner, [sent.id], options);
    assert.ok((await inbox(d, owner, options)).entries.every((e) => e.idText !== sent.idText));
  } finally {
    if (drop.child.exitCode === null) {
      const gone = new Promise((resolve) => drop.child.on("exit", resolve));
      drop.child.kill("SIGTERM");
      await gone;
    }
    rmSync(dir, { recursive: true, force: true });
  }
});

const cli = `${root}target/debug/nightside`;
let cliHelp = "";
try {
  cliHelp = execFileSync(cli, ["--help"], { encoding: "utf8" });
} catch {
  // Missing: skipped below.
}
const execFileAsync = promisify(execFile);
const cliPresent = /^\s+send\s/m.test(cliHelp) && /^\s+inbox\s/m.test(cliHelp);
const cliMissing = `native CLI with send and inbox not found at ${cli}; run "cargo build -p nightside-cli" to run this test`;

/**
 * A TCP forwarder on 127.0.0.1, on a port the system picks, bound before
 * the descriptor that names it is made; `to` sets the port it forwards to
 * once serve.js has bound its own. Bytes pass through unchanged.
 */
async function forwarder() {
  let target;
  const sockets = new Set();
  const server = createServer((inbound) => {
    const outbound = connect({ host: "127.0.0.1", port: target });
    for (const [a, b] of [
      [inbound, outbound],
      [outbound, inbound],
    ]) {
      sockets.add(a);
      a.pipe(b);
      a.on("error", () => b.destroy());
      a.on("close", () => {
        sockets.delete(a);
        b.destroy();
      });
    }
  });
  const port = await new Promise((resolve, reject) => {
    server.once("error", reject);
    server.listen(0, "127.0.0.1", () => {
      server.off("error", reject);
      resolve(server.address().port);
    });
  });
  return {
    port,
    to: (p) => {
      target = p;
    },
    close: () =>
      new Promise((resolve) => {
        for (const s of sockets) {
          s.destroy();
        }
        server.close(resolve);
      }),
  };
}

test("Rust CLI send and inbox against the JS drop, and the JS client next to it", {
  skip: skipUnlessBuilt(cliPresent, cliMissing),
}, async (t) => {
  assertBuilt(cliPresent, cliMissing);
  const dir = mkdtempSync(join(tmpdir(), "nightside-cross-cli-"));
  // Asynchronous: the forwarder runs in this process and must keep serving
  // while the CLI talks through it.
  const run = async (...args) => (await execFileAsync(cli, args, { encoding: "utf8" })).stdout;
  let child;
  const front = await forwarder();
  try {
    const keys = join(dir, "keys");
    const fingerprint = (await run("init", "--dir", keys)).match(
      /^fingerprint ([a-z2-7]{52})$/m,
    )[1];
    // An https address on a loopback host: the CLI's test-only switch sends
    // it as plain http, and the JS client goes through a fetch that does the
    // same. No address check is weakened. The port is the forwarder's, held
    // since it was picked; serve.js binds a port of its own behind it.
    const addr = `https://127.0.0.1:${front.port}/v1`;
    const descriptor = join(dir, "descriptor.cbor");
    await run(
      "descriptor",
      "--key",
      join(keys, "key.cbor"),
      "--out",
      descriptor,
      "--carrier",
      `http=${addr}`,
      "--limit-compact",
      "262144",
      "--limit-message",
      "1000000",
      "--accept",
      "tip/v1",
      "--profile",
      "tip",
    );
    child = spawn(
      process.execPath,
      [
        serveJs,
        "--descriptor",
        descriptor,
        "--store",
        join(dir, "store"),
        "--listen",
        "127.0.0.1:0",
      ],
      { stdio: ["ignore", "pipe", "pipe"] },
    );
    let output = "";
    const port = await new Promise((resolve) => {
      const timer = setTimeout(() => resolve(undefined), 20_000);
      child.stdout.on("data", (chunk) => {
        output += chunk;
        const m = output.match(/listening on http:\/\/127\.0\.0\.1:(\d+)\n/);
        if (m) {
          clearTimeout(timer);
          resolve(Number(m[1]));
        }
      });
      child.on("exit", () => {
        clearTimeout(timer);
        resolve(undefined);
      });
    });
    if (port === undefined) {
      skipOrFail(t, `serve.js did not start in 20 s: ${output}`);
      return;
    }
    front.to(port);
    const plain = ["--insecure-plain-http-loopback"];
    const message = join(dir, "message.txt");
    writeFileSync(message, "from the Rust CLI");
    const sentByCli = (
      await run("send", "--to", addr, "--fingerprint", fingerprint, "--message", message, ...plain)
    )
      .trim()
      .split("\n")
      .at(-1);
    assert.match(sentByCli, /^[a-z2-7]{52}$/);

    // The JS client sends a second message to the same drop.
    const toPlain = (url, init) => fetch(String(url).replace(/^https:/, "http:"), init);
    const d = await getDescriptor(addr, { fetch: toPlain, fingerprint });
    const sentByJs = await send(d, await seal(d, { message: "from the JS client" }), {
      fetch: toPlain,
    });

    const listed = await run(
      "inbox",
      "--at",
      addr,
      "--key",
      join(keys, "key.cbor"),
      "--list",
      ...plain,
    );
    assert.ok(listed.includes(sentByCli) && listed.includes(sentByJs.idText), listed);
    const out = join(dir, "out");
    await run("inbox", "--at", addr, "--key", join(keys, "key.cbor"), "--out-dir", out, ...plain);
    assert.equal(readFileSync(join(out, sentByCli, "part-1"), "utf8"), "from the Rust CLI");
    assert.equal(readFileSync(join(out, sentByJs.idText, "part-1"), "utf8"), "from the JS client");
    const after = await run(
      "inbox",
      "--at",
      addr,
      "--key",
      join(keys, "key.cbor"),
      "--list",
      ...plain,
    );
    assert.ok(!after.includes(sentByCli) && !after.includes(sentByJs.idText), after);
    assert.match(output, /^nightside drop listening on http:\/\/127\.0\.0\.1:\d+\n$/);
  } finally {
    if (child !== undefined && child.exitCode === null) {
      const gone = new Promise((resolve) => child.on("exit", resolve));
      child.kill("SIGTERM");
      await gone;
    }
    await front.close();
    rmSync(dir, { recursive: true, force: true });
  }
});
