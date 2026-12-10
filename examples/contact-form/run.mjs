// SPDX-License-Identifier: Apache-2.0 OR MIT
// Runs the contact form demo on this computer: a fresh owner key and signed
// descriptor under .demo/, the nightside-drop binary on 127.0.0.1, and a
// small static server on localhost for index.html, receipt.html and the
// five form files.
// Built-in Node modules only.
//
//   node examples/contact-form/run.mjs [--build] [--drop-port N] [--page-port N]
//
// Ctrl-C stops both servers. Only the processes this script started are
// stopped; nothing is killed to free a port.

import { spawn, spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { existsSync, mkdirSync, readFileSync } from "node:fs";
import { createServer as createHttpServer } from "node:http";
import { createServer as createNetServer } from "node:net";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { parseArgs } from "node:util";

const here = fileURLToPath(new URL(".", import.meta.url));
const root = resolve(here, "../..");
const nightside = join(root, "target/release/nightside");
const nightsideDrop = join(root, "target/release/nightside-drop");
const formDist = join(root, "packages/form/dist");
const formFiles = {
  js: join(formDist, "nightside-form.js"),
  wasm: join(formDist, "nightside-form.wasm"),
  replyWasm: join(formDist, "nightside-form-reply.wasm"),
  discoveryWasm: join(formDist, "nightside-form-discovery.wasm"),
  json: join(formDist, "nightside-form.json"),
};
/** The demo drop's message cap: files up to about 64 MiB go as an upload. */
const MESSAGE_CAP = 64 * 1024 * 1024;
const BUILD_COMMANDS = [
  ["cargo", ["build", "--release", "-p", "nightside-cli", "-p", "nightside-drop"]],
  ["pnpm", ["--filter", "@starside-io/nightside-form", "build"]],
];

const HELP = `Usage: node examples/contact-form/run.mjs [--build] [--drop-port N] [--page-port N]

  --build          Build the CLI, the drop and the form script first
  --drop-port N    Port of the drop on 127.0.0.1 (default 8787)
  --page-port N    Port of the page on localhost (default 8788)
`;

function fail(message) {
  console.error(`run.mjs: ${message}`);
  process.exit(1);
}

function readOptions() {
  let parsed;
  try {
    parsed = parseArgs({
      options: {
        build: { type: "boolean", default: false },
        "drop-port": { type: "string", default: "8787" },
        "page-port": { type: "string", default: "8788" },
        help: { type: "boolean", default: false },
      },
    });
  } catch (e) {
    console.error(`run.mjs: ${e.message}\n\n${HELP}`);
    process.exit(2);
  }
  const { values } = parsed;
  if (values.help) {
    process.stdout.write(HELP);
    process.exit(0);
  }
  const port = (name) => {
    const text = values[name];
    const n = Number(text);
    if (!/^\d+$/.test(text) || n < 1 || n > 65535) {
      console.error(`run.mjs: --${name} must be a port number from 1 to 65535, not ${text}`);
      process.exit(2);
    }
    return n;
  };
  const dropPort = port("drop-port");
  const pagePort = port("page-port");
  if (dropPort === pagePort) {
    console.error("run.mjs: --drop-port and --page-port must differ");
    process.exit(2);
  }
  return { build: values.build, dropPort, pagePort };
}

function shellQuote(text) {
  return /^[\w@%+=:,./-]+$/.test(text) ? text : `'${text.replaceAll("'", `'\\''`)}'`;
}

function commandLine(command, args) {
  return [command, ...args].map(shellQuote).join(" ");
}

function build() {
  for (const [command, args] of BUILD_COMMANDS) {
    console.log(`$ ${commandLine(command, args)}`);
    const result = spawnSync(command, args, { cwd: root, stdio: "inherit" });
    if (result.error !== undefined) {
      fail(`cannot run ${command}: ${result.error.message}`);
    }
    if (result.status !== 0) {
      fail(`${commandLine(command, args)} failed`);
    }
  }
}

function checkArtifacts() {
  const missing = [nightside, nightsideDrop, ...Object.values(formFiles)].filter(
    (path) => !existsSync(path),
  );
  if (missing.length === 0) {
    return;
  }
  const lines = [
    "these build outputs are missing:",
    ...missing.map((path) => `  ${path}`),
    "",
    "Build them from the repository root with:",
    ...BUILD_COMMANDS.map(([command, args]) => `  ${commandLine(command, args)}`),
    "",
    "or run this script with --build.",
  ];
  fail(lines.join("\n"));
}

/** Resolves when `port` can be bound on `host`; fails with a clear message if it is taken. */
function checkPortFree(host, port, flag) {
  return new Promise((done) => {
    const probe = createNetServer();
    probe.once("error", (e) => {
      if (e.code === "EADDRINUSE" || e.code === "EACCES") {
        fail(
          `${host}:${port} is not available (${e.code}). Something else is using it. ` +
            `Stop that program or pick another port with ${flag}. Nothing was killed.`,
        );
      }
      fail(`cannot check ${host}:${port}: ${e.message}`);
    });
    probe.listen(port, host, () => probe.close(() => done()));
  });
}

/** Runs the nightside CLI to completion and returns its standard output. */
function cli(args) {
  const result = spawnSync(nightside, args, { cwd: root, encoding: "utf8" });
  if (result.error !== undefined) {
    fail(`cannot run ${nightside}: ${result.error.message}`);
  }
  if (result.status !== 0) {
    fail(`nightside ${args[0]} failed:\n${result.stderr}`);
  }
  return result.stdout;
}

function readFormBuild() {
  const info = JSON.parse(readFileSync(formFiles.json, "utf8"));
  const script = readFileSync(formFiles.js);
  const actual = createHash("sha256").update(script).digest("hex");
  if (actual !== info.sha256) {
    fail(
      "nightside-form.json does not describe the nightside-form.js next to it. " +
        "Rebuild with: pnpm --filter @starside-io/nightside-form build",
    );
  }
  if (!/^[0-9a-f]{64}$/.test(info.sha256) || !/^sha256-[A-Za-z0-9+/]{43}=$/.test(info.integrity)) {
    fail("nightside-form.json has no well-formed sha256 and integrity values");
  }
  return {
    sha256: info.sha256,
    integrity: info.integrity,
    js: script,
    wasm: readFileSync(formFiles.wasm),
    replyWasm: readFileSync(formFiles.replyWasm),
    discoveryWasm: readFileSync(formFiles.discoveryWasm),
    json: readFileSync(formFiles.json),
  };
}

/** The fallback blocks of index.html: one is kept, the other removed with its markers. */
const FALLBACKS = ["paste-page", "cli-note"];

/** Keeps the fallback block named `keep` (without its markers) and removes the others. */
function selectFallback(page, keep) {
  let out = page;
  for (const name of FALLBACKS) {
    const block = new RegExp(`[ \\t]*<!-- ${name} -->\\n([\\s\\S]*?)[ \\t]*<!-- /${name} -->\\n`);
    const match = out.match(block);
    if (match === null) {
      fail(`index.html has no ${name} block`);
    }
    out = out.replace(block, () => (name === keep ? match[1] : ""));
  }
  return out;
}

/**
 * Whether the drop offers the no-script page: GET {addr}/paste answers 200
 * (spec/carriers/http.md, H17). A drop that does not answers 404.
 */
async function offersPastePage(address) {
  try {
    const response = await fetch(`${address}/paste`, { redirect: "manual" });
    await response.body?.cancel();
    return response.status === 200;
  } catch {
    return false;
  }
}

/** Fills a page template; index.html also keeps one of its fallback blocks. */
function renderPage(file, values, fallback) {
  let page = readFileSync(join(here, file), "utf8");
  if (fallback !== undefined) {
    page = selectFallback(page, fallback);
  }
  for (const [name, value] of Object.entries(values)) {
    page = page.replaceAll(`{{${name}}}`, value);
  }
  const left = page.match(/\{\{[A-Z_]+\}\}/);
  if (left !== null) {
    fail(`${file} has a placeholder run.mjs does not fill: ${left[0]}`);
  }
  return Buffer.from(page, "utf8");
}

/** Starts the drop and resolves the child once it prints its listen line. */
function startDrop(args) {
  return new Promise((done) => {
    // Its own process group, so a Ctrl-C in the terminal reaches only this
    // script, which then stops the drop by its handle.
    const child = spawn(nightsideDrop, args, {
      cwd: root,
      stdio: ["ignore", "pipe", "pipe"],
      detached: true,
    });
    let started = false;
    let early = "";
    const timer = setTimeout(() => {
      child.kill("SIGTERM");
      fail(`nightside-drop did not start within 10 seconds:\n${early}`);
    }, 10_000);
    const relay = (stream, out) => {
      let pending = "";
      stream.setEncoding("utf8");
      stream.on("data", (chunk) => {
        pending += chunk;
        const lines = pending.split("\n");
        pending = lines.pop();
        for (const line of lines) {
          if (!started) {
            early += `${line}\n`;
            if (line.startsWith("listening ")) {
              started = true;
              clearTimeout(timer);
              done(child);
            }
            continue;
          }
          out.write(`  drop: ${line}\n`);
        }
      });
    };
    relay(child.stdout, process.stdout);
    relay(child.stderr, process.stderr);
    child.once("error", (e) => {
      clearTimeout(timer);
      fail(`cannot start nightside-drop: ${e.message}`);
    });
    child.once("exit", (code, signal) => {
      if (!started) {
        clearTimeout(timer);
        fail(`nightside-drop exited before it started (${signal ?? `code ${code}`}):\n${early}`);
      }
    });
  });
}

/** The static server: a fixed allow list of paths, all held in memory. */
function startPage(port, routes) {
  const server = createHttpServer((request, response) => {
    const method = request.method ?? "";
    if (method !== "GET" && method !== "HEAD") {
      response.writeHead(405, { Allow: "GET, HEAD", "Cache-Control": "no-store" }).end();
      return;
    }
    let path;
    try {
      path = new URL(request.url ?? "/", "http://localhost").pathname;
    } catch {
      path = "";
    }
    const route = routes.get(path);
    if (route === undefined) {
      response
        .writeHead(404, { "Content-Type": "text/plain; charset=utf-8", "Cache-Control": "no-store" })
        .end(method === "HEAD" ? undefined : "not found\n");
      return;
    }
    response.writeHead(200, {
      "Content-Type": route.type,
      "Content-Length": route.body.length,
      "Cache-Control": "no-store",
    });
    response.end(method === "HEAD" ? undefined : route.body);
  });
  return new Promise((done, reject) => {
    server.once("error", reject);
    server.listen(port, "127.0.0.1", () => done(server));
  });
}

async function main() {
  const options = readOptions();
  if (options.build) {
    build();
  }
  checkArtifacts();
  await checkPortFree("127.0.0.1", options.dropPort, "--drop-port");
  await checkPortFree("127.0.0.1", options.pagePort, "--page-port");

  const form = readFormBuild();

  // A fresh working folder for this run. Earlier runs are left as they are.
  const stamp = new Date().toISOString().replace(/[:.]/g, "-");
  const work = join(here, ".demo", stamp);
  mkdirSync(work, { recursive: true, mode: 0o700 });
  const keyDir = join(work, "keys");
  const key = join(keyDir, "key.cbor");
  const descriptor = join(work, "descriptor.cbor");
  const store = join(work, "store");
  const inboxDir = join(work, "inbox");

  // The address the descriptor carries. A loopback https address, so the
  // CLI's test-only --insecure-plain-http-loopback can reach the plain
  // http drop, and the page's demo-only fetch wrapper maps it the same way.
  const address = `https://127.0.0.1:${options.dropPort}/v1`;
  const httpsOrigin = new URL(address).origin;
  const plainOrigin = new URL(`http://127.0.0.1:${options.dropPort}`).origin;

  cli(["init", "--dir", keyDir]);
  cli([
    "descriptor",
    "--key",
    key,
    "--out",
    descriptor,
    "--carrier",
    `http=${address}`,
    "--limit-compact",
    "262144",
    // From 0.3 the form uploads a message over the compact cap, up to
    // this message cap (spec/carriers/http.md H23, H31); the drop takes
    // uploads unless started with --no-uploads.
    "--limit-message",
    String(MESSAGE_CAP),
    "--accept",
    "contact/v1",
    "--profile",
    "contact",
    "--form",
    form.sha256,
  ]);
  const fingerprint = cli(["fingerprint", descriptor]).trim();
  if (!/^[a-z2-7]{52}$/.test(fingerprint)) {
    fail(`nightside fingerprint printed something unexpected: ${fingerprint}`);
  }

  const drop = await startDrop([
    "--descriptor",
    descriptor,
    "--store",
    store,
    "--listen",
    `127.0.0.1:${options.dropPort}`,
    "--log",
  ]);

  let server;
  let stopping = false;
  const stop = (code) => {
    if (stopping) {
      return;
    }
    stopping = true;
    console.log("\nStopping the page server and the drop.");
    server?.closeAllConnections();
    server?.close();
    if (drop.exitCode !== null || drop.signalCode !== null) {
      process.exit(code);
    }
    drop.once("exit", () => process.exit(code));
    drop.kill("SIGTERM");
  };
  process.on("SIGINT", () => stop(0));
  process.on("SIGTERM", () => stop(0));
  process.on("SIGHUP", () => stop(0));
  process.on("uncaughtException", (e) => {
    console.error(`run.mjs: ${e.stack ?? e}`);
    stop(1);
  });
  drop.once("exit", (code, signal) => {
    if (!stopping) {
      console.error(`run.mjs: nightside-drop stopped (${signal ?? `code ${code}`})`);
      stop(1);
    }
  });

  // The fallback shown with scripts off (H22): a link to the no-script
  // page where the drop offers it, else the CLI note.
  const plainAddress = `${plainOrigin}${new URL(address).pathname}`;
  const pastePage = await offersPastePage(plainAddress);
  const values = {
    DROP_ADDRESS: address,
    DROP_PLAIN_ADDRESS: plainAddress,
    DROP_HTTPS_ORIGIN: httpsOrigin,
    DROP_PLAIN_ORIGIN: plainOrigin,
    FINGERPRINT: fingerprint,
    INTEGRITY: form.integrity,
  };
  const page = renderPage("index.html", values, pastePage ? "paste-page" : "cli-note");
  const html = { type: "text/html; charset=utf-8", body: page };
  // The receipt checker (from 0.4), on its own page with the same script.
  const receiptPage = {
    type: "text/html; charset=utf-8",
    body: renderPage("receipt.html", values),
  };
  const wasm = (body) => ({ type: "application/wasm", body });
  const routes = new Map([
    ["/", html],
    ["/index.html", html],
    ["/receipt.html", receiptPage],
    ["/nightside/nightside-form.js", { type: "text/javascript", body: form.js }],
    ["/nightside/nightside-form.wasm", wasm(form.wasm)],
    ["/nightside/nightside-form-reply.wasm", wasm(form.replyWasm)],
    ["/nightside/nightside-form-discovery.wasm", wasm(form.discoveryWasm)],
    ["/nightside/nightside-form.json", { type: "application/json", body: form.json }],
  ]);

  try {
    server = await startPage(options.pagePort, routes);
  } catch (e) {
    console.error(`run.mjs: cannot start the page server: ${e.message}`);
    stop(1);
    return;
  }

  const inbox = commandLine(nightside, [
    "inbox",
    "--at",
    address,
    "--key",
    key,
    "--out-dir",
    inboxDir,
    "--insecure-plain-http-loopback",
  ]);
  // The owner's answer (from 0.4): seal, sign and post a reply to one
  // message that inbox wrote, read from standard input.
  const reply = `printf 'Received, thank you.\\n' | ${commandLine(nightside, [
    "reply",
    "--at",
    address,
    "--to-message",
    join(inboxDir, "ENVELOPE_ID"),
    "--key",
    key,
    "--message",
    "-",
    "--insecure-plain-http-loopback",
  ]).replace("ENVELOPE_ID", "<envelope id>")}`;
  console.log(`Nightside contact form demo

  Working folder  ${work}
  Fingerprint     ${fingerprint}
  Drop            ${plainOrigin} (named ${address} in the descriptor)
  Scripts off     ${pastePage ? `link to ${plainAddress}/paste` : "the CLI note (the drop offers no /paste page)"}
  Large files     over 262144 bytes go as an upload, up to ${MESSAGE_CAP} bytes
  Receipts        ten words shown after each send; the drop keeps receipts

Open the form, and the receipt page:

  http://localhost:${options.pagePort}/
  http://localhost:${options.pagePort}/receipt.html

After sending a message, read it (this also acknowledges it) with:

  ${inbox}

Each message lands in ${inboxDir}/<envelope id>/part-1.
Answer one, with the envelope id of its folder:

  ${reply}

Press Ctrl-C to stop both servers. Drop log:
`);
}

main();
