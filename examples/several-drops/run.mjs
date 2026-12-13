// SPDX-License-Identifier: Apache-2.0 OR MIT
// Runs the several drops walkthrough of README.md on this computer: a fresh
// owner key and descriptor under .demo/, three drops, and every `nightside`
// command of the walkthrough, each printed with its output. Every step is
// checked against what README.md says it does; the first that differs
// stops the run with exit status 1.
//
// Without --docker, the drops are three nightside-drop processes on three
// loopback ports. With --docker, they are the three services of
// compose.yaml, built from this checkout with deploy/docker/Dockerfile; the
// CI workflow .github/workflows/examples.yml runs this mode.
// Built-in Node modules only.
//
//   node examples/several-drops/run.mjs [--build] [--ports A,B,C]
//   node examples/several-drops/run.mjs --docker [--build]
//
// Only the drops this script started are stopped; nothing is killed to free
// a port. With --docker, the run ends with `docker compose down -v`, which
// removes the containers and store volumes it created; it refuses to start
// if containers or volumes of the compose project are already there.

import { spawn, spawnSync } from "node:child_process";
import {
  chmodSync,
  closeSync,
  existsSync,
  mkdirSync,
  openSync,
  readFileSync,
  writeFileSync,
} from "node:fs";
import { createServer } from "node:net";
import { join, relative, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { parseArgs } from "node:util";

const here = fileURLToPath(new URL(".", import.meta.url));
const root = resolve(here, "../..");
const nightside = join(root, "target/release/nightside");
const nightsideDrop = join(root, "target/release/nightside-drop");
const BUILD = ["cargo", ["build", "--release", "-p", "nightside-cli", "-p", "nightside-drop"]];
const BUILD_CLI = ["cargo", ["build", "--release", "-p", "nightside-cli"]];
const NAMES = ["a", "b", "c"];
// The ports compose.yaml publishes, and the default ports without Docker.
const DEFAULT_PORTS = [18781, 18782, 18783];
// The compose project of compose.yaml (its `name`), and the variable its
// volumes read the descriptor's path from.
const PROJECT = "nightside-several-drops";
const DESCRIPTOR_VARIABLE = "NIGHTSIDE_DEMO_DESCRIPTOR";
// How long a drop has to answer after it was started.
const READY_SECONDS = 60;
// Plain HTTP on loopback for this demo only: the descriptor says https, and
// this test-only switch sends plain http to a loopback host.
const PLAIN = "--insecure-plain-http-loopback";

const HELP = `Usage: node examples/several-drops/run.mjs [--build] [--ports A,B,C]
       node examples/several-drops/run.mjs --docker [--build]

  --build      Build first (cargo build --release): the CLI and the drop,
               or with --docker the CLI only
  --ports      The three loopback ports of the drops (default 18781,18782,18783).
               Not with --docker: compose.yaml publishes 18781 to 18783
  --docker     Run the drops with Docker Compose (compose.yaml), building the
               drop image from this checkout, and remove them at the end
`;

class Failure extends Error {}

function fail(message) {
  console.error(`run.mjs: ${message}`);
  process.exit(1);
}

function readOptions() {
  let values;
  try {
    ({ values } = parseArgs({
      options: {
        build: { type: "boolean", default: false },
        ports: { type: "string" },
        docker: { type: "boolean", default: false },
        help: { type: "boolean", default: false },
      },
    }));
  } catch (e) {
    console.error(`run.mjs: ${e.message}\n\n${HELP}`);
    process.exit(2);
  }
  if (values.help) {
    process.stdout.write(HELP);
    process.exit(0);
  }
  if (values.docker && values.ports !== undefined) {
    console.error("run.mjs: --ports is not taken with --docker: compose.yaml publishes 18781 to 18783");
    process.exit(2);
  }
  const ports = values.ports === undefined ? DEFAULT_PORTS : values.ports.split(",").map(Number);
  if (
    ports.length !== 3 ||
    new Set(ports).size !== 3 ||
    ports.some((p) => !Number.isInteger(p) || p < 1 || p > 65535)
  ) {
    console.error("run.mjs: --ports takes three different port numbers, such as 18781,18782,18783");
    process.exit(2);
  }
  return { build: values.build, docker: values.docker, ports };
}

/** Resolves when `port` can be bound on 127.0.0.1; stops with a clear message if not. */
function checkPortFree(port) {
  return new Promise((done) => {
    const probe = createServer();
    probe.once("error", (e) =>
      fail(
        `127.0.0.1:${port} is not available (${e.code}). Pick other ports with --ports. Nothing was killed.`,
      ),
    );
    probe.listen(port, "127.0.0.1", () => probe.close(() => done()));
  });
}

const shown = (path) => relative(here, path) || ".";
const quote = (text) =>
  /^[\w@%+=:,./-]+$/.test(text) ? text : `'${text.replaceAll("'", `'\\''`)}'`;

/**
 * Runs `nightside ARGS` from this directory and prints the command and
 * everything it wrote, standard output and standard error in the order it
 * wrote them. Returns the exit status and that text.
 */
function step(work, env, args) {
  const shownArgs = args.map((a) => (a.startsWith(here) ? shown(a) : a));
  console.log(`$ ${["nightside", ...shownArgs].map(quote).join(" ")}`);
  const log = join(work, "last-output.txt");
  const fd = openSync(log, "w");
  let result;
  try {
    result = spawnSync(
      nightside,
      args.map((a) => (a.startsWith(here) ? shown(a) : a)),
      {
        cwd: here,
        env,
        stdio: ["ignore", fd, fd],
      },
    );
  } finally {
    closeSync(fd);
  }
  if (result.error !== undefined) {
    fail(`cannot run ${nightside}: ${result.error.message}`);
  }
  const text = readFileSync(log, "utf8");
  process.stdout.write(text);
  if (result.status !== 0) {
    console.log(`(exit status ${result.status})`);
  }
  console.log("");
  return { status: result.status, text };
}

/** Starts one drop and resolves its child process once it listens. */
function startDrop(descriptor, store, port) {
  return new Promise((done) => {
    const child = spawn(
      nightsideDrop,
      ["--descriptor", descriptor, "--store", store, "--listen", `127.0.0.1:${port}`],
      { cwd: root, stdio: ["ignore", "pipe", "pipe"], detached: true },
    );
    let output = "";
    const timer = setTimeout(() => {
      child.kill("SIGTERM");
      fail(`nightside-drop on port ${port} did not start within 10 seconds:\n${output}`);
    }, 10_000);
    const look = (chunk) => {
      output += chunk;
      if (/^listening /m.test(output)) {
        clearTimeout(timer);
        done(child);
      }
    };
    child.stdout.setEncoding("utf8").on("data", look);
    child.stderr.setEncoding("utf8").on("data", look);
    child.once("exit", (code, signal) => {
      if (!/^listening /m.test(output)) {
        clearTimeout(timer);
        fail(`nightside-drop exited before it started (${signal ?? `code ${code}`}):\n${output}`);
      }
    });
  });
}

function stopDrop(child) {
  return new Promise((done) => {
    if (child.exitCode !== null || child.signalCode !== null) {
      done();
      return;
    }
    child.once("exit", () => done());
    child.kill("SIGTERM");
  });
}

/** The drops as processes of this script (no Docker). */
function processDrops(descriptor, stores, ports) {
  const children = new Map();
  const start = async (indexes) => {
    for (const i of indexes) {
      children.set(i, await startDrop(descriptor, stores[i], ports[i]));
      console.log(`drop ${NAMES[i]}: 127.0.0.1:${ports[i]}, store ${shown(stores[i])}`);
    }
    console.log("");
  };
  const stop = async (indexes) => {
    await Promise.all(
      indexes.map(async (i) => {
        await stopDrop(children.get(i));
        children.delete(i);
      }),
    );
  };
  return {
    up: () => start([0, 1, 2]),
    start,
    stop,
    end: () => stop([...children.keys()]),
    onFailure: () => {},
  };
}

/**
 * Runs `docker compose ARGS` from this directory, printed first, its output
 * shown as it comes. Throws if it fails.
 */
function compose(env, args) {
  console.log(`$ ${["docker", "compose", ...args].map(quote).join(" ")}`);
  const r = spawnSync("docker", ["compose", ...args], { cwd: here, env, stdio: "inherit" });
  if (r.error !== undefined) {
    throw new Failure(`cannot run docker: ${r.error.message}`);
  }
  if (r.status !== 0) {
    throw new Failure(`docker compose ${args[0]} failed (exit status ${r.status})`);
  }
  console.log("");
}

/** Standard output of `docker ARGS`, without printing it. Throws if it fails. */
function dockerQuiet(env, args) {
  const r = spawnSync("docker", args, { cwd: here, env, encoding: "utf8" });
  if (r.error !== undefined) {
    throw new Failure(`cannot run docker: ${r.error.message}`);
  }
  if (r.status !== 0) {
    throw new Failure(`docker ${args.join(" ")} failed:\n${r.stderr}`);
  }
  return r.stdout.trim();
}

/**
 * Resolves once the drop on `port` serves its descriptor. A published port
 * takes connections before the drop in the container listens, so a TCP
 * connection alone does not say the drop is up.
 */
async function waitReady(port) {
  const deadline = Date.now() + READY_SECONDS * 1000;
  const url = `http://127.0.0.1:${port}/.well-known/nightside`;
  for (;;) {
    try {
      const response = await fetch(url, { signal: AbortSignal.timeout(2000) });
      await response.arrayBuffer();
      if (response.status === 200) {
        return;
      }
    } catch {
      // Not up yet.
    }
    if (Date.now() > deadline) {
      throw new Failure(`the drop on 127.0.0.1:${port} did not answer within ${READY_SECONDS} seconds`);
    }
    await new Promise((r) => setTimeout(r, 500));
  }
}

/** The drops as the services of compose.yaml. */
function dockerDrops(descriptor, ports) {
  const env = { ...process.env, [DESCRIPTOR_VARIABLE]: descriptor };
  const service = (i) => `drop-${NAMES[i]}`;
  const ready = async (indexes) => {
    for (const i of indexes) {
      await waitReady(ports[i]);
      console.log(`drop ${NAMES[i]}: 127.0.0.1:${ports[i]} (service ${service(i)})`);
    }
    console.log("");
  };
  let started = false;
  return {
    check: () => {
      const containers = dockerQuiet(env, ["compose", "ps", "--all", "--quiet"]);
      const volumes = dockerQuiet(env, [
        "volume",
        "ls",
        "--quiet",
        "--filter",
        `label=com.docker.compose.project=${PROJECT}`,
      ]);
      if (containers !== "" || volumes !== "") {
        throw new Failure(
          `containers or volumes of the compose project ${PROJECT} are already there; ` +
            `remove them with "docker compose down -v" in ${relative(process.cwd(), here) || "."} first. Nothing was removed.`,
        );
      }
    },
    up: async () => {
      started = true;
      compose(env, ["up", "--detach", "--build"]);
      await ready([0, 1, 2]);
    },
    start: async (indexes) => {
      compose(env, ["start", ...indexes.map(service)]);
      await ready(indexes);
    },
    stop: async (indexes) => {
      compose(env, ["stop", ...indexes.map(service)]);
    },
    end: async () => {
      if (started) {
        compose(env, ["down", "--volumes"]);
      }
    },
    onFailure: () => {
      if (started) {
        try {
          compose(env, ["logs", "--no-color"]);
        } catch {
          // The failure that brought us here is the one to report.
        }
      }
    },
  };
}

function expect(ok, what) {
  if (!ok) {
    throw new Failure(`the walkthrough did not go as README.md says: ${what}`);
  }
}

async function main() {
  const options = readOptions();
  const build = options.docker ? BUILD_CLI : BUILD;
  if (options.build) {
    console.log(`$ ${build[0]} ${build[1].join(" ")}`);
    const r = spawnSync(build[0], build[1], { cwd: root, stdio: "inherit" });
    if (r.status !== 0) {
      fail("the build failed");
    }
  }
  for (const path of options.docker ? [nightside] : [nightside, nightsideDrop]) {
    if (!existsSync(path)) {
      fail(
        `${shown(path)} is missing: build it with "${build[0]} ${build[1].join(" ")}", or pass --build`,
      );
    }
  }
  for (const port of options.ports) {
    await checkPortFree(port);
  }

  console.log(
    `nightside below is ${relative(here, nightside)}, run from ${relative(root, here)}.\n`,
  );
  // A fresh folder for this run, under the example's own .demo/ (ignored by
  // git). The CLI's key, state and output all live here, and so do the
  // drops' stores without Docker: nothing touches ~/.config/nightside or
  // ~/.local/state/nightside.
  const stamp = new Date().toISOString().replace(/[:.]/g, "-");
  const work = join(here, ".demo", stamp);
  mkdirSync(work, { recursive: true, mode: 0o700 });
  const env = {
    ...process.env,
    XDG_CONFIG_HOME: join(work, "config"),
    XDG_STATE_HOME: join(work, "state"),
  };
  const keyDir = join(work, "keys");
  const key = join(keyDir, "key.cbor");
  const descriptor = join(work, "descriptor.cbor");
  const stateDir = join(work, "uploads");
  const inbox = join(work, "inbox");
  const note = join(work, "note.txt");
  writeFileSync(note, "Meet at the north gate at nine.\n");
  const addresses = options.ports.map((p) => `https://127.0.0.1:${p}/v1`);
  const stores = NAMES.map((n) => join(work, `store-${n}`));

  const drops = options.docker
    ? dockerDrops(descriptor, options.ports)
    : processDrops(descriptor, stores, options.ports);
  process.on("SIGINT", () => Promise.resolve(drops.end()).finally(() => process.exit(130)));

  let failure;
  try {
    if (options.docker) {
      drops.check();
    }

    console.log("# 1. An owner key, and one descriptor listing the three drops\n");
    expect(step(work, env, ["init", "--dir", keyDir]).status === 0, "init");
    const signed = step(work, env, [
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
      "--limit-compact",
      "262144",
      "--limit-message",
      "67108864",
      "--accept",
      "tip/v1",
      "--profile",
      "tip",
    ]);
    expect(signed.status === 0, "descriptor");
    // Public, and read in the containers by the drop's own user (65532),
    // whatever this computer's umask.
    chmodSync(descriptor, 0o644);
    const fingerprint = step(work, env, ["fingerprint", descriptor]).text.trim();
    expect(/^[a-z2-7]{52}$/.test(fingerprint), "no fingerprint");

    console.log(
      "# 2. Three drops, each with its own store and port, all given the same descriptor\n",
    );
    await drops.up();

    const send = (extra = []) =>
      step(work, env, [
        "send",
        "--to",
        addresses[0],
        "--fingerprint",
        fingerprint,
        "--message",
        note,
        "--state-dir",
        stateDir,
        ...extra,
        PLAIN,
      ]);
    const read = () =>
      step(work, env, ["inbox", "--at", descriptor, "--key", key, "--out-dir", inbox, PLAIN]);

    console.log("# 3. Send one message: every drop gets the same envelope\n");
    const first = send();
    expect(first.status === 0 && first.text.includes("3 of 3 addresses committed"), "3 of 3");

    console.log("# 4. Stop drops b and c, and read from the one left\n");
    await drops.stop([1, 2]);
    const one = read();
    expect(
      one.status === 0 &&
        one.text.includes("/ message ") &&
        one.text.includes(`acknowledged 1 message(s) at ${addresses[0]}`),
      "read from a",
    );

    console.log("# 5. Start b and c again, and read once more: their copies are known by id\n");
    await drops.start([1, 2]);
    const again = read();
    expect(
      again.status === 0 &&
        again.text.includes(`acknowledged 1 message(s) at ${addresses[1]}`) &&
        again.text.includes(`acknowledged 1 message(s) at ${addresses[2]}`) &&
        !again.text.includes("/ message "),
      "copies acknowledged, not delivered again",
    );

    console.log("# 6. With b and c stopped, a send still succeeds with one drop\n");
    await drops.stop([1, 2]);
    const lone = send();
    expect(lone.status === 0 && lone.text.includes("1 of 3 addresses committed"), "1 of 3");
    const strict = send(["--min-drops", "2"]);
    expect(
      strict.status === 1 && strict.text.includes(`the message stays at ${addresses[0]}`),
      "--min-drops 2",
    );
  } catch (e) {
    if (!(e instanceof Failure)) {
      throw e;
    }
    failure = e;
    drops.onFailure();
  } finally {
    try {
      await drops.end();
    } catch (e) {
      failure ??= e;
    }
  }
  if (failure !== undefined) {
    fail(failure.message);
  }
  console.log(`Done. Everything this run wrote is in ${relative(root, work)}.`);
}

main();
