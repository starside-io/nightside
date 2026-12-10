// SPDX-License-Identifier: Apache-2.0 OR MIT
// A drop on node:http, for tests and local use:
//
//   node dist/serve.js --descriptor FILE --store DIR [--listen HOST:PORT]
//     [--no-script [--onion-location ADDR]] [--form-script FILE --form-wasm FILE
//     [--form-reply-wasm FILE] [--form-discovery-wasm FILE]]
//     [--quota BYTES] [--no-uploads | --max-open-uploads COUNT] [--no-receipts]
//     [--insecure-test-clock SECONDS]
//
// Listens on 127.0.0.1:8787 by default (port 0 picks a free one). Prints one
// line once it listens, with the address it listens on, and nothing per
// request (H14). --no-script, --onion-location and --form-script with
// --form-wasm are createDrop's noScript, onionLocation and formBundle, and
// --form-reply-wasm and --form-discovery-wasm its replyWasm and discoveryWasm;
// --no-uploads and --max-open-uploads its uploads and maxOpenUploads,
// --no-receipts its receipts: false; --quota
// is fileStore's quota (default: none). The body cap of each path (A(C) +
// 4,096 on /paste and /file, one chunk of 1,048,592 bytes on a chunk PUT) is
// the handler's: no body is read past it. Runs the drop's sweep (dead chunks,
// then fileStore's expired entries) at start and every hour.
// --insecure-test-clock answers every request as if the time were SECONDS,
// for conformance tests only, as nightside-drop's option of that name. TLS is
// not here: put it in front, or use the onion carrier.
//
// An answer to a request whose body was not read to its end (413 before the
// body, or any answer to a body the handler stopped reading) carries
// `Connection: close`. The socket is then half-closed and what the client
// still sends is read and dropped, at most LINGER_MAX bytes, and it is
// closed within LINGER_MS (RFC 9112, section 9.6), so the client reads the
// answer rather than a reset. No further request on that socket is served.

import { readFile } from "node:fs/promises";
import { createServer, type IncomingMessage, type ServerResponse } from "node:http";
import process from "node:process";
import { setInterval } from "node:timers";
import { fileStore } from "./file-store.js";
import { createDrop, type RawRequest } from "./index.js";

const HOUR_MS = 3_600_000;

/**
 * The bounds of the lingering read after an early answer: at most this many
 * milliseconds from the end of the answer, and at most this many bytes (and
 * never more than the announced Content-Length). The same values as
 * nightside-drop's LINGER and LINGER_MAX (crates/nightside-drop/src/server.rs),
 * except that LINGER_MS bounds the whole linger rather than each read.
 */
const LINGER_MS = 2_000;
const LINGER_MAX = 1_048_576;

/** The parts of a node:net socket the lingering read uses. */
interface LingerSocket {
  destroySoon?: () => void;
  resume(): unknown;
  pause(): unknown;
  end(): void;
  destroy(): void;
  on(event: "data", listener: (chunk: Uint8Array) => void): void;
  once(event: "close", listener: () => void): void;
}

declare module "node:http" {
  interface IncomingMessage {
    readonly socket: LingerSocket;
    readonly readableEnded: boolean;
    resume(): void;
    once(event: "end", listener: () => void): void;
  }
}

/** Sockets that answered with `Connection: close`: no further request on them is served. */
const closing = new WeakSet<LingerSocket>();

/**
 * Half-closes the socket, then reads and drops what the client still sends
 * until the body ends or the client closes, and closes the socket then or
 * after LINGER_MS at the latest. Once LINGER_MAX bytes (or the announced
 * length, if smaller) have arrived, reading stops but the socket stays open
 * until the deadline, so that a client still sending has the rest of
 * LINGER_MS to read the answer before the reset. Nothing read is kept.
 */
function linger(request: IncomingMessage, socket: LingerSocket, announced?: bigint): void {
  const max =
    announced !== undefined && announced < BigInt(LINGER_MAX) ? Number(announced) : LINGER_MAX;
  const stop = () => socket.destroy();
  const timer = setTimeout(stop, LINGER_MS);
  socket.once("close", () => clearTimeout(timer));
  let read = 0;
  socket.on("data", (chunk) => {
    read += chunk.length;
    if (read >= max) {
      socket.pause();
      // node:http resumes the socket whenever the request stream wants more;
      // keep it stopped until the deadline closes it.
      socket.resume = () => socket;
    }
  });
  if (request.readableEnded) {
    stop();
    return;
  }
  request.once("end", stop);
  request.resume();
  socket.end();
}

function usage(problem: string): never {
  process.stderr.write(
    `serve: ${problem}\nusage: node serve.js --descriptor FILE --store DIR [--listen HOST:PORT]\n` +
      "  [--no-script [--onion-location ADDR]] [--form-script FILE --form-wasm FILE\n" +
      "  [--form-reply-wasm FILE] [--form-discovery-wasm FILE]]\n" +
      "  [--quota BYTES] [--no-uploads | --max-open-uploads COUNT] [--no-receipts]\n" +
      "  [--insecure-test-clock SECONDS]\n",
  );
  process.exitCode = 2;
  throw new Error(problem);
}

function options(argv: string[]): {
  descriptor: string;
  store: string;
  host: string;
  port: number;
  noScript: boolean;
  onionLocation: string | undefined;
  formScript: string | undefined;
  formWasm: string | undefined;
  formReplyWasm: string | undefined;
  formDiscoveryWasm: string | undefined;
  quota: number | undefined;
  uploads: boolean;
  maxOpenUploads: number | undefined;
  receipts: boolean;
  clock: number | undefined;
} {
  let descriptor: string | undefined;
  let store: string | undefined;
  let listen = "127.0.0.1:8787";
  let noScript = false;
  let onionLocation: string | undefined;
  let formScript: string | undefined;
  let formWasm: string | undefined;
  let formReplyWasm: string | undefined;
  let formDiscoveryWasm: string | undefined;
  let quota: number | undefined;
  let uploads = true;
  let maxOpenUploads: number | undefined;
  let receipts = true;
  let clock: number | undefined;
  const whole = (name: string, value: string | undefined, max: number): number => {
    const n = Number(value);
    if (value === undefined || !/^[0-9]+$/.test(value) || !Number.isSafeInteger(n) || n > max) {
      usage(`${name} must be a whole number up to ${max}`);
    }
    return n;
  };
  for (let i = 0; i < argv.length; i++) {
    const value = argv[i + 1];
    switch (argv[i]) {
      case "--descriptor":
        descriptor = value;
        i++;
        break;
      case "--store":
        store = value;
        i++;
        break;
      case "--listen":
        listen = value ?? "";
        i++;
        break;
      case "--no-script":
        noScript = true;
        break;
      case "--onion-location":
        onionLocation = value;
        i++;
        break;
      case "--form-script":
        formScript = value;
        i++;
        break;
      case "--form-reply-wasm":
        formReplyWasm = value;
        i++;
        break;
      case "--form-discovery-wasm":
        formDiscoveryWasm = value;
        i++;
        break;
      case "--form-wasm":
        formWasm = value;
        i++;
        break;
      case "--quota":
        quota = whole("--quota", value, Number.MAX_SAFE_INTEGER);
        i++;
        break;
      case "--no-uploads":
        uploads = false;
        break;
      case "--no-receipts":
        receipts = false;
        break;
      case "--max-open-uploads":
        maxOpenUploads = whole("--max-open-uploads", value, 0xffff_ffff);
        i++;
        break;
      case "--insecure-test-clock":
        clock = whole("--insecure-test-clock", value, Number.MAX_SAFE_INTEGER);
        i++;
        break;
      default:
        usage(`unknown argument ${argv[i]}`);
    }
  }
  if (descriptor === undefined || store === undefined) {
    usage("--descriptor and --store are required");
  }
  if (onionLocation !== undefined && !noScript) {
    usage("--onion-location needs --no-script");
  }
  if ((formScript === undefined) !== (formWasm === undefined)) {
    usage("--form-script and --form-wasm go together");
  }
  if (
    (formReplyWasm !== undefined || formDiscoveryWasm !== undefined) &&
    formScript === undefined
  ) {
    usage("--form-reply-wasm and --form-discovery-wasm need --form-script and --form-wasm");
  }
  if (!uploads && maxOpenUploads !== undefined) {
    usage("--max-open-uploads and --no-uploads exclude each other");
  }
  const at = listen.lastIndexOf(":");
  const host = listen.slice(0, at).replace(/^\[(.*)\]$/, "$1");
  const port = Number(listen.slice(at + 1));
  if (at <= 0 || !Number.isInteger(port) || port < 0 || port > 65_535) {
    usage("--listen is HOST:PORT");
  }
  return {
    descriptor,
    store,
    host,
    port,
    noScript,
    onionLocation,
    formScript,
    formWasm,
    formReplyWasm,
    formDiscoveryWasm,
    quota,
    uploads,
    maxOpenUploads,
    receipts,
    clock,
  };
}

async function main(): Promise<void> {
  const args = options(process.argv.slice(2));
  const store = fileStore(args.store, args.quota === undefined ? {} : { quota: args.quota });
  if (args.clock !== undefined) {
    process.stderr.write(
      `serve: warning: --insecure-test-clock is for tests only; every request is handled as if the time were ${args.clock}\n`,
    );
  }
  const fixed = args.clock;
  const drop = await createDrop({
    descriptor: await readFile(args.descriptor),
    store,
    noScript: args.noScript,
    uploads: args.uploads,
    receipts: args.receipts,
    // The hourly sweep below bounds storage; no sweep on the request path.
    lazySweep: false,
    ...(fixed === undefined ? {} : { now: () => fixed }),
    ...(args.maxOpenUploads === undefined ? {} : { maxOpenUploads: args.maxOpenUploads }),
    ...(args.onionLocation === undefined ? {} : { onionLocation: args.onionLocation }),
    ...(args.formScript === undefined || args.formWasm === undefined
      ? {}
      : {
          formBundle: {
            script: await readFile(args.formScript),
            wasm: await readFile(args.formWasm),
            ...(args.formReplyWasm === undefined
              ? {}
              : { replyWasm: await readFile(args.formReplyWasm) }),
            ...(args.formDiscoveryWasm === undefined
              ? {}
              : { discoveryWasm: await readFile(args.formDiscoveryWasm) }),
          },
        }),
  });
  const sweep = () => drop.sweep().catch(() => {});
  await sweep();
  setInterval(sweep, HOUR_MS).unref();

  const server = createServer((request: IncomingMessage, response: ServerResponse) => {
    const socket = request.socket;
    if (closing.has(socket)) {
      // A request after a `Connection: close` answer is not served (RFC 9112,
      // section 9.6); the lingering read closes the socket.
      request.resume();
      return;
    }
    const headers = request.headersDistinct;
    const length = headers["content-length"];
    const raw: RawRequest = {
      method: request.method ?? "",
      target: request.url ?? "",
      authorization: headers.authorization ?? [],
      contentType: headers["content-type"] ?? [],
      // The iterator leaves the socket open when the handler stops reading,
      // so the response can still be written.
      body: request.iterator({ destroyOnReturn: false }),
    };
    const announced =
      length?.length === 1 && /^[0-9]+$/.test(length[0] ?? "")
        ? BigInt(length[0] as string)
        : undefined;
    if (announced !== undefined) {
      raw.contentLength = announced;
    }
    const respond = (
      status: number,
      fields: [string, string][],
      body: Uint8Array,
      unread: boolean,
    ) => {
      if (unread) {
        fields.push(["Connection", "close"]);
        closing.add(socket);
        // node:http destroys the socket once a `Connection: close` answer is
        // written, under the client's upload; end it instead and linger.
        socket.destroySoon = () => socket.end();
      }
      response.writeHead(status, fields);
      response.end(body, () => {
        if (unread) {
          linger(request, socket, announced);
        }
      });
    };
    drop.handle(raw).then(
      (out) => respond(out.status, [...out.headers], out.body, out.unread || !request.complete),
      // handle() answers every failure itself; this only guards the writes.
      () => respond(500, [], new Uint8Array(0), !request.complete),
    );
  });
  server.on("error", (error) => {
    process.stderr.write(`serve: ${error.message}\n`);
    process.exitCode = 1;
  });
  server.listen(args.port, args.host, () => {
    const address = server.address();
    const port = typeof address === "object" && address !== null ? address.port : args.port;
    const host = args.host.includes(":") ? `[${args.host}]` : args.host;
    process.stdout.write(`nightside drop listening on http://${host}:${port}\n`);
  });
  const stop = () => server.close();
  process.on("SIGINT", stop);
  process.on("SIGTERM", stop);
}

main().catch((e: unknown) => {
  if (process.exitCode === undefined) {
    process.stderr.write(`serve: ${e instanceof Error ? e.message : "failed to start"}\n`);
    process.exitCode = 1;
  }
});
