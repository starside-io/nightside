// SPDX-License-Identifier: Apache-2.0 OR MIT
// A drop on node:http, for tests and local use:
//
//   node dist/serve.js --descriptor FILE --store DIR [--listen HOST:PORT]
//
// Listens on 127.0.0.1:8787 by default (port 0 picks a free one). Prints one
// line once it listens, with the address it listens on, and nothing per
// request (H14). Runs fileStore's sweep at start and every hour. TLS is not
// here: put it in front, or use the onion carrier.

import { readFile } from "node:fs/promises";
import { createServer, type IncomingMessage, type ServerResponse } from "node:http";
import process from "node:process";
import { setInterval } from "node:timers";
import { fileStore } from "./file-store.js";
import { createDrop, type RawRequest } from "./index.js";

const HOUR_MS = 3_600_000;

function usage(problem: string): never {
  process.stderr.write(
    `serve: ${problem}\nusage: node serve.js --descriptor FILE --store DIR [--listen HOST:PORT]\n`,
  );
  process.exitCode = 2;
  throw new Error(problem);
}

function options(argv: string[]): {
  descriptor: string;
  store: string;
  host: string;
  port: number;
} {
  let descriptor: string | undefined;
  let store: string | undefined;
  let listen = "127.0.0.1:8787";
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
      default:
        usage(`unknown argument ${argv[i]}`);
    }
  }
  if (descriptor === undefined || store === undefined) {
    usage("--descriptor and --store are required");
  }
  const at = listen.lastIndexOf(":");
  const host = listen.slice(0, at).replace(/^\[(.*)\]$/, "$1");
  const port = Number(listen.slice(at + 1));
  if (at <= 0 || !Number.isInteger(port) || port < 0 || port > 65_535) {
    usage("--listen is HOST:PORT");
  }
  return { descriptor, store, host, port };
}

async function main(): Promise<void> {
  const args = options(process.argv.slice(2));
  const store = fileStore(args.store);
  const drop = await createDrop({ descriptor: await readFile(args.descriptor), store });
  const sweep = () => {
    store.sweep(Math.floor(Date.now() / 1000)).catch(() => {});
  };
  sweep();
  setInterval(sweep, HOUR_MS).unref();

  const server = createServer((request: IncomingMessage, response: ServerResponse) => {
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
    if (length?.length === 1 && /^[0-9]+$/.test(length[0] ?? "")) {
      raw.contentLength = BigInt(length[0] as string);
    }
    drop.handle(raw).then(
      (out) => {
        const fields: [string, string][] = [...out.headers];
        const unread = out.unread || !request.complete;
        if (unread) {
          fields.push(["Connection", "close"]);
        }
        response.writeHead(out.status, fields);
        response.end(out.body, () => {
          if (unread) {
            request.destroy();
          }
        });
      },
      () => {
        // handle() answers every failure itself; this only guards the writes.
        response.writeHead(500, []);
        response.end();
      },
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
