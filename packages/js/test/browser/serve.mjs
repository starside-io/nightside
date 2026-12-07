// SPDX-License-Identifier: Apache-2.0 OR MIT
// A static file server for the browser smoke test, with no dependencies.
// Serves the repository root on 127.0.0.1 (port from argv, default 8787).
// Run `pnpm build`, then `node packages/js/test/browser/serve.mjs` and open
// http://127.0.0.1:8787/packages/js/test/browser/ in a browser: the page
// title becomes PASS or FAIL.

import { readFile } from "node:fs/promises";
import { createServer } from "node:http";
import { extname, normalize, sep } from "node:path";
import { fileURLToPath } from "node:url";

const root = fileURLToPath(new URL("../../../../", import.meta.url));
const port = Number(process.argv[2] ?? 8787);
const types = {
  ".html": "text/html; charset=utf-8",
  ".js": "text/javascript; charset=utf-8",
  ".json": "application/json",
  ".wasm": "application/wasm",
};

createServer(async (request, response) => {
  const path = decodeURIComponent(new URL(request.url ?? "/", "http://x").pathname);
  const file = normalize(`${root}${path.endsWith("/") ? `${path}index.html` : path}`);
  if (!file.startsWith(root) || file.split(sep).includes("node_modules")) {
    response.writeHead(403).end();
    return;
  }
  try {
    const body = await readFile(file);
    response.writeHead(200, {
      "content-type": types[extname(file)] ?? "application/octet-stream",
    });
    response.end(body);
  } catch {
    response.writeHead(404).end();
  }
}).listen(port, "127.0.0.1", () => {
  console.log(`http://127.0.0.1:${port}/packages/js/test/browser/`);
});
