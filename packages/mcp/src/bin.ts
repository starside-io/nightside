#!/usr/bin/env node
// SPDX-License-Identifier: Apache-2.0 OR MIT
// The `nightside-mcp` binary: `serve` with the arguments and environment of
// spec/plugins.md P7, and no processors. A setting that cannot be used ends
// the process before it reads stdin, with one line on stderr and status 2.

import process from "node:process";
import { parseArgs } from "./args.js";
import { serve } from "./server.js";
import { SettingError } from "./settings.js";

const stop = (e: unknown) => {
  if (e instanceof SettingError) {
    process.stderr.write(`nightside-mcp: ${e.message}\n`);
    process.exit(2);
  }
  process.stderr.write("nightside-mcp: the server stopped on an unexpected error\n");
  process.exit(1);
};

try {
  serve(parseArgs(process.argv.slice(2), process.env)).then(() => process.exit(0), stop);
} catch (e) {
  stop(e);
}
