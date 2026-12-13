// SPDX-License-Identifier: Apache-2.0 OR MIT
// @starside-io/nightside-mcp: the stdio MCP server of spec/plugins.md P6 to
// P12. The owner's own program starts it with `serve`, passing its
// processors; the `nightside-mcp` binary is `serve` with no processors. The
// tools themselves, without the server, are the `/tools` entry point.

export { NightsideToolError, type ToolErrorCode } from "./errors.js";
export type { MessageFile, StoredResult } from "./folder.js";
export type {
  Processor,
  ProcessorInput,
  ProcessorPart,
  ProcessorResult,
} from "./processors.js";
export { INSTRUCTIONS, SUPPORTED, serve } from "./server.js";
export { type Config, type Enable, SettingError } from "./settings.js";
export type { Annotations, CallContext, ToolKind } from "./tools/common.js";
export type { NightsideTool } from "./toolset.js";
