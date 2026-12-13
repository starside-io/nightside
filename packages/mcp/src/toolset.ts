// SPDX-License-Identifier: Apache-2.0 OR MIT
// The nine tools of spec/plugins.md P9, bound to one set of settings, as
// plain data and handlers (P13). The stdio server lists the same objects.

import { MESSAGES, NightsideToolError, toolError } from "./errors.js";
import { valid } from "./schema.js";
import { type Config, settings } from "./settings.js";
import { ack } from "./tools/ack.js";
import { collect } from "./tools/collect.js";
import {
  type Annotations,
  type CallContext,
  type Context,
  context,
  type ToolDef,
  type ToolKind,
} from "./tools/common.js";
import { descriptor } from "./tools/descriptor.js";
import { inbox } from "./tools/inbox.js";
import { label } from "./tools/label.js";
import { messages } from "./tools/messages.js";
import { read } from "./tools/read.js";
import { reply } from "./tools/reply.js";
import { status } from "./tools/status.js";

/** One tool, as a plugin-seed app mounts it (P13). */
export interface NightsideTool {
  /** `nightside.<verb>`; over MCP the dot becomes an underscore. */
  readonly name: string;
  readonly title: string;
  readonly kind: ToolKind;
  /** One paragraph, fixed. */
  readonly summary: string;
  /** The JSON Schema of P9. */
  readonly inputSchema: object;
  readonly annotations: Annotations;
  /**
   * Validates `input` against `inputSchema`, runs the tool and returns the
   * result of P9, or throws a NightsideToolError with a code of P12. Calls
   * `context.emit` after its work is done, never before.
   */
  handler(input: unknown, context?: CallContext): Promise<unknown>;
}

/** Every tool, in the order of P9. */
const ALL: readonly ToolDef[] = [
  status,
  descriptor,
  inbox,
  collect,
  messages,
  read,
  label,
  ack,
  reply,
];

function deepFreeze<T>(value: T): T {
  if (typeof value === "object" && value !== null) {
    for (const v of Object.values(value)) {
      deepFreeze(v);
    }
    Object.freeze(value);
  }
  return value;
}

/** The tools listed with these settings: `ack` and `reply` only when enabled (P15, rule 5). */
export function toolsFor(ctx: Context): readonly NightsideTool[] {
  const listed = ALL.filter(
    (def) => def.kind !== "needs-ok" || ctx.s.enable.includes(def.verb as "ack" | "reply"),
  );
  return Object.freeze(
    listed.map((def) =>
      Object.freeze({
        name: `nightside.${def.verb}`,
        title: def.title,
        kind: def.kind,
        summary: def.summary,
        inputSchema: deepFreeze(structuredClone(def.inputSchema)),
        annotations: Object.freeze({ ...def.annotations }),
        async handler(input: unknown, call: CallContext = {}): Promise<unknown> {
          if (!valid(def.inputSchema, input)) {
            throw new NightsideToolError("invalid_input", MESSAGES.invalidInput);
          }
          try {
            return await def.run(ctx, input as Record<string, unknown>, call);
          } catch (e) {
            throw toolError(e);
          }
        },
      }),
    ),
  );
}

/**
 * The tools of P9 for an app's own settings (P7), never taken from a tool
 * input. Throws a SettingError for a setting that cannot be used.
 */
export function nightsideTools(config: Config = {}): ReadonlyArray<NightsideTool> {
  return toolsFor(context(settings(config)));
}
