// SPDX-License-Identifier: Apache-2.0 OR MIT
// @starside-io/nightside-mcp/tools (spec/plugins.md P13): the tools as plain
// data and handlers, so that a plugin-seed app such as Emissary mounts
// them, with no dependency of this package on plugin-seed, zod or an MCP
// SDK. Loads none of the stdio server.

import { Folder, isId, refOf } from "./folder.js";
import { settings } from "./settings.js";

export { NightsideToolError, type ToolErrorCode } from "./errors.js";
export type {
  MessageFile,
  StoredResult,
} from "./folder.js";
export type {
  Processor,
  ProcessorInput,
  ProcessorPart,
  ProcessorResult,
} from "./processors.js";
export { type Config, type Enable, SettingError } from "./settings.js";
export type { Annotations, CallContext, ToolKind } from "./tools/common.js";
export { type NightsideTool, nightsideTools } from "./toolset.js";

const PREFIX = "module://nightside/message/";

const MONTHS = [
  "January",
  "February",
  "March",
  "April",
  "May",
  "June",
  "July",
  "August",
  "September",
  "October",
  "November",
  "December",
];

/** A commit hour as "14 December 2026 10:00", in UTC. */
function when(hour: number): string {
  const d = new Date(hour * 1000);
  const hh = String(d.getUTCHours()).padStart(2, "0");
  const mm = String(d.getUTCMinutes()).padStart(2, "0");
  return `${d.getUTCDate()} ${MONTHS[d.getUTCMonth()]} ${d.getUTCFullYear()} ${hh}:${mm}`;
}

/** What `resolveRef` answers. */
export type ResolvedRef =
  | { status: "resolved"; ref: string; label: string; detail?: Record<string, unknown> }
  | { status: "unavailable"; ref: string; reason: string };

/**
 * Resolves `module://nightside/message/{id}` (P14) against the messages
 * folder. The label is built from checked facts only, never sender data,
 * since a host may show it anywhere.
 */
export async function resolveRef(
  ref: string,
  config: { dir?: string; allowProfiles?: string[] } = {},
): Promise<ResolvedRef> {
  const id = typeof ref === "string" && ref.startsWith(PREFIX) ? ref.slice(PREFIX.length) : "";
  if (!isId(id)) {
    return { status: "unavailable", ref, reason: "Not a reference to a Nightside message." };
  }
  const dir = settings({
    ...(config.dir === undefined ? {} : { dir: config.dir }),
  }).dir;
  if (dir === undefined) {
    return { status: "unavailable", ref, reason: "No messages folder is configured." };
  }
  let st: Awaited<ReturnType<Folder["stored"]>>;
  try {
    st = await new Folder(dir).stored(id);
  } catch {
    return { status: "unavailable", ref, reason: "The messages folder cannot be read." };
  }
  if (st === undefined) {
    return { status: "unavailable", ref, reason: "No such stored message." };
  }
  const profile = st.meta?.profile ?? null;
  const hour = st.meta?.hour ?? null;
  const parts = st.meta?.parts.length ?? st.parts.length;
  const words = [
    profile === null ? "message" : `${profile} message`,
    `${parts} ${parts === 1 ? "part" : "parts"}`,
  ];
  if (hour !== null) {
    words.push(when(hour));
  }
  return {
    status: "resolved",
    ref: refOf(id),
    label: words.join(", "),
    detail: { id, profile, hour, parts, canReply: st.canReply },
  };
}

/** The part of a plugin-seed `module.json` the tools fix (P13). */
export const moduleFragment = Object.freeze({
  permissions: Object.freeze({ network: "drops", files: "own", connectors: Object.freeze([]) }),
  tools: Object.freeze({
    read: Object.freeze([
      "nightside.status",
      "nightside.descriptor",
      "nightside.inbox",
      "nightside.messages",
      "nightside.read",
    ]),
    write: Object.freeze(["nightside.collect", "nightside.label"]),
    needsOk: Object.freeze(["nightside.ack", "nightside.reply"]),
  }),
  events: Object.freeze({
    emits: Object.freeze([
      "nightside.message.stored",
      "nightside.message.labelled",
      "nightside.message.acknowledged",
      "nightside.reply.posted",
    ]),
    listens: Object.freeze([]),
  }),
});
