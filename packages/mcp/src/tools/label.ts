// SPDX-License-Identifier: Apache-2.0 OR MIT
// nightside.label (spec/plugins.md P9, P10, P14): the agent's labels, note
// and advice on a stored message, kept as the result named `agent`. Local
// only.

import { MESSAGES, NightsideToolError } from "../errors.js";
import type { StoredResult } from "../folder.js";
import { SCHEMAS } from "../schema.js";
import { emit, needShown, needStored, type ToolDef } from "./common.js";

export const label: ToolDef = {
  verb: "label",
  title: "Label a Nightside message",
  kind: "write",
  summary:
    "Sets the agent's labels (up to 16, lowercase letters, digits, '.', '_' and '-'), an optional note and optional keep or discard advice on one stored message, in the messages folder on this computer, replacing the agent's earlier ones; empty labels with no note and no advice remove them. Changes nothing outside this computer and deletes nothing.",
  inputSchema: SCHEMAS.label,
  annotations: {
    readOnlyHint: false,
    destructiveHint: false,
    idempotentHint: true,
    openWorldHint: false,
  },
  async run(ctx, input, call) {
    const id = input.id as string;
    const st = await needStored(ctx, id);
    needShown(ctx, st);
    const labels = [...new Set(input.labels as string[])];
    const note = input.note as string | undefined;
    const advice = input.advice as "keep" | "discard" | undefined;
    const agent: StoredResult = { name: "agent", labels };
    if (note !== undefined) {
      agent.note = note;
    }
    if (advice !== undefined) {
      agent.advice = advice;
    }
    const remove = labels.length === 0 && note === undefined && advice === undefined;
    try {
      await ctx.folder?.updateResults(id, (current) => {
        const others = current.filter((r) => r.name !== "agent");
        return remove ? others : [...others, agent];
      });
    } catch {
      throw new NightsideToolError("unavailable", MESSAGES.dirUnwritable);
    }
    emit(call, "nightside.message.labelled", { id, labels: labels.length });
    return { id, labels };
  },
};
