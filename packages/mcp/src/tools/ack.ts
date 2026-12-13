// SPDX-License-Identifier: Apache-2.0 OR MIT
// nightside.ack (spec/plugins.md P9, P15 rule 5): acknowledges stored
// messages at every `http` address that lists them (H10, H40), which
// deletes them there unless their profile archives. Needs-ok: listed only
// when the owner enabled it, and changes nothing without confirmedByUser.

import { ack as acknowledge, inbox } from "@starside-io/nightside/open";
import { addressErrors, callOptions, codeOf, needDrop, ownDrop } from "../drop.js";
import { MESSAGES, NightsideToolError } from "../errors.js";
import { needKey, withKey } from "../keyfile.js";
import { SCHEMAS } from "../schema.js";
import { emit, knownAddresses, needFolder, type ToolDef } from "./common.js";

export const ack: ToolDef = {
  verb: "ack",
  title: "Acknowledge Nightside messages",
  kind: "needs-ok",
  summary:
    "Acknowledges stored messages at every drop address that lists them, which deletes them from those drops unless their profile archives. Every id must already be stored in the messages folder. This changes something outside this computer: call it only after the owner said yes to this exact call, with confirmedByUser true; without it, nothing is sent and the answer says what the call would do.",
  inputSchema: SCHEMAS.ack,
  annotations: {
    readOnlyHint: false,
    destructiveHint: true,
    idempotentHint: true,
    openWorldHint: true,
  },
  async run(ctx, input, call) {
    needKey(ctx.s);
    needDrop(ctx.s);
    const folder = needFolder(ctx);
    const ids = [...new Set(input.ids as string[])];
    for (const id of ids) {
      let stored: boolean;
      try {
        stored = await folder.isStored(id);
      } catch {
        throw new NightsideToolError("unavailable", MESSAGES.dirUnreadable);
      }
      if (!stored) {
        throw new NightsideToolError("not_found", MESSAGES.notStored);
      }
    }
    if (input.confirmedByUser !== true) {
      throw new NightsideToolError("refused", MESSAGES.needsConfirmation, {
        needs: "confirmedByUser",
        would: { ids: ids.length, addresses: await knownAddresses(ctx) },
      });
    }
    const done = await ctx.network.run(() =>
      withKey(ctx.s, async (key) => {
        const drop = await ownDrop(ctx.s, key.fingerprint);
        ctx.lastAddresses = drop.http.length;
        const options = callOptions(ctx.s);
        const errors: { address: string; code: string }[] = [];
        const counts = new Map(ids.map((id) => [id, 0]));
        const wanted = new Set(ids);
        // List every address first, then acknowledge each id where it is listed (H40).
        await Promise.all(
          drop.http.map(async (address) => {
            let here: string[];
            try {
              const page = await inbox(drop.bytes, key.owner, { ...options, address, all: true });
              here = page.entries.map((e) => e.idText).filter((id) => wanted.has(id));
            } catch (e) {
              errors.push({ address, code: codeOf(e) });
              return;
            }
            if (here.length === 0) {
              return;
            }
            try {
              await acknowledge(drop.bytes, key.owner, here, { ...options, address });
            } catch (e) {
              errors.push({ address, code: codeOf(e) });
              return;
            }
            for (const id of here) {
              counts.set(id, (counts.get(id) ?? 0) + 1);
            }
          }),
        );
        return { counts, errors };
      }),
    );
    const acknowledged = ids.map((id) => ({ id, addresses: done.counts.get(id) ?? 0 }));
    for (const a of acknowledged) {
      if (a.addresses > 0) {
        emit(call, "nightside.message.acknowledged", { id: a.id, addresses: a.addresses });
      }
    }
    return { acknowledged, errors: addressErrors(done.errors) };
  },
};
