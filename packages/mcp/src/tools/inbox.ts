// SPDX-License-Identifier: Apache-2.0 OR MIT
// nightside.inbox (spec/plugins.md P9): what the drops hold, listed at
// every `http` address (H8, H39) with the owner keys. Fetches, opens and
// acknowledges nothing.

import { inbox as list } from "@starside-io/nightside/open";
import { addressErrors, callOptions, codeOf, needDrop, ownDrop } from "../drop.js";
import { refOf } from "../folder.js";
import { needKey, withKey } from "../keyfile.js";
import { SCHEMAS } from "../schema.js";
import { ANNOTATIONS, BOUND, type ToolDef } from "./common.js";

export const inbox: ToolDef = {
  verb: "inbox",
  title: "Nightside inbox",
  kind: "read",
  summary:
    "Lists the messages the owner's drops hold, at every http address of the descriptor, signed with the owner keys: one entry per envelope id with its size, its commit hour, how many addresses list it and whether the messages folder already holds it. Onion addresses are skipped and reported. Fetches, opens and acknowledges nothing.",
  inputSchema: SCHEMAS.inbox,
  annotations: ANNOTATIONS.networkRead,
  async run(ctx) {
    needKey(ctx.s);
    needDrop(ctx.s);
    const listed = await ctx.network.run(() =>
      withKey(ctx.s, async (key) => {
        const drop = await ownDrop(ctx.s, key.fingerprint);
        ctx.lastAddresses = drop.http.length;
        const errors: { address: string; code: string }[] = [];
        const pages = await Promise.all(
          drop.http.map((address) =>
            list(drop.bytes, key.owner, { ...callOptions(ctx.s), address, all: true }).catch(
              (e: unknown) => {
                errors.push({ address, code: codeOf(e) });
                return undefined;
              },
            ),
          ),
        );
        const ids = new Map<string, { size: number; hour: number; addresses: number }>();
        for (const page of pages) {
          for (const e of page?.entries ?? []) {
            const x = ids.get(e.idText) ?? { size: e.size, hour: 0, addresses: 0 };
            x.hour = Math.max(x.hour, e.time);
            x.addresses++;
            ids.set(e.idText, x);
          }
        }
        return { drop, ids, errors, answered: pages.filter((p) => p !== undefined).length };
      }),
    );
    const messages: Record<string, unknown>[] = [];
    for (const [id, x] of [...listed.ids].slice(0, BOUND)) {
      let stored = false;
      try {
        stored = (await ctx.folder?.isStored(id)) ?? false;
      } catch {
        stored = false;
      }
      messages.push({
        id,
        ref: refOf(id),
        size: x.size,
        hour: x.hour,
        addresses: x.addresses,
        stored,
      });
    }
    return {
      messages,
      addresses: { tried: listed.drop.http.length, answered: listed.answered },
      skipped: listed.drop.onion.slice(0, BOUND).map((address) => ({ address, reason: "onion" })),
      errors: addressErrors(listed.errors),
    };
  },
};
