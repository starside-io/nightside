// SPDX-License-Identifier: Apache-2.0 OR MIT
// nightside.descriptor (spec/plugins.md P9): the descriptor of --at,
// fetched and verified as `nightside inbox` does, its owner checked against
// the key file's. Public data only.

import { needDrop, ownDrop } from "../drop.js";
import { needKey, withKey } from "../keyfile.js";
import { SCHEMAS } from "../schema.js";
import { ANNOTATIONS, BOUND, type ToolDef } from "./common.js";

export const descriptor: ToolDef = {
  verb: "descriptor",
  title: "Nightside descriptor",
  kind: "read",
  summary:
    "Fetches the owner's drop descriptor from the configured address, verifies both owner signatures and checks that its owner is the configured key file's, then gives what it says: the owner fingerprint, the carriers and their addresses, the profiles with their time to live and whether they archive, the suites, the recipients and the size limits. Public data only.",
  inputSchema: SCHEMAS.descriptor,
  annotations: ANNOTATIONS.networkRead,
  async run(ctx) {
    needKey(ctx.s);
    needDrop(ctx.s);
    return ctx.network.run(() =>
      withKey(ctx.s, async (key) => {
        const drop = await ownDrop(ctx.s, key.fingerprint);
        ctx.lastAddresses = drop.http.length;
        const d = drop.details;
        return {
          fingerprint: d.fingerprint,
          carriers: d.carriers.slice(0, BOUND).map((c) => {
            const carrier: Record<string, unknown> = {
              kind: c.kind,
              addresses: c.addresses.slice(0, BOUND),
            };
            if (c.max !== undefined) {
              carrier.max = c.max;
            }
            return carrier;
          }),
          // `ttl` is left out for a profile no drop takes, which has none (H11).
          profiles: d.profiles
            .slice(0, BOUND)
            .map((p) =>
              p.ttl === undefined
                ? { name: p.name, archive: p.archive }
                : { name: p.name, ttl: p.ttl, archive: p.archive },
            ),
          suites: d.suites.slice(0, BOUND),
          recipients: d.recipients
            .slice(0, BOUND)
            .map((r) => ({ kid: r.kid, suites: r.suites.slice(0, BOUND) })),
          limits: { compact: d.limits.compact, message: d.limits.message },
        };
      }),
    );
  },
};
