// SPDX-License-Identifier: Apache-2.0 OR MIT
// nightside.status (spec/plugins.md P9): what is configured. Reads no
// network and no message; reads the key file only to say whether it reads,
// and gives its fingerprint, which is public.

import { withKey } from "../keyfile.js";
import { SCHEMAS } from "../schema.js";
import { keyConfigured, PROFILES, shown } from "../settings.js";
import { VERSION } from "../version.js";
import { ANNOTATIONS, type ToolDef } from "./common.js";

export const status: ToolDef = {
  verb: "status",
  title: "Nightside status",
  kind: "read",
  summary:
    "Says what this Nightside server is set up with: its version, whether the owner's key file is configured and readable (with the owner fingerprint, which is public), the drop it reads, the messages folder, which profiles' sender data tools show, which tools that change something outside this computer are enabled, and the owner's processors. Reads no network and no message.",
  inputSchema: SCHEMAS.status,
  annotations: ANNOTATIONS.localRead,
  async run(ctx) {
    const s = ctx.s;
    const configured = keyConfigured(s);
    let fingerprint: string | undefined;
    if (configured) {
      try {
        fingerprint = await withKey(s, async (key) => key.fingerprint);
      } catch {
        fingerprint = undefined;
      }
    }
    const keyFile: Record<string, unknown> = { configured, readable: fingerprint !== undefined };
    if (fingerprint !== undefined) {
      keyFile.fingerprint = fingerprint;
    }
    const out: Record<string, unknown> = { version: VERSION, keyFile };
    if (s.atText !== undefined) {
      out.at = s.atText;
    }
    out.dir = s.dir ?? "";
    out.profilesShown = PROFILES.filter((p) => shown(s, p));
    out.enabled = [...s.enable];
    out.processors = s.processors.map((p) => p.name);
    return out;
  },
};
