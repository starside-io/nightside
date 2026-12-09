// SPDX-License-Identifier: Apache-2.0 OR MIT
import assert from "node:assert/strict";
import { test } from "node:test";

test("@nightside/carrier-http is @nightside/js/carrier", async () => {
  const carrier = await import("@nightside/carrier-http");
  const js = await import("@nightside/js/carrier");
  assert.deepEqual(Object.keys(carrier).sort(), [
    "CarrierError",
    "NightsideError",
    "ack",
    "fetchMessage",
    "getDescriptor",
    "inbox",
    "send",
  ]);
  for (const name of Object.keys(carrier)) {
    assert.equal(carrier[name], js[name], name);
  }
});
