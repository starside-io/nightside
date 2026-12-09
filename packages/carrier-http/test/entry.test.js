// SPDX-License-Identifier: Apache-2.0 OR MIT
import assert from "node:assert/strict";
import { test } from "node:test";

test("@starside-io/nightside-carrier-http is @starside-io/nightside/carrier", async () => {
  const carrier = await import("@starside-io/nightside-carrier-http");
  const js = await import("@starside-io/nightside/carrier");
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
