// SPDX-License-Identifier: Apache-2.0 OR MIT
import assert from "node:assert/strict";
import { test } from "node:test";

test("@starside-io/nightside-carrier-http is @starside-io/nightside/carrier", async () => {
  const carrier = await import("@starside-io/nightside-carrier-http");
  const js = await import("@starside-io/nightside/carrier");
  assert.deepEqual(Object.keys(carrier).sort(), [
    "CarrierError",
    "NightsideError",
    "SendError",
    "ack",
    "checkReceipt",
    "dropAddresses",
    "fetchChunk",
    "fetchHead",
    "fetchMessage",
    "getDescriptor",
    "inbox",
    "parsePhrase",
    "postReply",
    "send",
    "setReplyWasm",
  ]);
  for (const name of Object.keys(carrier)) {
    assert.equal(carrier[name], js[name], name);
  }
});

test("@starside-io/nightside-carrier-http/upload is @starside-io/nightside/upload", async () => {
  const carrier = await import("@starside-io/nightside-carrier-http/upload");
  const js = await import("@starside-io/nightside/upload");
  assert.deepEqual(Object.keys(carrier).sort(), Object.keys(js).sort());
  assert.deepEqual(Object.keys(carrier).sort(), [
    "CarrierError",
    "NightsideError",
    "SealStream",
    "SendError",
    "Upload",
    "createUpload",
    "createUploads",
    "dropAddresses",
    "sealStream",
    "sendMessage",
  ]);
  for (const name of Object.keys(carrier)) {
    assert.equal(carrier[name], js[name], name);
  }
});
