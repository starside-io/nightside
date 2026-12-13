// SPDX-License-Identifier: Apache-2.0 OR MIT
// The input schemas of spec/plugins.md P9 and the small validator of P6.

import assert from "node:assert/strict";
import { test } from "node:test";
import { SCHEMAS, valid } from "../dist/schema.js";

const ID = "a".repeat(52);

test("P9: the input schemas, exactly as written", () => {
  const none = { type: "object", additionalProperties: false };
  const id = { type: "string", pattern: "^[a-z2-7]{52}$" };
  assert.deepEqual(SCHEMAS.status, none);
  assert.deepEqual(SCHEMAS.descriptor, none);
  assert.deepEqual(SCHEMAS.inbox, none);
  assert.deepEqual(SCHEMAS.collect, none);
  assert.deepEqual(SCHEMAS.messages, {
    type: "object",
    properties: { limit: { type: "integer", minimum: 1, maximum: 256 }, after: id },
    additionalProperties: false,
  });
  assert.deepEqual(SCHEMAS.read, {
    type: "object",
    properties: {
      id,
      part: { type: "integer", minimum: 1 },
      offset: { type: "integer", minimum: 0 },
    },
    required: ["id"],
    additionalProperties: false,
  });
  assert.deepEqual(SCHEMAS.label, {
    type: "object",
    properties: {
      id,
      labels: {
        type: "array",
        maxItems: 16,
        items: { type: "string", pattern: "^[a-z0-9][a-z0-9._-]{0,63}$" },
      },
      note: { type: "string", maxLength: 1024 },
      advice: { enum: ["keep", "discard"] },
    },
    required: ["id", "labels"],
    additionalProperties: false,
  });
  assert.deepEqual(SCHEMAS.ack, {
    type: "object",
    properties: {
      ids: { type: "array", minItems: 1, maxItems: 256, items: id },
      confirmedByUser: { type: "boolean" },
    },
    required: ["ids"],
    additionalProperties: false,
  });
  assert.deepEqual(SCHEMAS.reply, {
    type: "object",
    properties: {
      id,
      text: { type: "string", minLength: 1, maxLength: 65536 },
      confirmedByUser: { type: "boolean" },
    },
    required: ["id", "text"],
    additionalProperties: false,
  });
});

test("P6: the validator's keywords", () => {
  assert.ok(valid(SCHEMAS.status, {}));
  assert.ok(!valid(SCHEMAS.status, { a: 1 }));
  assert.ok(!valid(SCHEMAS.status, []));
  assert.ok(!valid(SCHEMAS.status, null));
  assert.ok(valid(SCHEMAS.messages, { limit: 256, after: ID }));
  assert.ok(!valid(SCHEMAS.messages, { limit: 1.5 }));
  assert.ok(!valid(SCHEMAS.messages, { limit: "1" }));
  assert.ok(!valid(SCHEMAS.messages, { after: ID.toUpperCase() }));
  assert.ok(valid(SCHEMAS.read, { id: ID, part: 1, offset: 0 }));
  assert.ok(!valid(SCHEMAS.read, { part: 1 }));
  assert.ok(!valid(SCHEMAS.read, { id: ID, offset: -1 }));
  assert.ok(valid(SCHEMAS.label, { id: ID, labels: [], advice: "keep" }));
  assert.ok(!valid(SCHEMAS.label, { id: ID, labels: [], advice: "delete" }));
  assert.ok(!valid(SCHEMAS.label, { id: ID, labels: Array(17).fill("a") }));
  assert.ok(!valid(SCHEMAS.label, { id: ID, labels: ["-a"] }));
  assert.ok(valid(SCHEMAS.label, { id: ID, labels: ["a"], note: "é".repeat(1024) }));
  assert.ok(!valid(SCHEMAS.label, { id: ID, labels: ["a"], note: "x".repeat(1025) }));
  assert.ok(!valid(SCHEMAS.ack, { ids: [] }));
  assert.ok(!valid(SCHEMAS.ack, { ids: [ID], confirmedByUser: "yes" }));
  assert.ok(valid(SCHEMAS.reply, { id: ID, text: "😀".repeat(65536) }));
  assert.ok(!valid(SCHEMAS.reply, { id: ID, text: "" }));
  assert.ok(valid({ const: 3 }, 3));
  assert.ok(!valid({ const: 3 }, 4));
  // A prototype member is not a property.
  assert.ok(!valid(SCHEMAS.read, JSON.parse('{"__proto__": {"id": "x"}}')));
});
