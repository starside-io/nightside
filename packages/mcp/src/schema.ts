// SPDX-License-Identifier: Apache-2.0 OR MIT
// The tools' input schemas (spec/plugins.md P9) and the small validator of
// P6: `type`, `properties`, `items`, `required`, `additionalProperties:
// false`, `pattern`, `minLength`, `maxLength`, `minimum`, `maximum`,
// `minItems`, `maxItems`, `const` and `enum` (which P9 uses for `advice`).
// Lengths of strings count code points, as JSON Schema does.

/** A JSON Schema object of the subset above. */
export interface Schema {
  readonly type?: "object" | "array" | "string" | "integer" | "boolean";
  readonly properties?: Readonly<Record<string, Schema>>;
  readonly items?: Schema;
  readonly required?: readonly string[];
  readonly additionalProperties?: false;
  readonly pattern?: string;
  readonly minLength?: number;
  readonly maxLength?: number;
  readonly minimum?: number;
  readonly maximum?: number;
  readonly minItems?: number;
  readonly maxItems?: number;
  readonly const?: unknown;
  readonly enum?: readonly unknown[];
}

/** `{id}`: an envelope id in its 52-character text form. */
export const ID_PATTERN = "^[a-z2-7]{52}$";
const ID = { type: "string", pattern: ID_PATTERN } as const satisfies Schema;
const LABEL_PATTERN = "^[a-z0-9][a-z0-9._-]{0,63}$";
/** A label of a processor or the agent (P2, P9). */
export const LABEL = new RegExp(LABEL_PATTERN);

const NONE = { type: "object", additionalProperties: false } as const satisfies Schema;

/** The input schema of each tool, exactly as P9 gives it. */
export const SCHEMAS = {
  status: NONE,
  descriptor: NONE,
  inbox: NONE,
  collect: NONE,
  messages: {
    type: "object",
    properties: {
      limit: { type: "integer", minimum: 1, maximum: 256 },
      after: ID,
    },
    additionalProperties: false,
  },
  read: {
    type: "object",
    properties: {
      id: ID,
      part: { type: "integer", minimum: 1 },
      offset: { type: "integer", minimum: 0 },
    },
    required: ["id"],
    additionalProperties: false,
  },
  label: {
    type: "object",
    properties: {
      id: ID,
      labels: {
        type: "array",
        maxItems: 16,
        items: { type: "string", pattern: LABEL_PATTERN },
      },
      note: { type: "string", maxLength: 1024 },
      advice: { enum: ["keep", "discard"] },
    },
    required: ["id", "labels"],
    additionalProperties: false,
  },
  ack: {
    type: "object",
    properties: {
      ids: { type: "array", minItems: 1, maxItems: 256, items: ID },
      confirmedByUser: { type: "boolean" },
    },
    required: ["ids"],
    additionalProperties: false,
  },
  reply: {
    type: "object",
    properties: {
      id: ID,
      text: { type: "string", minLength: 1, maxLength: 65536 },
      confirmedByUser: { type: "boolean" },
    },
    required: ["id", "text"],
    additionalProperties: false,
  },
} as const satisfies Record<string, Schema>;

const own = (o: object, k: string) => Object.hasOwn(o, k);

/** Whether `value` is a JSON object: not null, not an array. */
export function isObject(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function typeOk(type: Schema["type"], value: unknown): boolean {
  switch (type) {
    case undefined:
      return true;
    case "object":
      return isObject(value);
    case "array":
      return Array.isArray(value);
    case "string":
      return typeof value === "string";
    case "integer":
      return typeof value === "number" && Number.isSafeInteger(value);
    case "boolean":
      return typeof value === "boolean";
  }
}

/** Whether `value` is valid against `schema`. */
export function valid(schema: Schema, value: unknown): boolean {
  if (!typeOk(schema.type, value)) {
    return false;
  }
  if (own(schema, "const") && value !== schema.const) {
    return false;
  }
  if (schema.enum !== undefined && !schema.enum.includes(value)) {
    return false;
  }
  if (typeof value === "string") {
    const length = [...value].length;
    if (
      (schema.minLength !== undefined && length < schema.minLength) ||
      (schema.maxLength !== undefined && length > schema.maxLength) ||
      (schema.pattern !== undefined && !new RegExp(schema.pattern, "u").test(value))
    ) {
      return false;
    }
  }
  if (typeof value === "number") {
    if (
      (schema.minimum !== undefined && value < schema.minimum) ||
      (schema.maximum !== undefined && value > schema.maximum)
    ) {
      return false;
    }
  }
  if (Array.isArray(value)) {
    if (
      (schema.minItems !== undefined && value.length < schema.minItems) ||
      (schema.maxItems !== undefined && value.length > schema.maxItems)
    ) {
      return false;
    }
    const items = schema.items;
    if (items !== undefined && !value.every((v) => valid(items, v))) {
      return false;
    }
  }
  if (isObject(value)) {
    const properties = schema.properties ?? {};
    for (const key of schema.required ?? []) {
      if (!own(value, key)) {
        return false;
      }
    }
    for (const key of Object.keys(value)) {
      const sub = own(properties, key) ? properties[key] : undefined;
      if (sub === undefined) {
        if (schema.additionalProperties === false) {
          return false;
        }
      } else if (!valid(sub, value[key])) {
        return false;
      }
    }
  }
  return true;
}
