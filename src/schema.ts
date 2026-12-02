/** Tiny, dependency-free schema validator. Strict by default: unknown keys are rejected. */
export type Schema =
  | { type: "string"; minLen?: number; maxLen?: number; enum?: readonly string[]; pattern?: string }
  | { type: "number"; min?: number; max?: number; int?: boolean }
  | { type: "boolean" }
  | { type: "array"; items: Schema; maxItems?: number }
  | { type: "object"; props: Record<string, Schema>; optional?: readonly string[] };

const MAX_DEPTH = 32;

export function validate(schema: Schema, value: unknown, path = "$", depth = 0): string[] {
  if (depth > MAX_DEPTH) return [`${path}: nesting too deep`];
  switch (schema.type) {
    case "string": {
      if (typeof value !== "string") return [`${path}: expected string`];
      const e: string[] = [];
      if (schema.minLen !== undefined && value.length < schema.minLen) e.push(`${path}: shorter than ${schema.minLen}`);
      if (schema.maxLen !== undefined && value.length > schema.maxLen) e.push(`${path}: longer than ${schema.maxLen}`);
      if (schema.enum && !schema.enum.includes(value)) e.push(`${path}: not in enum`);
      if (schema.pattern && value.length <= 4096 && !new RegExp(schema.pattern).test(value)) e.push(`${path}: pattern mismatch`);
      return e;
    }
    case "number": {
      if (typeof value !== "number" || !Number.isFinite(value)) return [`${path}: expected finite number`];
      const e: string[] = [];
      if (schema.int && !Number.isInteger(value)) e.push(`${path}: expected integer`);
      if (schema.min !== undefined && value < schema.min) e.push(`${path}: below ${schema.min}`);
      if (schema.max !== undefined && value > schema.max) e.push(`${path}: above ${schema.max}`);
      return e;
    }
    case "boolean":
      return typeof value === "boolean" ? [] : [`${path}: expected boolean`];
    case "array": {
      if (!Array.isArray(value)) return [`${path}: expected array`];
      const cap = schema.maxItems ?? 1000;
      if (value.length > cap) return [`${path}: more than ${cap} items`];
      return value.flatMap((v, i) => validate(schema.items, v, `${path}[${i}]`, depth + 1));
    }
    case "object": {
      if (typeof value !== "object" || value === null || Array.isArray(value)) return [`${path}: expected object`];
      const e: string[] = [];
      const optional = new Set(schema.optional ?? []);
      for (const key of Object.keys(value)) {
        if (!Object.prototype.hasOwnProperty.call(schema.props, key)) e.push(`${path}.${key}: unknown property`);
      }
      for (const [key, sub] of Object.entries(schema.props)) {
        const has = Object.prototype.hasOwnProperty.call(value, key);
        if (!has) {
          if (!optional.has(key)) e.push(`${path}.${key}: required`);
          continue;
        }
        e.push(...validate(sub, (value as Record<string, unknown>)[key], `${path}.${key}`, depth + 1));
      }
      return e;
    }
  }
}

export function toJsonSchema(s: Schema): Record<string, unknown> {
  switch (s.type) {
    case "string": {
      const o: Record<string, unknown> = { type: "string" };
      if (s.minLen !== undefined) o.minLength = s.minLen;
      if (s.maxLen !== undefined) o.maxLength = s.maxLen;
      if (s.enum) o.enum = [...s.enum];
      if (s.pattern) o.pattern = s.pattern;
      return o;
    }
    case "number": {
      const o: Record<string, unknown> = { type: s.int ? "integer" : "number" };
      if (s.min !== undefined) o.minimum = s.min;
      if (s.max !== undefined) o.maximum = s.max;
      return o;
    }
    case "boolean":
      return { type: "boolean" };
    case "array":
      return { type: "array", items: toJsonSchema(s.items), ...(s.maxItems !== undefined ? { maxItems: s.maxItems } : {}) };
    case "object": {
      const optional = new Set(s.optional ?? []);
      return {
        type: "object",
        properties: Object.fromEntries(Object.entries(s.props).map(([k, v]) => [k, toJsonSchema(v)])),
        required: Object.keys(s.props).filter((k) => !optional.has(k)),
        additionalProperties: false,
      };
    }
  }
}
