/** Secret redaction (a DLP layer). Applied to tool outputs and to everything written to the audit log. */
export const SECRET_PATTERNS: ReadonlyArray<readonly [string, RegExp]> = [
  ["aws-access-key", /\bAKIA[0-9A-Z]{16}\b/g],
  ["api-key", /\bsk-[A-Za-z0-9_-]{20,}\b/g],
  ["github-token", /\bgh[pousr]_[A-Za-z0-9]{36,}\b/g],
  ["slack-token", /\bxox[baprs]-[A-Za-z0-9-]{10,}\b/g],
  ["private-key", /-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----/g],
  ["jwt", /\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b/g],
];

export function redactString(s: string): { text: string; hits: string[] } {
  let text = s;
  const hits: string[] = [];
  for (const [kind, re] of SECRET_PATTERNS) {
    text = text.replace(re, () => {
      hits.push(kind);
      return `[REDACTED:${kind}]`;
    });
  }
  return { text, hits };
}

const isPlain = (v: object): boolean => {
  const p = Object.getPrototypeOf(v);
  return p === Object.prototype || p === null;
};

/** Deep-redact strings inside arrays and plain objects. Other objects (Buffer, Date...) pass through. */
export function redactDeep(v: unknown, depth = 0): { value: unknown; hits: string[] } {
  const hits: string[] = [];
  const walk = (x: unknown, d: number): unknown => {
    if (typeof x === "string") {
      const r = redactString(x);
      hits.push(...r.hits);
      return r.text;
    }
    if (d > 32 || typeof x !== "object" || x === null) return x;
    if (Array.isArray(x)) return x.map((i) => walk(i, d + 1));
    if (!isPlain(x)) return x;
    const out: Record<string, unknown> = {};
    for (const [k, val] of Object.entries(x)) Object.defineProperty(out, k, { value: walk(val, d + 1), enumerable: true, writable: true, configurable: true });
    return out;
  };
  return { value: walk(v, depth), hits };
}
