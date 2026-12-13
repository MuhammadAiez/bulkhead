import { resolve, sep } from "node:path";

export type Effect = "allow" | "deny" | "ask";

export interface ArgCondition {
  /** Dotted path into the arguments, e.g. "path" or "options.url". */
  path: string;
  matches?: string; // regex source, tested against strings up to 4096 chars
  startsWith?: string;
  /** Filesystem containment: resolved value must be inside this directory (blocks ../ traversal). */
  within?: string;
  maxLen?: number;
  oneOf?: readonly unknown[];
  /** Invert the whole condition. */
  not?: boolean;
}

export interface Rule {
  id?: string;
  /** Tool name or glob ("fs.*", "*"). */
  tool: string;
  effect: Effect;
  reason?: string;
  /** All conditions must hold for the rule to apply. */
  when?: ArgCondition[];
  /** Sliding-window rate limit applied whenever this rule matches. */
  rate?: { max: number; windowMs: number };
}

export interface RateSpec {
  key: string;
  max: number;
  windowMs: number;
}

export interface Policy {
  rules: Rule[];
  /** Effect when no rule matches. Defaults to "deny". */
  default?: Effect;
  /** What to do when a privileged tool is about to run with tainted arguments. Defaults to "ask". */
  taintedPrivileged?: "ask" | "deny";
  /** What to do when a privileged tool receives data flagged "suspected-injection". Defaults to "deny". */
  injectionPrivileged?: "ask" | "deny";
  /**
   * The lethal trifecta: once a session has read untrusted content (a `taintsOutput` tool) and private data
   * (a `readsPrivate` tool), any egress call is tightened to this effect. Defaults to "ask". "off" disables it.
   */
  trifecta?: "ask" | "deny" | "off";
}

export interface Decision {
  effect: Effect;
  ruleId: string;
  reason: string;
  /** Rate limits from every matching rule. The kernel enforces them. */
  rates: RateSpec[];
}

export interface DecideInput {
  tool: string;
  args: unknown;
  privileged: boolean;
  taintLabels: readonly string[];
}

const globCache = new Map<string, RegExp>();
function globToRegex(glob: string): RegExp {
  let re = globCache.get(glob);
  if (!re) {
    re = new RegExp("^" + glob.replace(/[.+?^${}()|[\]\\]/g, "\\$&").replace(/\*/g, ".*") + "$");
    globCache.set(glob, re);
  }
  return re;
}

function getPath(obj: unknown, path: string): unknown {
  let cur: unknown = obj;
  for (const part of path.split(".")) {
    if (typeof cur !== "object" || cur === null || !Object.prototype.hasOwnProperty.call(cur, part)) return undefined;
    cur = (cur as Record<string, unknown>)[part];
  }
  return cur;
}

/**
 * Paths that many tools expand before opening: a leading "~" (home folder, or another user's with "~name"),
 * and environment variables ($HOME, ${HOME}, %USERPROFILE%). `within` cannot know where those point,
 * so it treats them as outside every root rather than resolving them as literal folder names.
 */
const EXPANDS = [/^~/, /\$\{?[A-Za-z_][A-Za-z0-9_]*\}?/, /%[A-Za-z_][A-Za-z0-9_]*%/];
export const expandsElsewhere = (p: string): boolean => EXPANDS.some((re) => re.test(p));

function holds(c: ArgCondition, args: unknown): boolean {
  const v = getPath(args, c.path);
  let ok = true;
  if (c.matches !== undefined) ok = ok && typeof v === "string" && v.length <= 4096 && new RegExp(c.matches).test(v);
  if (c.startsWith !== undefined) ok = ok && typeof v === "string" && v.startsWith(c.startsWith);
  if (c.maxLen !== undefined) ok = ok && typeof v === "string" && v.length <= c.maxLen;
  if (c.oneOf !== undefined) ok = ok && c.oneOf.includes(v);
  if (c.within !== undefined) {
    if (typeof v !== "string" || v.includes("\0") || expandsElsewhere(v)) ok = false;
    else {
      const root = resolve(c.within);
      const target = resolve(root, v);
      ok = ok && (target === root || target.startsWith(root + sep));
    }
  }
  return c.not ? !ok : ok;
}

const RANK: Record<Effect, number> = { allow: 0, ask: 1, deny: 2 };

/**
 * Evaluate a call. Every matching rule is considered; the most restrictive wins (deny > ask > allow).
 * No match => policy.default (deny unless told otherwise). Taint can only make a decision stricter.
 */
export function decide(policy: Policy, input: DecideInput): Decision {
  let best: Omit<Decision, "rates"> | undefined;
  const rates: RateSpec[] = [];
  policy.rules.forEach((rule, i) => {
    if (!globToRegex(rule.tool).test(input.tool)) return;
    if (rule.when && !rule.when.every((c) => holds(c, input.args))) return;
    const key = rule.id ?? `rule#${i}`;
    if (rule.rate) rates.push({ key, max: rule.rate.max, windowMs: rule.rate.windowMs });
    const d = { effect: rule.effect, ruleId: key, reason: rule.reason ?? `matched ${rule.tool}` };
    if (!best || RANK[d.effect] > RANK[best.effect]) best = d;
  });
  let result: Omit<Decision, "rates"> = best ?? { effect: policy.default ?? "deny", ruleId: "default", reason: "no rule matched" };

  if (input.privileged && input.taintLabels.includes("suspected-injection") && result.effect !== "deny") {
    const e = policy.injectionPrivileged ?? "deny";
    if (RANK[e] > RANK[result.effect]) {
      result = { effect: e, ruleId: "injection-guard", reason: "privileged tool called with data that looks like a prompt injection" };
    }
  }
  if (input.privileged && input.taintLabels.length > 0 && result.effect === "allow") {
    result = {
      effect: policy.taintedPrivileged ?? "ask",
      ruleId: "taint-guard",
      reason: `privileged tool called with tainted data (${input.taintLabels.join(", ")})`,
    };
  }
  return { ...result, rates };
}

export function deepFreeze<T>(o: T): T {
  if (typeof o === "object" && o !== null && !Object.isFrozen(o)) {
    Object.freeze(o);
    for (const v of Object.values(o)) deepFreeze(v);
  }
  return o;
}
