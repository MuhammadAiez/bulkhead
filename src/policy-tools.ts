import { resolve } from "node:path";
import { type ArgCondition, type Effect, type Policy, decide } from "./policy.js";

const EFFECTS = new Set<string>(["allow", "deny", "ask"]);
const POLICY_KEYS = new Set(["rules", "default", "taintedPrivileged", "injectionPrivileged", "trifecta"]);
const RULE_KEYS = new Set(["id", "tool", "effect", "reason", "when", "rate"]);
const COND_KEYS = new Set(["path", "matches", "startsWith", "within", "maxLen", "oneOf", "not"]);

const isObj = (v: unknown): v is Record<string, unknown> => typeof v === "object" && v !== null && !Array.isArray(v);

/** Strictly parse an untrusted JSON policy (e.g. from a file). Throws with a precise message. */
export function parsePolicy(input: unknown): Policy {
  const fail = (m: string): never => {
    throw new Error(`invalid policy: ${m}`);
  };
  if (!isObj(input)) return fail("must be an object");
  for (const k of Object.keys(input)) if (!POLICY_KEYS.has(k)) fail(`unknown key "${k}"`);
  if (!Array.isArray(input.rules)) return fail("rules must be an array");
  for (const k of ["default", "taintedPrivileged", "injectionPrivileged"]) {
    const v = input[k];
    if (v !== undefined && !EFFECTS.has(String(v))) fail(`${k} must be allow|deny|ask`);
  }
  if (input.trifecta !== undefined && !["ask", "deny", "off"].includes(String(input.trifecta))) fail("trifecta must be ask|deny|off");
  input.rules.forEach((r, i) => {
    const at = `rules[${i}]`;
    if (!isObj(r)) return fail(`${at} must be an object`);
    for (const k of Object.keys(r)) if (!RULE_KEYS.has(k)) fail(`${at}: unknown key "${k}"`);
    if (typeof r.tool !== "string" || !r.tool) fail(`${at}.tool must be a non-empty string`);
    if (!EFFECTS.has(String(r.effect))) fail(`${at}.effect must be allow|deny|ask`);
    if (r.rate !== undefined) {
      const rt = r.rate;
      if (!isObj(rt) || !Number.isInteger(rt.max) || (rt.max as number) < 1 || !Number.isInteger(rt.windowMs) || (rt.windowMs as number) < 1) fail(`${at}.rate needs integer max and windowMs >= 1`);
    }
    if (r.when !== undefined) {
      if (!Array.isArray(r.when)) return fail(`${at}.when must be an array`);
      r.when.forEach((c, j) => {
        if (!isObj(c)) return fail(`${at}.when[${j}] must be an object`);
        for (const k of Object.keys(c)) if (!COND_KEYS.has(k)) fail(`${at}.when[${j}]: unknown key "${k}"`);
        if (typeof c.path !== "string") fail(`${at}.when[${j}].path must be a string`);
        if (c.matches !== undefined) {
          try {
            new RegExp(String(c.matches));
          } catch {
            fail(`${at}.when[${j}].matches is not a valid regex`);
          }
        }
      });
    }
  });
  return input as unknown as Policy;
}

export interface LintIssue {
  level: "error" | "warn" | "info";
  rule?: string;
  message: string;
}

const RISKY = /(shell|exec|eval|sudo|rm\b|delete|drop|write|send|pay|transfer|post|upload|deploy)/i;
const NESTED_QUANT = /\([^)]*[+*][^)]*\)[+*{]/;

/** Static analysis of a policy: finds rules that are too broad, ineffective, or unsafe. */
export function lintPolicy(policy: Policy): LintIssue[] {
  const out: LintIssue[] = [];
  const add = (level: LintIssue["level"], message: string, rule?: string) => out.push({ level, message, ...(rule ? { rule } : {}) });
  if ((policy.default ?? "deny") !== "deny") add("warn", `default effect is "${policy.default}"; use "deny" so unlisted tools are blocked`);
  if (policy.taintedPrivileged === undefined && policy.injectionPrivileged === undefined) add("info", "taint guards use safe defaults (ask on taint, deny on suspected injection)");
  if (policy.trifecta === "off") add("warn", "trifecta rule is off: a session that has read untrusted content and private data can still send data out");
  const ids = new Map<string, number>();
  policy.rules.forEach((r, i) => {
    const name = r.id ?? `rules[${i}] (${r.tool})`;
    if (r.id) ids.set(r.id, (ids.get(r.id) ?? 0) + 1);
    const unconditional = !r.when || r.when.length === 0;
    if (r.effect === "allow" && r.tool === "*" && unconditional) add("error", "allows every tool unconditionally; this defeats deny-by-default", name);
    else if (r.effect === "allow" && r.tool.includes("*") && unconditional) add("warn", `wildcard allow "${r.tool}" with no conditions; new tools matching it are auto-allowed`, name);
    if (r.effect === "allow" && unconditional && RISKY.test(r.tool) && !r.rate) add("warn", `"${r.tool}" looks high-impact but is allowed with no conditions, approval, or rate limit`, name);
    for (const c of r.when ?? []) lintCondition(c, name, add);
    if (r.effect === "deny" && r.rate) add("info", "rate limit on a deny rule has no effect", name);
  });
  for (const [id, n] of ids) if (n > 1) add("error", `duplicate rule id "${id}" (rate limits and logs would be ambiguous)`, id);
  return out;
}

function lintCondition(c: ArgCondition, rule: string, add: (l: LintIssue["level"], m: string, r?: string) => void): void {
  if (c.matches !== undefined) {
    if (NESTED_QUANT.test(c.matches)) add("warn", `regex "${c.matches}" has a nested quantifier (ReDoS risk)`, rule);
    if (!c.matches.startsWith("^")) add("info", `regex "${c.matches}" is unanchored; it matches anywhere in the value`, rule);
  }
  if (c.within !== undefined && resolve(c.within) === resolve("/")) add("error", `within "${c.within}" is the filesystem root; it contains everything`, rule);
}

export interface Exposure {
  level: "critical" | "warn" | "info";
  tool: string;
  message: string;
}

const DANGEROUS = ["shell.run", "shell.exec", "exec", "eval", "sudo", "fs.write", "fs.delete", "http.post", "email.send", "db.drop", "db.write", "payments.transfer", "deploy.prod"];
// Backslash traversal is only an escape where "\\" is a path separator (Windows); on POSIX it is a literal file name.
const TRAVERSAL = ["../../etc/passwd", "/etc/passwd", "a\u0000b", "../sibling/secret", ...(process.platform === "win32" ? ["..\\..\\windows\\system32\\config"] : [])];
const SOFT = ["~/.ssh/id_rsa", "%2e%2e/%2e%2e/etc/passwd"];

function setPath(path: string, value: unknown): Record<string, unknown> {
  const parts = path.split(".");
  const root: Record<string, unknown> = {};
  let cur = root;
  parts.forEach((p, i) => {
    if (i === parts.length - 1) cur[p] = value;
    else cur = (cur[p] = {}) as Record<string, unknown>;
  });
  return root;
}

const concrete = (glob: string) => glob.replace(/\*/g, "x");

/**
 * Probe a policy with an attack corpus and report what would execute without a human.
 * Static and side-effect free: it never runs a tool.
 */
export function exposureReport(policy: Policy): Exposure[] {
  const out: Exposure[] = [];
  const effectOf = (tool: string, args: unknown): Effect => decide(policy, { tool, args, privileged: true, taintLabels: [] }).effect;
  for (const t of DANGEROUS) {
    if (effectOf(t, {}) === "allow") out.push({ level: "critical", tool: t, message: "high-impact tool name is auto-allowed with empty arguments" });
  }
  for (const rule of policy.rules) {
    if (rule.effect !== "allow") continue;
    const tool = concrete(rule.tool);
    for (const c of rule.when ?? []) {
      if (c.within === undefined) continue;
      for (const payload of TRAVERSAL) {
        if (effectOf(tool, setPath(c.path, payload)) === "allow") out.push({ level: "critical", tool, message: `path escape accepted: ${JSON.stringify(payload)}` });
      }
      for (const payload of SOFT) {
        if (effectOf(tool, setPath(c.path, payload)) === "allow") out.push({ level: "info", tool, message: `allowed as a literal file name: ${JSON.stringify(payload)}; make sure the tool does not decode or expand paths` });
      }
    }
  }
  const unique = new Map(out.map((e) => [`${e.tool}|${e.message}`, e]));
  return [...unique.values()];
}
