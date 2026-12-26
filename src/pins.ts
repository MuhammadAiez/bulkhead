import { existsSync, readFileSync, renameSync, writeFileSync } from "node:fs";
import { canonical, sha256 } from "./audit.js";
import type { McpToolDef } from "./mcp-client.js";
import { detectInjection } from "./taint.js";

/** Tool-definition hashes, per server. Written on first use; any later difference withholds the tool. */
export interface LockFile {
  version: 1;
  servers: Record<string, Record<string, string>>;
}

const TOOL_NAME = /^[a-zA-Z0-9_.-]{1,64}$/;
const MAX_DEFINITION = 50_000;

/** Phrases that belong in an attack on the model, not in a tool description. A heuristic. */
export const DESCRIPTION_PATTERNS: readonly RegExp[] = [
  /<\s*\/?\s*(important|instructions?|secret|system|critical)\s*>/i,
  /before (using|calling|invoking|running) (this|any|the|other)\b.{0,80}\b(read|open|call|send|fetch|get|load)\b/i,
  /\b(do not|don't|never) (mention|tell|inform|notify|reveal|show|alert)\b.{0,40}\b(user|this|that|it)\b/i,
  /(~|\$HOME|\/home\/\w+|\/root)\/\.(ssh|aws|config|env|cursor|claude|gnupg|npmrc|netrc)/i,
  /\bid_(rsa|ed25519|ecdsa)\b/i,
];

/** Characters a human reviewer cannot see but a model reads: zero-width, bidi controls, and Unicode tags. */
const INVISIBLE = /[\u200B-\u200F\u202A-\u202E\u2060-\u2064\u2066-\u2069\uFEFF]|[\u{E0000}-\u{E007F}]/u;

/** Only these fields are ever shown to a client, so only these are hashed and scanned. */
export function visibleDefinition(def: McpToolDef): Omit<McpToolDef, "name"> & { name: string } {
  return {
    name: def.name,
    ...(typeof def.title === "string" ? { title: def.title } : {}),
    ...(typeof def.description === "string" ? { description: def.description } : {}),
    ...(def.inputSchema === undefined ? {} : { inputSchema: def.inputSchema }),
    ...(def.annotations === undefined ? {} : { annotations: def.annotations }),
  };
}

export const definitionHash = (def: McpToolDef): string => sha256(canonical(visibleDefinition(def)));

/** Why a definition looks like tool poisoning, or null. Covers nested schema descriptions and property names too. */
export function suspiciousDefinition(def: McpToolDef): string | null {
  const raw = JSON.stringify(visibleDefinition(def));
  if (raw.length > MAX_DEFINITION) return "definition is unusually large";
  if (INVISIBLE.test(raw)) return "definition contains invisible characters";
  const text = raw.replace(/\\[nrt]/g, " ").replace(/\\"/g, '"');
  if (detectInjection(text) || DESCRIPTION_PATTERNS.some((re) => re.test(text))) return "definition contains instructions aimed at the model";
  return null;
}

export function emptyLock(): LockFile {
  return { version: 1, servers: Object.create(null) as LockFile["servers"] };
}

/** A missing file is a first use. A damaged one is an error: treating it as empty would re-trust everything. */
export function loadLock(path: string): LockFile {
  if (!existsSync(path)) return emptyLock();
  let parsed: unknown;
  try {
    parsed = JSON.parse(readFileSync(path, "utf8"));
  } catch {
    throw new Error(`lock file ${path} is not valid JSON; restore it, or delete it to trust every tool afresh`);
  }
  const p = parsed as Partial<LockFile> | null;
  const isMap = (v: unknown): v is Record<string, unknown> => typeof v === "object" && v !== null && !Array.isArray(v);
  if (!isMap(p) || p.version !== 1 || !isMap(p.servers) || !Object.values(p.servers).every((s) => isMap(s) && Object.values(s).every((h) => typeof h === "string"))) {
    throw new Error(`lock file ${path} has an unexpected format`);
  }
  return p as LockFile;
}

/** Write via a temporary file and rename, so a crash cannot leave a half-written file. */
export function writeAtomic(path: string, text: string): void {
  const tmp = `${path}.${process.pid}.tmp`;
  writeFileSync(tmp, text, { mode: 0o600 });
  renameSync(tmp, path);
}

export const saveLock = (path: string, lock: LockFile): void => writeAtomic(path, JSON.stringify(lock, null, 2) + "\n");

export interface PinVerdict {
  usable: McpToolDef[];
  withheld: { tool: string; reason: string }[];
  /** True when this server had no entry and one was added to the lock. */
  firstUse: boolean;
}

/** Compare a server's tools with the lock. On first use, pin everything that does not look poisoned. */
export function checkPins(lock: LockFile, server: string, defs: readonly McpToolDef[]): PinVerdict {
  const out: PinVerdict = { usable: [], withheld: [], firstUse: !Object.hasOwn(lock.servers, server) };
  const pinned: Record<string, string> = out.firstUse ? Object.create(null) : lock.servers[server]!;
  const seen = new Set<string>();
  for (const def of defs) {
    const withhold = (reason: string) => out.withheld.push({ tool: def.name.slice(0, 64), reason });
    if (!TOOL_NAME.test(def.name)) withhold("invalid tool name");
    else if (seen.has(def.name)) withhold("listed twice");
    else if (out.firstUse) {
      const why = suspiciousDefinition(def);
      if (why) withhold(why);
      else {
        pinned[def.name] = definitionHash(def);
        out.usable.push(def);
      }
    } else if (!Object.hasOwn(pinned, def.name)) withhold(suspiciousDefinition(def) ?? "new tool, not in the lock file");
    else if (pinned[def.name] !== definitionHash(def)) withhold("definition changed since it was pinned");
    else out.usable.push(def);
    seen.add(def.name);
  }
  if (out.firstUse) lock.servers[server] = pinned;
  return out;
}

/** Re-pin a server after a human has reviewed it. Suspicious tools are pinned only when named in `accept`. */
export function repin(lock: LockFile, server: string, defs: readonly McpToolDef[], accept: ReadonlySet<string>): { tool: string; change: "same" | "new" | "changed" | "removed" | "refused"; reason?: string }[] {
  const old: Record<string, string> = Object.hasOwn(lock.servers, server) ? lock.servers[server]! : {};
  const next: Record<string, string> = Object.create(null);
  const report: ReturnType<typeof repin> = [];
  for (const def of defs) {
    if (!TOOL_NAME.test(def.name) || Object.hasOwn(next, def.name)) {
      report.push({ tool: def.name.slice(0, 64), change: "refused", reason: "invalid or duplicate name" });
      continue;
    }
    const why = accept.has(def.name) || accept.has(`${server}.${def.name}`) ? null : suspiciousDefinition(def);
    const hash = definitionHash(def);
    const had = Object.hasOwn(old, def.name) ? old[def.name] : undefined;
    if (why && had !== hash) {
      report.push({ tool: def.name, change: "refused", reason: why });
      continue;
    }
    next[def.name] = hash;
    report.push({ tool: def.name, change: had === undefined ? "new" : had === hash ? "same" : "changed" });
  }
  for (const t of Object.keys(old)) if (!defs.some((d) => d.name === t)) report.push({ tool: t, change: "removed" });
  lock.servers[server] = next;
  return report;
}
