import { existsSync, readFileSync } from "node:fs";
import { homedir } from "node:os";
import { dirname, isAbsolute, parse, relative, resolve, sep } from "node:path";
import type { FirewallConfig, ToolTraits } from "./firewall.js";
import { writeAtomic } from "./pins.js";
import type { ArgCondition, Rule } from "./policy.js";

/** What learn mode remembers about a tool. No argument values are stored, only folders and web hosts. */
export interface Observation {
  calls: number;
  /** Per argument: how many calls had an absolute path or an https URL there, and where they pointed. */
  args: Record<string, { paths: number; root: string; urls: number; hosts: string[] }>;
}

const WORDS = {
  egress: /(send|post|upload|publish|e?mail|message|fetch|http|request|webhook|push|share|browse|navigate|search|download|notify|comment|url)/i,
  privileged: /(write|delete|remove|exec|run|shell|eval|create|update|edit|move|rename|insert|drop|pay|transfer|deploy|merge|send|post|upload|publish|push|kill|install|set)/i,
  readsPrivate: /(read|get|list|file|dir|note|inbox|e?mail|message|db|database|query|sql|secret|memory|calendar|contact|history|log|document|search|issue|repo)/i,
};

/** Guess traits from a tool's name. A starting point for a human to correct, not a decision. */
export function guessTraits(tool: string): Required<ToolTraits> {
  return { untrusted: true, readsPrivate: WORDS.readsPrivate.test(tool), egress: WORDS.egress.test(tool), privileged: WORDS.privileged.test(tool) };
}

function commonFolder(a: string, b: string): string {
  let cur = a;
  while (b !== cur && !b.startsWith(cur.endsWith(sep) ? cur : cur + sep)) {
    const up = dirname(cur);
    if (up === cur) return cur;
    cur = up;
  }
  return cur;
}

/** A folder worth allowing: not the disk root, a top-level folder, or the home folder or anything above it. */
function specific(dir: string): boolean {
  const depth = relative(parse(dir).root, dir).split(sep).filter(Boolean).length;
  const home = resolve(homedir());
  return depth >= 2 && dir !== home && !home.startsWith(dir + sep);
}

export class Learner {
  private readonly sidecar: string;
  private readonly seen: Record<string, Observation> = Object.create(null);

  /** Observations are kept beside the draft, so learning can continue over several client restarts. */
  constructor(private readonly out: string) {
    this.sidecar = `${out}.observed.json`;
    if (existsSync(this.sidecar)) Object.assign(this.seen, JSON.parse(readFileSync(this.sidecar, "utf8")));
    else if (existsSync(out)) throw new Error(`${out} exists and was not made by --learn; choose another file`);
  }

  observe(tool: string, args: unknown): void {
    const o = (this.seen[tool] ??= { calls: 0, args: {} });
    o.calls++;
    for (const [key, v] of Object.entries(typeof args === "object" && args !== null ? args : {})) {
      if (typeof v !== "string" || key.includes(".") || key === "__proto__") continue;
      const a = (Object.hasOwn(o.args, key) ? o.args[key] : undefined) ?? (o.args[key] = { paths: 0, root: "", urls: 0, hosts: [] });
      if (isAbsolute(v)) {
        const path = resolve(v);
        const folder = /dir|folder|root/i.test(key) || /dir|folder/i.test(tool) ? path : dirname(path);
        a.root = a.paths === 0 ? folder : commonFolder(a.root, folder);
        a.paths++;
      } else if (/^https:\/\//i.test(v) && URL.canParse(v)) {
        const host = new URL(v).host;
        if (!a.hosts.includes(host)) a.hosts.push(host);
        a.urls++;
      }
    }
    writeAtomic(this.sidecar, JSON.stringify(this.seen, null, 2) + "\n");
    writeAtomic(this.out, JSON.stringify(this.draft(), null, 2) + "\n");
  }

  /** Tools that were used get a rule as narrow as what was seen. Everything else stays denied. */
  draft(): FirewallConfig {
    const rules: Rule[] = [];
    const tools: Record<string, ToolTraits> = {};
    for (const [tool, o] of Object.entries(this.seen)) {
      const traits = guessTraits(tool);
      tools[tool] = traits;
      const when: ArgCondition[] = [];
      let broad = false;
      for (const [path, a] of Object.entries(o.args)) {
        // A condition fails when its argument is missing, so only write one that held on every call.
        if (a.paths === o.calls) {
          if (specific(a.root)) when.push({ path, within: a.root });
          else broad = true;
        } else if (a.urls === o.calls && a.hosts.length <= 10) {
          when.push({ path, matches: `^https://(${a.hosts.map((h) => h.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")).join("|")})(/|$)` });
        } else if (a.paths || a.urls) broad = true;
      }
      const effect = traits.privileged || traits.egress || broad ? "ask" : "allow";
      rules.push({ id: `learned-${tool}`, tool, effect, reason: `seen ${o.calls} time${o.calls === 1 ? "" : "s"} while learning`, ...(when.length ? { when } : {}) });
    }
    return { policy: { default: "deny", trifecta: "ask", rules }, tools };
  }
}

/** While learning, calls are allowed. Tool pinning, output labelling, redaction and the audit log stay on. */
export const learningConfig = (): FirewallConfig => ({ policy: { default: "allow", trifecta: "off", rules: [] }, tools: {} });
