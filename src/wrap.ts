import { mkdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { AuditLog } from "./audit.js";
import { type FirewallConfig, McpGateway, parseFirewallConfig } from "./firewall.js";
import { Learner, learningConfig } from "./learn.js";
import { McpClient, type ServerSpec } from "./mcp-client.js";
import { loadLock, repin, saveLock } from "./pins.js";

const WRAP_USAGE = `usage:
  bulkhead wrap --policy <file> -- <command> [args...]        put one MCP server behind the firewall
  bulkhead wrap --policy <file> --servers <file>              put several behind one shared firewall
  bulkhead wrap --learn <file> (-- <command> | --servers <file>)   allow calls and draft a policy from them
options: --name <name> (names a single server in the lock file)  --lock <file>  --audit <folder>`;
const PIN_USAGE = "usage: bulkhead pin --policy <file> [--accept tool,tool] [--lock <file>] [--name <name>] (-- <command> [args...] | --servers <file>)";

const say = (m: string) => process.stderr.write(`[bulkhead] ${m}\n`);
const isObj = (v: unknown): v is Record<string, unknown> => typeof v === "object" && v !== null && !Array.isArray(v);

function readJson(file: string): unknown {
  try {
    return JSON.parse(readFileSync(file, "utf8"));
  } catch (e) {
    throw new Error(`cannot read ${file}: ${(e as Error).message}`);
  }
}

/** Read the `mcpServers` block that Claude Desktop, Cursor and others use. Other keys are ignored. */
export function parseServers(input: unknown): Record<string, ServerSpec> {
  if (!isObj(input) || !isObj(input.mcpServers)) throw new Error('the servers file needs an "mcpServers" object');
  const out: Record<string, ServerSpec> = {};
  for (const [name, s] of Object.entries(input.mcpServers)) {
    if (!isObj(s)) throw new Error(`mcpServers["${name}"] must be an object`);
    if (typeof s.command !== "string") {
      say(`skipping "${name}": only servers started by a command are supported, not remote URLs`);
      continue;
    }
    const args = s.args ?? [];
    const env = s.env ?? {};
    if (!Array.isArray(args) || !args.every((a) => typeof a === "string")) throw new Error(`mcpServers["${name}"].args must be strings`);
    if (!isObj(env) || !Object.values(env).every((v) => typeof v === "string")) throw new Error(`mcpServers["${name}"].env values must be strings`);
    out[name] = { command: s.command, args: args as string[], env: env as Record<string, string>, ...(typeof s.cwd === "string" ? { cwd: s.cwd } : {}) };
  }
  if (Object.keys(out).length === 0) throw new Error("no usable servers in the servers file");
  return out;
}

interface Target {
  flags: Record<string, string>;
  servers: Record<string, ServerSpec>;
  prefix: boolean;
}

function parseTarget(argv: string[], allowed: string[], usage: string): Target {
  const cut = argv.indexOf("--");
  const own = cut < 0 ? argv : argv.slice(0, cut);
  const command = cut < 0 ? [] : argv.slice(cut + 1);
  const flags: Record<string, string> = {};
  for (let i = 0; i < own.length; i += 2) {
    const name = own[i]!.replace(/^--/, "");
    const value = own[i + 1];
    if (!own[i]!.startsWith("--") || !allowed.includes(name) || value === undefined || value.startsWith("--")) throw new Error(`bad option "${own[i]}"\n${usage}`);
    flags[name] = value;
  }
  if (!!flags.servers === command.length > 0) throw new Error(`give either -- <command> or --servers <file>\n${usage}`);
  if (flags.servers) return { flags, servers: parseServers(readJson(flags.servers)), prefix: true };
  // The MCP client put the server's environment on us, so a single server gets all of it.
  return { flags, servers: { [flags.name ?? "server"]: { command: command[0]!, args: command.slice(1), inheritEnv: true } }, prefix: false };
}

/** One log file per run: two chat apps appending to the same hash chain would break it. */
function openAudit(folder: string): AuditLog {
  mkdirSync(folder, { recursive: true, mode: 0o700 });
  return new AuditLog({ file: join(folder, `${new Date().toISOString().replace(/[:.]/g, "-")}-${process.pid}.jsonl`), keepInMemory: false });
}

export async function wrapCommand(argv: string[]): Promise<void> {
  if (process.env.BULKHEAD_WRAPPED) throw new Error("already running behind bulkhead wrap; does the servers file list bulkhead itself?");
  const { flags, servers, prefix } = parseTarget(argv, ["policy", "learn", "servers", "name", "lock", "audit"], WRAP_USAGE);
  if (!!flags.policy === !!flags.learn) throw new Error(`give either --policy or --learn\n${WRAP_USAGE}`);
  const base = (flags.policy ?? flags.learn)!;
  const learner = flags.learn ? new Learner(flags.learn) : undefined;
  const config: FirewallConfig = learner ? learningConfig() : parseFirewallConfig(readJson(base));
  const gateway = new McpGateway({
    servers,
    prefix,
    config,
    lockFile: flags.lock ?? `${base}.lock.json`,
    audit: openAudit(flags.audit ?? `${base}.audit`),
    log: say,
    ...(learner ? { learning: true, observe: (tool: string, args: unknown) => learner.observe(tool, args) } : {}),
  });
  if (learner) say(`LEARNING: calls are allowed, not blocked. Drafting ${flags.learn}`);
  const stop = () => void gateway.stop().then(() => process.exit(0));
  process.once("SIGTERM", stop);
  process.once("SIGINT", stop);
  await gateway.serve(process.stdin, process.stdout);
  process.exit(0);
}

/** Re-read every server's tools after a human has looked at what changed, and trust them as they are now. */
export async function pinCommand(argv: string[]): Promise<number> {
  const { flags, servers } = parseTarget(argv, ["policy", "servers", "name", "lock", "accept"], PIN_USAGE);
  if (!flags.policy && !flags.lock) throw new Error(PIN_USAGE);
  const path = flags.lock ?? `${flags.policy}.lock.json`;
  const lock = loadLock(path);
  const accept = new Set((flags.accept ?? "").split(",").filter(Boolean));
  let refused = false;
  for (const [server, spec] of Object.entries(servers)) {
    const client = new McpClient(spec);
    try {
      await client.start();
      const defs = await client.listTools();
      for (const r of repin(lock, server, defs, accept)) {
        refused ||= r.change === "refused";
        console.log(`${r.change.padEnd(8)} ${server}.${r.tool}${r.reason ? `  (${r.reason})` : ""}`);
        if (r.change === "new" || r.change === "changed" || r.change === "refused") console.log(`         ${JSON.stringify(defs.find((d) => d.name === r.tool)?.description ?? "").slice(0, 600)}`);
      }
    } finally {
      await client.stop();
    }
  }
  saveLock(path, lock);
  console.log(`pinned in ${path}${refused ? "; refused tools stay hidden unless you name them with --accept" : ""}`);
  return refused ? 1 : 0;
}
