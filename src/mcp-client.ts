import { type ChildProcess, spawn } from "node:child_process";
import { RpcError, RpcPeer } from "./rpc.js";
import { VERSION } from "./version.js";

export interface ServerSpec {
  command: string;
  args?: string[];
  env?: Record<string, string>;
  cwd?: string;
  /** Pass this process's whole environment on. Off by default: a server gets basics plus its own `env`. */
  inheritEnv?: boolean;
}

export interface McpToolDef {
  name: string;
  title?: string;
  description?: string;
  inputSchema?: unknown;
  annotations?: unknown;
}

export interface McpCallResult {
  content: unknown[];
  structuredContent?: unknown;
  isError?: boolean;
}

export const PROTOCOL_VERSIONS = ["2025-06-18", "2025-03-26", "2024-11-05"] as const;

const SAFE_ENV = ["PATH", "HOME", "USER", "LOGNAME", "SHELL", "TERM", "LANG", "TMPDIR", "APPDATA", "LOCALAPPDATA", "USERPROFILE", "SYSTEMROOT", "SYSTEMDRIVE", "TEMP", "TMP", "PATHEXT", "COMSPEC"];
const MAX_TOOLS = 1000;

const isObj = (v: unknown): v is Record<string, unknown> => typeof v === "object" && v !== null && !Array.isArray(v);

export interface McpClientOptions {
  onToolsChanged?: () => void;
  onExit?: () => void;
  /** Answer requests the server sends us (elicitation, for example). Without it, everything but ping is refused. */
  onRequest?: (method: string, params: unknown) => unknown | Promise<unknown>;
  capabilities?: Record<string, unknown>;
  stderr?: "inherit" | "ignore";
}

/** A minimal MCP client over stdio: initialize, tools/list, tools/call. */
export class McpClient {
  private child?: ChildProcess;
  private peer?: RpcPeer;

  constructor(
    private readonly spec: ServerSpec,
    private readonly opts: McpClientOptions = {},
  ) {}

  async start(timeoutMs = 60_000): Promise<void> {
    const base: Record<string, string | undefined> = this.spec.inheritEnv ? { ...process.env } : Object.fromEntries(SAFE_ENV.map((k) => [k, process.env[k]]));
    // The marker lets a nested `bulkhead wrap` refuse to start instead of spawning itself forever.
    const env = { ...base, BULKHEAD_WRAPPED: "1", ...this.spec.env };
    const args = this.spec.args ?? [];
    // On Windows, npx and friends are .cmd files, which only cmd.exe can start.
    const [cmd, argv] = process.platform === "win32" ? ["cmd.exe", ["/d", "/s", "/c", this.spec.command, ...args]] : [this.spec.command, args];
    const child = spawn(cmd, argv, { env, stdio: ["pipe", "pipe", this.opts.stderr ?? "inherit"], windowsHide: true, ...(this.spec.cwd ? { cwd: this.spec.cwd } : {}) });
    this.child = child;
    const failed = new Promise<never>((_, reject) => child.once("error", (e) => reject(new Error(`cannot start "${this.spec.command}": ${e.message}`))));
    failed.catch(() => {});
    this.peer = new RpcPeer(child.stdout!, child.stdin!, {
      onRequest: (method, params) => {
        if (method === "ping") return {};
        if (this.opts.onRequest) return this.opts.onRequest(method, params);
        throw new RpcError(-32601, `not supported: ${method}`);
      },
      onNotification: (method) => {
        if (method === "notifications/tools/list_changed") this.opts.onToolsChanged?.();
      },
      onClose: () => this.opts.onExit?.(),
    });
    const init = this.peer.request("initialize", { protocolVersion: PROTOCOL_VERSIONS[0], capabilities: this.opts.capabilities ?? {}, clientInfo: { name: "bulkhead", version: VERSION } }, { timeoutMs });
    init.catch(() => {});
    const res = await Promise.race([init, failed]);
    const version = isObj(res) ? res.protocolVersion : undefined;
    if (!PROTOCOL_VERSIONS.includes(version as (typeof PROTOCOL_VERSIONS)[number])) throw new Error(`unsupported MCP protocol version: ${String(version).slice(0, 40)}`);
    this.peer.notify("notifications/initialized");
  }

  async listTools(timeoutMs = 30_000): Promise<McpToolDef[]> {
    const tools: McpToolDef[] = [];
    let cursor: unknown;
    for (let page = 0; page < 100; page++) {
      const res = await this.peer!.request("tools/list", cursor === undefined ? {} : { cursor }, { timeoutMs });
      if (!isObj(res) || !Array.isArray(res.tools)) throw new Error("malformed tools/list result");
      for (const t of res.tools) if (isObj(t) && typeof t.name === "string") tools.push(t as unknown as McpToolDef);
      if (tools.length > MAX_TOOLS) throw new Error(`server lists more than ${MAX_TOOLS} tools`);
      if (typeof res.nextCursor !== "string" || !res.nextCursor) return tools;
      cursor = res.nextCursor;
    }
    throw new Error("tools/list never ends");
  }

  async callTool(name: string, args: unknown, opts: { signal?: AbortSignal; timeoutMs?: number } = {}): Promise<McpCallResult> {
    const res = await this.peer!.request("tools/call", { name, arguments: args }, opts);
    if (!isObj(res)) throw new Error("malformed tools/call result");
    return {
      content: Array.isArray(res.content) ? res.content : [],
      ...(res.structuredContent === undefined ? {} : { structuredContent: res.structuredContent }),
      ...(res.isError === true ? { isError: true } : {}),
    };
  }

  /** Close stdin so the server can exit by itself, then make sure it did. */
  async stop(): Promise<void> {
    const child = this.child;
    this.peer?.close();
    if (!child || child.pid === undefined || child.exitCode !== null || child.signalCode !== null) return;
    await new Promise<void>((resolve) => {
      const kill = setTimeout(() => child.kill("SIGKILL"), 1000);
      child.once("exit", () => {
        clearTimeout(kill);
        resolve();
      });
      child.stdin?.end();
      child.kill("SIGTERM");
    });
  }
}
