import { createInterface } from "node:readline";
import type { Readable, Writable } from "node:stream";
import type { Bulkhead } from "./kernel.js";
import { toJsonSchema } from "./schema.js";
import { renderResult } from "./adapters.js";
import { VERSION } from "./version.js";

/**
 * Minimal MCP-compatible stdio server (newline-delimited JSON-RPC 2.0).
 * Supports initialize, tools/list, tools/call. Every tool call goes through the Bulkhead kernel.
 * stdin is the protocol channel, so interactive approvals are unavailable here: configure a
 * webhook approval handler, or leave the default (deny) so "ask" decisions fail closed.
 */
export function serveMcp(kernel: Bulkhead, io: { input?: Readable; output?: Writable } = {}): void {
  const input = io.input ?? process.stdin;
  const output = io.output ?? process.stdout;
  const send = (msg: unknown) => output.write(JSON.stringify(msg) + "\n");

  const rl = createInterface({ input });
  rl.on("line", async (line) => {
    if (!line.trim()) return;
    let req: { id?: string | number; method?: string; params?: any };
    try {
      req = JSON.parse(line);
    } catch {
      return send({ jsonrpc: "2.0", id: null, error: { code: -32700, message: "parse error" } });
    }
    const { id, method, params } = req;
    if (id === undefined) return; // notifications need no reply

    switch (method) {
      case "initialize":
        return send({
          jsonrpc: "2.0",
          id,
          result: { protocolVersion: "2024-11-05", capabilities: { tools: {} }, serverInfo: { name: "bulkhead", version: VERSION } },
        });
      case "tools/list":
        return send({
          jsonrpc: "2.0",
          id,
          result: { tools: kernel.listTools().map((t) => ({ name: t.name, description: t.description, inputSchema: toJsonSchema(t.schema) })) },
        });
      case "tools/call": {
        const res = await kernel.call(String(params?.name ?? ""), params?.arguments ?? {});
        const text = renderResult(res);
        return send({ jsonrpc: "2.0", id, result: { content: [{ type: "text", text }], isError: !res.ok } });
      }
      default:
        return send({ jsonrpc: "2.0", id, error: { code: -32601, message: `method not found: ${method}` } });
    }
  });
}
