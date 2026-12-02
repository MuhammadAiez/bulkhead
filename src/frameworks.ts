import type { Bulkhead, CallResult } from "./kernel.js";
import { renderResult, toWireName } from "./adapters.js";
import { toJsonSchema } from "./schema.js";

/*
 * Framework adapters. Bulkhead has no runtime dependencies, so these are duck-typed against the
 * shapes the frameworks use. They are tested against those shapes, not against the installed packages:
 * check them against your framework version.
 */

const resolveWire = (kernel: Bulkhead, wire: string): string => kernel.listTools().find((t) => toWireName(t.name) === wire)?.name ?? wire;

export interface VercelAdapterOptions {
  /**
   * Wrap the JSON Schema for the SDK. Pass the SDK's own helper, e.g. `jsonSchema` from "ai",
   * so the SDK accepts it as an input schema. Default: the plain JSON Schema object.
   */
  wrapSchema?: (schema: Record<string, unknown>) => unknown;
  spotlight?: boolean;
  depth?: number;
}

/**
 * Tools for the Vercel AI SDK (`generateText({ tools })`). Each entry is a plain object of the
 * shape `tool({ description, inputSchema, execute })` returns. `execute` routes through the kernel
 * and returns text, so a denial reaches the model as a message instead of throwing.
 */
export function vercelTools(kernel: Bulkhead, opts: VercelAdapterOptions = {}) {
  const wrap = opts.wrapSchema ?? ((s: Record<string, unknown>) => s);
  const out: Record<string, { description: string; inputSchema: unknown; execute: (args: unknown) => Promise<string> }> = {};
  for (const t of kernel.listTools()) {
    out[toWireName(t.name)] = {
      description: t.description,
      inputSchema: wrap(toJsonSchema(t.schema)),
      execute: async (args: unknown) => {
        const res = await kernel.call(t.name, args ?? {}, { depth: opts.depth ?? 0 });
        return renderResult(res, opts.spotlight ?? true);
      },
    };
  }
  return out;
}

type ToolCall = { id?: unknown; name?: unknown; args?: unknown };

/** Tool calls from a LangChain AIMessage (`tool_calls`), or from OpenAI-style `additional_kwargs.tool_calls`. */
function toolCallsOf(msg: unknown): ToolCall[] {
  if (typeof msg !== "object" || msg === null) return [];
  const m = msg as { tool_calls?: unknown; additional_kwargs?: { tool_calls?: unknown } };
  if (Array.isArray(m.tool_calls)) return m.tool_calls as ToolCall[];
  const openai = m.additional_kwargs?.tool_calls;
  if (Array.isArray(openai)) {
    return openai.map((c: { id?: unknown; function?: { name?: unknown; arguments?: unknown } }) => {
      let args: unknown;
      try {
        args = JSON.parse(typeof c.function?.arguments === "string" && c.function.arguments ? c.function.arguments : "{}");
      } catch {
        args = Symbol.for("bulkhead.invalid-json");
      }
      return { id: c.id, name: c.function?.name, args };
    });
  }
  return [];
}

export interface LangGraphNodeOptions {
  spotlight?: boolean;
  depth?: number;
}

/**
 * A LangGraph node that executes the tool calls on the last message of `state.messages` through the
 * kernel, and returns tool messages to append. Use it as the tool node in a StateGraph:
 *
 *   graph.addNode("tools", langGraphToolNode(kernel));
 *
 * Calls without an id are skipped (they cannot be answered, so they are not executed). Messages
 * are returned as plain objects with `role: "tool"`, which LangGraph's message reducer accepts.
 */
export function langGraphToolNode(kernel: Bulkhead, opts: LangGraphNodeOptions = {}) {
  return async (state: { messages: unknown[] }): Promise<{ messages: unknown[] }> => {
    const last = state.messages.at(-1);
    const messages: unknown[] = [];
    for (const call of toolCallsOf(last)) {
      if (typeof call.id !== "string" || typeof call.name !== "string") continue;
      let res: CallResult;
      if (call.args === Symbol.for("bulkhead.invalid-json")) {
        res = { ok: false, callId: "", error: { code: "INVALID_ARGS", message: "arguments were not valid JSON" } };
      } else {
        res = await kernel.call(resolveWire(kernel, call.name), call.args ?? {}, { depth: opts.depth ?? 0 });
      }
      messages.push({
        role: "tool",
        tool_call_id: call.id,
        name: call.name,
        content: renderResult(res, opts.spotlight ?? true),
        status: res.ok ? "success" : "error",
      });
    }
    return { messages };
  };
}
