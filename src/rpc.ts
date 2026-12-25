import type { Readable, Writable } from "node:stream";

/** A longer line than this closes the connection: a peer must not be able to exhaust memory. */
const MAX_LINE = 32 * 1024 * 1024;

export class RpcError extends Error {
  constructor(
    readonly code: number,
    message: string,
  ) {
    super(message);
  }
}

export interface RpcHandlers {
  onRequest: (method: string, params: unknown) => unknown | Promise<unknown>;
  onNotification?: (method: string, params: unknown) => void;
  onClose?: () => void;
  /** Answer unparseable lines with a JSON-RPC error. Off for upstream servers, some of which print logs to stdout. */
  replyToGarbage?: boolean;
}

const isObj = (v: unknown): v is Record<string, unknown> => typeof v === "object" && v !== null && !Array.isArray(v);

/** One end of a newline-delimited JSON-RPC 2.0 connection. Can both send and answer requests. */
export class RpcPeer {
  private nextId = 1;
  private buffer = "";
  private closed = false;
  private readonly pending = new Map<number, { resolve: (v: unknown) => void; reject: (e: Error) => void }>();
  private readonly inflight = new Set<Promise<void>>();

  constructor(
    input: Readable,
    private readonly output: Writable,
    private readonly handlers: RpcHandlers,
  ) {
    input.setEncoding("utf8");
    input.on("data", (chunk: string) => this.feed(chunk));
    input.on("end", () => this.close());
    input.on("close", () => this.close());
    input.on("error", () => this.close());
    output.on("error", () => this.close()); // e.g. EPIPE after the other side exits
  }

  private feed(chunk: string): void {
    if (this.closed) return;
    this.buffer += chunk;
    let nl: number;
    let start = 0;
    while ((nl = this.buffer.indexOf("\n", start)) >= 0) {
      const line = this.buffer.slice(start, nl).trim();
      start = nl + 1;
      if (line) this.receive(line);
    }
    this.buffer = this.buffer.slice(start);
    if (this.buffer.length > MAX_LINE) this.close();
  }

  private receive(line: string): void {
    let msg: unknown;
    try {
      msg = JSON.parse(line);
    } catch {
      if (this.handlers.replyToGarbage) this.write({ jsonrpc: "2.0", id: null, error: { code: -32700, message: "parse error" } });
      return;
    }
    if (!isObj(msg)) {
      if (this.handlers.replyToGarbage) this.write({ jsonrpc: "2.0", id: null, error: { code: -32600, message: "invalid request" } });
      return;
    }
    if (typeof msg.method !== "string") return this.settle(msg);
    const { id, method, params } = msg;
    if (id === undefined || id === null) return this.handlers.onNotification?.(method, params);
    const work = (async () => {
      try {
        this.write({ jsonrpc: "2.0", id, result: (await this.handlers.onRequest(method, params)) ?? {} });
      } catch (e) {
        const known = e instanceof RpcError;
        this.write({ jsonrpc: "2.0", id, error: { code: known ? e.code : -32603, message: known ? e.message : "internal error" } });
      }
    })();
    this.inflight.add(work);
    void work.finally(() => this.inflight.delete(work));
  }

  private settle(msg: Record<string, unknown>): void {
    const p = typeof msg.id === "number" ? this.pending.get(msg.id) : undefined;
    if (!p) return;
    this.pending.delete(msg.id as number);
    if (isObj(msg.error)) p.reject(new RpcError(Number(msg.error.code) || -32603, String(msg.error.message ?? "error").slice(0, 500)));
    else p.resolve(msg.result);
  }

  private write(msg: unknown): void {
    if (!this.output.writableEnded && !this.output.destroyed) this.output.write(JSON.stringify(msg) + "\n");
  }

  notify(method: string, params?: unknown): void {
    this.write({ jsonrpc: "2.0", method, ...(params === undefined ? {} : { params }) });
  }

  /** Send a request. Rejects on timeout, abort, or a closed connection, and tells the peer it was cancelled. */
  request(method: string, params: unknown, opts: { timeoutMs?: number; signal?: AbortSignal } = {}): Promise<unknown> {
    if (this.closed) return Promise.reject(new Error("connection closed"));
    const id = this.nextId++;
    return new Promise((resolve, reject) => {
      let timer: NodeJS.Timeout | undefined;
      const cleanup = () => {
        if (timer) clearTimeout(timer);
        opts.signal?.removeEventListener("abort", onAbort);
        this.pending.delete(id);
      };
      const cancel = (why: string) => {
        cleanup();
        this.notify("notifications/cancelled", { requestId: id, reason: why });
        reject(new Error(why));
      };
      const onAbort = () => cancel("aborted");
      this.pending.set(id, {
        resolve: (v) => (cleanup(), resolve(v)),
        reject: (e) => (cleanup(), reject(e)),
      });
      if (opts.signal?.aborted) return onAbort();
      opts.signal?.addEventListener("abort", onAbort, { once: true });
      if (opts.timeoutMs !== undefined) timer = setTimeout(() => cancel(`${method} timed out`), opts.timeoutMs);
      this.write({ jsonrpc: "2.0", id, method, params });
    });
  }

  /** Wait for requests being answered right now, up to `ms`. */
  async drain(ms: number): Promise<void> {
    let timer: NodeJS.Timeout | undefined;
    await Promise.race([Promise.allSettled([...this.inflight]), new Promise((r) => (timer = setTimeout(r, ms)))]);
    if (timer) clearTimeout(timer);
  }

  close(): void {
    if (this.closed) return;
    this.closed = true;
    for (const p of [...this.pending.values()]) p.reject(new Error("connection closed"));
    this.pending.clear();
    this.handlers.onClose?.();
  }
}
