import { createInterface } from "node:readline";

export interface ApprovalRequest {
  id: string;
  tool: string;
  args: unknown;
  reason: string;
  taintLabels: readonly string[];
}

export type ApprovalHandler = (req: ApprovalRequest) => Promise<boolean>;

/** Default: nobody is asking, so nothing is approved. */
export const denyAll: ApprovalHandler = async () => false;

/** For tests only. Never ship this to production. */
export const unsafeApproveAll: ApprovalHandler = async () => true;

/** Wrap any handler so that timeouts and thrown errors resolve to DENY (fail closed). */
export function failClosed(handler: ApprovalHandler, timeoutMs = 60_000): ApprovalHandler {
  return async (req) => {
    let timer: NodeJS.Timeout | undefined;
    try {
      const timeout = new Promise<boolean>((res) => {
        timer = setTimeout(() => res(false), timeoutMs);
      });
      const answer = await Promise.race([handler(req).catch(() => false), timeout]);
      return answer === true; // only a literal `true` approves
    } catch {
      return false;
    } finally {
      if (timer) clearTimeout(timer);
    }
  };
}

/** Interactive terminal prompt. Not usable when stdin is the MCP transport. */
export function cliApproval(): ApprovalHandler {
  return (req) =>
    new Promise<boolean>((resolve) => {
      const rl = createInterface({ input: process.stdin, output: process.stderr });
      const shown = JSON.stringify(req.args, null, 2).slice(0, 800);
      rl.question(`\n[bulkhead] approve ${req.tool}?\n  reason: ${req.reason}\n  args: ${shown}\n  (y/N) `, (a) => {
        rl.close();
        resolve(a.trim().toLowerCase() === "y");
      });
    });
}

/** POST the request to a webhook; it must answer {"approved": true}. Anything else denies. */
export function webhookApproval(url: string, headers: Record<string, string> = {}): ApprovalHandler {
  return async (req) => {
    const res = await fetch(url, {
      method: "POST",
      headers: { "content-type": "application/json", ...headers },
      body: JSON.stringify(req),
    });
    if (!res.ok) return false;
    const body = (await res.json()) as { approved?: unknown };
    return body.approved === true;
  };
}
