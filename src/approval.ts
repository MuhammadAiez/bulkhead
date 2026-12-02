import { createHmac, timingSafeEqual } from "node:crypto";
import { createInterface } from "node:readline";
import { redactDeep } from "./dlp.js";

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

/* ---------- Slack ---------- */

const SLACK_MAX_SKEW_S = 300;
const ACTION_APPROVE = "bulkhead_approve";
const ACTION_DENY = "bulkhead_deny";

/** Escape text for Slack mrkdwn so tool arguments cannot ping channels or users, or inject links. */
export function slackEscape(s: string): string {
  return s.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
}

export interface SlackApprovalOptions {
  /** Bot token (xoxb-...) with chat:write. */
  botToken: string;
  /** Channel ID (C...) or DM ID where approval requests are posted. */
  channel: string;
  /** The app's signing secret. Every interaction callback must be signed with it. */
  signingSecret: string;
  /** Only these Slack user IDs may approve or deny. Default: any member of the channel. Recommended. */
  allowedUserIds?: readonly string[];
  /** How long to wait for a click before denying. Default 5 minutes. Set the kernel's approvalTimeoutMs to at least this. */
  timeoutMs?: number;
  /** Slack Web API base URL. Override for tests. */
  apiBase?: string;
  /** Injectable fetch, for tests. */
  fetch?: typeof fetch;
  /** Injectable clock (milliseconds), for tests. */
  now?: () => number;
}

export interface SlackApproval {
  /** Pass as `approval` to the kernel. Posts a request with Approve/Deny buttons and waits for a signed click. */
  handler: ApprovalHandler;
  /**
   * Mount on your HTTP server at the Slack Interactivity Request URL. Pass the raw form body and the
   * request headers. Only a correctly signed, fresh block_actions click from an allowed user can decide.
   */
  handleInteraction(rawBody: string, headers: Record<string, string | undefined>): Promise<{ status: number; body: string }>;
  /** Number of requests still waiting for a decision. */
  pendingCount(): number;
}

/**
 * Human approval through Slack. Dependency-free: it talks to the Web API with fetch and verifies
 * Slack's request signatures itself. Everything fails closed: API errors, timeouts, bad signatures,
 * stale or replayed clicks, and clicks from users not on the allow list all result in a denial
 * (or are ignored).
 */
export function slackApproval(opts: SlackApprovalOptions): SlackApproval {
  const api = (opts.apiBase ?? "https://slack.com/api").replace(/\/$/, "");
  const timeoutMs = opts.timeoutMs ?? 300_000;
  const now = opts.now ?? Date.now;
  const allowed = opts.allowedUserIds ? new Set(opts.allowedUserIds) : undefined;
  const pending = new Map<string, { resolve: (approved: boolean) => void; timer: NodeJS.Timeout }>();

  const blocks = (req: ApprovalRequest) => {
    const labels = req.taintLabels.length ? req.taintLabels.join(", ") : "none";
    const args = slackEscape(JSON.stringify(redactDeep(req.args).value, null, 2).slice(0, 1500)).replace(/`/g, "'");
    return [
      {
        type: "section",
        text: {
          type: "mrkdwn",
          text: `*Approval needed:* \`${slackEscape(req.tool).replace(/`/g, "'")}\`\n*Reason:* ${slackEscape(req.reason.slice(0, 500))}\n*Taint:* ${slackEscape(labels)}`,
        },
      },
      { type: "section", text: { type: "mrkdwn", text: "```" + args + "```" } },
      {
        type: "actions",
        elements: [
          { type: "button", style: "primary", text: { type: "plain_text", text: "Approve" }, action_id: ACTION_APPROVE, value: req.id },
          { type: "button", style: "danger", text: { type: "plain_text", text: "Deny" }, action_id: ACTION_DENY, value: req.id },
        ],
      },
    ];
  };

  const handler: ApprovalHandler = async (req) => {
    const decided = new Promise<boolean>((resolve) => {
      const timer = setTimeout(() => {
        pending.delete(req.id);
        resolve(false);
      }, timeoutMs);
      pending.set(req.id, { resolve, timer });
    });
    const forget = () => {
      const p = pending.get(req.id);
      if (p) clearTimeout(p.timer);
      pending.delete(req.id);
    };
    try {
      const res = await (opts.fetch ?? fetch)(`${api}/chat.postMessage`, {
        method: "POST",
        headers: { authorization: `Bearer ${opts.botToken}`, "content-type": "application/json; charset=utf-8" },
        body: JSON.stringify({
          channel: opts.channel,
          text: `Approval needed for ${slackEscape(req.tool)}`,
          blocks: blocks(req),
        }),
      });
      const body = (await res.json()) as { ok?: unknown };
      if (!res.ok || body.ok !== true) {
        forget();
        return false;
      }
    } catch {
      forget();
      return false;
    }
    return decided;
  };

  const reply = (status: number, body = "") => ({ status, body });

  const handleInteraction: SlackApproval["handleInteraction"] = async (rawBody, headers) => {
    const ts = headers["x-slack-request-timestamp"];
    const sig = headers["x-slack-signature"];
    if (!ts || !sig || !/^\d+$/.test(ts)) return reply(401, "unauthorized");
    if (Math.abs(now() / 1000 - Number(ts)) > SLACK_MAX_SKEW_S) return reply(401, "unauthorized");
    const expected = "v0=" + createHmac("sha256", opts.signingSecret).update(`v0:${ts}:${rawBody}`).digest("hex");
    const got = Buffer.from(sig);
    const want = Buffer.from(expected);
    if (got.length !== want.length || !timingSafeEqual(got, want)) return reply(401, "unauthorized");

    let payload: {
      type?: unknown;
      user?: { id?: unknown };
      actions?: { action_id?: unknown; value?: unknown }[];
    };
    try {
      payload = JSON.parse(new URLSearchParams(rawBody).get("payload") ?? "");
    } catch {
      return reply(400, "bad payload");
    }
    if (payload.type !== "block_actions") return reply(200);
    const action = payload.actions?.[0];
    if (!action || typeof action.value !== "string") return reply(400, "bad payload");
    if (action.action_id !== ACTION_APPROVE && action.action_id !== ACTION_DENY) return reply(400, "bad payload");

    const p = pending.get(action.value);
    if (!p) return reply(200); // already decided, expired, or replayed: nothing to do
    if (allowed && !(typeof payload.user?.id === "string" && allowed.has(payload.user.id))) return reply(403, "not authorized to approve");

    clearTimeout(p.timer);
    pending.delete(action.value); // one decision per request, ever
    p.resolve(action.action_id === ACTION_APPROVE);
    return reply(200);
  };

  return { handler, handleInteraction, pendingCount: () => pending.size };
}
