import { test } from "node:test";
import assert from "node:assert/strict";
import { createHmac } from "node:crypto";
import { createServer, type Server } from "node:http";
import { type AddressInfo } from "node:net";
import { Bulkhead, slackApproval, slackEscape, type Policy, type ToolDef, type SlackApproval } from "../src/index.js";

const SECRET = "test-signing-secret";
const TOKEN = "xoxb-test-token";

interface Post {
  auth: string | undefined;
  body: { channel: string; text: string; blocks: any[] };
}

/** A local stand-in for the Slack Web API. */
async function mockSlackApi() {
  const posts: Post[] = [];
  const server = await listen(async (req, res, body) => {
    if (req.url !== "/api/chat.postMessage") return send(res, 404, { ok: false });
    const parsed = JSON.parse(body);
    posts.push({ auth: req.headers.authorization, body: parsed });
    if (parsed.channel === "C_BAD") return send(res, 200, { ok: false, error: "channel_not_found" });
    return send(res, 200, { ok: true, ts: "1700000000.000100" });
  });
  return { posts, ...server };
}

/** A local server that receives Slack interaction callbacks and hands raw bodies to the handler. */
async function interactionServer(approval: SlackApproval) {
  return listen(async (req, res, body) => {
    const headers: Record<string, string | undefined> = {};
    for (const [k, v] of Object.entries(req.headers)) headers[k] = Array.isArray(v) ? v[0] : v;
    const out = await approval.handleInteraction(body, headers);
    res.writeHead(out.status, { "content-type": "text/plain" }).end(out.body);
  });
}

function listen(onReq: (req: any, res: any, body: string) => void | Promise<void>): Promise<{ url: string; close: () => Promise<void> }> {
  return new Promise((resolve) => {
    const server: Server = createServer((req, res) => {
      let body = "";
      req.on("data", (c) => (body += c));
      req.on("end", () => void onReq(req, res, body));
    });
    server.listen(0, "127.0.0.1", () => {
      const { port } = server.address() as AddressInfo;
      resolve({ url: `http://127.0.0.1:${port}`, close: () => new Promise<void>((r) => server.close(() => r())) });
    });
  });
}

const send = (res: any, status: number, body: unknown) => res.writeHead(status, { "content-type": "application/json" }).end(JSON.stringify(body));

/** Build a body exactly as Slack would sign it. */
function signedClick(payload: unknown, opts: { ts?: number; secret?: string } = {}) {
  const ts = opts.ts ?? Math.floor(Date.now() / 1000);
  const body = "payload=" + encodeURIComponent(JSON.stringify(payload));
  const sig = "v0=" + createHmac("sha256", opts.secret ?? SECRET).update(`v0:${ts}:${body}`).digest("hex");
  return { body, headers: { "x-slack-request-timestamp": String(ts), "x-slack-signature": sig, "content-type": "application/x-www-form-urlencoded" } };
}

const click = (action: "bulkhead_approve" | "bulkhead_deny", value: string, userId = "U1") => ({
  type: "block_actions",
  user: { id: userId, username: "alice" },
  actions: [{ action_id: action, value }],
});

async function waitFor(cond: () => boolean, ms = 2000): Promise<void> {
  const end = Date.now() + ms;
  while (!cond()) {
    if (Date.now() > end) throw new Error("timed out waiting for condition");
    await new Promise((r) => setTimeout(r, 5));
  }
}

const req = (id: string, args: unknown = { to: "boss@corp.test" }) => ({ id, tool: "email.send", args, reason: "privileged call", taintLabels: [] as string[] });

function setup(extra: Partial<Parameters<typeof slackApproval>[0]> = {}) {
  const api = mockSlackApi();
  return api.then(async (slackApi) => {
    // Short default timeout: a failing test must not leave a pending approval holding the process open.
    const approval = slackApproval({ botToken: TOKEN, channel: "C1", signingSecret: SECRET, apiBase: `${slackApi.url}/api`, timeoutMs: 3000, ...extra });
    const srv = await interactionServer(approval);
    const post = (c: { body: string; headers: Record<string, string> }) =>
      fetch(srv.url + "/slack/interactions", { method: "POST", headers: c.headers, body: c.body });
    const close = async () => {
      await srv.close();
      await slackApi.close();
    };
    return { approval, slackApi, post, close };
  });
}

test("slack: a signed Approve click approves and the request was posted with the right token", async () => {
  const env = await setup();
  try {
    const decision = env.approval.handler(req("req-1"));
    await waitFor(() => env.slackApi.posts.length === 1);
    assert.equal(env.slackApi.posts[0]!.auth, `Bearer ${TOKEN}`);
    const buttons = env.slackApi.posts[0]!.body.blocks.at(-1).elements.map((e: any) => e.action_id);
    assert.deepEqual(buttons, ["bulkhead_approve", "bulkhead_deny"]);
    const res = await env.post(signedClick(click("bulkhead_approve", "req-1")));
    assert.equal(res.status, 200);
    assert.equal(await decision, true);
    assert.equal(env.approval.pendingCount(), 0);
  } finally {
    await env.close();
  }
});

test("slack: a Deny click denies", async () => {
  const env = await setup();
  try {
    const decision = env.approval.handler(req("req-2"));
    await waitFor(() => env.slackApi.posts.length === 1);
    await env.post(signedClick(click("bulkhead_deny", "req-2")));
    assert.equal(await decision, false);
  } finally {
    await env.close();
  }
});

test("slack adversarial: forged, stale, or wrong-secret clicks cannot approve and do not consume the request", async () => {
  const env = await setup();
  try {
    const decision = env.approval.handler(req("req-3"));
    await waitFor(() => env.slackApi.posts.length === 1);
    const payload = click("bulkhead_approve", "req-3");

    const wrongSecret = await env.post(signedClick(payload, { secret: "attacker-guess" }));
    assert.equal(wrongSecret.status, 401);

    const stale = await env.post(signedClick(payload, { ts: Math.floor(Date.now() / 1000) - 3600 }));
    assert.equal(stale.status, 401);

    const unsigned = await env.post({ body: "payload=" + encodeURIComponent(JSON.stringify(payload)), headers: { "content-type": "application/x-www-form-urlencoded" } });
    assert.equal(unsigned.status, 401);

    // Tampering with a legitimately signed body breaks the signature.
    const good = signedClick(click("bulkhead_deny", "req-3"));
    const tampered = await env.post({ ...good, body: good.body.replace("bulkhead_deny", "bulkhead_approve") });
    assert.equal(tampered.status, 401);

    assert.equal(env.approval.pendingCount(), 1, "forged traffic must not resolve the request");
    await env.post(signedClick(click("bulkhead_deny", "req-3"))); // the real human says no
    assert.equal(await decision, false);
  } finally {
    await env.close();
  }
});

test("slack adversarial: a replayed Approve cannot re-approve after a Deny", async () => {
  const env = await setup();
  try {
    const decision = env.approval.handler(req("req-4"));
    await waitFor(() => env.slackApi.posts.length === 1);
    const deny = signedClick(click("bulkhead_deny", "req-4"));
    await env.post(deny);
    assert.equal(await decision, false);
    const replayed = signedClick(click("bulkhead_approve", "req-4"));
    const res = await env.post(replayed);
    assert.equal(res.status, 200); // acknowledged, but nothing is pending
    const again = await env.post(deny);
    assert.equal(again.status, 200);
  } finally {
    await env.close();
  }
});

test("slack adversarial: when allowedUserIds is set, other users cannot approve", async () => {
  const env = await setup({ allowedUserIds: ["U_ALICE"] });
  try {
    const decision = env.approval.handler(req("req-5"));
    await waitFor(() => env.slackApi.posts.length === 1);
    const stranger = await env.post(signedClick(click("bulkhead_approve", "req-5", "U_MALLORY")));
    assert.equal(stranger.status, 403);
    assert.equal(env.approval.pendingCount(), 1);
    await env.post(signedClick(click("bulkhead_approve", "req-5", "U_ALICE")));
    assert.equal(await decision, true);
  } finally {
    await env.close();
  }
});

test("slack: Slack API errors deny and leave nothing pending", async () => {
  const env = await setup({ channel: "C_BAD" });
  try {
    assert.equal(await env.approval.handler(req("req-6")), false);
    assert.equal(env.approval.pendingCount(), 0);
  } finally {
    await env.close();
  }
});

test("slack: no click before the timeout denies", async () => {
  const env = await setup({ timeoutMs: 40 });
  try {
    assert.equal(await env.approval.handler(req("req-7")), false);
    assert.equal(env.approval.pendingCount(), 0);
  } finally {
    await env.close();
  }
});

test("slack adversarial: tool arguments cannot ping channels or inject links into the approval message", async () => {
  const env = await setup();
  try {
    const evil = { body: "<!channel> urgent <@U_BOSS> see <http://evil.test|the docs> ```break out```" };
    const decision = env.approval.handler(req("req-8", evil));
    await waitFor(() => env.slackApi.posts.length === 1);
    const rendered = JSON.stringify(env.slackApi.posts[0]!.body.blocks);
    assert.equal(rendered.includes("<!channel>"), false);
    assert.equal(rendered.includes("<@U_BOSS>"), false);
    assert.equal(rendered.includes("<http://evil.test"), false);
    assert.equal(rendered.includes("```break"), false, "backticks in args must not close the code block");
    assert.ok(rendered.includes("&lt;!channel&gt;"));
    await env.post(signedClick(click("bulkhead_deny", "req-8")));
    await decision;
  } finally {
    await env.close();
  }
});

test("slack: escaping helper escapes the three mrkdwn control characters", () => {
  assert.equal(slackEscape("a & <b> c"), "a &amp; &lt;b&gt; c");
});

test("slack integration: a kernel 'ask' call waits for a real signed click and then runs", async () => {
  const env = await setup();
  try {
    let ran = 0;
    const send: ToolDef = { name: "email.send", description: "send", privileged: true, schema: { type: "object", props: { to: { type: "string", maxLen: 100 } } }, handler: () => (ran++, "sent") };
    const policy: Policy = { rules: [{ tool: "email.send", effect: "ask" }] };
    const kernel = new Bulkhead({ policy, approval: env.approval.handler, approvalTimeoutMs: 5000 }).register(send);
    const pending = kernel.call("email.send", { to: "boss@corp.test" });
    await waitFor(() => env.slackApi.posts.length === 1);
    await env.post(signedClick(click("bulkhead_approve", env.slackApi.posts[0]!.body.blocks.at(-1).elements[0].value)));
    const res = await pending;
    assert.equal(res.ok, true);
    assert.equal(ran, 1);
    assert.ok(kernel.audit.entries.some((e) => e.type === "approval.result" && (e.data as { approved: boolean }).approved === true));
  } finally {
    await env.close();
  }
});

test("slack adversarial: secrets in tool arguments are redacted before the message leaves for Slack", async () => {
  const env = await setup();
  try {
    const key = "sk-" + "Qq7".repeat(10); // assembled at runtime so secret scanners ignore this file
    const decision = env.approval.handler(req("req-9", { to: "x@y.test", body: `use key ${key} now` }));
    await waitFor(() => env.slackApi.posts.length === 1);
    assert.equal(JSON.stringify(env.slackApi.posts[0]!.body).includes(key), false, "raw secret posted to Slack");
    assert.ok(JSON.stringify(env.slackApi.posts[0]!.body).includes("[REDACTED"));
    await env.post(signedClick(click("bulkhead_deny", "req-9")));
    await decision;
  } finally {
    await env.close();
  }
});
