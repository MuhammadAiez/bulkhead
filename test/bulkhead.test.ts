import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { AuditLog, Bulkhead, Budget, decide, failClosed, taint, unsafeApproveAll, validate, type Policy, type ToolDef } from "../src/index.js";

const str = { type: "string" as const, maxLen: 200 };
const echo: ToolDef = { name: "echo", description: "echo", schema: { type: "object", props: { text: str } }, handler: (a: { text: string }) => a.text };
const send: ToolDef = { name: "send", description: "send", privileged: true, schema: { type: "object", props: { body: str } }, handler: () => "sent" };
const mk = (policy: Policy, extra: Partial<ConstructorParameters<typeof Bulkhead>[0]> = {}) => new Bulkhead({ policy, ...extra });

test("audit: chain verifies, and any edit, deletion, or reorder is detected", () => {
  const log = new AuditLog();
  for (let i = 0; i < 5; i++) log.append("e", { i });
  assert.equal(log.verify().ok, true);
  const edited = structuredClone([...log.entries]);
  (edited[2]!.data as { i: number }).i = 99;
  assert.equal(AuditLog.verifyEntries(edited).brokenAt, 2);
  const deleted = structuredClone([...log.entries]);
  deleted.splice(1, 1);
  assert.equal(AuditLog.verifyEntries(deleted).ok, false);
  const reordered = structuredClone([...log.entries]);
  [reordered[1], reordered[2]] = [reordered[2]!, reordered[1]!];
  assert.equal(AuditLog.verifyEntries(reordered).ok, false);
});

test("audit: file persistence resumes the chain, and a tampered file refuses to load", () => {
  const f = join(mkdtempSync(join(tmpdir(), "bh-")), "a.jsonl");
  const a = new AuditLog({ file: f });
  a.append("one", {});
  a.append("two", {});
  const b = new AuditLog({ file: f });
  b.append("three", {});
  assert.equal(AuditLog.verifyEntries(AuditLog.loadFile(f)).ok, true);
  writeFileSync(f, readFileSync(f, "utf8").replace('"one"', '"ONE"'));
  assert.throws(() => new AuditLog({ file: f }), /failed verification/);
});

test("audit: secrets are redacted and long strings truncated", () => {
  const log = new AuditLog();
  const e = log.append("x", { apiKey: "sk-123", password: "p", note: "a".repeat(2000) });
  const d = e.data as Record<string, string>;
  assert.equal(d.apiKey, "[REDACTED]");
  assert.equal(d.password, "[REDACTED]");
  assert.ok(d.note!.length < 600);
});

test("policy: default deny", async () => {
  const k = mk({ rules: [] }).register(echo);
  const r = await k.call("echo", { text: "hi" });
  assert.equal(r.ok, false);
  assert.equal(!r.ok && r.error.code, "POLICY_DENIED");
});

test("policy: deny beats allow regardless of rule order", () => {
  const p: Policy = { rules: [{ tool: "*", effect: "allow" }, { tool: "shell.*", effect: "deny" }] };
  assert.equal(decide(p, { tool: "shell.run", args: {}, privileged: true, taintLabels: [] }).effect, "deny");
  assert.equal(decide({ rules: p.rules.reverse() }, { tool: "shell.run", args: {}, privileged: true, taintLabels: [] }).effect, "deny");
});

test("policy: `within` rejects ~ and environment-variable paths that tools expand elsewhere", () => {
  const p: Policy = { rules: [{ tool: "fs.read", effect: "allow", when: [{ path: "path", within: "/srv/sandbox" }] }] };
  const d = (path: string) => decide(p, { tool: "fs.read", args: { path }, privileged: false, taintLabels: [] }).effect;
  for (const bad of ["~", "~/.ssh/id_rsa", "~root/.bashrc", "$HOME/.aws/credentials", "${HOME}/.aws/credentials", "/srv/sandbox/$HOME/x", "%USERPROFILE%\\.ssh\\id_rsa", "/srv/sandbox/a$b.txt"]) {
    assert.equal(d(bad), "deny", bad);
  }
  for (const good of ["/srv/sandbox/a.txt", "notes/backup~1.txt", "/srv/sandbox/price-100%.txt"]) {
    assert.equal(d(good), "allow", good);
  }
});

test("policy: `within` blocks traversal and null bytes", () => {
  const p: Policy = { rules: [{ tool: "fs.read", effect: "allow", when: [{ path: "path", within: "/srv/sandbox" }] }] };
  const d = (path: string) => decide(p, { tool: "fs.read", args: { path }, privileged: false, taintLabels: [] }).effect;
  assert.equal(d("notes/a.txt"), "allow");
  assert.equal(d("../../etc/passwd"), "deny");
  assert.equal(d("/etc/passwd"), "deny");
  assert.equal(d("/srv/sandbox-evil/x"), "deny");
  assert.equal(d("a\0b"), "deny");
});

test("taint: privileged call with tainted data is downgraded to ask, then fails closed", async () => {
  const k = mk({ rules: [{ tool: "send", effect: "allow" }] }).register(send);
  assert.equal((await k.call("send", { body: "clean" })).ok, true);
  const r = await k.call("send", { body: taint("evil", "web") });
  assert.equal(!r.ok && r.error.code, "APPROVAL_DENIED");
});

test("taint: found when nested deep, and can be 'deny' instead of 'ask'", async () => {
  const nested = { type: "object" as const, props: { a: { type: "array" as const, items: { type: "object" as const, props: { b: str } } } } };
  const t: ToolDef = { name: "deep", description: "", privileged: true, schema: nested, handler: () => "ok" };
  const k = mk({ rules: [{ tool: "deep", effect: "allow" }], taintedPrivileged: "deny" }).register(t);
  const r = await k.call("deep", { a: [{ b: taint("x") }] });
  assert.equal(!r.ok && r.error.code, "POLICY_DENIED");
});

test("taint: an approver can allow tainted calls; tool output is tainted when declared", async () => {
  const web: ToolDef = { ...echo, name: "web", taintsOutput: "web" };
  const k = mk({ rules: [{ tool: "*", effect: "allow" }] }, { approval: unsafeApproveAll }).register(send).register(web);
  const out = await k.call("web", { text: "hi" });
  assert.ok(out.ok && (out.result as { labels: string[] }).labels.includes("web"));
  assert.equal((await k.call("send", { body: taint("x") })).ok, true);
});

test("approval: timeouts and thrown errors fail closed; only literal true approves", async () => {
  const req = { id: "1", tool: "t", args: {}, reason: "", taintLabels: [] };
  assert.equal(await failClosed(() => new Promise(() => {}), 20)(req), false);
  assert.equal(await failClosed(async () => { throw new Error("boom"); })(req), false);
  assert.equal(await failClosed((async () => "yes") as never)(req), false);
  assert.equal(await failClosed(async () => true)(req), true);
});

test("budget: tool-call cap, spend cap, and wall clock", async () => {
  const k = mk({ rules: [{ tool: "echo", effect: "allow" }] }, { budget: { maxToolCalls: 3 } }).register(echo);
  for (let i = 0; i < 3; i++) assert.equal((await k.call("echo", { text: "x" })).ok, true);
  const r = await k.call("echo", { text: "x" });
  assert.equal(!r.ok && r.error.code, "BUDGET_EXCEEDED");

  const spend: ToolDef = { ...echo, name: "spend", handler: (_a, ctx) => ctx.charge({ usd: 10 }) };
  const k2 = mk({ rules: [{ tool: "*", effect: "allow" }] }, { budget: { maxUsd: 5 } }).register(spend);
  assert.equal((await k2.call("spend", { text: "a" })).ok, true);
  assert.equal((await k2.call("spend", { text: "a" })).ok, false);

  let now = 0;
  const b = new Budget({ maxWallMs: 100 }, () => now);
  now = 101;
  assert.match(b.exceeded() ?? "", /wall-clock/);
  assert.match(new Budget({ maxDepth: 2 }).exceeded(3) ?? "", /depth/);
});

test("validation: strict objects, bounds, and __proto__ smuggling", async () => {
  assert.ok(validate({ type: "object", props: { a: str } }, { a: "x", b: 1 }).length > 0);
  assert.ok(validate({ type: "number", int: true, min: 0, max: 5 }, 9).length > 0);
  assert.ok(validate({ type: "number" }, NaN).length > 0);
  const k = mk({ rules: [{ tool: "echo", effect: "allow" }] }).register(echo);
  const r = await k.call("echo", JSON.parse('{"text":"x","__proto__":{"admin":true}}'));
  assert.equal(!r.ok && r.error.code, "INVALID_ARGS");
  assert.equal(({} as Record<string, unknown>).admin, undefined);
});

test("kernel: unknown tools, tool errors (no leaks), and timeouts", async () => {
  const boom: ToolDef = { ...echo, name: "boom", handler: () => { throw new Error("secret stack /etc/internal"); } };
  const slow: ToolDef = { ...echo, name: "slow", timeoutMs: 20, handler: () => new Promise(() => {}) };
  const k = mk({ rules: [{ tool: "*", effect: "allow" }] }).register(boom).register(slow);
  assert.equal((await k.call("nope", {}) as { error: { code: string } }).error.code, "UNKNOWN_TOOL");
  const b = await k.call("boom", { text: "x" });
  assert.ok(!b.ok && b.error.message === "tool failed" && !JSON.stringify(b).includes("internal"));
  const s = await k.call("slow", { text: "x" });
  assert.equal(!s.ok && s.error.code, "TIMEOUT");
});

test("kernel: policy is frozen and cannot be mutated by the caller afterwards", async () => {
  const policy: Policy = { rules: [{ tool: "echo", effect: "deny" }] };
  const k = mk(policy).register(echo);
  policy.rules[0]!.effect = "allow"; // attacker edits their copy
  assert.equal((await k.call("echo", { text: "x" })).ok, false);
});

test("kernel: every decision lands in a verifiable audit chain", async () => {
  const k = mk({ rules: [{ tool: "echo", effect: "allow" }] }).register(echo);
  await k.call("echo", { text: "hi" });
  await k.call("nope", {});
  const types = k.audit.entries.map((e) => e.type);
  assert.ok(["call.requested", "policy.decision", "call.completed", "call.blocked"].every((t) => types.includes(t)));
  assert.equal(k.audit.verify().ok, true);
});
