import { test } from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import { Bulkhead, type Policy, type ToolDef } from "../src/index.js";

// Tests run from dist/test; the fixtures live in the repo's test/fixtures directory.
const fixture = (name: string) => fileURLToPath(new URL(`../../test/fixtures/${name}`, import.meta.url));
const allowAll: Policy = { rules: [{ tool: "*", effect: "allow" }] };
const schema = { type: "object" as const, props: { n: { type: "number" as const, int: true, min: 0, max: 1000 } } };

const worker = (name: string, extra: Partial<ToolDef> = {}): ToolDef => ({
  name,
  description: name,
  schema,
  worker: { module: fixture(`${name}.mjs`), memoryMb: 64 },
  timeoutMs: 300,
  ...extra,
});

test("worker: a worker tool returns its result through the kernel", async () => {
  const k = new Bulkhead({ policy: allowAll }).register(worker("echo", { timeoutMs: 5000 }));
  const r = await k.call("echo", { n: 21 });
  assert.deepEqual(r, { ok: true, callId: r.callId, result: { doubled: 42 } });
});

test("worker adversarial: a CPU-bound infinite loop is terminated at the timeout and the process keeps running", async () => {
  const k = new Bulkhead({ policy: allowAll }).register(worker("spin")).register(worker("echo", { timeoutMs: 5000 }));
  const started = Date.now();
  const r = await k.call("spin", { n: 1 });
  const elapsed = Date.now() - started;
  assert.equal(r.ok, false);
  assert.equal(!r.ok && r.error.code, "TIMEOUT");
  assert.ok(elapsed < 5000, `timeout took ${elapsed}ms`);
  // The event loop is alive and the kernel still serves calls after the kill.
  const again = await k.call("echo", { n: 4 });
  assert.deepEqual(again.ok && again.result, { doubled: 8 });
});

test("worker adversarial: a memory bomb hits the heap cap and fails the call, not the process", async () => {
  const k = new Bulkhead({ policy: allowAll }).register(worker("hog", { timeoutMs: 20_000 }));
  const r = await k.call("hog", { n: 1 });
  assert.equal(r.ok, false);
  assert.equal(!r.ok && r.error.code, "TOOL_ERROR");
  assert.equal(JSON.stringify(r).includes("secret"), false);
});

test("worker adversarial: a process-wide --max-old-space-size cannot lift the heap cap", () => {
  // V8 lets that flag override a worker's own limit, and it is common in NODE_OPTIONS. The worker reports its real limit.
  const isolate = new URL("../src/isolate.js", import.meta.url).href;
  const script = `import(${JSON.stringify(isolate)}).then(async ({ runIsolated }) => {
    const run = () => runIsolated({ module: ${JSON.stringify(fixture("heap-limit.mjs"))}, memoryMb: 64 }, {}, new AbortController().signal);
    console.log(JSON.stringify(await Promise.all([run(), run(), run()])));
  });`;
  const out = execFileSync(process.execPath, ["--max-old-space-size=2048", "-e", script], { encoding: "utf8" });
  for (const limit of JSON.parse(out) as number[]) assert.ok(limit < 300, `real heap limit is ${limit} MB`);
});

test("worker: errors thrown inside the worker are generic to the agent and detailed only in the audit log", async () => {
  const k = new Bulkhead({ policy: allowAll }).register(worker("throws", { timeoutMs: 5000 }));
  const r = await k.call("throws", { n: 1 });
  assert.equal(!r.ok && r.error.message, "tool failed");
  assert.ok(k.audit.entries.some((e) => e.type === "call.failed" && JSON.stringify(e.data).includes("internal detail")));
});

test("worker: values that cannot cross the thread boundary fail the call", async () => {
  const k = new Bulkhead({ policy: allowAll }).register(worker("uncloneable", { timeoutMs: 5000 }));
  const r = await k.call("uncloneable", { n: 1 });
  assert.equal(r.ok, false);
});

test("worker: policy still applies before any worker is started", async () => {
  const k = new Bulkhead({ policy: { rules: [] } }).register(worker("spin"));
  const r = await k.call("spin", { n: 1 });
  assert.equal(!r.ok && r.error.code, "POLICY_DENIED");
});

test("register: a tool must have exactly one of handler or worker", () => {
  const k = new Bulkhead({ policy: allowAll });
  assert.throws(() => k.register({ name: "neither", description: "", schema, }), /exactly one/);
  assert.throws(() => k.register({ name: "both", description: "", schema, handler: () => 1, worker: { module: fixture("echo.mjs") } }), /exactly one/);
});
