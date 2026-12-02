import { test } from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { existsSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { AuditLog } from "../src/index.js";

const CLI = fileURLToPath(new URL("../src/cli.js", import.meta.url));
const KEY = "a-long-enough-hmac-key";

function run(args: string[]): { code: number; out: string } {
  try {
    const out = execFileSync(process.execPath, [CLI, ...args], { encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] });
    return { code: 0, out };
  } catch (e) {
    const err = e as { status: number; stdout: string; stderr: string };
    return { code: err.status, out: `${err.stdout}${err.stderr}` };
  }
}

function fixtureLog(): { dir: string; file: string } {
  const dir = mkdtempSync(join(tmpdir(), "bulkhead-cli-"));
  const file = join(dir, "audit.jsonl");
  const log = new AuditLog({ file });
  for (let i = 0; i < 5; i++) log.append("call.completed", { callId: `c${i}`, tool: "echo" });
  return { dir, file };
}

test("cli checkpoint + verify --checkpoint: a clean log verifies", () => {
  const { dir, file } = fixtureLog();
  const cp = join(dir, "cp.json");
  assert.equal(run(["checkpoint", file, "--key", KEY, "--out", cp]).code, 0);
  const v = run(["verify", file, "--checkpoint", cp, "--key", KEY]);
  assert.equal(v.code, 0, v.out);
  assert.match(v.out, /checkpoint/);
});

test("cli adversarial: a truncated tail passes the chain check but fails against the checkpoint", () => {
  const { dir, file } = fixtureLog();
  const cp = join(dir, "cp.json");
  run(["checkpoint", file, "--key", KEY, "--out", cp]);
  const lines = readFileSync(file, "utf8").split("\n").filter(Boolean);
  writeFileSync(file, lines.slice(0, 3).join("\n") + "\n"); // an attacker drops the last entries
  assert.equal(run(["verify", file]).code, 0, "a bare hash chain cannot see truncation");
  const v = run(["verify", file, "--checkpoint", cp, "--key", KEY]);
  assert.equal(v.code, 1);
  assert.match(v.out, /truncated or rewritten/);
});

test("cli adversarial: a checkpoint verified with the wrong key is rejected", () => {
  const { dir, file } = fixtureLog();
  const cp = join(dir, "cp.json");
  run(["checkpoint", file, "--key", KEY, "--out", cp]);
  const v = run(["verify", file, "--checkpoint", cp, "--key", "not-the-right-key-value"]);
  assert.equal(v.code, 1);
  assert.match(v.out, /signature invalid/);
});

test("cli adversarial: a tampered entry fails the chain check", () => {
  const { file } = fixtureLog();
  const text = readFileSync(file, "utf8").replace('"callId":"c2"', '"callId":"c9"');
  writeFileSync(file, text);
  const v = run(["verify", file]);
  assert.equal(v.code, 1);
  assert.match(v.out, /altered/);
});

test("cli adversarial: a broken log cannot be checkpointed, so tampering is not blessed", () => {
  const { dir, file } = fixtureLog();
  writeFileSync(file, readFileSync(file, "utf8").replace('"callId":"c2"', '"callId":"c9"'));
  const cp = join(dir, "blessed.json");
  const r = run(["checkpoint", file, "--key", KEY, "--out", cp]);
  assert.equal(r.code, 2); // thrown errors exit 2
  assert.match(r.out, /refusing to checkpoint a broken log/);
  assert.equal(existsSync(cp), false);
});

test("cli: checkpoint files are never silently overwritten", () => {
  const { dir, file } = fixtureLog();
  const cp = join(dir, "cp.json");
  assert.equal(run(["checkpoint", file, "--key", KEY, "--out", cp]).code, 0);
  const again = run(["checkpoint", file, "--key", KEY, "--out", cp]);
  assert.equal(again.code, 2);
  assert.match(again.out, /EEXIST/);
});

test("cli: short or missing keys are refused with a usage error", () => {
  const { dir, file } = fixtureLog();
  const cp = join(dir, "cp.json");
  const short = run(["checkpoint", file, "--key", "short", "--out", cp]);
  assert.equal(short.code, 2);
  assert.match(short.out, /at least 16/);
  assert.equal(existsSync(cp), false);
  assert.equal(run(["verify", file, "--checkpoint", cp]).code, 2, "--checkpoint without --key");
  assert.equal(run(["verify", file, "--key", KEY]).code, 2, "--key without --checkpoint");
  assert.equal(run(["verify", file, "--bogus", "x"]).code, 2);
});

test("cli: --anchor still works, and a missing anchor fails", () => {
  const { file } = fixtureLog();
  const head = AuditLog.loadFile(file).at(-1)!.hash;
  assert.equal(run(["verify", file, "--anchor", head]).code, 0);
  assert.equal(run(["verify", file, "--anchor", "f".repeat(64)]).code, 1);
});
